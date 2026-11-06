// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D communication layer
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Implement opt dispatch, sync send and set_log_level
 * History: 2026-11-06: Move set_log_level to ubcore_h2d_query.c
 * History: 2026-11-06: Move init / uninit opt registration to ubcore_h2d_main.c
 * History: 2026-11-06: Move the opt table and request / response handling to agent.c
 * History: 2026-11-06: Host the static hdp post primitive (from the agent layer)
 */

#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ubcore_log.h"
#include "ubcore_connect_adapter.h"
#include "net/ubcore_session.h"
#include "ubcore_h2d.h"
#include "ubcore_h2d_types.h"

/* ---------- hdp post ---------- */

/*
 * Post one hdp message on jetty 80: builds send_buf = hdp base header +
 * data, posts it and frees the buffer (ubmad copies it on the first-import
 * path via conn_wq, reads it directly once the tjetty is imported).
 */
static int ubcore_h2d_post_hdp(struct ubcore_h2d_context *ctx, const union ubcore_eid *dst_eid,
				uint32_t ubmad_msg_type, uint16_t hdp_msg_type, uint32_t msn,
				uint16_t cap, uint16_t flag, const void *data, uint32_t data_len)
{
	struct ubcore_h2d_hdp_base_header *hdr;
	struct ubmad_send_buf *send_buf;
	struct ubmad_send_buf *bad_send_buf = NULL;
	uint32_t payload_len;
	int ret;

	if (IS_ERR_OR_NULL(ctx) || IS_ERR_OR_NULL(dst_eid) ||
	    IS_ERR_OR_NULL(ctx->agent) || (data == NULL && data_len != 0) ||
	    data_len > UBCORE_H2D_HDP_MAX_DATA_LEN) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	payload_len = (uint32_t)sizeof(*hdr) + data_len;
	send_buf = kmalloc(sizeof(*send_buf) + payload_len, GFP_KERNEL);
	if (send_buf == NULL)
		return -ENOMEM;

	memset(&send_buf->src_eid, 0, sizeof(send_buf->src_eid));
	send_buf->dst_eid = *dst_eid;
	send_buf->msg_type = ubmad_msg_type;
	send_buf->payload_len = payload_len;
	send_buf->session_id = msn;

	hdr = (struct ubcore_h2d_hdp_base_header *)send_buf->payload;
	hdr->version = UBCORE_H2D_HDP_VERSION;
	hdr->reserved = 0;
	hdr->msg_type = hdp_msg_type;
	hdr->length = data_len;
	hdr->msn = msn;
	hdr->cap = cap;
	hdr->flag = flag;
	if (data_len != 0)
		memcpy(hdr + 1, data, data_len);

	ret = ubmad_post_send(ctx->agent, UBMAD_H2D_JETTY_ID_0, send_buf,
			     &bad_send_buf);
	kfree(send_buf);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to post h2d hdp msg, type: %u, ret: %d.\n",
			       hdp_msg_type, ret);
		return ret;
	}
	return 0;
}

/* ---------- response helpers ---------- */

/* Send the response of one request: GEN_RESP with resp_meta + data */
int ubcore_h2d_send_response(struct ubcore_h2d_context *ctx, const union ubcore_eid *dst_eid,
			     uint16_t hdp_msg_type, uint32_t msn, uint16_t flag,
			     uint32_t status, const void *data, uint32_t data_len)
{
	struct ubcore_h2d_hdp_resp_meta meta;
	uint32_t total_len;
	void *buf;
	int ret;

	if ((data == NULL && data_len != 0) ||
	    data_len > UBCORE_H2D_INLINE_RESP_DATA_LEN) {
		ubcore_log_err_rl("Invalid h2d resp data len: %u.\n", data_len);
		return -EINVAL;
	}

	total_len = (uint32_t)sizeof(meta) + data_len;
	buf = kmalloc(total_len, GFP_KERNEL);
	if (buf == NULL)
		return -ENOMEM;

	meta.status = status;
	(void)memcpy(buf, &meta, sizeof(meta));
	if (data_len != 0)
		(void)memcpy((uint8_t *)buf + sizeof(meta), data, data_len);

	ret = ubcore_h2d_post_hdp(ctx, dst_eid, UBMAD_GEN_RESP, hdp_msg_type,
				  msn, 0, flag, buf, total_len);
	kfree(buf);
	return ret;
}

/* ---------- sync send ---------- */

/* Core of the h2d sync send: one ubcore_session per request, msn = session id,
 * response routed back by the recv handler through the session xarray. */
int ubcore_h2d_sync_send(struct ubcore_h2d_context *ctx, uint16_t hdp_msg_type,
			 uint16_t cap, uint16_t flag, const void *data, uint32_t data_len,
			 void *resp, uint32_t resp_cap, uint32_t *resp_len)
{
	struct ubcore_h2d_session_data *sd;
	struct ubcore_session *session;
	uint16_t resp_msg_type;
	int ret;

	if (IS_ERR_OR_NULL(ctx) || IS_ERR_OR_NULL(ctx->agent) ||
	    (data == NULL && data_len != 0) || (resp == NULL && resp_cap != 0)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}
	if (data_len > UBCORE_H2D_MAX_REQ_LEN ||
	    data_len > UBCORE_H2D_HDP_MAX_DATA_LEN) {
		ubcore_log_err_rl("h2d req data len %u too long.\n", data_len);
		return -E2BIG;
	}
	/* even request types only, and the response type must be defined */
	if ((hdp_msg_type & 1U) != 0 ||
	    (uint32_t)(hdp_msg_type | 1U) >= UBCORE_H2D_HDP_MSG_TYPE_MAX) {
		ubcore_log_err_rl("Invalid h2d req msg_type: %u.\n", hdp_msg_type);
		return -EINVAL;
	}
	resp_msg_type = (uint16_t)(hdp_msg_type | 1U);

	sd = kzalloc(sizeof(*sd), GFP_KERNEL);
	if (sd == NULL)
		return -ENOMEM;
	sd->dev = ctx->ub_dev;
	sd->resp_msg_type = resp_msg_type;
	sd->resp = resp;
	sd->resp_cap = resp_cap;
	sd->resp_len = 0;
	/* stays ETIMEDOUT when no valid response arrives in time */
	sd->status = UBCORE_H2D_STATUS_ETIMEDOUT;

	/* session data is freed by kfree on the last session ref release */
	session = ubcore_session_create(ctx->ub_dev, sd,
					ubcore_get_conn_timeout(), NULL, NULL);
	if (session == NULL) {
		kfree(sd);
		return -ENOMEM;
	}
	sd->msn = ubcore_session_get_id(session);

	ret = ubcore_h2d_post_hdp(ctx, NULL, UBMAD_GEN_DATA,
				  hdp_msg_type, sd->msn, cap, flag, data,
				  data_len);
	if (ret != 0) {
		/* no response will ever arrive: fail the session at once */
		ubcore_session_complete(session);
		ubcore_session_ref_release(session);
		return ret;
	}

	ubcore_session_wait(session);

	/* read the results before releasing the last session ref frees sd */
	if (resp_len != NULL)
		*resp_len = sd->resp_len;
	ret = ubcore_h2d_status_to_errno(sd->status);

	ubcore_session_ref_release(session);
	return ret;
}

int ubcore_h2d_normal_sync_send(struct ubcore_h2d_context *ctx,
				const void *req, uint32_t req_len,
				void *resp, uint32_t resp_cap, uint32_t *resp_len)
{
	const struct ubcore_h2d_hdp_base_header *hdr;
	uint16_t msg_type;
	uint16_t flag;
	uint32_t cap;

	if (IS_ERR_OR_NULL(ctx) || IS_ERR_OR_NULL(req) ||
	    req_len < (uint32_t)sizeof(struct ubcore_h2d_hdp_base_header)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	/* the caller fills version / msg_type / flag; length / msn / cap are
	 * managed by ubcore_h2d_sync_send / ubcore_h2d_post_hdp */
	hdr = (const struct ubcore_h2d_hdp_base_header *)req;
	if (hdr->version != UBCORE_H2D_HDP_VERSION) {
		ubcore_log_err_rl("Invalid hdp version: %u.\n", hdr->version);
		return -EPROTO;
	}
	msg_type = hdr->msg_type;
	flag = hdr->flag;
	/* cap: byte capacity of the response data area, clamped to u16 */
	cap = min_t(uint32_t, resp_cap, (uint32_t)U16_MAX);

	return ubcore_h2d_sync_send(ctx, msg_type, cap, flag,
				   (const uint8_t *)req + sizeof(*hdr),
				   req_len - (uint32_t)sizeof(*hdr),
				   resp, resp_cap, resp_len);
}
