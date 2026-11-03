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
 */

#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ubcore_log.h"
#include "ubcore_connect_adapter.h"
#include "net/ubcore_session.h"
#include "ubcore_h2d_types.h"

/* ---------- opt table ---------- */

static const struct ubcore_h2d_opt *
	g_ubcore_h2d_opt_table[UBCORE_H2D_HDP_MSG_TYPE_MAX];
static DEFINE_SPINLOCK(g_ubcore_h2d_opt_lock);

int ubcore_h2d_register_opt(const struct ubcore_h2d_opt *opt)
{
	uint32_t msg_type;
	int ret = 0;

	if (IS_ERR_OR_NULL(opt) || IS_ERR_OR_NULL(opt->handler) ||
	    (uint32_t)opt->msg_type >= UBCORE_H2D_HDP_MSG_TYPE_MAX) {
		ubcore_log_err_rl("Invalid h2d opt.\n");
		return -EINVAL;
	}
	msg_type = (uint32_t)opt->msg_type;

	spin_lock(&g_ubcore_h2d_opt_lock);
	if (g_ubcore_h2d_opt_table[msg_type] != NULL) {
		ubcore_log_err_rl("h2d opt msg_type %u already registered.\n",
			       msg_type);
		ret = -EEXIST;
	} else {
		g_ubcore_h2d_opt_table[msg_type] = opt;
	}
	spin_unlock(&g_ubcore_h2d_opt_lock);
	return ret;
}

void ubcore_h2d_unregister_opt(enum ubcore_h2d_hdp_msg_type msg_type)
{
	if ((uint32_t)msg_type >= UBCORE_H2D_HDP_MSG_TYPE_MAX) {
		ubcore_log_err_rl("Invalid h2d opt msg_type: %u.\n", (uint32_t)msg_type);
		return;
	}

	spin_lock(&g_ubcore_h2d_opt_lock);
	g_ubcore_h2d_opt_table[msg_type] = NULL;
	spin_unlock(&g_ubcore_h2d_opt_lock);
}

static const struct ubcore_h2d_opt *ubcore_h2d_lookup_opt(uint32_t msg_type)
{
	const struct ubcore_h2d_opt *opt;

	if (msg_type >= UBCORE_H2D_HDP_MSG_TYPE_MAX)
		return NULL;

	spin_lock(&g_ubcore_h2d_opt_lock);
	opt = g_ubcore_h2d_opt_table[msg_type];
	spin_unlock(&g_ubcore_h2d_opt_lock);
	return opt;
}

/* ---------- hdp validation ---------- */

static int ubcore_h2d_hdp_check(const void *payload, uint32_t payload_len,
				const struct ubcore_h2d_hdp_base_header **hdr_out)
{
	const struct ubcore_h2d_hdp_base_header *hdr;

	if (payload == NULL ||
	    payload_len < (uint32_t)sizeof(struct ubcore_h2d_hdp_base_header)) {
		ubcore_log_err_rl("Invalid hdp payload len: %u.\n", payload_len);
		return -EINVAL;
	}

	hdr = (const struct ubcore_h2d_hdp_base_header *)payload;
	if (le16_to_cpu(hdr->msg_type) >= UBCORE_H2D_HDP_MSG_TYPE_MAX ||
	    hdr->version != UBCORE_H2D_HDP_VERSION) {
		ubcore_log_err_rl("Invalid hdp header, version: %u, msg_type: %u.\n",
				  hdr->version, le16_to_cpu(hdr->msg_type));
		return -EPROTO;
	}
	if (le32_to_cpu(hdr->length) !=
	    payload_len - (uint32_t)sizeof(*hdr)) {
		ubcore_log_err_rl("Hdp length mismatch, hdr: %u, payload: %u.\n",
				  le32_to_cpu(hdr->length), payload_len);
		return -EPROTO;
	}

	*hdr_out = hdr;
	return 0;
}

/* ---------- response helpers ---------- */

uint32_t ubcore_h2d_errno_to_status(int err)
{
	switch (err) {
	case 0:
		return UBCORE_H2D_STATUS_OK;
	case -EINVAL:
		return UBCORE_H2D_STATUS_EINVAL;
	case -ENODEV:
		return UBCORE_H2D_STATUS_ENODEV;
	case -ENOMEM:
	case -ENOSPC:
		return UBCORE_H2D_STATUS_ENOSPC;
	case -EMSGSIZE:
		return UBCORE_H2D_STATUS_EMSGSIZE;
	case -EOPNOTSUPP:
		return UBCORE_H2D_STATUS_ENOTSUP;
	default:
		return UBCORE_H2D_STATUS_EIO;
	}
}

/*
 * Send the response of one request: ubmad GEN_RESP carrying
 * resp_meta + data (one contiguous area, data optional).
 */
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

	meta.status = cpu_to_le32(status);
	(void)memcpy(buf, &meta, sizeof(meta));
	if (data_len != 0)
		(void)memcpy((uint8_t *)buf + sizeof(meta), data, data_len);

	ret = ubcore_h2d_post_hdp(ctx, dst_eid, UBMAD_GEN_RESP, hdp_msg_type,
				  msn, 0, flag, buf, total_len);
	kfree(buf);
	return ret;
}

/* ---------- receive path ---------- */

/*
 * Request from the peer: validate the hdp header, dispatch by msg_type to
 * the registered opt. The opt handler owns the response when it returns 0;
 * on every other path this function replies with an error response.
 */
int ubcore_h2d_comm_handle_request(struct ubcore_h2d_context *ctx,
				   const union ubcore_eid *src_eid,
				   const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_base_header *hdr;
	const struct ubcore_h2d_opt *opt;
	uint16_t msg_type;
	uint16_t resp_type;
	uint32_t data_len;
	uint32_t msn;
	int ret;

	ret = ubcore_h2d_hdp_check(payload, payload_len, &hdr);
	if (ret != 0)
		return ret;

	msg_type = le16_to_cpu(hdr->msg_type);
	msn = le32_to_cpu(hdr->msn);
	data_len = le32_to_cpu(hdr->length);

	/* even msg types are requests, the response type is req | 1 */
	if ((msg_type & 1U) != 0) {
		ubcore_log_err_rl("Not a request hdp msg_type: %u.\n", msg_type);
		return -EINVAL;
	}
	resp_type = (uint16_t)(msg_type | 1U);

	opt = ubcore_h2d_lookup_opt(msg_type);
	if (opt == NULL) {
		ubcore_log_err_rl("No h2d opt for msg_type: %u.\n", msg_type);
		(void)ubcore_h2d_send_response(ctx, src_eid, resp_type, msn, 0,
			UBCORE_H2D_STATUS_ENOTSUP, NULL, 0);
		return 0;
	}

	if (data_len < opt->min_len ||
	    (opt->max_len != 0 && data_len > opt->max_len)) {
		ubcore_log_err_rl("Hdp msg_type %u data len %u out of range [%u, %u].\n",
				  msg_type, data_len, opt->min_len, opt->max_len);
		(void)ubcore_h2d_send_response(ctx, src_eid, resp_type, msn, 0,
			UBCORE_H2D_STATUS_EINVAL, NULL, 0);
		return 0;
	}

	ret = opt->handler(ctx, hdr, src_eid, (const uint8_t *)hdr + sizeof(*hdr),
			   data_len);
	if (ret != 0) {
		/* the handler failed and has not sent a response */
		ubcore_log_err_rl("h2d opt handler failed, msg_type: %u, ret: %d.\n",
			       msg_type, ret);
		(void)ubcore_h2d_send_response(ctx, src_eid, resp_type, msn, 0,
			ubcore_h2d_errno_to_status(ret), NULL, 0);
	}
	return ret;
}

/*
 * Response of an outstanding sync send: find the ubcore_session by msn,
 * save the result into its session data and wake the waiting sender.
 */
int ubcore_h2d_comm_handle_response(struct ubcore_h2d_context *ctx,
				    const void *payload, uint32_t payload_len)
{
	struct ubcore_h2d_session_data *sd;
	const struct ubcore_h2d_hdp_resp_meta *meta;
	const struct ubcore_h2d_hdp_base_header *hdr;
	struct ubcore_session *session;
	const uint8_t *data;
	uint16_t msg_type;
	uint32_t data_len;
	uint32_t items_len;
	uint32_t msn;
	int ret;

	ret = ubcore_h2d_hdp_check(payload, payload_len, &hdr);
	if (ret != 0)
		return ret;

	msg_type = le16_to_cpu(hdr->msg_type);
	msn = le32_to_cpu(hdr->msn);
	if ((msg_type & 1U) == 0) {
		ubcore_log_err_rl("Not a response hdp msg_type: %u.\n", msg_type);
		return -EINVAL;
	}

	session = ubcore_session_find(msn);
	if (session == NULL) {
		/* duplicated or stale response, the session is already gone */
		ubcore_log_info_rl("Stale h2d resp, msn: %u.\n", msn);
		return 0;
	}

	sd = (struct ubcore_h2d_session_data *)ubcore_session_get_data(session);
	if (sd->dev != ctx->ub_dev || sd->resp_msg_type != msg_type) {
		/* msn collision or a misbehaving peer: fail the sender */
		ubcore_log_err_rl("h2d resp mismatch, msg_type: %u, msn: %u.\n",
			       msg_type, msn);
		sd->status = UBCORE_H2D_STATUS_EPROTO;
		sd->resp_len = 0;
		goto complete;
	}

	data_len = le32_to_cpu(hdr->length);
	if (data_len < (uint32_t)sizeof(*meta)) {
		sd->status = UBCORE_H2D_STATUS_EPROTO;
		sd->resp_len = 0;
		goto complete;
	}

	meta = (const struct ubcore_h2d_hdp_resp_meta *)(hdr + 1);
	data = (const uint8_t *)(hdr + 1) + sizeof(*meta);
	items_len = data_len - (uint32_t)sizeof(*meta);
	sd->status = le32_to_cpu(meta->status);

	if (items_len > sd->resp_cap) {
		/* the peer sent more than the caller can take: truncate */
		ubcore_log_err_rl("h2d resp truncated, items: %u, cap: %u.\n",
			       items_len, sd->resp_cap);
		if (sd->resp != NULL && sd->resp_cap != 0)
			(void)memcpy(sd->resp, data, sd->resp_cap);
		sd->resp_len = sd->resp_cap;
		sd->status = UBCORE_H2D_STATUS_EMSGSIZE;
	} else {
		if (items_len != 0 && sd->resp != NULL)
			(void)memcpy(sd->resp, data, items_len);
		sd->resp_len = items_len;
	}

complete:
	ubcore_session_complete(session);
	ubcore_session_ref_release(session);
	return 0;
}

/* ---------- sync send ---------- */

/*
 * Core of the h2d sync send: one ubcore_session per request, msn = session
 * id, request posted as GEN_DATA, response routed back by the recv handler
 * through the session xarray.
 */
int ubcore_h2d_sync_send(struct ubcore_h2d_context *ctx, uint16_t hdp_msg_type,
			 uint16_t cap, uint16_t flag, const void *data, uint32_t data_len,
			 void *resp, uint32_t resp_cap, uint32_t *resp_len)
{
	struct ubcore_h2d_session_data *sd;
	struct ubcore_session *session;
	uint16_t resp_msg_type;
	int ret;

	if (IS_ERR_OR_NULL(ctx) || IS_ERR_OR_NULL(ctx->agent) || !ctx->peer_valid ||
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

	ret = ubcore_h2d_post_hdp(ctx, &ctx->peer_eid, UBMAD_GEN_DATA,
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
	msg_type = le16_to_cpu(hdr->msg_type);
	flag = le16_to_cpu(hdr->flag);
	/* cap: byte capacity of the response data area, clamped to u16 */
	cap = min_t(uint32_t, resp_cap, (uint32_t)U16_MAX);

	return ubcore_h2d_sync_send(ctx, msg_type, cap, flag,
				   (const uint8_t *)req + sizeof(*hdr),
				   req_len - (uint32_t)sizeof(*hdr),
				   resp, resp_cap, resp_len);
}

/* ---------- set_log_level ---------- */

int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level)
{
	struct ubcore_h2d_context *ctx;
	struct ubcore_h2d_hdp_set_log_level_req req;
	int ret;

	ctx = ubcore_h2d_get_context_by_devid(npu_id);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of npu: %u.\n", npu_id);
		return -ENODEV;
	}

	req.level = cpu_to_le32(level);
	ret = ubcore_h2d_sync_send(ctx, UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ,
				   0, 0, &req, (uint32_t)sizeof(req), NULL, 0,
				   NULL);
	ubcore_h2d_put_context(ctx);
	return ret;
}

static int ubcore_h2d_set_log_level_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_set_log_level_req *req = payload;

	if (payload_len < (uint32_t)sizeof(*req))
		return -EINVAL;

	g_ubcore_log_level = le32_to_cpu(req->level);
	ubcore_log_info_rl("h2d set log level to %u.\n", le32_to_cpu(req->level));

	return ubcore_h2d_send_response(ctx, src_eid,
		UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_RESP, le32_to_cpu(hdr->msn), 0,
		UBCORE_H2D_STATUS_OK, NULL, 0);
}

static const struct ubcore_h2d_opt g_ubcore_h2d_set_log_level_opt = {
	.msg_type = UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_set_log_level_req),
	.max_len = sizeof(struct ubcore_h2d_hdp_set_log_level_req),
	.handler = ubcore_h2d_set_log_level_handler,
};

/* ---------- init / uninit ---------- */

int ubcore_h2d_comm_init(void)
{
	int ret;

	ret = ubcore_h2d_register_opt(&g_ubcore_h2d_set_log_level_opt);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register set_log_level opt, ret: %d.\n", ret);
		return ret;
	}

	ret = ubcore_h2d_query_register_opt();
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register query opt, ret: %d.\n", ret);
		ubcore_h2d_unregister_opt(g_ubcore_h2d_set_log_level_opt.msg_type);
		return ret;
	}
	return 0;
}

void ubcore_h2d_comm_uninit(void)
{
	ubcore_h2d_query_unregister_opt();
	ubcore_h2d_unregister_opt(g_ubcore_h2d_set_log_level_opt.msg_type);
}
