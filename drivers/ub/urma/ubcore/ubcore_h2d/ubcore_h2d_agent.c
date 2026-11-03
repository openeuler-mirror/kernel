// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D ubmad agent layer
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Implement agent adaptation and hdp send primitive
 */

#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ubcore_log.h"
#include "ubcore_h2d_types.h"

/* H2D agent jetty cfg: well-known jetty 80, unreliable GEN_DATA / GEN_RESP */
static const struct ubmad_jetty_cfg g_ubcore_h2d_jetty_cfg[] = {
	{
		.jetty_id = UBMAD_H2D_JETTY_ID_0,
		.sge_size = UBCORE_H2D_SGE_SIZE,
		.send_sge_num = UBCORE_H2D_JFS_DEPTH,
		.recv_sge_num = UBCORE_H2D_JFR_DEPTH,
		.write_sge_num = 0,
		.max_write_len = 0,
		.reliable = false,
	},
};

static int ubcore_h2d_send_handler(struct ubmad_agent *agent,
				   struct ubmad_send_cr *send_cr)
{
	if (IS_ERR_OR_NULL(agent) || IS_ERR_OR_NULL(send_cr) ||
	    IS_ERR_OR_NULL(send_cr->cr)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	if (send_cr->cr->status != UBCORE_CR_SUCCESS) {
		ubcore_log_err_rl("Send cr status error: %d.\n",
			       (int)send_cr->cr->status);
		return -EINVAL;
	}
	return 0;
}

static int ubcore_h2d_recv_handler(struct ubmad_agent *agent,
				   struct ubmad_recv_cr *recv_cr)
{
	struct ubcore_h2d_context *ctx;
	void *payload;
	int ret;

	if (IS_ERR_OR_NULL(agent) || IS_ERR_OR_NULL(recv_cr) ||
	    IS_ERR_OR_NULL(recv_cr->cr) || recv_cr->payload == 0) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	/* Never use agent->usr_ctx here: the ctx may already be freed while
	 * this recv work is still queued (the agent outlives it). Look the
	 * ctx up from the global registry by device and hold a kref, so it
	 * stays alive until this handler returns. */
	ctx = ubcore_h2d_lookup_context_by_dev(agent->device);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of recv device.\n");
		return -ENODEV;
	}

	payload = (void *)(uintptr_t)recv_cr->payload;
	switch (recv_cr->msg_type) {
	case UBMAD_GEN_DATA:
		/* request from the peer npu */
		ret = ubcore_h2d_comm_handle_request(ctx,
			(const union ubcore_eid *)&recv_cr->cr->remote_id.eid,
			payload, recv_cr->payload_len);
		break;
	case UBMAD_GEN_RESP:
		/* response of an outstanding host sync send */
		ret = ubcore_h2d_comm_handle_response(ctx, payload,
						      recv_cr->payload_len);
		break;
	default:
		ubcore_log_err_rl("Invalid h2d ubmad msg_type: %u.\n",
				  recv_cr->msg_type);
		ret = -EINVAL;
		break;
	}

	ubcore_h2d_put_context(ctx);
	return ret;
}

int ubcore_h2d_agent_init(struct ubcore_h2d_context *ctx)
{
	struct ubmad_agent_cfg agent_cfg = {
		.jetty_cfg = g_ubcore_h2d_jetty_cfg,
		.jetty_num = ARRAY_SIZE(g_ubcore_h2d_jetty_cfg),
	};
	int ret;

	if (IS_ERR_OR_NULL(ctx) || IS_ERR_OR_NULL(ctx->ub_dev)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	ctx->agent = ubmad_register_agent(ctx->ub_dev, &agent_cfg,
					  ubcore_h2d_send_handler,
					  ubcore_h2d_recv_handler, NULL);
	if (IS_ERR_OR_NULL(ctx->agent)) {
		ret = ctx->agent == NULL ? -ENOMEM : PTR_ERR(ctx->agent);
		ctx->agent = NULL;
		ubcore_log_err_rl("Failed to register h2d mad agent, ret: %d.\n", ret);
		return ret;
	}
	return 0;
}

void ubcore_h2d_agent_release(struct ubcore_h2d_context *ctx)
{
	if (IS_ERR_OR_NULL(ctx))
		return;

	if (ctx->agent != NULL) {
		(void)ubmad_unregister_agent(ctx->agent);
		ctx->agent = NULL;
	}
}

/*
 * Post one hdp message through the h2d agent (GEN_DATA / GEN_RESP channel).
 * Builds ubmad_send_buf = ubmad msg payload = hdp base header + data, posts
 * it on jetty 80 and frees the buffer: ubmad either posts synchronously
 * reading the caller buffer (already-imported tjetty) or copies it before
 * returning (first-import path via conn_wq).
 */
int ubcore_h2d_post_hdp(struct ubcore_h2d_context *ctx, const union ubcore_eid *dst_eid,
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
	hdr->msg_type = cpu_to_le16(hdp_msg_type);
	hdr->length = cpu_to_le32(data_len);
	hdr->msn = cpu_to_le32(msn);
	hdr->cap = cpu_to_le16(cap);
	hdr->flag = cpu_to_le16(flag);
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
