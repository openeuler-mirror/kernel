// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D ubmad agent layer
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#include <linux/errno.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ubcore_log.h"
#include "net/ubcore_session.h"
#include "ubcore_h2d.h"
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

const struct ubcore_h2d_opt *ubcore_h2d_lookup_opt(uint32_t msg_type)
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
	if (hdr->msg_type >= UBCORE_H2D_HDP_MSG_TYPE_MAX ||
	    hdr->version != UBCORE_H2D_HDP_VERSION) {
		ubcore_log_err_rl("Invalid hdp header, version: %u, msg_type: %u.\n",
				  hdr->version, hdr->msg_type);
		return -EPROTO;
	}
	if (hdr->length != payload_len - (uint32_t)sizeof(*hdr)) {
		ubcore_log_err_rl("Hdp length mismatch, hdr: %u, payload: %u.\n",
				  hdr->length, payload_len);
		return -EPROTO;
	}

	*hdr_out = hdr;
	return 0;
}

/* ---------- request / response handling ---------- */

/*
 * Request from the peer: validate the hdp header and dispatch to the
 * registered opt. The opt handler owns the response when it returns 0;
 * otherwise this function replies with an error response.
 */
static int ubcore_h2d_handle_request(struct ubcore_h2d_context *ctx,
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

	msg_type = hdr->msg_type;
	msn = hdr->msn;
	data_len = hdr->length;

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

/* Response of an outstanding sync send: complete the session by msn */
static int ubcore_h2d_handle_response(struct ubcore_h2d_context *ctx,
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

	msg_type = hdr->msg_type;
	msn = hdr->msn;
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

	/*
	 * Claim the completion before touching sd->resp: the timeout path
	 * (or a duplicate response completing the session first) wakes the
	 * caller, which then frees the resp buffer. Only the winner of this
	 * race may write sd->resp while the caller is still blocked on
	 * session_wait; the loser drops the message.
	 */
	if (!ubcore_session_try_complete(session)) {
		ubcore_log_info_rl("h2d resp raced with session end, msn: %u.\n",
				   msn);
		ubcore_session_ref_release(session);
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

	data_len = hdr->length;
	if (data_len < (uint32_t)sizeof(*meta)) {
		sd->status = UBCORE_H2D_STATUS_EPROTO;
		sd->resp_len = 0;
		goto complete;
	}

	meta = (const struct ubcore_h2d_hdp_resp_meta *)(hdr + 1);
	data = (const uint8_t *)(hdr + 1) + sizeof(*meta);
	items_len = data_len - (uint32_t)sizeof(*meta);
	sd->status = meta->status;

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
	ubcore_session_finish_complete(session);
	ubcore_session_ref_release(session);
	return 0;
}

static const struct ubmad_jetty_cfg g_ubcore_h2d_jetty_cfg[] = {
	{
		.jetty_id = UBMAD_H2D_JETTY_ID_0,
		.sge_size = UBCORE_H2D_SGE_SIZE,
		.send_sge_num = UBCORE_H2D_JFS_DEPTH,
		.recv_sge_num = UBCORE_H2D_JFR_DEPTH,
		.write_sge_num = 0,
		.max_write_len = 0,
		.reliable = false,
		.tp_type = UBCORE_CTP,
		.trans_mode = UBCORE_TP_RM,
		.order_type = UBCORE_OI,
	},
};

static int ubcore_h2d_send_handler(struct ubmad_agent *agent,
				   struct ubmad_send_cr *send_cr)
{
	struct ubcore_h2d_context *ctx;
	uint32_t status;

	if (IS_ERR_OR_NULL(agent) || IS_ERR_OR_NULL(send_cr) ||
	    IS_ERR_OR_NULL(send_cr->cr)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	/* cr of a write carries no user_ctx: the completion of the write
	 * guarded by the write gate. Report the write result to the peer and
	 * recycle whatever the cr status is, so that the gate is not leaked.
	 * cr of a normal send is handled by the ubmad layer itself. */
	if (send_cr->cr->user_ctx != 0)
		return 0;

	ctx = ubcore_h2d_lookup_context_by_dev_any(agent->device);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of send device.\n");
		return -ENODEV;
	}

	status = UBCORE_H2D_STATUS_OK;
	if (send_cr->cr->status != UBCORE_CR_SUCCESS) {
		ubcore_log_err_rl("h2d write cr status error: %d.\n",
				  (int)send_cr->cr->status);
		status = UBCORE_H2D_STATUS_EIO;
	}

	/* the write is done: reply the result and recycle */
	ubcore_h2d_write_complete(ctx, status);

	ubcore_h2d_put_context(ctx);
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

	/* Never use agent->usr_ctx (the ctx may be freed while this work is
	 * still queued): look it up by device and hold a kref. */
	ctx = ubcore_h2d_lookup_context_by_dev(agent->device);
	if (ctx == NULL) {
		ubcore_log_err_rl("Failed to find h2d ctx of recv device.\n");
		return -ENODEV;
	}

	/* Peer admission: both requests and responses are only accepted from
	 * the remote eid of an h2d link of this device (the paired host).
	 * Anything else on the well-known jetty is dropped here. */
	if (recv_cr->msg_type == UBMAD_GEN_DATA ||
	    recv_cr->msg_type == UBMAD_GEN_RESP) {
		if (!ubcore_h2d_remote_eid_of_dev(ctx->ub_dev,
				&recv_cr->cr->remote_id.eid)) {
			ubcore_log_err_rl(
				"h2d msg of unpaired eid dropped, msg_type: %u.\n",
				recv_cr->msg_type);
			ret = -EACCES;
			goto put_ctx;
		}
	}

	payload = (void *)(uintptr_t)recv_cr->payload;
	switch (recv_cr->msg_type) {
	case UBMAD_GEN_DATA:
		/* request from the peer npu */
		ret = ubcore_h2d_handle_request(ctx,
			(const union ubcore_eid *)&recv_cr->cr->remote_id.eid,
			payload, recv_cr->payload_len);
		break;
	case UBMAD_GEN_RESP:
		/* response of an outstanding host sync send */
		ret = ubcore_h2d_handle_response(ctx, payload,
						 recv_cr->payload_len);
		break;
	default:
		ubcore_log_err_rl("Invalid h2d ubmad msg_type: %u.\n",
				  recv_cr->msg_type);
		ret = -EINVAL;
		break;
	}

put_ctx:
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
