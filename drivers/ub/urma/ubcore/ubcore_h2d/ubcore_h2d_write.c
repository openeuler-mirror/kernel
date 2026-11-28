// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D data channel layer: large-result write mode and
 * resource recycling
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/vmalloc.h>
#include <ub/urma/ubcore_uapi.h>

#include "ubcore_log.h"
#include "ubcore_h2d.h"
#include "ubcore_h2d_types.h"

/* ---------- write gate ---------- */
static atomic_t g_ubcore_h2d_write_token_seq = ATOMIC_INIT(0);

struct ubcore_target_seg *ubcore_h2d_write_register_seg(struct ubcore_device *dev,
						struct ubcore_seg_cfg *cfg)
{
	struct ubcore_target_seg *tseg;
	void *seg_va;

	if (IS_ERR_OR_NULL(dev) || cfg == NULL || cfg->len == 0) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return ERR_PTR(-EINVAL);
	}

#ifdef MIRROR_ENABLE
	struct page *pages;
	uint32_t order;

	ubcore_log_info_rl("h2d write seg uses mirror memory, len: %llu.\n", cfg->len);
	/* order is rounded up to power of two pages, may exceed len */
	order = get_order(cfg->len);
	pages = alloc_pages_node(dev_to_node(dev->dev.parent),
			GFP_HIGHUSER_MOVABLE | __GFP_ZERO | __GFP_COMP, order);
	if (pages == NULL) {
		ubcore_log_err_rl("Failed to alloc %llu bytes (order=%u).\n",
				cfg->len, order);
		return ERR_PTR(-ENOMEM);
	}
	seg_va = page_address(pages);
	if (seg_va == NULL) {
		ubcore_log_err_rl("page_address return null.\n");
		__free_pages(pages, order);
		return ERR_PTR(-EFAULT);
	}
#else
	seg_va = vzalloc(cfg->len);
	if (seg_va == NULL) {
		ubcore_log_err_rl("Failed to alloc %llu bytes.\n", cfg->len);
		return ERR_PTR(-ENOMEM);
	}
#endif
	cfg->va = (uint64_t)seg_va;

	tseg = ubcore_register_seg(dev, cfg, NULL);
	if (IS_ERR_OR_NULL(tseg)) {
		ubcore_log_err_rl("Failed to register h2d write seg, len: %llu.\n",
			cfg->len);
#ifdef MIRROR_ENABLE
		__free_pages(pages, order);
#else
		vfree(seg_va);
#endif
		return tseg == NULL ? ERR_PTR(-EFAULT) : tseg;
	}
	return tseg;
}

void ubcore_h2d_write_unregister_seg(struct ubcore_target_seg *tseg)
{
	uint64_t va;
	uint64_t len;

	if (IS_ERR_OR_NULL(tseg))
		return;

	va = tseg->seg.ubva.va;
	len = tseg->seg.len;
	(void)ubcore_unregister_seg(tseg);

#ifdef MIRROR_ENABLE
	free_pages((unsigned long)va, get_order(len));
#else
	vfree((void *)(uintptr_t)va);
#endif
}

int ubcore_h2d_write_gate_acquire(struct ubcore_h2d_context *ctx,
				  const struct ubcore_h2d_write_info *info)
{
	if (IS_ERR_OR_NULL(ctx) || info == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	spin_lock(&ctx->write_gate.lock);
	if (ctx->write_gate.held) {
		spin_unlock(&ctx->write_gate.lock);
		ubcore_log_err_rl("h2d write gate is already held.\n");
		return -EBUSY;
	}
	ctx->write_gate.info = *info;
	ctx->write_gate.held = true;
	/*	The gate also holds the ctx: if not do this,
		ctx will delete from list when remove device, and the write cr
		will not find the ctx via the context lookup,
		causing the write_complete not to run */
	kref_get(&ctx->kref);
	spin_unlock(&ctx->write_gate.lock);
	return 0;
}

int ubcore_h2d_write_gate_get(struct ubcore_h2d_context *ctx,
			      struct ubcore_h2d_write_info *info)
{
	if (IS_ERR_OR_NULL(ctx) || info == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	spin_lock(&ctx->write_gate.lock);
	if (!ctx->write_gate.held) {
		spin_unlock(&ctx->write_gate.lock);
		ubcore_log_err_rl("h2d write gate is not held.\n");
		return -EINVAL;
	}
	*info = ctx->write_gate.info;
	spin_unlock(&ctx->write_gate.lock);
	return 0;
}

/* Release the write gate of ctx acquired by a successful acquire. */
static void ubcore_h2d_write_gate_release(struct ubcore_h2d_context *ctx)
{
	if (IS_ERR_OR_NULL(ctx))
		return;

	spin_lock(&ctx->write_gate.lock);
	ctx->write_gate.held = false;
	(void)memset(&ctx->write_gate.info, 0, sizeof(ctx->write_gate.info));
	spin_unlock(&ctx->write_gate.lock);

	/* Drop the kref taken by the gate acquire */
	ubcore_h2d_put_context(ctx);
}

/* When write to host complete, need send handler to tell host write is done */
void ubcore_h2d_write_complete(struct ubcore_h2d_context *ctx, uint32_t status)
{
	struct ubcore_h2d_hdp_resp_data resp_data;
	struct ubcore_h2d_write_info info;
	int ret;

	if (IS_ERR_OR_NULL(ctx))
		return;

	ret = ubcore_h2d_write_gate_get(ctx, &info);
	if (ret != 0) {
		ubcore_log_err_rl("h2d write complete without a held gate.\n");
		return;
	}

	/* no valid data was written to the host buffer on failure */
	resp_data.data_len = status == UBCORE_H2D_STATUS_OK ? info.write_len : 0;
	(void)ubcore_h2d_send_response(ctx, &info.dst_eid, info.resp_type,
		info.msn, 0, status, &resp_data, (uint32_t)sizeof(resp_data));

	ubcore_h2d_write_gate_release(ctx);
	if (info.src_tseg != NULL)
		ubcore_h2d_write_unregister_seg(info.src_tseg);
	if (info.dst_tseg != NULL)
		(void)ubcore_unimport_seg(info.dst_tseg);
}

int ubcore_h2d_write_request(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid,
	const struct ubcore_h2d_hdp_write_seg_desc *write_seg_desc,
	const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_opt *opt;
	struct ubcore_h2d_hdp_outlen_resp outlen_resp;
	struct ubcore_h2d_write_info info = {0};

	struct ubcore_target_seg_cfg import_seg_cfg = {0};
	struct ubcore_target_seg *dst_tseg;
	struct ubcore_seg_cfg src_seg_cfg = {0};
	struct ubcore_target_seg *src_tseg;

	uint32_t buf_len;
	uint32_t resp_len = 0;
	int ret;

	if (IS_ERR_OR_NULL(write_seg_desc)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	opt = ubcore_h2d_lookup_opt(hdr->msg_type);
	if (opt == NULL || opt->build == NULL) {
		ubcore_log_err_rl("h2d msg_type %u has no write mode.\n",
			hdr->msg_type);
		return -EOPNOTSUPP;
	}

	buf_len = write_seg_desc->buf_len;
	if (buf_len == 0 || buf_len > UBCORE_H2D_MAX_WRITE_DATA_LEN) {
		ubcore_log_err_rl("Invalid h2d write buf len: %u.\n", buf_len);
		return -EINVAL;
	}

	/* import the host buffer as the write target */
	import_seg_cfg.seg.ubva.eid = write_seg_desc->seg_eid;
	import_seg_cfg.seg.ubva.va = write_seg_desc->va;
	import_seg_cfg.seg.len = (uint64_t)buf_len;
	import_seg_cfg.seg.token_id = write_seg_desc->token_id;
	import_seg_cfg.seg.attr.bs.token_policy = UBCORE_TOKEN_PLAIN_TEXT;
	import_seg_cfg.seg.attr.bs.access = UBCORE_ACCESS_READ | UBCORE_ACCESS_WRITE;
	import_seg_cfg.flag.bs.access = UBCORE_ACCESS_READ | UBCORE_ACCESS_WRITE;
	import_seg_cfg.token_value.token = write_seg_desc->token;
	dst_tseg = ubcore_import_seg(ctx->ub_dev, &import_seg_cfg, NULL);
	if (IS_ERR_OR_NULL(dst_tseg)) {
		ubcore_log_err_rl("Failed to import h2d host seg.\n");
		return -EFAULT;
	}

	/* allocate + register the write source buffer */
	src_seg_cfg.len = (uint64_t)buf_len;
	src_seg_cfg.flag.bs.token_policy = UBCORE_TOKEN_NONE;
	src_seg_cfg.flag.bs.access = UBCORE_ACCESS_LOCAL_ONLY;
	src_tseg = ubcore_h2d_write_register_seg(ctx->ub_dev, &src_seg_cfg);
	if (IS_ERR_OR_NULL(src_tseg)) {
		ubcore_log_err_rl("Failed to register h2d write src seg.\n");
		(void)ubcore_unimport_seg(dst_tseg);
		return -EFAULT;
	}

	ret = opt->build(ctx, hdr, payload, payload_len, buf_len,
		(void *)(uintptr_t)src_tseg->seg.ubva.va, &resp_len);
	if (ret == -EMSGSIZE) {
		/* the host buffer is too small: response the needed length */
		outlen_resp.total_len = resp_len;
		(void)ubcore_h2d_send_response(ctx, src_eid,
			(uint16_t)(hdr->msg_type | 1U), hdr->msn, 0,
			UBCORE_H2D_STATUS_EMSGSIZE, &outlen_resp, (uint32_t)sizeof(outlen_resp));
		ubcore_h2d_write_unregister_seg(src_tseg);
		(void)ubcore_unimport_seg(dst_tseg);
		return 0;
	}
	if (ret != 0) {
		ubcore_h2d_write_unregister_seg(src_tseg);
		(void)ubcore_unimport_seg(dst_tseg);
		return ret;	/* the agent layer replies an error response */
	}

	/* take the gate with everything the completion path needs */
	info.msn = hdr->msn;
	info.resp_type = (uint16_t)(hdr->msg_type | 1U);
	info.write_len = resp_len;
	info.dst_eid = *src_eid;
	info.src_tseg = src_tseg;
	info.dst_tseg = dst_tseg;
	ret = ubcore_h2d_write_gate_acquire(ctx, &info);
	if (ret != 0) {
		ubcore_h2d_write_unregister_seg(src_tseg);
		(void)ubcore_unimport_seg(dst_tseg);
		return ret;	/* -EBUSY: the agent layer replies an error */
	}

	/* post the write */
	ret = ubmad_post_write(ctx->agent, UBMAD_H2D_JETTY_ID_0,
		(union ubcore_eid *)src_eid, src_tseg, dst_tseg, (int)resp_len);
	if (ret != 0) {
		ubcore_h2d_write_gate_release(ctx);
		ubcore_h2d_write_unregister_seg(src_tseg);
		(void)ubcore_unimport_seg(dst_tseg);
		return ret;
	}
	return 0;
}

int ubcore_h2d_huge_sync_send(struct ubcore_h2d_context *ctx,
			      const union ubcore_eid *dst_eid,
			      uint16_t hdp_msg_type,
			      const void *data, uint32_t data_len,
			      void *resp, uint32_t resp_cap,
			      uint32_t *resp_len)
{
	void *req_data_buf;

	const struct ubcore_h2d_hdp_outlen_resp *outlen_resp;
	const struct ubcore_h2d_hdp_resp_data *resp_data;
	uint32_t resp_data_len = 0;
	void *resp_data_buf;

	struct ubcore_h2d_hdp_write_seg_desc *write_seg_desc;
	struct ubcore_seg_cfg write_seg_cfg = {0};
	struct ubcore_target_seg *write_tseg;

	uint32_t token;
	int ret;

	if (IS_ERR_OR_NULL(ctx) || IS_ERR_OR_NULL(dst_eid) ||
	    IS_ERR_OR_NULL(data) ||
	    data_len > UBCORE_H2D_MAX_REQ_LEN -
		(uint32_t)sizeof(struct ubcore_h2d_hdp_write_seg_desc) ||
	    resp == NULL || resp_len == NULL ||
	    resp_cap <= UBCORE_H2D_INLINE_RESP_DATA_LEN ||
	    resp_cap > UBCORE_H2D_MAX_WRITE_DATA_LEN) {
		ubcore_log_err_rl("Invalid h2d huge sync send parameter.\n");
		return -EINVAL;
	}

	/* register the resp buffer: the peer writes the result into it */
	token = (uint32_t)atomic_inc_return(&g_ubcore_h2d_write_token_seq);
	write_seg_cfg.va = (uint64_t)resp;
	write_seg_cfg.len = (uint64_t)resp_cap;
	write_seg_cfg.eid_index = 0;
	write_seg_cfg.token_value.token = token;
	write_seg_cfg.flag.bs.token_policy = UBCORE_TOKEN_PLAIN_TEXT;
	write_seg_cfg.flag.bs.access = UBCORE_ACCESS_READ | UBCORE_ACCESS_WRITE;
	write_tseg = ubcore_register_seg(ctx->ub_dev, &write_seg_cfg, NULL);
	if (IS_ERR_OR_NULL(write_tseg)) {
		ubcore_log_err_rl("Failed to register h2d host resp seg.\n");
		return write_tseg == NULL ? -EFAULT : PTR_ERR(write_tseg);
	}
	if (write_tseg->token_id == NULL) {
		ubcore_log_err_rl("h2d host resp seg has no token id.\n");
		ret = -EFAULT;
		goto unregister_write_seg;
	}

	/* alloc req_data buffer: request data area + the write seg desc */
	req_data_buf = kzalloc(data_len + (uint32_t)sizeof(*write_seg_desc), GFP_KERNEL);
	if (req_data_buf == NULL) {
		ret = -ENOMEM;
		goto unregister_write_seg;
	}
	(void)memcpy(req_data_buf, data, data_len);

	/* alloc write_data buffer */
	resp_data_buf = kzalloc((uint32_t)sizeof(*resp_data), GFP_KERNEL);
	if (resp_data_buf == NULL) {
		ret = -ENOMEM;
		goto free_req_data_buf;
	}

	/* write_seg_desc parameter */
	write_seg_desc = (struct ubcore_h2d_hdp_write_seg_desc *)
		((uint8_t *)req_data_buf + data_len);
	write_seg_desc->token_id = write_tseg->token_id->token_id;
	write_seg_desc->token = token;
	write_seg_desc->va = (uint64_t)resp;
	write_seg_desc->buf_len = resp_cap;
	write_seg_desc->seg_eid = write_tseg->seg.ubva.eid;

	ret = ubcore_h2d_write_sync_send(ctx, dst_eid, hdp_msg_type,
		req_data_buf, data_len + (uint32_t)sizeof(*write_seg_desc),
		resp_data_buf, (uint32_t)sizeof(struct ubcore_h2d_hdp_resp_data),
		&resp_data_len);
	if (ret != 0) {
		if (ret == -EMSGSIZE && resp_data_len >=
			(uint32_t)sizeof(struct ubcore_h2d_hdp_outlen_resp)) {
			outlen_resp = (const struct ubcore_h2d_hdp_outlen_resp *)resp_data_buf;
			ubcore_log_info_rl("h2d write resp too big, total_len: %u.\n",
				outlen_resp->total_len);
		}
		goto free_resp_data_buf;
	}

	/* the peer wrote into the registered buffer: report the length */
	resp_data = (const struct ubcore_h2d_hdp_resp_data *)resp_data_buf;
	if (resp_data->data_len > resp_cap) {
		ubcore_log_err_rl("h2d write resp len %u exceeds cap %u.\n",
			resp_data->data_len, resp_cap);
		ret = -EPROTO;
		goto free_resp_data_buf;
	}

	*resp_len = resp_data->data_len;
	ret = 0;

free_resp_data_buf:
	kfree(resp_data_buf);
free_req_data_buf:
	kfree(req_data_buf);
unregister_write_seg:
	(void)ubcore_unregister_seg(write_tseg);
	return ret;
}
