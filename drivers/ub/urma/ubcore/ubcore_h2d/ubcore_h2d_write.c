// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D data channel layer: large-result write mode and
 * resource recycling
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note: Part 1 implements the framework + inline fallback only, the real
 * D-to-H write path is deferred to Part 2.
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Implement huge_sync_send framework + inline fallback
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/types.h>

#include "ubcore_log.h"
#include "ubcore_h2d_types.h"

/*
 * Sync send with write-mode semantics. The request itself still goes
 * through the GEN_DATA channel, but carries UBCORE_H2D_HDP_FLAG_WRITE_MODE
 * and the response capacity so the peer npu may deliver a large result
 * through the write-mode data channel instead of the inline response.
 */
int ubcore_h2d_huge_sync_send(struct ubcore_h2d_context *ctx,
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

	hdr = (const struct ubcore_h2d_hdp_base_header *)req;
	if (hdr->version != UBCORE_H2D_HDP_VERSION) {
		ubcore_log_err_rl("Invalid hdp version: %u.\n", hdr->version);
		return -EPROTO;
	}
	msg_type = le16_to_cpu(hdr->msg_type);
	flag = le16_to_cpu(hdr->flag) | UBCORE_H2D_HDP_FLAG_WRITE_MODE;
	/* cap: byte capacity of the response data area, clamped to u16 */
	cap = min_t(uint32_t, resp_cap, (uint32_t)U16_MAX);

	return ubcore_h2d_sync_send(ctx, msg_type, cap, flag,
				   (const uint8_t *)req + sizeof(*hdr),
				   req_len - (uint32_t)sizeof(*hdr),
				   resp, resp_cap, resp_len);
}

/*
 * D side: respond a query result which does not fit inline by posting a
 * write to the host-registered target, then a short completion response.
 *
 * TODO(Part 2), the framework hooks are:
 *  1. host registers a remote-accessible seg for the response and
 *     negotiates the target (va / len / token) with a NOTIFY_RW_REQ /
 *     NOTIFY_RW_RESP exchange (hdp msg types 0x00 / 0x01);
 *  2. this function posts the large result with a jfs write wr (requires
 *     a jfs handle and a write posting primitive, neither exists today);
 *  3. the short completion response carries UBCORE_H2D_STATUS_OK and the
 *     host recycles the seg (ubcore_h2d_write_ctx tracks the exchange).
 *
 * Until then the caller falls back to an inline
 * UBCORE_H2D_STATUS_EMSGSIZE response.
 */
int ubcore_h2d_write_respond(struct ubcore_h2d_context *ctx,
			     const struct ubcore_h2d_hdp_base_header *req_hdr,
			     const union ubcore_eid *src_eid,
			     const void *data, uint32_t data_len)
{
	(void)ctx;
	(void)req_hdr;
	(void)src_eid;
	(void)data;
	(void)data_len;

	ubcore_log_err_rl("h2d write-mode response is not supported yet.\n");
	return -EOPNOTSUPP;
}
