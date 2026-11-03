/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D header
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#ifndef UBCORE_H2D_H
#define UBCORE_H2D_H

#include <linux/types.h>

#include "ubcore_h2d_hdp_msg.h"

#define UBCORE_H2D_JETTY_ID 80U

struct ubcore_h2d_context;

/*
 * Handler of one hdp request msg type, registered through
 * ubcore_h2d_register_opt() and dispatched by the comm layer.
 *
 * hdr: the validated hdp base header; src_eid: eid of the requesting peer,
 * use it as the response destination; payload: the hdp data area after the
 * base header (already length-checked against min_len / max_len).
 *
 * Return 0 when the handler has completed the request, including sending the
 * response when required. Return a negative errno when the request cannot
 * be handled AND no response has been sent: the comm layer then sends an
 * error response mapped by ubcore_h2d_errno_to_status().
 */
struct ubcore_h2d_opt {
	enum ubcore_h2d_hdp_msg_type msg_type;
	uint32_t min_len;
	uint32_t max_len;

	int (*handler)(struct ubcore_h2d_context *ctx,
		       const struct ubcore_h2d_hdp_base_header *hdr,
		       const union ubcore_eid *src_eid,
		       const void *payload, uint32_t payload_len);
};

int ubcore_h2d_init(void);
void ubcore_h2d_uninit(void);

struct ubcore_h2d_context *ubcore_h2d_get_context_by_devid(uint32_t devid);
void ubcore_h2d_put_context(struct ubcore_h2d_context *ctx);

/*
 * Bind a device h2d context to a peer npu: devid + peer eid. After binding
 * the context is addressable by ubcore_h2d_get_context_by_devid() and sync
 * sends are routed to peer_eid. Called by the topology management (Part 2);
 * debug / test code may call it directly.
 */
int ubcore_h2d_bind_context(struct ubcore_device *dev, uint32_t devid,
			    const union ubcore_eid *peer_eid);

int ubcore_h2d_register_opt(const struct ubcore_h2d_opt *opt);
void ubcore_h2d_unregister_opt(enum ubcore_h2d_hdp_msg_type msg_type);

/*
 * Sync send on the h2d normal data channel.
 *
 * req: a ubcore_h2d_hdp_base_header followed by the request data area, both
 * laid out contiguously. The caller fills version / msg_type / flag; length /
 * msn / cap are managed by the implementation (req_len must cover the header
 * and at most UBCORE_H2D_MAX_REQ_LEN data bytes).
 *
 * resp (optional, up to resp_cap bytes): receives the response data area,
 * i.e. everything after ubcore_h2d_hdp_resp_meta. resp_len (optional)
 * receives its length. Returns 0 with the response copied, or a negative
 * errno: transport error, -ETIMEDOUT when no valid response arrives in
 * time, or the status reported by the peer mapped by
 * ubcore_h2d_status_to_errno().
 */
int ubcore_h2d_normal_sync_send(struct ubcore_h2d_context *ctx,
				const void *req, uint32_t req_len,
				void *resp, uint32_t resp_cap,
				uint32_t *resp_len);
/*
 * Sync send with the write-mode flag: same req / resp contract as
 * ubcore_h2d_normal_sync_send, but the request carries
 * UBCORE_H2D_HDP_FLAG_WRITE_MODE so the peer may deliver a large result
 * through the write-mode data channel (ubcore_h2d_write.c). Part 1 falls
 * back to an inline response; results beyond the inline capacity are
 * reported with UBCORE_H2D_STATUS_EMSGSIZE.
 */
int ubcore_h2d_huge_sync_send(struct ubcore_h2d_context *ctx,
			      const void *req, uint32_t req_len,
			      void *resp, uint32_t resp_cap,
			      uint32_t *resp_len);

int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level);

int ubcore_h2d_status_to_errno(uint32_t status);

#endif /* UBCORE_H2D_H */
