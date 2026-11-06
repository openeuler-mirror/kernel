/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D header
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Host the internal interfaces (from ubcore_h2d_types.h)
 * History: 2026-11-06: Group all declarations by the implementing file
 * History: 2026-11-07: Export ubcore_h2d_eid_ops
 * History: 2026-11-07: Move all structs to ubcore_h2d_types.h, include it here
 * History: 2026-11-07: Export the single-flight gate
 */

#ifndef UBCORE_H2D_H
#define UBCORE_H2D_H

#include <linux/types.h>

#include "ubcore_h2d_hdp_msg.h"
#include "ubcore_h2d_types.h"
#include "ubcore_h2d_query.h"

#define UBCORE_H2D_JETTY_ID 80U

/* ubcore_h2d_main.c */
int ubcore_h2d_init(void);
void ubcore_h2d_uninit(void);

void ubcore_h2d_put_context(struct ubcore_h2d_context *ctx);
struct ubcore_h2d_context *ubcore_h2d_lookup_context_by_dev(struct ubcore_device *dev);

uint32_t ubcore_h2d_errno_to_status(int err);
int ubcore_h2d_status_to_errno(uint32_t status);

/*
 * Query the eid pairs of the peer npus through dev, fill the per-npu route
 * table (indexed by npu id) and register both eids of every pair in the
 * main_ue_eid map (each eid serving as its own main_ue_eid).
 */
void ubcore_h2d_eid_ops(struct ubcore_device *dev);

/* ubcore_h2d_agent.c */
int ubcore_h2d_agent_init(struct ubcore_h2d_context *ctx);
void ubcore_h2d_agent_release(struct ubcore_h2d_context *ctx);

int ubcore_h2d_register_opt(const struct ubcore_h2d_opt *opt);
void ubcore_h2d_unregister_opt(enum ubcore_h2d_hdp_msg_type msg_type);

/* ubcore_h2d_comm.c */
int ubcore_h2d_send_response(struct ubcore_h2d_context *ctx, const union ubcore_eid *dst_eid,
			      uint16_t hdp_msg_type, uint32_t msn, uint16_t flag,
			      uint32_t status, const void *data, uint32_t data_len);
int ubcore_h2d_sync_send(struct ubcore_h2d_context *ctx, uint16_t hdp_msg_type,
			 uint16_t cap, uint16_t flag, const void *data, uint32_t data_len,
			 void *resp, uint32_t resp_cap, uint32_t *resp_len);

/*
 * Sync send on the h2d normal data channel: req is a hdp base header
 * followed by the request data area, both contiguous (the caller fills
 * version / msg_type / flag). resp receives the response data area, i.e.
 * everything after resp_meta. Returns 0 with the response copied, or a
 * negative errno (-ETIMEDOUT when no response arrives in time).
 */
int ubcore_h2d_normal_sync_send(struct ubcore_h2d_context *ctx,
				const void *req, uint32_t req_len,
				void *resp, uint32_t resp_cap,
				uint32_t *resp_len);

/* ubcore_h2d_query.c */
int ubcore_h2d_set_log_level_register_opt(void);
void ubcore_h2d_set_log_level_unregister_opt(void);

/* ubcore_h2d_write.c */

/*
 * Per-ctx write gate: acquire records the msn and dst eid of this write on
 * ctx and returns 0, or returns -EBUSY when ctx already holds the gate, so
 * at most one write per ctx is in flight at any time. Every successful
 * acquire must be paired with one release.
 */
int ubcore_h2d_write_gate_acquire(struct ubcore_h2d_context *ctx,
				  uint32_t *msn, const union ubcore_eid *dst_eid);
void ubcore_h2d_write_gate_release(struct ubcore_h2d_context *ctx);

/* internal: read the msn / dst eid of the in-flight write of ctx,
 * -EINVAL when the gate is not held */
int ubcore_h2d_write_gate_get_msn(struct ubcore_h2d_context *ctx, uint32_t *msn);
int ubcore_h2d_write_gate_get_dst_eid(struct ubcore_h2d_context *ctx,
				      union ubcore_eid *dst_eid);

#endif /* UBCORE_H2D_H */
