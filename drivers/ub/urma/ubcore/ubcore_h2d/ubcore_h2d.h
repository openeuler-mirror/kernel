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
#include <linux/workqueue.h>

#include "ubcore_h2d_hdp_msg.h"
#include "ubcore_h2d_types.h"
#include "ubcore_h2d_query.h"

/* Keep 16-bit HDP types distinct from connection types in local sessions. */
#define UBCORE_H2D_SESSION_TYPE(type) (BIT(16) | (type))

/* ubcore_h2d_main.c */
int ubcore_h2d_init(void);
void ubcore_h2d_uninit(void);

void ubcore_h2d_put_context(struct ubcore_h2d_context *ctx);
struct ubcore_h2d_context *ubcore_h2d_lookup_context_by_dev(struct ubcore_device *dev);
struct ubcore_h2d_context *ubcore_h2d_lookup_context_by_dev_any(
	struct ubcore_device *dev);

struct ubcore_h2d_context *ubcore_h2d_get_context_by_npu(uint32_t npu_id,
							 union ubcore_eid *remote_eid);

bool ubcore_h2d_remote_eid_of_dev(struct ubcore_device *ub_dev,
				  const union ubcore_eid *eid);

uint32_t ubcore_h2d_errno_to_status(int err);
int ubcore_h2d_status_to_errno(uint32_t status);

/*
 * Query the eid pairs of the peer npus through dev, fill the per-npu route
 * table (indexed by npu id) and register both eids of every pair in the
 * main_ue_eid map (each eid serving as its own main_ue_eid).
 * eid_pair_idx below UBCORE_H2D_MAX_EID_PAIR_CNT queries only that index,
 * otherwise every index in [0, UBCORE_H2D_MAX_EID_PAIR_CNT) is queried.
 */
void ubcore_h2d_eid_ops(struct ubcore_device *dev, int eid_pair_idx);

/* ubcore_h2d_agent.c */
int ubcore_h2d_agent_init(struct ubcore_h2d_context *ctx);
void ubcore_h2d_agent_release(struct ubcore_h2d_context *ctx);

int ubcore_h2d_register_opt(const struct ubcore_h2d_opt *opt);
void ubcore_h2d_unregister_opt(enum ubcore_h2d_hdp_msg_type msg_type);

const struct ubcore_h2d_opt *ubcore_h2d_lookup_opt(uint32_t msg_type);

/* ubcore_h2d_comm.c */
int ubcore_h2d_send_response(struct ubcore_h2d_context *ctx, const union ubcore_eid *dst_eid,
			      uint16_t hdp_msg_type, uint32_t msn, uint16_t flag,
			      uint32_t status, const void *data, uint32_t data_len);

/*
 * Sync send on the h2d normal data channel: data is the request data area
 * only, the hdp base header is built here from hdp_msg_type. resp receives
 * the response data area, i.e. everything after resp_meta. Returns 0 with
 * the response copied, or a negative errno (-ETIMEDOUT when no response
 * arrives in time).
 */
int ubcore_h2d_normal_sync_send(struct ubcore_h2d_context *ctx,
				const union ubcore_eid *dst_eid,
				uint16_t hdp_msg_type,
				const void *data, uint32_t data_len,
				void *resp, uint32_t resp_cap,
				uint32_t *resp_len);

int ubcore_h2d_write_sync_send(struct ubcore_h2d_context *ctx,
			       const union ubcore_eid *dst_eid,
			       uint16_t hdp_msg_type,
			       const void *data, uint32_t data_len,
			       void *resp, uint32_t resp_cap,
			       uint32_t *resp_len);

/* ubcore_h2d_query.c */
int ubcore_h2d_set_log_level_register_opt(void);
void ubcore_h2d_set_log_level_unregister_opt(void);
int ubcore_h2d_set_ratelimit_burst_register_opt(void);
void ubcore_h2d_set_ratelimit_burst_unregister_opt(void);
int ubcore_h2d_query_res_register_opt(void);
void ubcore_h2d_query_res_unregister_opt(void);
int ubcore_h2d_tpid_list_register_opt(void);
void ubcore_h2d_tpid_list_unregister_opt(void);
int ubcore_h2d_tpid_state_register_opt(void);
void ubcore_h2d_tpid_state_unregister_opt(void);
int ubcore_h2d_tpid_reuse_register_opt(void);
void ubcore_h2d_tpid_reuse_unregister_opt(void);

/* ubcore_h2d_write.c */
struct ubcore_target_seg *ubcore_h2d_write_register_seg(struct ubcore_device *dev,
							  struct ubcore_seg_cfg *cfg);
void ubcore_h2d_write_unregister_seg(struct ubcore_target_seg *tseg);
int ubcore_h2d_write_gate_acquire(struct ubcore_h2d_context *ctx,
				  const struct ubcore_h2d_write_info *info);
int ubcore_h2d_write_gate_get(struct ubcore_h2d_context *ctx,
			      struct ubcore_h2d_write_info *info);

int ubcore_h2d_huge_sync_send(struct ubcore_h2d_context *ctx,
			      const union ubcore_eid *dst_eid,
			      uint16_t hdp_msg_type,
			      const void *data, uint32_t data_len,
			      void *resp, uint32_t resp_cap,
			      uint32_t *resp_len);
int ubcore_h2d_write_request(struct ubcore_h2d_context *ctx,
			     const struct ubcore_h2d_hdp_base_header *hdr,
			     const union ubcore_eid *src_eid,
			     const struct ubcore_h2d_hdp_write_seg_desc *desc,
			     const void *payload, uint32_t payload_len);
void ubcore_h2d_write_complete(struct ubcore_h2d_context *ctx, uint32_t status);

#endif /* UBCORE_H2D_H */
