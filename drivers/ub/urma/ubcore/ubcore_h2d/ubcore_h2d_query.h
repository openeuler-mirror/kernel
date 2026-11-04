/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D host-side query interfaces
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#ifndef UBCORE_H2D_QUERY_H
#define UBCORE_H2D_QUERY_H

#include <linux/types.h>
#include <ub/urma/ubcore_types.h>

/* Host-Side Result Structures */
struct ubcore_h2d_jfc_item {
	uint32_t jfc_id;
	uint8_t state;
	uint8_t reserved[3];
	uint32_t depth;
};

struct ubcore_h2d_jfs_item {
	uint32_t jfs_id;
	uint8_t state;
	uint8_t priority;
	uint16_t reserved;
	uint32_t depth;
	uint32_t jfc_id;
};

struct ubcore_h2d_jfr_item {
	uint32_t jfr_id;
	uint8_t state;
	uint8_t reserved[3];
	uint32_t depth;
	uint32_t jfc_id;
};

struct ubcore_h2d_jetty_item {
	uint32_t jetty_id;
	uint32_t send_jfc_id;
	uint32_t recv_jfc_id;
	uint32_t jfr_id;
	uint32_t jfs_depth;
	uint8_t state;
	uint8_t priority;
	uint16_t reserved;
};

struct ubcore_h2d_rc_item {
	uint32_t type;
	uint32_t rc_id;
	uint16_t depth;
	uint8_t state;
	uint8_t reserved;
};

/* TPID Cursor and Record Structures */
struct ubcore_h2d_query_cursor {
	uint32_t bucket;
	uint32_t lpos;
	uint32_t start_idx;
	bool finished;
};

struct ubcore_h2d_tpid_record_key {
	uint8_t local_eid[UBCORE_EID_SIZE];
	uint8_t peer_eid[UBCORE_EID_SIZE];
	uint32_t trans_mode;
	uint32_t share_mode;
	uint32_t tp_type;
	uint32_t link_type;
	uint8_t local_cna[UBCORE_NET_ADDR_BYTES];
	uint8_t peer_cna[UBCORE_NET_ADDR_BYTES];
};

struct ubcore_h2d_tpid_record {
	struct ubcore_h2d_tpid_record_key key;
	uint32_t ref_cnt;
	uint32_t start_idx;
	uint32_t tp_cnt;
	uint64_t tp_handles[];
};

struct ubcore_h2d_tpid_state {
	uint64_t tp_handle;
	uint32_t ref_cnt;
	uint32_t status;
	uint8_t found;
	uint8_t alloced;
	uint8_t reserved[2];
};

struct ubcore_h2d_tpid_reuse_item {
	struct ubcore_h2d_tpid_record_key key;
	uint64_t stag;
	uint64_t dtag;
	uint64_t peer_tp_handle;
	uint32_t reuse_state;
	int32_t use_cnt;
	uint32_t tx_psn;
	uint8_t is_ref;
	uint8_t reserved[3];
};

/*Host Query Interfaces */
int ubcore_h2d_query_jfc(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfc_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt);
int ubcore_h2d_query_jfc_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfc_id,
			       struct ubcore_h2d_jfc_item *item);

int ubcore_h2d_query_jfs(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfs_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt);
int ubcore_h2d_query_jfs_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfs_id,
			       struct ubcore_h2d_jfs_item *item);

int ubcore_h2d_query_jfr(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfr_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt);
int ubcore_h2d_query_jfr_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfr_id,
			       struct ubcore_h2d_jfr_item *item);

int ubcore_h2d_query_jetty(const char *dev_name, uint32_t npu_id,
			   struct ubcore_h2d_jetty_item *buf,
			   uint32_t buf_cnt, uint32_t *out_cnt);
int ubcore_h2d_query_jetty_by_id(const char *dev_name, uint32_t npu_id,
				 uint32_t jetty_id,
				 struct ubcore_h2d_jetty_item *item);

int ubcore_h2d_query_rc(const char *dev_name, uint32_t npu_id,
			struct ubcore_h2d_rc_item *buf,
			uint32_t buf_cnt, uint32_t *out_cnt);
int ubcore_h2d_query_rc_by_id(const char *dev_name, uint32_t npu_id,
			      uint32_t rc_id,
			      struct ubcore_h2d_rc_item *item);

int ubcore_h2d_query_tpid_list(const char *dev_name, uint32_t npu_id,
			       struct ubcore_h2d_query_cursor *cursor,
			       void *buf, uint32_t *in_out_buf_len,
			       uint32_t *out_cnt);
int ubcore_h2d_query_tpid_reuse(const char *dev_name, uint32_t npu_id,
				struct ubcore_h2d_query_cursor *cursor,
				void *buf, uint32_t *in_out_buf_len,
				uint32_t *out_cnt);
int ubcore_h2d_query_tpid_state(const char *dev_name, uint32_t npu_id,
				uint64_t tpid,
				struct ubcore_h2d_tpid_state *state);

#endif /* UBCORE_H2D_QUERY_H */
