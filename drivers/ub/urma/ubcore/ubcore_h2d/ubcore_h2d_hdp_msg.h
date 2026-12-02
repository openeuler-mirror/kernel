/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D HDP protocol definitions
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#ifndef UBCORE_H2D_HDP_MSG_H
#define UBCORE_H2D_HDP_MSG_H

#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include <ub/urma/ubcore_types.h>

#define UBCORE_H2D_HDP_VERSION 1
#define UBCORE_H2D_MAX_ITEM_CNT 4096U
#define UBCORE_H2D_MAX_REQ_LEN 4096U

#define UBCORE_H2D_MAX_WRITE_DATA_LEN (4U * 1024U * 1024U)

enum ubcore_h2d_hdp_msg_type {
	UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_REQ = 0x10,
	UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_RESP = 0x11,
	UBCORE_H2D_HDP_MSG_QUERY_TPID_LIST_REQ = 0x12,
	UBCORE_H2D_HDP_MSG_QUERY_TPID_LIST_RESP = 0x13,
	UBCORE_H2D_HDP_MSG_QUERY_TPID_STATE_REQ = 0x14,
	UBCORE_H2D_HDP_MSG_QUERY_TPID_STATE_RESP = 0x15,
	UBCORE_H2D_HDP_MSG_QUERY_TPREUSE_REQ = 0x16,
	UBCORE_H2D_HDP_MSG_QUERY_TPREUSE_RESP = 0x17,
	UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ = 0x20,
	UBCORE_H2D_HDP_MSG_RESP = 0x21,
	UBCORE_H2D_HDP_MSG_SET_RATELIMIT_BURST_REQ = 0x22,
	UBCORE_H2D_HDP_MSG_SET_RATELIMIT_BURST_RESP = 0x23,
	UBCORE_H2D_HDP_MSG_TYPE_MAX,
};

enum ubcore_h2d_status {
	UBCORE_H2D_STATUS_OK = 0,
	UBCORE_H2D_STATUS_EINVAL,
	UBCORE_H2D_STATUS_ENODEV,
	UBCORE_H2D_STATUS_EBUSY,
	UBCORE_H2D_STATUS_EAGAIN,
	UBCORE_H2D_STATUS_EMSGSIZE,
	UBCORE_H2D_STATUS_ETIMEDOUT,
	UBCORE_H2D_STATUS_ENOSPC,
	UBCORE_H2D_STATUS_EPROTO,
	UBCORE_H2D_STATUS_ENOTSUP,
	UBCORE_H2D_STATUS_EIO,
	UBCORE_H2D_STATUS_MAX,
};

/* Query_resource struct, including jfr/jfc/jetty */

/*
 * HDP base header, in the payload of every ubmad GEN_DATA / GEN_RESP
 * message. length: hdp data area size; msn: session id (request) / its
 * echo (response); cap: host response data capacity, 0 = inline default;
 * flag: reserved.
 */
struct ubcore_h2d_hdp_base_header {
	uint8_t version;
	uint8_t reserved;
	uint16_t msg_type;
	uint32_t length;
	uint32_t msn;
	uint16_t cap;
	uint16_t flag;
};

struct ubcore_h2d_hdp_resp_meta {
	uint32_t status;
};

struct ubcore_h2d_hdp_set_log_level_req {
	uint32_t level;
};

struct ubcore_h2d_hdp_set_ratelimit_burst_req {
	uint32_t burst;
};

/* like query_npu_res_req */
struct ubcore_h2d_hdp_query_res_req {
	char dev_name[UBCORE_MAX_DEV_NAME];
	uint32_t type;
	uint32_t key;
	uint32_t key_ext;
	uint32_t key_cnt;
	uint32_t res_len;
	uint32_t reserved;
};

/* only use by normal_sync_send and len is out of max send len*/
struct ubcore_h2d_hdp_outlen_resp {
	uint32_t total_len;
};

struct ubcore_h2d_hdp_resp_data {
	uint32_t data_len;
};

/* Query TPID_LIST hash table struct, query whole tpid_list node in device */
struct ubcore_h2d_hdp_tpid_list_cursor {
	uint32_t bucket;
	uint32_t lpos;
	uint8_t finished;
	uint8_t reserved[3];
};

struct ubcore_h2d_hdp_tpid_list_query_req {
	char dev_name[UBCORE_MAX_DEV_NAME];	/* the queried device */
	struct ubcore_h2d_hdp_tpid_list_cursor cursor;
	uint32_t max_data_len;
	uint64_t reserved;
};

struct ubcore_h2d_hdp_tpid_list_key {
	uint8_t local_eid[UBCORE_EID_SIZE];
	uint8_t peer_eid[UBCORE_EID_SIZE];
	uint32_t trans_mode;
	uint32_t share_mode;
	uint32_t tp_type;
	uint32_t link_type;
	uint8_t local_cna[UBCORE_NET_ADDR_BYTES];
	uint8_t peer_cna[UBCORE_NET_ADDR_BYTES];
};

struct ubcore_h2d_hdp_tpid_list_hdr {
	struct ubcore_h2d_hdp_tpid_list_key key;
	uint32_t ref_cnt;
};

struct ubcore_h2d_hdp_tpid_list_item {
	struct ubcore_h2d_hdp_tpid_list_hdr hdr;
	uint32_t tp_cnt;
	uint64_t reserved;	/* keeps the handle array 8 byte aligned */
	uint64_t tp_handles[];
};

struct ubcore_h2d_hdp_tpid_list_resp {
	struct ubcore_h2d_hdp_tpid_list_cursor next_cursor;
	uint32_t cnt;
	uint64_t reserved;	/* keeps the packed items 8 byte aligned */
	uint8_t data[];
};

/* Query TPID_STATE hash table struct, query single tpid node in device */
struct ubcore_h2d_hdp_tpid_state_query_req {
	char dev_name[UBCORE_MAX_DEV_NAME];
	uint64_t tp_id;
};

struct ubcore_h2d_hdp_tpid_state_resp {
	uint8_t found;
	uint8_t reserved[3];
	struct ubcore_h2d_hdp_tpid_list_key key;
	uint32_t status;
	uint32_t alloced;
	uint32_t tx_psn;
	uint32_t ref_cnt;
};

/* Query TPID_REUSE hash table struct, query whole tpid_reuse node in device */
struct ubcore_h2d_hdp_tpid_reuse_cursor {
	uint32_t bucket;
	uint32_t lpos;
	uint8_t finished;
	uint8_t reserved[3];
};

struct ubcore_h2d_hdp_tpid_reuse_query_req {
	char dev_name[UBCORE_MAX_DEV_NAME];
	struct ubcore_h2d_hdp_tpid_reuse_cursor cursor;
	uint32_t max_data_len;
	uint64_t reserved;	/* keeps the desc tail 8 byte aligned */
};

struct ubcore_h2d_hdp_tpid_reuse_key {
	struct ubcore_h2d_hdp_tpid_list_key lk;
	uint64_t stag;
	uint64_t dtag;
};

struct ubcore_h2d_hdp_tpid_reuse_item {
	struct ubcore_h2d_hdp_tpid_reuse_key key;
	uint64_t tp_handle;
	uint64_t peer_tp_handle;
	uint32_t reuse_state;
	uint32_t tx_psn;
	uint32_t use_cnt;
	uint32_t ref_cnt;
	uint8_t is_ref;
	uint8_t tp_handle_valid;
	uint8_t reserved[6];
};

struct ubcore_h2d_hdp_tpid_reuse_resp {
	struct ubcore_h2d_hdp_tpid_reuse_cursor next_cursor;
	uint32_t cnt;
	uint64_t reserved;	/* keeps the packed items 8 byte aligned */
	uint8_t data[];
};

/* write segment description */
struct ubcore_h2d_hdp_write_seg_desc {
	uint32_t token_id;
	uint32_t token;
	uint64_t va;
	uint32_t buf_len;
	uint32_t reserved;
	union ubcore_eid seg_eid;	/* the host resp seg eid */
};

static_assert(sizeof(struct ubcore_h2d_hdp_base_header) == 16,
	      "ubcore_h2d_hdp_base_header must be 16 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_set_log_level_req) == 4,
	      "ubcore_h2d_hdp_set_log_level_req must be 4 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_set_ratelimit_burst_req) == 4,
		"ubcore_h2d_hdp_set_ratelimit_burst_req must be 4 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_query_res_req) == 88,
	      "ubcore_h2d_hdp_query_res_req must be 88 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_outlen_resp) == 4,
	      "ubcore_h2d_hdp_outlen_resp must be 4 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_write_seg_desc) == 40,
	      "ubcore_h2d_hdp_write_seg_desc must be 40 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_resp_data) == 4,
	      "ubcore_h2d_hdp_resp_data must be 4 bytes");
/* raw-binary transport layout guards, see ubcore_h2d_hdp_query_res_req */
static_assert(sizeof(struct ubcore_res_list_val) == 16,
	      "h2d raw-binary transport expects a 16 byte res_list_val");
static_assert(sizeof(struct ubcore_seg_info) == 40,
	      "h2d raw-binary transport expects a 40 byte ubcore_seg_info");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_list_cursor) == 12,
	      "ubcore_h2d_hdp_tpid_list_cursor must be 12 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_list_query_req) == 88,
	      "ubcore_h2d_hdp_tpid_list_query_req must be 88 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_list_key) == 80,
	      "ubcore_h2d_hdp_tpid_list_key must be 80 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_list_hdr) == 84,
	      "ubcore_h2d_hdp_tpid_list_hdr must be 84 bytes");
static_assert(offsetof(struct ubcore_h2d_hdp_tpid_list_item, tp_handles) == 96,
	      "the tpid list item handle array must sit at offset 96");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_list_resp) == 24,
	      "ubcore_h2d_hdp_tpid_list_resp must be 24 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_state_query_req) == 72,
	      "ubcore_h2d_hdp_tpid_state_query_req must be 72 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_state_resp) == 100,
	      "ubcore_h2d_hdp_tpid_state_resp must be 100 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_reuse_cursor) == 12,
	      "ubcore_h2d_hdp_tpid_reuse_cursor must be 12 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_reuse_query_req) == 88,
	      "ubcore_h2d_hdp_tpid_reuse_query_req must be 88 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_reuse_key) == 96,
	      "ubcore_h2d_hdp_tpid_reuse_key must be 96 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_reuse_item) == 136,
	      "ubcore_h2d_hdp_tpid_reuse_item must be 136 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_tpid_reuse_resp) == 24,
	      "ubcore_h2d_hdp_tpid_reuse_resp must be 24 bytes");
/* wire conversion guards: the wire arrays must hold the local unions */
static_assert(sizeof(union ubcore_eid) == UBCORE_EID_SIZE,
	      "the tpid list wire key must hold a whole local eid");
static_assert(sizeof(union ubcore_net_addr_union) == UBCORE_NET_ADDR_BYTES,
	      "the tpid list wire key must hold a whole local cna");

#endif /* UBCORE_H2D_HDP_MSG_H */
