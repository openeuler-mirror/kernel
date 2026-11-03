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
#include <linux/types.h>
#include <ub/urma/ubcore_types.h>

#define UBCORE_H2D_HDP_VERSION 1
#define UBCORE_H2D_MAX_ITEM_CNT 4096U
#define UBCORE_H2D_MAX_DATA_LEN (512U * 1024U)
#define UBCORE_H2D_MAX_REQ_LEN 4096U
#define UBCORE_H2D_MAX_RESP_LEN UBCORE_H2D_MAX_DATA_LEN

/* flag bits of the hdp base header, little-endian on the wire */
/* request: the host accepts the write-mode data channel for a large result,
 * see ubcore_h2d_write.c (huge_sync_send) */
#define UBCORE_H2D_HDP_FLAG_WRITE_MODE 0x0001U

enum ubcore_h2d_hdp_msg_type {
	UBCORE_H2D_HDP_MSG_NOTIFY_RW_REQ = 0x00,
	UBCORE_H2D_HDP_MSG_NOTIFY_RW_RESP = 0x01,
	UBCORE_H2D_HDP_MSG_QUERY_NPU_REQ = 0x10,
	UBCORE_H2D_HDP_MSG_QUERY_NPU_RESP = 0x11,
	UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ = 0x20,
	UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_RESP = 0x21,
	UBCORE_H2D_HDP_MSG_TYPE_MAX,
};

enum ubcore_h2d_query_mode {
	UBCORE_H2D_QUERY_MODE_LIST = 0,
	UBCORE_H2D_QUERY_MODE_BY_KEY = 1,
	UBCORE_H2D_QUERY_MODE_MAX,
};

enum ubcore_h2d_hdp_query_npu_cmd {
	UBCORE_QUERY_NPU_CMD_TPID_LIST = 0,
	UBCORE_QUERY_NPU_CMD_TPID_REUSE,
	UBCORE_QUERY_NPU_CMD_TPID_STATE,
	UBCORE_QUERY_NPU_CMD_JFC_LIST,
	UBCORE_QUERY_NPU_CMD_JFS_LIST,
	UBCORE_QUERY_NPU_CMD_JFR_LIST,
	UBCORE_QUERY_NPU_CMD_JETTY_LIST,
	UBCORE_QUERY_NPU_CMD_RC_LIST,
	UBCORE_QUERY_NPU_CMD_MAX,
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

/*
 * HDP base header, carried in the payload of every ubmad GEN_DATA / GEN_RESP
 * message of the h2d agent. All multi-byte fields are little-endian.
 *
 * - length: byte length of the hdp data area following this header
 * - msn: request: session id allocated by the host ubcore_session infra
 *   (also carried in the ubmad msn); response: echo of the request msn
 * - cap: request: byte capacity of the host response data area (the bytes
 *   after resp_meta); 0 means the inline default. Clamped to U16 by the
 *   sender. Responses do not use it (0).
 * - flag: request: UBCORE_H2D_HDP_FLAG_WRITE_MODE; response: 0 (batch
 *   truncation is reported in ubcore_h2d_hdp_query_npu_resp_data.more)
 */
struct ubcore_h2d_hdp_base_header {
	uint8_t version;
	uint8_t reserved;
	__le16 msg_type;
	__le32 length;
	__le32 msn;
	__le16 cap;
	__le16 flag;
};

/*
 * QUERY_NPU request data area.
 * - key: cursor / key of the batch query, by cmd:
 *   TPID_LIST / TPID_REUSE (mode LIST): (bucket << 32) | lpos of the dev
 *   hash table, 0 starts a new dump, next_key of a truncated batch resumes;
 *   JFC / JFS / JFR / JETTY / RC_LIST (mode LIST): start index of the id
 *   list; TPID_STATE and the res cmds (mode BY_KEY): the key itself
 *   (tp id / res id).
 */
struct ubcore_h2d_hdp_query_npu_req {
	char dev_name[UBCORE_MAX_DEV_NAME];
	__le32 cmd;
	__le32 mode;
	__le64 key;
};

struct ubcore_h2d_hdp_resp_meta {
	__le32 status;
};

struct ubcore_h2d_hdp_query_npu_resp {
	struct ubcore_h2d_hdp_resp_meta meta;
};

struct ubcore_h2d_hdp_set_log_level_req {
	__le32 level;
};

/*
 * Data area of a QUERY_NPU response, follows ubcore_h2d_hdp_resp_meta.
 * The items follow this header, layout by cmd / mode:
 * - TPID_LIST: struct ubcore_h2d_tpid_record (variable size, tp_cnt handles)
 * - TPID_REUSE: struct ubcore_h2d_tpid_reuse_item
 * - TPID_STATE: struct ubcore_h2d_tpid_state (mode must be BY_KEY)
 * - JFC / JFS / JFR / JETTY / RC_LIST: struct ubcore_h2d_jfc_item / jfs /
 *   jfr / jetty / rc_item
 * The item structures are shared with the host side (ubcore_h2d_query.h) and
 * are native-endian on the wire: both sides run on little-endian platforms.
 */
struct ubcore_h2d_hdp_query_npu_resp_data {
	__le32 cmd;		/* echo of the request cmd */
	__le32 mode;		/* echo of the request mode */
	__le32 out_cnt;		/* item count in this batch */
	__le32 more;		/* 1: truncated, more items follow */
	__le64 next_key;	/* continuation key of the next batch when more
				 * is 1, pass it as key of the next request,
				 * 0 otherwise */
};

static_assert(sizeof(struct ubcore_h2d_hdp_base_header) == 16,
	      "ubcore_h2d_hdp_base_header must be 16 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_query_npu_req) == 80,
	      "ubcore_h2d_hdp_query_npu_req must be 80 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_query_npu_resp) == 4,
	      "ubcore_h2d_hdp_query_npu_resp must be 4 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_set_log_level_req) == 4,
	      "ubcore_h2d_hdp_set_log_level_req must be 4 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_query_npu_resp_data) == 24,
	      "ubcore_h2d_hdp_query_npu_resp_data must be 24 bytes");

#endif /* UBCORE_H2D_HDP_MSG_H */
