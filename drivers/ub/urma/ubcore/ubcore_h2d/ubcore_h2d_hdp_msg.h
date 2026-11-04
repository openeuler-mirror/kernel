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

struct ubcore_h2d_hdp_base_header {
	uint8_t version;
	uint8_t reserved;
	__le16 msg_type;
	__le32 length;
	__le32 msn;
	__le16 cap;
	__le16 flag;
};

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

static_assert(sizeof(struct ubcore_h2d_hdp_base_header) == 16,
	      "ubcore_h2d_hdp_base_header must be 16 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_query_npu_req) == 80,
	      "ubcore_h2d_hdp_query_npu_req must be 80 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_query_npu_resp) == 4,
	      "ubcore_h2d_hdp_query_npu_resp must be 4 bytes");

#endif /* UBCORE_H2D_HDP_MSG_H */
