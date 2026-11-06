/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D HDP protocol definitions
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 * History: 2026-11-07: Use plain uint types for the protocol fields
 * History: 2026-11-09: Remove the query_npu protocol structures
 */

#ifndef UBCORE_H2D_HDP_MSG_H
#define UBCORE_H2D_HDP_MSG_H

#include <linux/build_bug.h>
#include <linux/types.h>
#include <ub/urma/ubcore_types.h>

#define UBCORE_H2D_HDP_VERSION 1
#define UBCORE_H2D_MAX_ITEM_CNT 4096U
#define UBCORE_H2D_MAX_REQ_LEN 4096U

enum ubcore_h2d_hdp_msg_type {
	UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_REQ = 0x10,
	UBCORE_H2D_HDP_MSG_QUERY_NPU_RES_RESP = 0x11,
	UBCORE_H2D_HDP_MSG_QUERY_TPID_REQ = 0x12,
	UBCORE_H2D_HDP_MSG_QUERY_TPREUSE_REQ = 0x13,
	UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ = 0x20,
	UBCORE_H2D_HDP_MSG_RESP = 0x21,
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

static_assert(sizeof(struct ubcore_h2d_hdp_base_header) == 16,
	      "ubcore_h2d_hdp_base_header must be 16 bytes");
static_assert(sizeof(struct ubcore_h2d_hdp_set_log_level_req) == 4,
	      "ubcore_h2d_hdp_set_log_level_req must be 4 bytes");

#endif /* UBCORE_H2D_HDP_MSG_H */
