// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D query implementation
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Implement the device side QUERY_NPU opt
 * History: 2026-11-06: Remove all structures and functions
 * History: 2026-11-06: Host the h2d set_log_level logic
 * History: 2026-11-06: Add the ubcore_h2d_query_dev_info stub
 * History: 2026-11-09: Rename to ubcore_h2d_query_npu_res
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/types.h>

#include "ubcore_log.h"
#include "ubcore_h2d.h"
#include "ubcore_h2d_types.h"
#include "ubcore_h2d_query.h"

/* ---------- set_log_level ---------- */

int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level)
{
	(void)npu_id;
	(void)level;

	return 0;
}

static int ubcore_h2d_set_log_level_handler(struct ubcore_h2d_context *ctx,
	const struct ubcore_h2d_hdp_base_header *hdr,
	const union ubcore_eid *src_eid, const void *payload, uint32_t payload_len)
{
	const struct ubcore_h2d_hdp_set_log_level_req *req = payload;

	if (payload_len < (uint32_t)sizeof(*req))
		return -EINVAL;

	g_ubcore_log_level = req->level;
	ubcore_log_info_rl("h2d set log level to %u.\n", req->level);

	return ubcore_h2d_send_response(ctx, src_eid,
		UBCORE_H2D_HDP_MSG_RESP, hdr->msn, 0,
		UBCORE_H2D_STATUS_OK, NULL, 0);
}

static const struct ubcore_h2d_opt g_ubcore_h2d_set_log_level_opt = {
	.msg_type = UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ,
	.min_len = sizeof(struct ubcore_h2d_hdp_set_log_level_req),
	.max_len = sizeof(struct ubcore_h2d_hdp_set_log_level_req),
	.handler = ubcore_h2d_set_log_level_handler,
};

int ubcore_h2d_set_log_level_register_opt(void)
{
	return ubcore_h2d_register_opt(&g_ubcore_h2d_set_log_level_opt);
}

void ubcore_h2d_set_log_level_unregister_opt(void)
{
	ubcore_h2d_unregister_opt(UBCORE_H2D_HDP_MSG_SET_LOG_LEVEL_REQ);
}

/* ---------- npu res query ---------- */

/*
 * TODO(Part 2): route by npu_id, post the npu res query request to the
 * peer npu through the h2d channel and return the filled result buffer.
 */
void *ubcore_h2d_query_npu_res(uint32_t npu_id,
				struct ubcore_cmd_query_res *arg,
				uint32_t res_len)
{
	(void)npu_id;
	(void)arg;
	(void)res_len;

	ubcore_log_err_rl("h2d npu res query is not supported yet.\n");
	return NULL;
}
