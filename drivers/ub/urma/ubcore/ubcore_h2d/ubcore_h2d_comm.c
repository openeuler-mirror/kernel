// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D communication layer
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#include <linux/errno.h>
#include <linux/types.h>

#include "ubcore_h2d.h"

int ubcore_h2d_register_opt(const struct ubcore_h2d_opt *opt)
{
	(void)opt;

	return -EOPNOTSUPP;
}

void ubcore_h2d_unregister_opt(enum ubcore_h2d_hdp_msg_type msg_type)
{
	(void)msg_type;
}

int ubcore_h2d_normal_sync_send(struct ubcore_h2d_context *ctx,
				const void *req, uint32_t req_len,
				void *resp, uint32_t resp_cap,
				uint32_t *resp_len)
{
	(void)ctx;
	(void)req;
	(void)req_len;
	(void)resp;
	(void)resp_cap;
	(void)resp_len;

	return -EOPNOTSUPP;
}

int ubcore_h2d_huge_sync_send(struct ubcore_h2d_context *ctx,
			      const void *req, uint32_t req_len,
			      void *resp, uint32_t resp_cap,
			      uint32_t *resp_len)
{
	(void)ctx;
	(void)req;
	(void)req_len;
	(void)resp;
	(void)resp_cap;
	(void)resp_len;

	return -EOPNOTSUPP;
}

int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level)
{
	(void)npu_id;
	(void)level;

	return -EOPNOTSUPP;
}
