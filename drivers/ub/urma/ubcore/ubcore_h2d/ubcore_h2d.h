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

struct ubcore_h2d_opt {
	enum ubcore_h2d_hdp_msg_type msg_type;
	uint32_t min_len;
	uint32_t max_len;

	/*
	 * Return 0 when the handler has completed the request, including
	 * sending the response when required. Return a negative errno when the
	 * request cannot be handled.
	 */
	int (*handler)(struct ubcore_h2d_context *ctx,
		       const struct ubcore_h2d_hdp_base_header *hdr,
		       const void *payload, uint32_t payload_len);
};

int ubcore_h2d_init(void);
void ubcore_h2d_uninit(void);

struct ubcore_h2d_context *ubcore_h2d_get_context_by_devid(uint32_t devid);
void ubcore_h2d_put_context(struct ubcore_h2d_context *ctx);

int ubcore_h2d_register_opt(const struct ubcore_h2d_opt *opt);
void ubcore_h2d_unregister_opt(enum ubcore_h2d_hdp_msg_type msg_type);

int ubcore_h2d_normal_sync_send(struct ubcore_h2d_context *ctx,
				const void *req, uint32_t req_len,
				void *resp, uint32_t resp_cap,
				uint32_t *resp_len);
int ubcore_h2d_huge_sync_send(struct ubcore_h2d_context *ctx,
			      const void *req, uint32_t req_len,
			      void *resp, uint32_t resp_cap,
			      uint32_t *resp_len);

int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level);

int ubcore_h2d_status_to_errno(uint32_t status);

#endif /* UBCORE_H2D_H */
