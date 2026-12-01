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

#include <linux/string.h>
#include <linux/types.h>

#include "ubcore_cmd.h"
#include "ubcore_h2d_hdp_msg.h"

/*
 * Generic Host-side query key.  The netlink layer fills it from the command
 * attributes before calling the H2D helper;
 */
struct ubcore_h2d_query_key {
	char dev_name[UBCORE_MAX_DEV_NAME];
	uint32_t type;
	uint32_t key;
	uint32_t key_ext;
	uint32_t key_cnt;
};

static inline void
ubcore_h2d_query_key_from_cmd(struct ubcore_h2d_query_key *key,
			      const struct ubcore_cmd_query_res *arg)
{
	(void)strscpy(key->dev_name, arg->in.dev_name, sizeof(key->dev_name));
	key->type = arg->in.type;
	key->key = arg->in.key;
	key->key_ext = arg->in.key_ext;
	key->key_cnt = arg->in.key_cnt;
}

/* Host-Side Interfaces */
int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level);
int ubcore_h2d_set_ratelimit_burst(uint32_t npu_id, uint32_t burst);

/*
 * Query resource info of the npu-side device addressed by npu_id: same
 * contract as the local ubcore_query_dev_info(), arg / res_len and the
 * returned buffer are identical.
 */
void *ubcore_h2d_query_npu_res(uint32_t npu_id,
				struct ubcore_cmd_query_res *arg,
				uint32_t res_len, uint32_t *data_len);

void *ubcore_h2d_query_tpid_list(uint32_t npu_id, const char *dev_name,
	const struct ubcore_h2d_hdp_tpid_list_cursor *cursor, uint32_t *data_len);

int ubcore_h2d_query_tpid_state(uint32_t npu_id, const char *dev_name,
	uint64_t tp_id, struct ubcore_h2d_hdp_tpid_state_resp *resp_val);

void *ubcore_h2d_query_tpid_reuse(uint32_t npu_id, const char *dev_name,
	const struct ubcore_h2d_hdp_tpid_reuse_cursor *cursor, uint32_t *data_len);

#endif /* UBCORE_H2D_QUERY_H */
