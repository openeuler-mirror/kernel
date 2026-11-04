// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D query implementation
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#include <linux/errno.h>
#include <linux/types.h>

#include "ubcore_h2d_query.h"

int ubcore_h2d_query_jfc(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfc_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfc_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfc_id,
			       struct ubcore_h2d_jfc_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jfc_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfs(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfs_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfs_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfs_id,
			       struct ubcore_h2d_jfs_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jfs_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfr(const char *dev_name, uint32_t npu_id,
			 struct ubcore_h2d_jfr_item *buf,
			 uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jfr_by_id(const char *dev_name, uint32_t npu_id,
			       uint32_t jfr_id,
			       struct ubcore_h2d_jfr_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jfr_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jetty(const char *dev_name, uint32_t npu_id,
			   struct ubcore_h2d_jetty_item *buf,
			   uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_jetty_by_id(const char *dev_name, uint32_t npu_id,
				 uint32_t jetty_id,
				 struct ubcore_h2d_jetty_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)jetty_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_rc(const char *dev_name, uint32_t npu_id,
			struct ubcore_h2d_rc_item *buf,
			uint32_t buf_cnt, uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)buf;
	(void)buf_cnt;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_rc_by_id(const char *dev_name, uint32_t npu_id,
			      uint32_t rc_id,
			      struct ubcore_h2d_rc_item *item)
{
	(void)dev_name;
	(void)npu_id;
	(void)rc_id;
	(void)item;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_tpid_list(const char *dev_name, uint32_t npu_id,
			       struct ubcore_h2d_query_cursor *cursor,
			       void *buf, uint32_t *in_out_buf_len,
			       uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)cursor;
	(void)buf;
	(void)in_out_buf_len;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_tpid_reuse(const char *dev_name, uint32_t npu_id,
				struct ubcore_h2d_query_cursor *cursor,
				void *buf, uint32_t *in_out_buf_len,
				uint32_t *out_cnt)
{
	(void)dev_name;
	(void)npu_id;
	(void)cursor;
	(void)buf;
	(void)in_out_buf_len;
	(void)out_cnt;

	return -EOPNOTSUPP;
}

int ubcore_h2d_query_tpid_state(const char *dev_name, uint32_t npu_id,
				uint64_t tpid,
				struct ubcore_h2d_tpid_state *state)
{
	(void)dev_name;
	(void)npu_id;
	(void)tpid;
	(void)state;

	return -EOPNOTSUPP;
}
