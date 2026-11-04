// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D lifecycle management
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#include <linux/errno.h>
#include <linux/types.h>

#include "ubcore_h2d.h"

int ubcore_h2d_init(void)
{
	return 0;
}

void ubcore_h2d_uninit(void)
{
}

struct ubcore_h2d_context *ubcore_h2d_get_context_by_devid(uint32_t devid)
{
	(void)devid;

	return NULL;
}

void ubcore_h2d_put_context(struct ubcore_h2d_context *ctx)
{
	(void)ctx;
}

int ubcore_h2d_status_to_errno(uint32_t status)
{
	switch (status) {
	case UBCORE_H2D_STATUS_OK:
		return 0;
	case UBCORE_H2D_STATUS_EINVAL:
		return -EINVAL;
	case UBCORE_H2D_STATUS_ENODEV:
		return -ENODEV;
	case UBCORE_H2D_STATUS_EBUSY:
		return -EBUSY;
	case UBCORE_H2D_STATUS_EAGAIN:
		return -EAGAIN;
	case UBCORE_H2D_STATUS_EMSGSIZE:
		return -EMSGSIZE;
	case UBCORE_H2D_STATUS_ETIMEDOUT:
		return -ETIMEDOUT;
	case UBCORE_H2D_STATUS_ENOSPC:
		return -ENOSPC;
	case UBCORE_H2D_STATUS_EPROTO:
		return -EPROTO;
	case UBCORE_H2D_STATUS_ENOTSUP:
		return -EOPNOTSUPP;
	case UBCORE_H2D_STATUS_EIO:
		return -EIO;
	default:
		return -EPROTO;
	}
}
