/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Copyright (c) 2026 HiSilicon Technologies Co., Ltd. All rights reserved.
 *
 */

#ifndef __UBASE_MEM_H__
#define __UBASE_MEM_H__

#include "ubase_dev.h"

void ubase_mem_ops_prealloc_init(struct ubase_dev *udev);
int ubase_mem_ops_init(struct ubase_dev *udev);

#endif /* UBASE_MEM_H */
