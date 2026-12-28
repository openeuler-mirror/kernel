/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_INJECT_CASES_H__
#define __SHCA_DRV_CORE_INJECT_CASES_H__
#include "shca_define.h"
#include "shca_driver.h"

#ifdef SHCA_SUPPORT_INJECT

#define MODPARAM_RESET_INJECT_SETUP		0x1
#define MODPARAM_RESET_INJECT_TEARDOWN		0x2

extern int g_reset_inject;

void drv_core_set_reset_inject(struct shca_core_dev *dev);

#endif
#endif
