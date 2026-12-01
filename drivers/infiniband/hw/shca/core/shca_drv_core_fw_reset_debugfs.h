/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_FW_RESET_DEBUGFS_H__
#define __SHCA_DRV_CORE_FW_RESET_DEBUGFS_H__
#include "shca_driver.h"
#include "shca_define.h"
void drv_core_reset_debugfs_init(struct shca_core_dev *dev);

void drv_core_reset_debugfs_cleanup(struct shca_core_dev *dev);

#define DRV_CORE_INJECT_SETUP_RESET_INJECT_NAME "core_function_setup_fw_state_for_hca_reset"
#define DRV_CORE_INJECT_TEARDOWN_RESET_INJECT_NAME "core_function_teardown_fw_state_for_hca_reset"
#define DRV_CORE_INJECT_SW_RESET_TIMEOUT_INJECT_NAME "core_sw_reset_timeout"
#define DRV_CORE_INJECT_GLOBAL_RESET_TIMEOUT_INJECT_NAME "core_global_reset_timeout"

#endif
