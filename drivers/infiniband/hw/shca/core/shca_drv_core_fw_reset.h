/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_FW_RESET_H__
#define __SHCA_DRV_CORE_FW_RESET_H__

#include "shca_driver.h"
#include "shca_types.h"
#include <linux/notifier.h>

#define RECOVERY_BY_SWRESET_WHEN_RUNNING				0x0001
#define RECOVERY_BY_GLOBAL_RESET_WHEN_RUNNING		0x0002

void drv_core_fw_reset_events_start(struct shca_core_dev *dev);
void drv_core_fw_reset_events_stop(struct shca_core_dev *dev);
void drv_core_drain_fw_reset(struct shca_core_dev *dev);
int drv_core_fw_reset_init(struct shca_core_dev *dev);
void drv_core_fw_reset_cleanup(struct shca_core_dev *dev);
S32 drv_core_hca_swreset(struct shca_core_dev *dev);
S32 drv_core_fw_reset_event_notifier(struct notifier_block *nb, unsigned long action, void *data);

enum {
	SHCA_FW_RESET_OK					= 0x0,
	SHCA_FW_RESET_SWRESET_TIMEOUT		= 0x2,
	SHCA_FW_RESET_GLOBAL_RESET_TIMEOUT	= 0x3,
	SHCA_FW_RESET_NOT_SUPPORT_GLOBAL_RESET = 0x4,
	SHCA_FW_RESET_NOT_SUPPORT			= 0x5,
	SHCA_FW_RESET_SWRESET_WAIT_FAIL	= 0x6,
	SHCA_FW_RESET_GLOBALRESET_WAIT_FAIL = 0x7,
	SHCA_FW_RESET_FW_NOT_REQUEST		= 0x8,
	SHCA_FW_RESET_FAILED_FOR_PCI_OFFLINE = 0x9,
	SHCA_FW_RESET_MAX_STATUS
};

static inline const S8 *drv_core_sync_rst_type_to_str(U8 type)
{
	static const S8 *drv_core_sync_rst_type_str[] = {
		[SHCA_SYNC_RST_TYPE_SWRESET]			= "SWRESET",
		[SHCA_SYNC_RST_TYPE_GLOBAL_RESET]		= "GLOBAL_RESET",
		[SHCA_SYNC_RST_TYPE_MAX]				= "unknown type code"
	};
	type = type > SHCA_SYNC_RST_TYPE_MAX ? SHCA_SYNC_RST_TYPE_MAX : type;
	return drv_core_sync_rst_type_str[type];
}

static inline const S8 *drv_core_fw_reset_state_to_str(U8 state)
{
	static const S8 *drv_core_fw_reset_state_str[] = {
		[SHCA_FW_RESET_OK]						= "FW_RESET_OK",
		[SHCA_FW_RESET_SWRESET_TIMEOUT]			= "FW_RESET_SWRESET_TIMEOUT, swreset timeout",
		[SHCA_FW_RESET_GLOBAL_RESET_TIMEOUT]	= "FW_RESET_GLOBAL_RESET_TIMEOUT, global reset timeout",
		[SHCA_FW_RESET_NOT_SUPPORT_GLOBAL_RESET]	= "FW_RESET_NOT_SUPPORT_GLOBAL_RESET, global reset is not support",
		[SHCA_FW_RESET_NOT_SUPPORT]				= "FW_RESET_NOT_SUPPORT, both swreset and global reset are not support",
		[SHCA_FW_RESET_SWRESET_WAIT_FAIL]		= "FW_RESET_SWRESET_WAIT_FAIL, swreset success, but fw state is not wait",
		[SHCA_FW_RESET_GLOBALRESET_WAIT_FAIL]	=
			"FW_RESET_GLOBALRESET_WAIT_FAIL, global reset success,but fw state is not wait",
		[SHCA_FW_RESET_FW_NOT_REQUEST]			= "SHCA_FW_RESET_FW_NOT_REQUEST, fw didn't request reset",
		[SHCA_FW_RESET_FAILED_FOR_PCI_OFFLINE]  =
			"SHCA_FW_RESET_FAILED_FOR_PCI_OFFLINE, reset failed because pci channel offline",
		[SHCA_FW_RESET_MAX_STATUS]				= "unknown fw result state code"
	};
	state = state > SHCA_FW_RESET_MAX_STATUS ? SHCA_FW_RESET_MAX_STATUS : state;
	return drv_core_fw_reset_state_str[state];
}

S32 drv_core_hca_global_reset(struct shca_core_dev *dev);
S32 drv_core_hca_reset(struct shca_core_dev *dev);
void drv_core_set_error_state(struct shca_core_dev *dev);
void drv_core_set_error_state_action(struct shca_core_dev *dev);
void drv_core_inflow_fw_reset(struct shca_core_dev *dev);
void drv_core_hca_print_pci_bar_reg(struct shca_core_dev *dev);
#endif
