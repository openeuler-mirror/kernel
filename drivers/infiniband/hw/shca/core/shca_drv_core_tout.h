/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_TOUT_H__
#define __SHCA_DRV_CORE_TOUT_H__

#include <linux/atomic.h>
#include "shca_driver.h"
#include "shca_types.h"

enum shca_timeouts_types {
	SHCA_TO_FW_PRE_INIT_TIMEOUT_MS,
	SHCA_TO_FW_PRE_INIT_ON_RECOVERY_TIMEOUT_MS,
	SHCA_TO_FW_PRE_INIT_WARN_MESSAGE_INTERVAL_MS,
	SHCA_TO_FW_PRE_INIT_WAIT_MS,

	SHCA_TO_FW_INIT_MS,
	SHCA_TO_CMD_MS,

	SHCA_TO_ERASE_FLASH_CMD_MS,
	SHCA_TO_DISABLE_DP_RX_MS,
	SHCA_TO_PRE_SWRESET_MS,

	SHCA_TO_PCI_TOGGLE_MS,
	SHCA_TO_HEALTH_POLL_INTERVAL_MS,
	SHCA_TO_HEALTH_RECOVER_WAIT_MS,
	SHCA_TO_DRV_HEARTBEAT_INTERVAL_MS,
	SHCA_TO_HW_EXCEPTION_FLUSH_INTERVAL_MS,
	SHCA_TO_FULL_CRDUMP_MS,
	SHCA_TO_FW_RESET_MS,
	SHCA_TO_FLUSH_ON_ERROR_MS,
	SHCA_TO_PCI_SYNC_UPDATE_MS,
	SHCA_TO_TEARDOWN_MS,
	SHCA_TO_CMD_RECOVER_MS,
	SHCA_TO_GLOBAL_RESET_MS,
	SHCA_TO_SW_RESET_MS,
	SHCA_TO_HCA_GLOBAL_RESET_SLEEP_MS,
	SHCA_TO_HCA_SWRESET_SLEEP_MS,
	MAX_TIMEOUT_TYPES
};

struct drv_core_timeouts {
	U64 timeout[MAX_TIMEOUT_TYPES];
};

static inline void drv_core_tout_set(struct shca_core_dev *dev, U64 val, enum shca_timeouts_types type)
{
	dev->timeouts->timeout[type] = val;
}

static inline U64 drv_core_tout_ms(struct shca_core_dev *dev, enum shca_timeouts_types type)
{
	return dev->timeouts->timeout[type];
}

static inline U64 drv_core_cmd_erase_flash_touch_ms(struct shca_core_dev *dev, enum shca_timeouts_types type)
{
	U64 timeout;

	if (unlikely(atomic_read(&dev->refcnt) != 0))
		timeout = drv_core_tout_ms(dev, type);
	else
		timeout = drv_core_tout_ms(dev, SHCA_TO_CMD_MS);

	return timeout;
}

struct shca_core_dev;
S32 drv_core_tout_init(struct shca_core_dev *dev);
void drv_core_tout_cleanup(struct shca_core_dev *dev);
void drv_core_tout_query_iseg(struct shca_core_dev *dev);
S32 drv_core_tout_query_dtor(struct shca_core_dev *dev);

#endif
