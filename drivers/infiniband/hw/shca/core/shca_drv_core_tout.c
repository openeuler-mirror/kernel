// SPDX-License-Identifier: GPL-2.0-only

#include "shca_driver.h"
#include "shca_drv_core_tout.h"
#include "shca_types.h"
#include "shca_drv_core_fw.h"

STATIC const U32 tout_def_sw_val[MAX_TIMEOUT_TYPES] = {
	[SHCA_TO_FW_PRE_INIT_TIMEOUT_MS] = 120000,
	[SHCA_TO_FW_PRE_INIT_ON_RECOVERY_TIMEOUT_MS] = 120000,
	[SHCA_TO_FW_PRE_INIT_WARN_MESSAGE_INTERVAL_MS] = 20000,
	[SHCA_TO_FW_PRE_INIT_WAIT_MS] = 2,
	[SHCA_TO_FW_INIT_MS] = 2000,
#ifdef SHCA_SUPPORT_EMU
	[SHCA_TO_CMD_MS] = 120000,
#else
	[SHCA_TO_CMD_MS] = 60000,
#endif
	[SHCA_TO_ERASE_FLASH_CMD_MS] = 180000,
	[SHCA_TO_DISABLE_DP_RX_MS] = 100,
	[SHCA_TO_PRE_SWRESET_MS] = 10000,
	[SHCA_TO_PCI_TOGGLE_MS] = 2000,
	[SHCA_TO_HEALTH_POLL_INTERVAL_MS] = 2000,
	[SHCA_TO_DRV_HEARTBEAT_INTERVAL_MS] = 1000,
	[SHCA_TO_HEALTH_RECOVER_WAIT_MS] = 30000,
	[SHCA_TO_HW_EXCEPTION_FLUSH_INTERVAL_MS] = 3600000,
	[SHCA_TO_FULL_CRDUMP_MS] = 60000,
	[SHCA_TO_FW_RESET_MS] = 60000,
	[SHCA_TO_FLUSH_ON_ERROR_MS] = 2000,
	[SHCA_TO_PCI_SYNC_UPDATE_MS] = 5000,
	[SHCA_TO_TEARDOWN_MS] = 3000,
	[SHCA_TO_CMD_RECOVER_MS] = 5000,
	[SHCA_TO_HCA_GLOBAL_RESET_SLEEP_MS] = 30,
#ifdef SHCA_SUPPORT_ASIC
	[SHCA_TO_HCA_SWRESET_SLEEP_MS] = 10,
#else
	[SHCA_TO_HCA_SWRESET_SLEEP_MS] = 300,
#endif
	[SHCA_TO_GLOBAL_RESET_MS] = 30000,
	[SHCA_TO_SW_RESET_MS] = 10000,
};

S32 drv_core_tout_init(struct shca_core_dev *dev)
{
	S32 i = 0;

	dev->timeouts = kmalloc(sizeof(*dev->timeouts), GFP_KERNEL);
	if (!dev->timeouts)
		return -ENOMEM;

	for (i = 0; i < MAX_TIMEOUT_TYPES; i++)
		drv_core_tout_set(dev, tout_def_sw_val[i], i);

	return 0;
}

void drv_core_tout_cleanup(struct shca_core_dev *dev)
{
	kfree(dev->timeouts);
}

void drv_core_tout_query_iseg(struct shca_core_dev *dev)
{
	(void)dev;
}

S32 drv_core_tout_query_dtor(struct shca_core_dev *dev)
{
	S32 ret;
	struct shca_cap_time time_data;

	ret = shca_drv_core_query_fw_cfg(dev, FW_CFG_NVDATA_ID, SHCA_CAP_TIME_TLVID,
							&time_data, sizeof(time_data));
	if (!ret) {
		drv_core_tout_set(dev, time_data.health_poll_interval_ms,
							SHCA_TO_HEALTH_POLL_INTERVAL_MS);
		drv_core_tout_set(dev, time_data.drv_heartbeat_interval_ms,
							SHCA_TO_DRV_HEARTBEAT_INTERVAL_MS);
	}

	return ret;
}
