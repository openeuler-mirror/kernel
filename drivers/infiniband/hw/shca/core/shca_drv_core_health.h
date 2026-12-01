/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_HEALTH_H__
#define __SHCA_DRV_CORE_HEALTH_H__

#include "shca_driver.h"
#include "shca_types.h"

enum  {
	SHCA_SENSOR_NO_ERR		= 0,
	SHCA_SENSOR_PCI_COMM_ERR	= 1,
	SHCA_SENSOR_PCI_ERR		= 2,
	SHCA_SENSOR_FW_SYND_RFR		= 3,
	SHCA_SENSOR_FW_NO_HEARTBEAT		= 4,
};

static inline const S8 *drv_core_health_fatal_err_str(S32 type)
{
	switch (type) {
	case -SHCA_SENSOR_NO_ERR:
		return "NO_ERR";
	case -SHCA_SENSOR_PCI_COMM_ERR:
		return "PCI_COMM_ERR";
	case -SHCA_SENSOR_PCI_ERR:
		return "PCI_ERR";
	case -SHCA_SENSOR_FW_SYND_RFR:
		return "FW_SYND_RFR";
	case -SHCA_SENSOR_FW_NO_HEARTBEAT:
		return "FW_NO_HEARTBEAT";
	default:
		return "unknown err";
	}
}

#define FW_REQUEST_RESET	(BIT0|BIT1)

S32 drv_core_health_init(struct shca_core_dev *dev);
S32 drv_core_error_hca_reset(struct shca_core_dev *dev);
void drv_core_health_cleanup(struct shca_core_dev *dev);
void drv_core_start_health_poll(struct shca_core_dev *dev);
void drv_core_stop_health_poll(struct shca_core_dev *dev, BOOL disable_health);
void drv_core_start_drv_heartbeat(struct shca_core_dev *dev);
void drv_core_stop_drv_heartbeat(struct shca_core_dev *dev);
void drv_core_drain_health_wq(struct shca_core_dev *dev);
S32 drv_core_health_wait_pci_up(struct shca_core_dev *dev);
BOOL drv_core_sensor_pci_not_working(struct shca_core_dev *dev);
S32 drv_core_health_check_fatal_sensors(struct shca_core_dev *dev);

#endif
