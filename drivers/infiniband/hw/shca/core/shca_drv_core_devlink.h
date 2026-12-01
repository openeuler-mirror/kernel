/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_DEVLINK_H__
#define __SHCA_DRV_CORE_DEVLINK_H__

#include <linux/kernel.h>
#include <linux/device.h>
#include <net/devlink.h>
#include "shca_types.h"

void drv_core_devlink_free(struct devlink *devlink);
struct devlink *drv_core_devlink_alloc(struct device *dev);
S32 drv_core_devlink_register(struct devlink *devlink, struct device *dev);
void drv_core_devlink_unregister(struct devlink *devlink);

#endif
