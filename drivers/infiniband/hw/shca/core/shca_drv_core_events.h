/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_EVENTS_H__
#define __SHCA_DRV_CORE_EVENTS_H__

#include "shca_driver.h"
#include "shca_types.h"

S32 drv_core_events_init(struct shca_core_dev *dev);

void drv_core_events_start(struct shca_core_dev *dev);

void drv_core_events_stop(struct shca_core_dev *dev);

void drv_core_events_cleanup(struct shca_core_dev *dev);

#endif
