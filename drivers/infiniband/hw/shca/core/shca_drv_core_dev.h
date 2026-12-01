/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_DEV_H__
#define __SHCA_DRV_CORE_DEV_H__

#include "shca_driver.h"
#include "shca_types.h"

S32 drv_core_adev_idx_alloc(void);
void drv_core_adev_idx_free(int idx);
S32 drv_core_adev_init(struct shca_core_dev *dev);
void drv_core_adev_cleanup(struct shca_core_dev *dev);
S32 drv_core_attach_auxiliary_dev(struct shca_core_dev *dev);
void drv_core_detach_auxiliary_dev(struct shca_core_dev *dev);
S32 drv_core_register_auxiliary_dev(struct shca_core_dev *dev);
void drv_core_unregister_auxiliary_dev(struct shca_core_dev *dev);

#endif
