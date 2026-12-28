/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_COMMON_H__
#define __SHCA_DRV_CORE_COMMON_H__

#include "shca_driver.h"

void drv_core_unload_one(struct shca_core_dev *dev);
void drv_core_unload_one_devl_locked(struct shca_core_dev *dev);
int drv_core_load_one(struct shca_core_dev *dev, BOOL recovery);
int drv_core_load_one_devl_locked(struct shca_core_dev *dev, BOOL recovery);
pci_ers_result_t drv_core_pci_slot_reset(struct pci_dev *pdev);
void drv_core_pci_disable_device(struct shca_core_dev *dev);
S32 drv_core_do_recover_device(struct shca_core_dev *dev);

#endif
