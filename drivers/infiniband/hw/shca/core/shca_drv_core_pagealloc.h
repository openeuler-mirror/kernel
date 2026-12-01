/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_PAGEALLOC_H__
#define __SHCA_DRV_CORE_PAGEALLOC_H__

#include "shca_driver.h"
#include "shca_types.h"

S32 drv_core_pagealloc_init(struct shca_core_dev *dev);
void drv_core_pagealloc_cleanup(struct shca_core_dev *dev);
void drv_core_pagealloc_start(struct shca_core_dev *dev);
void drv_core_pagealloc_stop(struct shca_core_dev *dev);
S32 drv_core_satisfy_startup_pages(struct shca_core_dev *dev, S32 boot);
S32 drv_core_reclaim_startup_pages(struct shca_core_dev *dev);

#endif
