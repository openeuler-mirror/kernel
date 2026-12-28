/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_UAR_H__
#define __SHCA_DRV_CORE_UAR_H__

#include "shca_driver.h"
#include "shca_types.h"

S32 shca_drv_core_uarn_alloc(struct shca_core_dev *core_dev, U32 *uarn);

void shca_drv_core_uarn_free(struct shca_core_dev *core_dev, U32 uarn);

struct shca_uar_page *
shca_drv_core_uar_page_get(struct shca_core_dev *core_dev);

void shca_drv_core_uar_page_put(struct shca_core_dev *core_dev,
								struct shca_uar_page *uar_page);

S32 shca_drv_core_uar_init(struct shca_core_dev *core_dev);

void shca_drv_core_uar_uninit(struct shca_core_dev *core_dev);

S32 shca_drv_core_fwb_reg_alloc(struct shca_core_dev *core_dev,
								struct shca_sq_fwb_reg *fwb_reg, BOOL map_wc);

void shca_drv_core_fwb_reg_free(struct shca_core_dev *core_dev,
								struct shca_sq_fwb_reg *fwb_reg);

#endif
