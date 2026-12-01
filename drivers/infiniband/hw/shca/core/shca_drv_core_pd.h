/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_PD_H__
#define __SHCA_DRV_CORE_PD_H__

#include "shca_driver.h"
#include "shca_types.h"

S32 shca_drv_core_pdn_alloc(struct shca_core_dev *core_dev, U32 *pdn);

void shca_drv_core_pdn_free(struct shca_core_dev *core_dev, U32 pdn);

S32 shca_drv_core_pd_init(struct shca_core_dev *core_dev);

void shca_drv_core_pd_uninit(struct shca_core_dev *core_dev);

#endif
