/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _SHCA_DRV_CORE_INJECT_REG_H_
#define _SHCA_DRV_CORE_INJECT_REG_H_

#ifdef SHCA_SUPPORT_INJECT

#include "shca_types.h"
#include "shca_driver.h"
#include "shca_ifc.h"

S32 shca_drv_core_cq_inject_reg(struct shca_core_dev *dev);

S32 shca_drv_core_cq_inject_unreg(struct shca_core_dev *dev);

S32 shca_drv_core_eq_inject_reg(struct shca_core_dev *dev);

S32 shca_drv_core_eq_inject_unreg(struct shca_core_dev *dev);

S32 shca_drv_core_inject_reg(struct shca_core_dev *dev);

VOID shca_drv_core_inject_unreg(struct shca_core_dev *dev);

#else
static inline S32 shca_drv_core_inject_reg(struct shca_core_dev *dev)
{
	(VOID) dev;
	return 0;
}

static inline VOID shca_drv_core_inject_unreg(struct shca_core_dev *dev)
{
	(VOID) dev;
}
#endif

#endif
