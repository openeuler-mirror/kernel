/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _SHCA_DRV_IB_INJECT_REG_H_
#define _SHCA_DRV_IB_INJECT_REG_H_

#include "shca_drv_ib.h"

#ifdef SHCA_SUPPORT_INJECT

S32 shca_drv_ib_cq_inject_reg(struct shca_ib_dev *dev);

S32 shca_drv_ib_cq_inject_unreg(struct shca_ib_dev *dev);

S32 shca_drv_ib_inject_reg(struct shca_ib_dev *dev);

VOID shca_drv_ib_inject_unreg(struct shca_ib_dev *dev);

#else
static inline S32 shca_drv_ib_inject_reg(struct shca_ib_dev *dev)
{
	(VOID) dev;
	return 0;
}

static inline VOID shca_drv_ib_inject_unreg(struct shca_ib_dev *dev)
{
	(VOID) dev;
}
#endif

#endif
