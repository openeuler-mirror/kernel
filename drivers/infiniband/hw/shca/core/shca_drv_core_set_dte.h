/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __DRV_CORE_SET_DTE_H__
#define __DRV_CORE_SET_DTE_H__

#include <linux/types.h>
#include <linux/device.h>

#ifdef SHCA_SUPPORT_IOMMU_DTE
S32 drv_core_set_dte(struct device *dev);
S32 drv_core_clear_dte(struct device *dev);
#endif

#endif
