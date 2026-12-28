/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_IOCTL_H__
#define __SHCA_DRV_CORE_IOCTL_H__

#include "shca_driver.h"
#include "shca_ifc_utils.h"

#define SHCA_PCI_SLOT(devfn)	(((devfn) >> 3) & 0x1f)
#define SHCA_PCI_FUNC(devfn)	((devfn) & 0x7)

struct shca_drv_core_mgmt_info {
	spinlock_t spin_lock_obj;
	struct list_head core_dev_list_head;
};

void drv_core_mgmt_info_init(void);
S32 drv_core_dev_list_add(struct shca_core_dev *core_dev);
long shca_ioctl_fops(struct file *file, U32 cmd, ULong arg);
S32 drv_core_dev_list_del(struct shca_core_dev *core_dev);
struct shca_core_dev *drv_core_dev_lookup(struct shca_ioctl_sync_cmd *ioc);
struct shca_drv_core_mgmt_info *drv_core_mgmt_info_get(void);

#endif
