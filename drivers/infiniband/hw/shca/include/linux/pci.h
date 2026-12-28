/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_LINUX_PCI_H
#define _COMPAT_LINUX_PCI_H

#include "shca_config.h"
#include <linux/version.h>

#ifndef pci_info
#define pci_info(pdev, fmt, arg...)	dev_info(&(pdev)->dev, fmt, ##arg)
#endif

#ifndef PCI_EXP_DEVCAP2_ATOMIC_COMP32
#define PCI_EXP_DEVCAP2_ATOMIC_COMP32  0x00000080
#define PCI_EXP_DEVCAP2_ATOMIC_COMP64  0x00000100
#define PCI_EXP_DEVCAP2_ATOMIC_COMP128 0x00000200
#endif

#ifndef SHCA_HAVE_PCI_ENABLE_ATOMIC_OPS_TO_ROOT
int pci_enable_atomic_ops_to_root(struct pci_dev *dev, u32 comp_caps);
#endif

#ifdef SHCA_HAVE_NO_LINKSTA_SYSFS
void register_pcie_dev_attr_group(struct pci_dev *pdev);
void unregister_pcie_dev_attr_group(struct pci_dev *pdev);
#else
static inline void register_pcie_dev_attr_group(struct pci_dev *pdev) { }
static inline void unregister_pcie_dev_attr_group(struct pci_dev *pdev) { }
#endif

#endif
