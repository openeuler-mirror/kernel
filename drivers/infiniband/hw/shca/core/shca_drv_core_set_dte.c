// SPDX-License-Identifier: GPL-2.0-only

#include "shca_config.h"
#include <linux/err.h>
#include <linux/device.h>
#include <linux/kprobes.h>

#ifdef SHCA_SUPPORT_IOMMU_DTE
#include "amd_iommu_types.h"
#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_drv_core_set_dte.h"
#include "shca_driver.h"

STATIC INLINE U16 get_pci_device_id(struct device *dev)
{
	struct pci_dev *pdev = to_pci_dev(dev);

	return pci_dev_id(pdev);
}

STATIC struct dev_table_entry *drv_core_get_dev_table(struct device *dev)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct shca_core_dev *core_dev = pci_get_drvdata(pdev);
	struct amd_iommu *iommu;
	struct device *iommu_device;
	struct dev_table_entry *tbl = NULL;

	if (!dev || !dev->iommu || !dev->iommu->iommu_dev) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "No iommu device attached\n");
		goto out;
	}
	iommu_device = dev->iommu->iommu_dev->dev;
	if (!iommu_device) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "iommu device pointer is NULL\n");
		goto out;
	}
	iommu = dev_to_amd_iommu(iommu_device);
	if (!iommu)	{
		LOG_DEV_ERROR(DEV_BDF(core_dev), "Failed to get amd_iommu\n");
		goto out;
	}
	tbl = iommu->pci_seg->dev_table;
out:
	return tbl;
}

S32 drv_core_set_dte(struct device *dev)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct shca_core_dev *core_dev = pci_get_drvdata(pdev);
	struct dev_table_entry *dev_table;
	U16 src_devid;
	U16 dest_devid;
	S32 ret = 0;

	if (!dev_is_pci(dev)) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "Do not set dte to a non-PCI device\n");
		ret = -ENODEV;
		goto out;
	}
	src_devid = get_pci_device_id(dev);
	dest_devid = src_devid + 1;

	dev_table = drv_core_get_dev_table(dev);
	if (!dev_table) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "Failed to get device table entry\n");
		ret = -EINVAL;
		goto out;
	}

	if (dev_table[src_devid].data[0] == 0 ||
			dev_table[src_devid].data[2] == 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "Invalid device table entry\n");
		ret = -EINVAL;
		goto out;
	}

	memcpy(dev_table[dest_devid].data,
			dev_table[src_devid].data,
			sizeof(dev_table[src_devid].data));

out:
	return ret;
}

S32 drv_core_clear_dte(struct device *dev)
{
	S32 ret = 0;
	struct pci_dev *pdev = to_pci_dev(dev);
	struct shca_core_dev *core_dev = pci_get_drvdata(pdev);
	struct dev_table_entry *dev_table;
	U16 dest_devid;

	if (!dev_is_pci(dev)) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "Do not clear dte to a non-PCI device\n");
		ret = -ENODEV;
		goto out;
	}

	dest_devid = get_pci_device_id(dev) + 1;

	dev_table = drv_core_get_dev_table(dev);
	if (!dev_table) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "Failed to get device table entry\n");
		ret = -EINVAL;
		goto out;
	}

	memset(&dev_table[dest_devid], 0, sizeof(struct dev_table_entry));

out:
	return ret;
}
#endif
