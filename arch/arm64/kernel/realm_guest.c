// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025. Huawei Technologies Co., Ltd. All rights reserved.
 */
#include <linux/io.h>
#include <linux/dma-mapping.h>
#include <linux/swiotlb.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/security.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/rsi.h>
#ifdef CONFIG_HISI_CCADA_GUEST
#include <linux/pci.h>
#endif
#include <asm/realm_guest.h>
#include <asm/realm_ub.h>
#include <asm/mem_encrypt.h>

static struct device realm_alloc_device;

/*
 * struct io_tlb_no_swiotlb_mem - whether use the
 * bounce buffer mechanism or not
 * @for_alloc: %true if the pool is used for memory allocation.
 *	Here it is set to %false, to force devices to use direct dma operations.
 *
 * @force_bounce: %true if swiotlb bouncing is forced.
 *	Here it is set to %false, to force devices to use direct dma operations.
 */
static struct io_tlb_mem io_tlb_no_swiotlb_mem = {
	.for_alloc = false,
	.force_bounce = false,
};

void enable_swiotlb_for_realm_dev(struct device *dev, bool enable)
{
	if (!is_realm_world())
		return;

	if (enable)
		swiotlb_dev_init(dev);
	else
		dev->dma_io_tlb_mem = &io_tlb_no_swiotlb_mem;
}
EXPORT_SYMBOL_GPL(enable_swiotlb_for_realm_dev);

void __init realm_guest_init(void)
{
	device_initialize(&realm_alloc_device);
	enable_swiotlb_for_realm_dev(&realm_alloc_device, true);
}

struct page *realm_alloc_swiotlb_shared_pages(gfp_t gfp, unsigned int order)
{
	return swiotlb_alloc(&realm_alloc_device, (1UL << order) * PAGE_SIZE);
}

bool realm_free_swiotlb_shared_pages(void *addr, unsigned int order)
{
	return swiotlb_free(&realm_alloc_device, virt_to_page(addr),
			    (1UL << order) * PAGE_SIZE);
}

#ifdef CONFIG_HISI_CCADA_GUEST
static int set_msix_region_shared(struct pci_dev *pdev, int bar)
{
	resource_size_t start;
	resource_size_t end;
	u32 table_offset;
	u16 control;
	u8 msix_bir;
	size_t tsize;

	pci_read_config_dword(pdev, pdev->msix_cap + PCI_MSIX_TABLE, &table_offset);
	msix_bir = (u8)(table_offset & PCI_MSIX_TABLE_BIR);
	if (msix_bir != bar)
		return 0;

	table_offset &= PCI_MSIX_TABLE_OFFSET;
	start = pci_resource_start(pdev, msix_bir) + table_offset;
	if (start <= table_offset) {
		pci_err(pdev, "pci dev msi start overflow.\n");
		return -EINVAL;
	}

	pci_read_config_word(pdev, pdev->msix_cap + PCI_MSIX_FLAGS, &control);
	tsize = (control & PCI_MSIX_FLAGS_QSIZE) + 1;
	end = ALIGN(start + tsize * PCI_MSIX_ENTRY_SIZE, PAGE_SIZE);
	if (end <= start) {
		pci_err(pdev, "pci dev msi end overflow.\n");
		return -EINVAL;
	}
	return rsi_set_memory_range_shared(start, end);
}

int ccada_init_mem_region(struct pci_dev *pdev, int bar)
{
	int ret;

	if (!is_realm_world())
		return 0;

	if (!pdev || bar < 0 || bar >= PCI_STD_NUM_BARS)
		return -EINVAL;

	if (pci_resource_len(pdev, bar) == 0)
		return 0;

	if (!rsi_is_realm_dev(pci_dev_id(pdev)))
		return 0;

	ret = rsi_set_mmio_range_protected(pci_resource_start(pdev, bar),
					   pci_resource_len(pdev, bar));
	if (ret) {
		pci_err(pdev, "Failed to set bar[%d] to protected\n", bar);
		return ret;
	}

	if (pdev->msix_cap) {
		ret = set_msix_region_shared(pdev, bar);
		if (ret)
			pci_err(pdev, "Failed to set msi-x to shared\n");
		return ret;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(ccada_init_mem_region);

#endif

/* UB Guest adaptation is kept outside the generic bus implementation. */
#ifdef CONFIG_HISI_CCADA_GUEST
void ccada_ub_setup_controller(struct device *dev)
{
	if (!is_realm_world())
		return;

	dev->coherent_dma_mask = DMA_BIT_MASK(64);
	dev->dma_coherent = true;
}
EXPORT_SYMBOL_GPL(ccada_ub_setup_controller);

int ccada_ub_share_queue(struct device *dev, void **addr, size_t size,
			 dma_addr_t *dma_addr)
{
	void *entry = *addr;
	int ret;

	if (!is_realm_world())
		return 0;

	/* Host emulation needs shared queues, while assigned-device DMA is private. */
	ret = set_memory_decrypted((unsigned long)entry, PFN_UP(size));
	if (ret) {
		dev_err(dev, "failed to share UB controller queue, size=%zu ret=%d\n",
			size, ret);
		/* Restore any partially converted range; caller releases it. */
		if (set_memory_encrypted((unsigned long)entry, PFN_UP(size)))
			dev_warn(dev, "failed to re-encrypt UB queue, size=%zu\n",
				 size);
		return ret;
	}

	memset(entry, 0, size);
	*dma_addr = dma_addr_unencrypted(*dma_addr);
	return 0;
}
EXPORT_SYMBOL_GPL(ccada_ub_share_queue);

int ccada_ub_unshare_queue(struct device *dev, void *addr, size_t size,
			   dma_addr_t *dma_addr)
{
	int ret;

	if (!is_realm_world())
		return 0;

	ret = set_memory_encrypted((unsigned long)addr, PFN_UP(size));
	/*
	 * Keep the DMA address canonical in every outcome so the caller can
	 * always release the buffer with it, even when re-encryption failed.
	 */
	*dma_addr = dma_addr_canonical(*dma_addr);
	if (ret)
		dev_err(dev, "failed to unshare UB queue, size=%zu ret=%d\n",
			size, ret);

	return ret;
}
EXPORT_SYMBOL_GPL(ccada_ub_unshare_queue);
#endif

/* please use 'data_encrypt_enable=0' to disable cvm memory encryption */
static bool data_encrypt_enable = true;
/* please use 'data_encrypt_alg=xxx' to set cvm memory encryption algorithm */
#define DATA_ENCRYPT_ALG_LEN 16
static char data_encrypt_alg[DATA_ENCRYPT_ALG_LEN] = "AES_GCM";

static int __init setup_data_encrypt_enable(char *str)
{
	unsigned int val;

	if (!str)
		return 0;

	if (kstrtouint(str, 10, &val)) {
		pr_warn("Unable to parse data_encrypt_enable.\n");
		return -EINVAL;
	}

	data_encrypt_enable = !!val;

	return 0;
}
early_param("data_encrypt_enable", setup_data_encrypt_enable);

static int __init setup_data_encrypt_alg(char *str)
{
	if (!str)
		return 0;

	strscpy(data_encrypt_alg, str, sizeof(data_encrypt_alg));

	return 0;
}
early_param("data_encrypt_alg", setup_data_encrypt_alg);

static struct dentry *cvm_guest_dir;

static ssize_t data_encrypt_enable_read(struct file *file, char __user *buf,
					size_t count, loff_t *ppos)
{
	char tmp[8];
	int len;

	len = snprintf(tmp, sizeof(tmp), "%d\n", data_encrypt_enable ? 1 : 0);

	return simple_read_from_buffer(buf, count, ppos, tmp, len);
}

static ssize_t data_encrypt_alg_read(struct file *file, char __user *buf,
				     size_t count, loff_t *ppos)
{
	char tmp[DATA_ENCRYPT_ALG_LEN + 2];
	int len;

	if (!data_encrypt_enable)
		len = snprintf(tmp, sizeof(tmp), "none\n");
	else
		len = snprintf(tmp, sizeof(tmp), "%s\n", data_encrypt_alg);

	return simple_read_from_buffer(buf, count, ppos, tmp, len);
}

static const struct file_operations data_encrypt_enable_fops = {
	.owner = THIS_MODULE,
	.read = data_encrypt_enable_read,
};

static const struct file_operations data_encrypt_alg_fops = {
	.owner = THIS_MODULE,
	.read = data_encrypt_alg_read,
};

static int __init cvm_guest_secfs_init(void)
{
	if (!is_realm_world())
		return 0;

	cvm_guest_dir = securityfs_create_dir("cvm_guest", NULL);
	if (IS_ERR_OR_NULL(cvm_guest_dir)) {
		cvm_guest_dir = NULL;
		pr_warn("create /sys/kernel/security/cvm_guest failed\n");
		return 0;
	}

	securityfs_create_file("data_encrypt_enable", 0444, cvm_guest_dir,
			       NULL, &data_encrypt_enable_fops);
	securityfs_create_file("data_encrypt_alg", 0444, cvm_guest_dir,
			       NULL, &data_encrypt_alg_fops);

	pr_info("cvm_guest securityfs node init success\n");
	return 0;
}
late_initcall(cvm_guest_secfs_init);
