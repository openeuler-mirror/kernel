// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "p2p: " fmt

#include <linux/device.h>
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/memremap.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/pci-p2pdma.h>
#include <linux/pfn.h>
#include <linux/range.h>
#include <linux/sort.h>

#include "provider.h"

/* The PCI BAR that holds HBM: BAR 4 on the PCI device. */
static int hbm_bar = 4;
module_param(hbm_bar, int, 0444);
MODULE_PARM_DESC(hbm_bar, "PCI BAR of the PCI device that holds HBM (default 4)");

static unsigned long pagemap_align;
module_param(pagemap_align, ulong, 0444);
MODULE_PARM_DESC(pagemap_align, "PCI P2PDMA pagemap alignment: 0=auto, 4K, 2M or 1G");

static struct p2p_provider providers[P2P_MAX_DEVS];
static unsigned int nr_providers;
static DEFINE_MUTEX(provider_lock);

static int p2p_provider_cmp(const void *a, const void *b)
{
	const struct p2p_provider *pa = a;
	const struct p2p_provider *pb = b;

	if (pa->start < pb->start)
		return -1;
	return pa->start > pb->start;
}

struct p2p_provider *p2p_provider_find(u64 pa, u64 len)
{
	unsigned int lo = 0;
	unsigned int hi = nr_providers;

	while (lo < hi) {
		unsigned int mid = lo + (hi - lo) / 2;
		struct p2p_provider *provider = &providers[mid];

		if (pa < provider->start)
			hi = mid;
		else if (pa >= provider->end)
			lo = mid + 1;
		else
			return p2p_provider_contains(provider, pa, len) ? provider : NULL;
	}
	return NULL;
}

static const struct pci_device_id p2p_npu_device_ids[] = {
	{ PCI_DEVICE(PCI_VENDOR_ID_HUAWEI, 0xd802) },
	{ PCI_DEVICE(PCI_VENDOR_ID_HUAWEI, 0xd806) },
	{ }
};

static bool p2p_provider_can_dedup(const struct p2p_provider *provider)
{
	return hbm_bar == 4 && pci_match_id(p2p_npu_device_ids, provider->pdev);
}

static void p2p_provider_page_free(struct page *page)
{
	/* The provider owns the BAR pagemap for the module lifetime. */
}

static const struct dev_pagemap_ops p2p_provider_pgmap_ops = {
	.page_free = p2p_provider_page_free,
};

static int p2p_provider_register_pages(struct p2p_provider *provider)
{
	struct range range = { .start = provider->start, .end = provider->end - 1 };
	struct dev_pagemap *pgmap;
	size_t align = PAGE_SIZE;
	int err;

	if (p2p_provider_can_dedup(provider)) {
		align = pci_p2pdma_max_pagemap_align(provider->pdev, hbm_bar,
						     range_len(&range), 0);
		if (pagemap_align) {
			if (align < pagemap_align) {
				pci_err(provider->pdev,
					"requested pagemap alignment %#lx exceeds maximum %#zx\n",
					pagemap_align, align);
				return -EOPNOTSUPP;
			}
			align = pagemap_align;
		}
	}

	/* Keep PCI driver probe/unbind from changing devres during setup. */
	device_lock(&provider->pdev->dev);
	pgmap = get_dev_pagemap(PHYS_PFN(range.start), NULL);
	if (!pgmap)
		pgmap = get_dev_pagemap(PHYS_PFN(range.end), NULL);
	if (pgmap) {
		put_dev_pagemap(pgmap);
		pci_err(provider->pdev, "BAR %d overlaps an existing pagemap\n", hbm_bar);
		err = -EBUSY;
		goto unlock_device;
	}

	err = pcim_p2pdma_init(provider->pdev);
	if (err) {
		pci_err(provider->pdev, "failed to initialize PCI P2PDMA provider: %d\n", err);
		goto unlock_device;
	}

	pgmap = pci_p2pdma_alloc_pagemap(provider->pdev, hbm_bar, &range, 1,
					 ilog2(align) - PAGE_SHIFT,
					 &p2p_provider_pgmap_ops);
	if (IS_ERR(pgmap)) {
		err = PTR_ERR(pgmap);
		pci_err(provider->pdev,
			"failed to add peer-to-peer DMA memory %#llx-%#llx alignment %#zx: %d\n",
			range.start, range.end, align, err);
		goto unlock_device;
	}

	provider->pgmap = pgmap;
	pci_info(provider->pdev, "added peer-to-peer DMA memory %#llx-%#llx alignment %#zx\n",
		 range.start, range.end, align);
unlock_device:
	device_unlock(&provider->pdev->dev);
	return err;
}

int p2p_provider_prepare(struct p2p_provider *provider)
{
	int err = 0;

	/* Acquire the page mapping published by the release store. */
	if (smp_load_acquire(&provider->ready))
		return 0;

	mutex_lock(&provider_lock);
	if (provider->ready)
		goto unlock;

	err = p2p_provider_register_pages(provider);
	if (err)
		goto unlock;

	/* Publish the page mapping to concurrent callers. */
	smp_store_release(&provider->ready, true);
	pci_info(provider->pdev, "HBM window [0x%llx, 0x%llx) is ready\n",
		 provider->start, provider->end);
unlock:
	mutex_unlock(&provider_lock);
	return err;
}

int p2p_providers_init(void)
{
	struct pci_dev *pdev = NULL;
	unsigned int found = 0;

	if (hbm_bar < 0 || hbm_bar >= PCI_STD_NUM_BARS) {
		pr_err("invalid hbm_bar %d\n", hbm_bar);
		return -EINVAL;
	}
	if (pagemap_align && pagemap_align != PAGE_SIZE && pagemap_align != PMD_SIZE &&
	    pagemap_align != PUD_SIZE) {
		pr_err("invalid pagemap_align %#lx; use 0, %#lx, %#lx or %#lx\n", pagemap_align,
		       PAGE_SIZE, (unsigned long)PMD_SIZE, (unsigned long)PUD_SIZE);
		return -EINVAL;
	}

	for_each_pci_dev(pdev) {
		struct p2p_provider *provider;

		if (!pci_match_id(p2p_npu_device_ids, pdev))
			continue;
		if (!(pci_resource_flags(pdev, hbm_bar) & IORESOURCE_MEM) ||
		    !pci_resource_len(pdev, hbm_bar)) {
			pci_warn(pdev, "no memory BAR %d, skipped\n", hbm_bar);
			continue;
		}
		if (found == P2P_MAX_DEVS) {
			pci_warn(pdev, "provider limit %u reached, skipped\n", P2P_MAX_DEVS);
			continue;
		}

		provider = &providers[found++];
		/* Hold a reference after for_each_pci_dev() drops its own. */
		provider->pdev = pci_dev_get(pdev);
		provider->start = pci_resource_start(pdev, hbm_bar);
		provider->end = provider->start + pci_resource_len(pdev, hbm_bar);
	}

	sort(providers, found, sizeof(*providers), p2p_provider_cmp, NULL);
	nr_providers = found;
	pr_info("found %u PCI P2PDMA provider(s), HBM in BAR %d\n", found, hbm_bar);
	return 0;
}

void p2p_providers_exit(void)
{
	unsigned int i;

	for (i = 0; i < nr_providers; i++) {
		struct p2p_provider *provider = &providers[i];

		pci_p2pdma_free_pagemap(provider->pgmap);
		pci_dev_put(provider->pdev);
		*provider = (struct p2p_provider) { };
	}
	nr_providers = 0;
}
