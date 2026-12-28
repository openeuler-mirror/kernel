/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_HUGEPAGE_H__
#define __SHCA_DRV_CORE_HUGEPAGE_H__

#include <linux/kprobes.h>
#include <linux/dma-direction.h>

#include "shca_driver.h"

#define SHCA_HUGE_PAGE_LOG 21
enum huge_page_type {
	SHCA_PAGE_SIZE_4K = (0x1000),
	SHCA_PAGE_SIZE_2M = (0x200000),
};

#ifdef CONFIG_X86
#define MEM_CACHE_MODE_WB 0
#define MEM_CACHE_MODE_UC 1
extern int g_pbl_mem_cache_mode;
#endif

void drv_core_hugetlb_init(struct shca_core_dev *dev);

void *drv_core_alloc_page(struct shca_core_dev *dev, enum huge_page_type page_type, size_t size,
									dma_addr_t *dma_handle, gfp_t gfp, enum dma_data_direction direction);

#define drv_core_alloc_page_2M(dev, dma_handle) drv_core_alloc_page(dev, SHCA_PAGE_SIZE_2M, SHCA_PAGE_SIZE_2M, \
														dma_handle, GFP_KERNEL, DMA_BIDIRECTIONAL)
#define drv_core_alloc_page_4K(dev, dma_handle) drv_core_alloc_page(dev, SHCA_PAGE_SIZE_4K, SHCA_PAGE_SIZE_4K, \
														dma_handle, GFP_KERNEL, 0)

void drv_core_dealloc_page(struct shca_core_dev *dev, enum huge_page_type, size_t size,
									void *kvaddr, dma_addr_t dma_handle, enum dma_data_direction direction);

#define drv_core_dealloc_page_2M(dev, kvaddr, dma_handle) \
	drv_core_dealloc_page(dev, SHCA_PAGE_SIZE_2M, SHCA_PAGE_SIZE_2M, kvaddr, dma_handle, DMA_BIDIRECTIONAL)
#define drv_core_dealloc_page_4K(dev, kvaddr, dma_handle) \
	drv_core_dealloc_page(dev, SHCA_PAGE_SIZE_4K, SHCA_PAGE_SIZE_4K, kvaddr, dma_handle, 0)

S32 drv_core_hugetlb_uninit(struct shca_core_dev *dev);

BOOL drv_core_get_hugetlb_enabled(struct shca_core_dev *dev);

static inline void *drv_core_kallsyms_lookup_name(const char *func_name)
{
	void *addr = NULL;
	struct kprobe kp;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = func_name;

	if (register_kprobe(&kp))
		return addr;
	addr = kp.addr;
	unregister_kprobe(&kp);

	return addr;
}

#endif
