/* SPDX-License-Identifier: GPL-2.0 */
/*
 * DMA operations based on Phytium software IO tlb that
 * map physical memory.
 *
 * Copyright (c) 2024, Phytium Technology Co., Ltd.
 */
#ifndef _KERNEL_PSWIOTLB_DMA_DIRECT_H
#define _KERNEL_PSWIOTLB_DMA_DIRECT_H

#include <linux/dma-direct.h>
#include <linux/iommu.h>
#include <linux/pswiotlb.h>

extern bool pswiotlb_force_disable;
struct pswiotlb_dma_map_ops {
	void *(*alloc)(struct device *dev, size_t size,
			dma_addr_t *dma_handle, gfp_t gfp,
			unsigned long attrs);
	void (*free)(struct device *dev, size_t size, void *vaddr,
			dma_addr_t dma_handle, unsigned long attrs);
	struct page *(*alloc_pages)(struct device *dev, size_t size,
			dma_addr_t *dma_handle, enum dma_data_direction dir,
			gfp_t gfp);
	void (*free_pages)(struct device *dev, size_t size, struct page *vaddr,
			dma_addr_t dma_handle, enum dma_data_direction dir);
	void *(*alloc_noncoherent)(struct device *dev, size_t size,
			dma_addr_t *dma_handle, enum dma_data_direction dir,
			gfp_t gfp);
	void (*free_noncoherent)(struct device *dev, size_t size, void *vaddr,
			dma_addr_t dma_handle, enum dma_data_direction dir);
	int (*mmap)(struct device *dev, struct vm_area_struct *vma,
			void *cpu_addr, dma_addr_t dma_addr, size_t size,
			unsigned long attrs);

	int (*get_sgtable)(struct device *dev, struct sg_table *sgt,
			void *cpu_addr, dma_addr_t dma_addr, size_t size,
			unsigned long attrs);

	dma_addr_t (*map_page)(struct device *dev, struct page *page,
			unsigned long offset, size_t size,
			enum dma_data_direction dir, unsigned long attrs);
	void (*unmap_page)(struct device *dev, dma_addr_t dma_handle,
			size_t size, enum dma_data_direction dir,
			unsigned long attrs);
	/*
	 * map_sg returns 0 on error and a value > 0 on success.
	 * It should never return a value < 0.
	 */
	int (*map_sg)(struct device *dev, struct scatterlist *sg, int nents,
			enum dma_data_direction dir, unsigned long attrs);
	void (*unmap_sg)(struct device *dev, struct scatterlist *sg, int nents,
			enum dma_data_direction dir, unsigned long attrs);
	dma_addr_t (*map_resource)(struct device *dev, phys_addr_t phys_addr,
			size_t size, enum dma_data_direction dir,
			unsigned long attrs);
	void (*unmap_resource)(struct device *dev, dma_addr_t dma_handle,
			size_t size, enum dma_data_direction dir,
			unsigned long attrs);
	void (*sync_single_for_cpu)(struct device *dev, dma_addr_t dma_handle,
			size_t size, enum dma_data_direction dir);
	void (*sync_single_for_device)(struct device *dev,
			dma_addr_t dma_handle, size_t size,
			enum dma_data_direction dir);
	void (*sync_sg_for_cpu)(struct device *dev, struct scatterlist *sg,
			int nents, enum dma_data_direction dir);
	void (*sync_sg_for_device)(struct device *dev, struct scatterlist *sg,
			int nents, enum dma_data_direction dir);
	void (*cache_sync)(struct device *dev, void *vaddr, size_t size,
			enum dma_data_direction direction);
	int (*dma_supported)(struct device *dev, u64 mask);
	u64 (*get_required_mask)(struct device *dev);
	size_t (*max_mapping_size)(struct device *dev);
	unsigned long (*get_merge_boundary)(struct device *dev);

	KABI_RESERVE(1)
	KABI_RESERVE(2)
	KABI_RESERVE(3)
	KABI_RESERVE(4)
	KABI_RESERVE(5)
	KABI_RESERVE(6)
};

#if defined(CONFIG_ARCH_HAS_SYNC_DMA_FOR_DEVICE) || \
	defined(CONFIG_PSWIOTLB)
void pswiotlb_dma_direct_sync_sg_for_device(struct device *dev, struct scatterlist *sgl,
		int nents, enum dma_data_direction dir);
#else
static inline void pswiotlb_dma_direct_sync_sg_for_device(struct device *dev,
		struct scatterlist *sgl, int nents, enum dma_data_direction dir)
{
}
#endif

#if defined(CONFIG_ARCH_HAS_SYNC_DMA_FOR_CPU) || \
	defined(CONFIG_ARCH_HAS_SYNC_DMA_FOR_CPU_ALL) || \
	defined(CONFIG_PSWIOTLB)
void pswiotlb_dma_direct_unmap_sg(struct device *dev, struct scatterlist *sgl,
		int nents, enum dma_data_direction dir, unsigned long attrs);
void pswiotlb_dma_direct_sync_sg_for_cpu(struct device *dev,
		struct scatterlist *sgl, int nents, enum dma_data_direction dir);
#else
static inline void pswiotlb_dma_direct_unmap_sg(struct device *dev,
		struct scatterlist *sgl, int nents, enum dma_data_direction dir,
		unsigned long attrs)
{
}
static inline void pswiotlb_dma_direct_sync_sg_for_cpu(struct device *dev,
		struct scatterlist *sgl, int nents, enum dma_data_direction dir)
{
}
#endif

#ifdef CONFIG_PSWIOTLB
int pswiotlb_dma_direct_map_sg(struct device *dev, struct scatterlist *sgl, int nents,
		enum dma_data_direction dir, unsigned long attrs);
dma_addr_t pswiotlb_dma_map_page_attrs_distribute(struct device *dev, struct page *page,
			size_t offset, size_t size, enum dma_data_direction dir,
			unsigned long attrs);
void pswiotlb_dma_unmap_page_attrs_distribute(struct device *dev, dma_addr_t addr, size_t size,
		enum dma_data_direction dir, unsigned long attrs);
int pswiotlb_dma_map_sg_attrs_distribute(struct device *dev, struct scatterlist *sg,
	 int nents, enum dma_data_direction dir, unsigned long attrs);
void pswiotlb_dma_unmap_sg_attrs_distribute(struct device *dev, struct scatterlist *sg,
				      int nents, enum dma_data_direction dir,
				      unsigned long attrs);
void pswiotlb_dma_sync_single_for_cpu_distribute(struct device *dev, dma_addr_t addr, size_t size,
		enum dma_data_direction dir);
void pswiotlb_dma_sync_single_for_device_distribute(struct device *dev, dma_addr_t addr,
		size_t size, enum dma_data_direction dir);
void pswiotlb_dma_sync_sg_for_cpu_distribute(struct device *dev, struct scatterlist *sg,
		    int nelems, enum dma_data_direction dir);
void pswiotlb_dma_sync_sg_for_device_distribute(struct device *dev, struct scatterlist *sg,
		       int nelems, enum dma_data_direction dir);

dma_addr_t pswiotlb_iommu_dma_map_page(struct device *dev, struct page *page,
		unsigned long offset, size_t size, enum dma_data_direction dir,
		unsigned long attrs);
void pswiotlb_iommu_dma_unmap_page(struct device *dev, dma_addr_t dma_handle,
		size_t size, enum dma_data_direction dir, unsigned long attrs);
int pswiotlb_iommu_dma_map_sg(struct device *dev, struct scatterlist *sg,
		int nents, enum dma_data_direction dir, unsigned long attrs);
void pswiotlb_iommu_dma_unmap_sg(struct device *dev, struct scatterlist *sg,
		int nents, enum dma_data_direction dir, unsigned long attrs);
void pswiotlb_iommu_dma_sync_single_for_cpu(struct device *dev,
		dma_addr_t dma_handle, size_t size, enum dma_data_direction dir);
void pswiotlb_iommu_dma_sync_single_for_device(struct device *dev,
		dma_addr_t dma_handle, size_t size, enum dma_data_direction dir);
void pswiotlb_iommu_dma_sync_sg_for_cpu(struct device *dev,
		struct scatterlist *sgl, int nelems,
		enum dma_data_direction dir);
void pswiotlb_iommu_dma_sync_sg_for_device(struct device *dev,
		struct scatterlist *sgl, int nelems,
		enum dma_data_direction dir);
void pswiotlb_iommu_dma_free(struct device *dev, size_t size, void *cpu_addr,
			dma_addr_t handle, unsigned long attrs);

static inline bool check_if_pswiotlb_is_applicable(struct device *dev)
{
	if (!pswiotlb_force_disable && is_phytium_ps_socs()
				&& dev && dev->can_use_pswiotlb
				&& is_pswiotlb_active(dev)) {
		if (dev->numa_node == NUMA_NO_NODE ||
			dev->numa_node != dev->local_node)
			dev->numa_node = dev->local_node;

		if (dev_is_pci(dev) && (dev->numa_node != NUMA_NO_NODE))
			return true;
	}

	return false;
}

static inline void pswiotlb_dma_direct_sync_single_for_device(struct device *dev,
		dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
	phys_addr_t paddr = dma_to_phys(dev, addr);
	int nid = dev->numa_node;
	struct p_io_tlb_pool *pool;

	if (unlikely(is_swiotlb_buffer(paddr)))
		swiotlb_tbl_sync_single(dev, paddr, size, dir, SYNC_FOR_DEVICE);

	if (is_pswiotlb_active(dev)) {
		if (unlikely(is_pswiotlb_buffer(dev, nid, paddr, &pool)))
			pswiotlb_sync_single_for_device(dev, nid, paddr, size, dir, pool);
	}

	if (!dev_is_dma_coherent(dev))
		arch_sync_dma_for_device(paddr, size, dir);
}

static inline void pswiotlb_dma_direct_sync_single_for_cpu(struct device *dev,
		dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
	phys_addr_t paddr = dma_to_phys(dev, addr);
	int nid = dev->numa_node;
	struct p_io_tlb_pool *pool;

	if (!dev_is_dma_coherent(dev)) {
		arch_sync_dma_for_cpu(paddr, size, dir);
		arch_sync_dma_for_cpu_all();
	}

	if (unlikely(is_swiotlb_buffer(paddr)))
		swiotlb_tbl_sync_single(dev, paddr, size, dir, SYNC_FOR_CPU);

	if (is_pswiotlb_active(dev)) {
		if (unlikely(is_pswiotlb_buffer(dev, nid, paddr, &pool)))
			pswiotlb_sync_single_for_cpu(dev, nid, paddr, size, dir, pool);
	}

	if (dir == DMA_FROM_DEVICE)
		arch_dma_mark_clean(paddr, size);
}

static inline dma_addr_t pswiotlb_dma_direct_map_page(struct device *dev,
		struct page *page, unsigned long offset, size_t size,
		enum dma_data_direction dir, unsigned long attrs)
{
	phys_addr_t phys = page_to_phys(page) + offset;
	dma_addr_t dma_addr = phys_to_dma(dev, phys);
	int nid = dev->numa_node;

	if (unlikely(swiotlb_force == SWIOTLB_FORCE))
		return swiotlb_map(dev, phys, size, dir, attrs);

	if (unlikely(!dma_capable(dev, dma_addr, size, true))) {
		if (swiotlb_force != SWIOTLB_NO_FORCE)
			return swiotlb_map(dev, phys, size, dir, attrs);

		dev_WARN_ONCE(dev, 1,
			     "DMA addr %pad+%zu overflow (mask %llx, bus limit %llx).\n",
			     &dma_addr, size, *dev->dma_mask, dev->bus_dma_limit);
		return DMA_MAPPING_ERROR;
	}

	/* check whether dma addr is in local node */
	if (is_pswiotlb_active(dev)) {
		if (dir != DMA_TO_DEVICE) {
			if (unlikely(!dma_is_in_local_node(dev, nid, dma_addr, size))) {
				dma_addr = pswiotlb_map(dev, nid, phys, size, dir, attrs);
				if (dma_addr == DMA_MAPPING_ERROR) {
					dev_warn_once(dev, "Failed to allocate memory from pswiotlb, %s\n",
						is_ps23064_socs ?
						"report DMA map error"
						: "fall back to non-local dma");
					if (is_ps23064_socs)
						return DMA_MAPPING_ERROR;
					dma_addr = phys_to_dma(dev, phys);
				} else
					return dma_addr;
			}
		}
	}

	if (!dev_is_dma_coherent(dev) && !(attrs & DMA_ATTR_SKIP_CPU_SYNC))
		arch_sync_dma_for_device(phys, size, dir);
	return dma_addr;
}

static inline void pswiotlb_dma_direct_unmap_page(struct device *dev, dma_addr_t addr,
		size_t size, enum dma_data_direction dir, unsigned long attrs)
{
	phys_addr_t phys = dma_to_phys(dev, addr);
	int nid = dev->numa_node;
	struct p_io_tlb_pool *pool;

	if (!(attrs & DMA_ATTR_SKIP_CPU_SYNC) &&
		!dev_is_dma_coherent(dev)) {
		arch_sync_dma_for_cpu(phys, size, dir);
		arch_sync_dma_for_cpu_all();
	}

	if (unlikely(is_swiotlb_buffer(phys)))
		swiotlb_tbl_unmap_single(dev, phys, size, size, dir, attrs);

	if (is_pswiotlb_active(dev)) {
		if (unlikely(is_pswiotlb_buffer(dev, nid, phys, &pool)))
			pswiotlb_tbl_unmap_single(dev, nid, phys, 0, size, dir, attrs, pool);

		if (!(attrs & DMA_ATTR_SKIP_CPU_SYNC) && (dir == DMA_FROM_DEVICE))
			arch_dma_mark_clean(phys, size);
	}
}
#else
static inline int pswiotlb_dma_direct_map_sg(struct device *dev, struct scatterlist *sgl,
			int nents, enum dma_data_direction dir, unsigned long attrs)
{
	return 0;
}

static inline dma_addr_t pswiotlb_dma_map_page_attrs_distribute(struct device *dev,
			struct page *page, size_t offset, size_t size, enum dma_data_direction dir,
			unsigned long attrs)
{
	return 0;
}

static inline void pswiotlb_dma_unmap_page_attrs_distribute(struct device *dev,
			dma_addr_t addr, size_t size, enum dma_data_direction dir,
			unsigned long attrs)
{
}

static inline int pswiotlb_dma_map_sg_attrs_distribute(struct device *dev,
			struct scatterlist *sg, int nents, enum dma_data_direction dir,
			unsigned long attrs)
{
	return 0;
}

static inline void pswiotlb_dma_unmap_sg_attrs_distribute(struct device *dev,
			struct scatterlist *sg, int nents, enum dma_data_direction dir,
			unsigned long attrs)
{
}

static inline void pswiotlb_dma_sync_single_for_cpu_distribute(struct device *dev,
			dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
}

static inline void pswiotlb_dma_sync_single_for_device_distribute(struct device *dev,
			dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
}

static inline void pswiotlb_dma_sync_sg_for_cpu_distribute(struct device *dev,
			struct scatterlist *sg, int nelems, enum dma_data_direction dir)
{
}

static inline void pswiotlb_dma_sync_sg_for_device_distribute(struct device *dev,
			struct scatterlist *sg, int nelems, enum dma_data_direction dir)
{
}

static inline dma_addr_t pswiotlb_iommu_dma_map_page(struct device *dev,
			struct page *page, unsigned long offset, size_t size,
			enum dma_data_direction dir, unsigned long attrs)
{
	return 0;
}

static inline void pswiotlb_iommu_dma_unmap_page(struct device *dev,
			dma_addr_t dma_handle, size_t size, enum dma_data_direction dir,
			unsigned long attrs)
{
}

static inline int pswiotlb_iommu_dma_map_sg(struct device *dev,
			struct scatterlist *sg, int nents, enum dma_data_direction dir,
			unsigned long attrs)
{
	return 0;
}

static inline void pswiotlb_iommu_dma_unmap_sg(struct device *dev,
			struct scatterlist *sg, int nents, enum dma_data_direction dir,
			unsigned long attrs)
{
}

static inline void pswiotlb_iommu_dma_sync_single_for_cpu(struct device *dev,
			dma_addr_t dma_handle, size_t size, enum dma_data_direction dir)
{
}

static inline void pswiotlb_iommu_dma_sync_single_for_device(struct device *dev,
			dma_addr_t dma_handle, size_t size, enum dma_data_direction dir)
{
}

static inline void pswiotlb_iommu_dma_sync_sg_for_cpu(struct device *dev,
			struct scatterlist *sgl, int nelems, enum dma_data_direction dir)
{
}

static inline void pswiotlb_iommu_dma_sync_sg_for_device(struct device *dev,
			struct scatterlist *sgl, int nelems, enum dma_data_direction dir)
{
}

static inline void pswiotlb_iommu_dma_free(struct device *dev, size_t size,
			void *cpu_addr, dma_addr_t handle, unsigned long attrs)
{
}

static inline bool check_if_pswiotlb_is_applicable(struct device *dev)
{
	return false;
}

static inline void pswiotlb_dma_direct_sync_single_for_device(struct device *dev,
			dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
}

static inline void pswiotlb_dma_direct_sync_single_for_cpu(struct device *dev,
			dma_addr_t addr, size_t size, enum dma_data_direction dir)
{
}

static inline dma_addr_t pswiotlb_dma_direct_map_page(struct device *dev,
			struct page *page, unsigned long offset, size_t size,
			enum dma_data_direction dir, unsigned long attrs)
{
	return 0;
}

static inline void pswiotlb_dma_direct_unmap_page(struct device *dev, dma_addr_t addr,
			size_t size, enum dma_data_direction dir, unsigned long attrs)
{
}
#endif /* CONFIG_PSWIOTLB*/
#endif /* _KERNEL_PSWIOTLB_DMA_DIRECT_H */
