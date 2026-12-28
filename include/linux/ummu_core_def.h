/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Copyright(c) 2025 HiSilicon Technologies CO., All rights reserved.
 * Description: UMMU-CORE defines and function prototypes.
 */

#ifndef _UMMU_CORE_DEF_H_
#define _UMMU_CORE_DEF_H_

#include <uapi/linux/ummu_core.h>
#include <linux/iommu.h>
#include <linux/uuid.h>

#define eid_t u128

/**
 * enum eid_type - the eid type
 *
 * @EID_NONE: normal EID type
 * @EID_BYPASS: ummu address translations are bypassed
 * @EID_TYPE_MAX: max of eid type
 */
enum eid_type {
	EID_NONE = 0,
	EID_BYPASS,
	EID_TYPE_MAX,
};

struct iova_slot;
struct ummu_tid_manager;
struct resource_args;
struct tdev_attr;

/**
 * struct ummu_core_device - ummu-core defined iommu device type
 * @list: used to link all ummu-core devices
 * @tid_manager: tid domain manager.
 * @iommu: iommu prototype
 * @ops: ummu-core defined iommu operations
 * @ummu_core_root: struct device for sysfs handling
 * @link: used to link core_dev to multi-instance management engine
 * @dev: pointing to the IOMMU hardware instance
 */
struct ummu_core_device {
	struct list_head list;
	struct ummu_tid_manager *tid_manager;
	struct iommu_device iommu;
	const struct ummu_core_ops *ops;
	struct device *ummu_core_root;

	KABI_REPLACE(_KABI_RESERVE(1); _KABI_RESERVE(2),
		     struct list_head link)
	KABI_USE(3, struct device *dev)
	KABI_RESERVE(4)
	KABI_RESERVE(5)
	KABI_RESERVE(6)
	KABI_RESERVE(7)
	KABI_RESERVE(8)
};

/**
 * struct ummu_base_domain - domain info
 * @domain: iommu domain
 * @core_dev: ummu device
 * @parent: point to father domain
 * @list: base address of domain list
 * @tid: token id
 */
struct ummu_base_domain {
	struct iommu_domain domain;
	struct ummu_core_device *core_dev;
	struct iommu_domain *parent;
	struct list_head list;
	u32 tid;

	KABI_RESERVE(1)
	KABI_RESERVE(2)
	KABI_RESERVE(3)
	KABI_RESERVE(4)
};

/**
 * struct ummu_core_ops - ummu ops for normal use, expand from iommu_ops.
 * @get_resource: Get resource for SVA.
 * @put_resource: Put resource for SVA.
 * @add_eid: Add EID to the UMMU device.
 * @del_eid: Delete EID from the UMMU device.
 * @invalidate_cfg: invalid configuration table by tid.
 * @cfg_sync_all: synchronize all configuration table.
 * @cfg_sync: synchronize configuration table by tid.
 * @tdev_support_attr: Check whether the UMMU device supports the tdev attribute.
 * @get_hw_cap: Get UMMU capability for device.
 * @dev_config: UMMU device config.
 * @tlb_inv_walk: Synchronously invalidate all intermediate TLB state
 *                (sometimes referred to as the "walk cache") for a virtual
 *                address range.
 */
struct ummu_core_ops {
	int (*get_resource)(struct ummu_base_domain *d, struct resource_args *arg);
	void (*put_resource)(struct ummu_base_domain *d, struct resource_args *arg);
	int (*add_eid)(struct ummu_core_device *dev, guid_t *guid, eid_t eid,
		       enum eid_type type);
	void (*del_eid)(struct ummu_core_device *dev, guid_t *guid, eid_t eid,
			enum eid_type type);
	int (*invalidate_cfg)(struct ummu_base_domain *d);
	void (*cfg_sync_all)(struct ummu_base_domain *d);
	void (*cfg_sync)(struct ummu_base_domain *d);
	bool (*tdev_support_attr)(struct ummu_core_device *dev, struct tdev_attr *attr);
	int (*get_hw_cap)(struct device *dev, u32 *hw_cap);

	KABI_USE(1, int (*dev_config)(struct device *dev, int type, int command, void *data))
	KABI_USE(2, void (*tlb_inv_walk)(struct iommu_domain *domain, unsigned long iova,
					 size_t size, size_t granule))

	KABI_RESERVE(3)
	KABI_RESERVE(4)
	KABI_RESERVE(5)
	KABI_RESERVE(6)
	KABI_RESERVE(7)
};

static inline struct ummu_core_device *to_ummu_core(struct iommu_device *iommu)
{
	return container_of(iommu, struct ummu_core_device, iommu);
}

static inline struct ummu_base_domain *
to_ummu_base_domain(struct iommu_domain *dom)
{
	return container_of(dom, struct ummu_base_domain, domain);
}

#ifdef CONFIG_UB_UMMU_CORE
/* EID API */
/**
 * ummu_core_add_eid() - Add a new EID to the UMMU.
 * @guid: entity/device identity.
 * @eid: entity id to be added.
 * @type: eid type.
 *
 * Return: 0 on success, or an error.
 */
int ummu_core_add_eid(guid_t *guid, eid_t eid, enum eid_type type);
/**
 * ummu_core_del_eid() - Delete an EID from the UMMU.
 * @guid: entity/device identity.
 * @eid: entity id to be deleted.
 * @type: eid type.
 */
void ummu_core_del_eid(guid_t *guid, eid_t eid, enum eid_type type);

/* UMMU IOVA API */
/**
 * dma_alloc_iova() - Allocate a range of IOVA. The input iova size might be aligned.
 * @dev: related device.
 * @size: iova size.
 * @attrs: dma attributes.
 * @iovap: iova address returned here.
 * @sizep: iova size returned here.
 *
 * Return: iova slot which managed the iova range, or an ERR_PTR.
 */
struct iova_slot *dma_alloc_iova(struct device *dev, size_t size,
				 unsigned long attrs, dma_addr_t *iovap,
				 size_t *sizep);

/**
 * dma_free_iova() - Free a range of IOVA.
 * The API is not thread-safe.
 * @slot: iova slot, generated from dma_alloc_iova.
 */
void dma_free_iova(struct iova_slot *slot);

/**
 * ummu_fill_pages() - Fill a range of IOVA. It allocates pages and maps pages to the iova.
 * The API is not thread-safe.
 * Deprecated: Use ummu_core_fill_pages() instead.
 * @slot: iova slot, generated from dma_alloc_iova.
 * @iova: iova start.
 * @nr_pages: fill pages count.
 *
 * Return: 0 on success, or an error number.
 */
int ummu_fill_pages(struct iova_slot *slot, dma_addr_t iova, unsigned long nr_pages);

/**
 * ummu_drain_pages() - Drain a range of IOVA. It unmaps iova and releases pages.
 * The API is not thread-safe.
 * Deprecated: Use ummu_core_drain_pages() instead.
 * @slot: iova slot, generated from dma_alloc_iova.
 * @iova: iova start.
 * @nr_pages: drain pages count.
 *
 * Return: 0 on success, or an error number.
 */
int ummu_drain_pages(struct iova_slot *slot, dma_addr_t iova, unsigned long nr_pages);

/**
 * ummu_core_fill_pages() - Fill a range of IOVA, It allocates pages and maps pages to the iova.
 * The API is not thread-safe.
 * @slot: iova slot, generated from dma_alloc_iova.
 * @iova: iova start.
 * @nr_pages: fill pages count.
 * @gfp: GFP flags for memory allocation(e.g., GFP_KERNEL, __GFP_ZERO).
 *
 * Return: 0 on success, or an error number.
 */
int ummu_core_fill_pages(struct iova_slot *slot, dma_addr_t iova,
			 unsigned long nr_pages, gfp_t gfp);

/**
 * ummu_core_drain_pages() - Drain a range of IOVA, It unmaps iova and releases pages.
 * The API is not thread-safe.
 * @slot: iova slot, generated from dma_alloc_iova.
 * @iova: iova start.
 * @nr_pages: drain pages count.
 *
 * Return: 0 on success, or an error number.
 */
int ummu_core_drain_pages(struct iova_slot *slot, dma_addr_t iova, unsigned long nr_pages);

/**
 * domain_alloc_iova() - Allocate a range of IOVA from the iova domain of @domain.
 * @domain: iommu domain which owns the iova domain.
 * @size: iova size to allocate, must be non-zero. It is rounded up to the
 *        granule size of the iova domain, so the allocated range is at
 *        least @size bytes.
 * @limit: upper bound of the iova, zero means no extra limit.
 * @dev: related device.
 *
 * Return: iova start address on success, zero on failure.
 */
dma_addr_t domain_alloc_iova(struct iommu_domain *domain, size_t size,
			     u64 limit, struct device *dev);

/**
 * domain_free_iova() - Free a range of IOVA allocated by domain_alloc_iova().
 * @domain: iommu domain which owns the iova domain.
 * @iova: iova start address.
 * @size: iova size to free. It is rounded up to the granule size of the
 *        iova domain, the same way as domain_alloc_iova().
 */
void domain_free_iova(struct iommu_domain *domain, dma_addr_t iova,
		      size_t size);

/**
 * ummu_core_get_domain_by_tid() - Get iommu_domain by tid and dev.
 * @dev: related device.
 * @tid: tid
 *
 * Return: iommu_domain or NULL if failed.
 */
struct iommu_domain *ummu_core_get_domain_by_tid(struct device *dev,
						 u32 tid);
#else
static inline int ummu_core_add_eid(guid_t *guid, eid_t eid, enum eid_type type)
{
	return -EOPNOTSUPP;
}

static inline void ummu_core_del_eid(guid_t *guid, eid_t eid,
				     enum eid_type type)
{
}

static inline struct iova_slot *dma_alloc_iova(struct device *dev, size_t size,
					       unsigned long attrs,
					       dma_addr_t *iovap, size_t *sizep)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline void dma_free_iova(struct iova_slot *slot)
{
}

static inline int ummu_fill_pages(struct iova_slot *slot, dma_addr_t iova,
				  unsigned long nr_pages)
{
	return -EOPNOTSUPP;
}

static inline int ummu_drain_pages(struct iova_slot *slot, dma_addr_t iova,
				   unsigned long nr_pages)
{
	return -EOPNOTSUPP;
}

static inline int ummu_core_fill_pages(struct iova_slot *slot, dma_addr_t iova,
				       unsigned long nr_pages, gfp_t gfp)
{
	return -EOPNOTSUPP;
}

static inline int ummu_core_drain_pages(struct iova_slot *slot, dma_addr_t iova,
					unsigned long nr_pages)
{
	return -EOPNOTSUPP;
}

static inline dma_addr_t domain_alloc_iova(struct iommu_domain *domain,
					   size_t size, u64 limit,
					   struct device *dev)
{
	return 0;
}

static inline void domain_free_iova(struct iommu_domain *domain,
				    dma_addr_t iova, size_t size)
{
}

static inline struct iommu_domain *
ummu_core_get_domain_by_tid(struct device *dev, u32 tid)
{
	return NULL;
}

#endif /* CONFIG_UB_UMMU_CORE */

#endif /* _UMMU_CORE_DEF_H_ */
