/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef UMMU_REALM_H
#define UMMU_REALM_H

#include <asm/rsi.h>
#include <linux/io-pgtable.h>
#include <linux/ummu_core.h>

struct ummu_device;
struct ummu_domain;
struct ummu_realm_tect_cfg;

/*
 * Consumed from arch/arm64/kvm/hisi-cca-da.c, whose header (hisi_cca_da.h)
 * pulls in arm-smmu-v3.h.  Declaring them here keeps this driver from
 * including that header, whose register macros collide with regs.h.
 */
void rme_ub_release_tect_pages(void);
void rme_add_dev_entry(struct device *dev, u64 vttbr, bool realm,
		       u64 ns_vttbr, bool pcipc_ns);

#ifdef CONFIG_HISI_CCA_UB
struct realm_ummu_device {
	phys_addr_t base_pa;
#define UMMU_R_FEAT_EL2			(1UL << 0)
#define UMMU_R_FEAT_MCMDQ		(1UL << 1)
#define UMMU_R_FEAT_EVENTQ		(1UL << 2)
#define UMMU_R_FEAT_DAIMPL		(1UL << 3)
#define UMMU_R_FEAT_DPT			(1UL << 4)
#define UMMU_R_FEAT_MTM			(1UL << 5)
#define UMMU_R_FEAT_USI			(1UL << 6)
#define UMMU_R_FEAT_MTM_NS		(1UL << 7)
	u32 features;
	u32 tect_fmt;
	u32 tect_l1_slots;
	u32 irq_idx;
	bool msi;
	bool active;
};

void ummu_realm_get_resv_regions(struct list_head *head, int prot);
void ummu_realm_device_hw_probe(struct ummu_device *ummu);
int ummu_realm_init_structures(struct ummu_device *ummu);
int ummu_realm_device_reset(struct ummu_device *ummu);
void ummu_realm_device_deinit(struct ummu_device *ummu);
void ummu_realm_device_create_kvtable(struct ummu_device *ummu, u32 tag, eid_t eid, u32 kv_index);
void ummu_realm_device_delete_kvtable(struct ummu_device *ummu, u32 tag, eid_t eid, u32 kv_index);
bool ummu_realm_skip_irqs(void);
void ummu_realm_prepare_device(struct device *dev);
void ummu_realm_set_base(struct ummu_device *ummu, phys_addr_t base);
void ummu_realm_set_msi_index(struct ummu_device *ummu, u32 index);
bool ummu_domain_is_realm(const struct ummu_domain *domain);
void ummu_realm_attach_prepare(struct ummu_domain *domain, struct device *dev);
void ummu_realm_attach_complete(struct ummu_domain *domain, struct device *dev);
int ummu_realm_validate_domain(struct iommu_domain *domain);
int ummu_enable_rme(struct iommu_domain *domain);
void ummu_realm_configure_pgtable(struct ummu_domain *domain,
				  enum io_pgtable_fmt *fmt,
				  struct io_pgtable_cfg *cfg);
bool ummu_realm_collect_s2(struct ummu_domain *domain, struct io_pgtable_cfg *cfg);
#else
static inline void ummu_realm_get_resv_regions(struct list_head *head, int prot)
{
}

static inline void ummu_realm_device_hw_probe(struct ummu_device *ummu)
{
}

static inline int ummu_realm_init_structures(struct ummu_device *ummu)
{
	return 0;
}

static inline int ummu_realm_device_reset(struct ummu_device *ummu)
{
	return 0;
}

static inline void ummu_realm_device_deinit(struct ummu_device *ummu)
{
}

static inline void ummu_realm_device_create_kvtable(struct ummu_device *ummu,
						    u32 tag, eid_t eid,
						    u32 kv_index)
{
}

static inline void ummu_realm_device_delete_kvtable(struct ummu_device *ummu,
						    u32 tag, eid_t eid,
						    u32 kv_index)
{
}

static inline bool ummu_realm_skip_irqs(void)
{
	return false;
}

static inline void ummu_realm_prepare_device(struct device *dev)
{
}

static inline void ummu_realm_set_base(struct ummu_device *ummu, phys_addr_t base)
{
}

static inline void ummu_realm_set_msi_index(struct ummu_device *ummu, u32 index)
{
}

static inline bool ummu_domain_is_realm(const struct ummu_domain *domain)
{
	return false;
}

static inline void ummu_realm_attach_prepare(struct ummu_domain *domain, struct device *dev)
{
}

static inline void ummu_realm_attach_complete(struct ummu_domain *domain, struct device *dev)
{
}

static inline int ummu_realm_validate_domain(struct iommu_domain *domain)
{
	return -EOPNOTSUPP;
}

static inline int ummu_enable_rme(struct iommu_domain *domain)
{
	return -EOPNOTSUPP;
}

static inline void ummu_realm_configure_pgtable(struct ummu_domain *domain,
						enum io_pgtable_fmt *fmt,
						struct io_pgtable_cfg *cfg)
{
}

static inline bool ummu_realm_collect_s2(struct ummu_domain *domain, struct io_pgtable_cfg *cfg)
{
	return false;
}

#endif

#endif /* UMMU_REALM_H */
