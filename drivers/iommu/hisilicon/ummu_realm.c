// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) 2025 HiSilicon Technologies Co., Ltd. All rights reserved.
 */

#include <linux/refcount.h>
#include <linux/mutex.h>
#include <linux/dma-mapping.h>
#include <linux/io-pgtable.h>
#include <ub/ubus/ubus.h>

#include <linux/interrupt.h>
#include <linux/iopoll.h>
#include <linux/platform_device.h>
#include <linux/set_memory.h>
#include <asm/rmi_cmds.h>
#include <asm/rsi.h>
#include <linux/mem_encrypt.h>
#include <linux/cca_cvm_domain.h>
#include "../../ub/ubus/ubus.h"

#include "regs.h"
#include "cfg_table.h"
#include "ummu.h"
#include "ummu_realm.h"
#include "logic_ummu/logic_ummu.h"
#include "interrupt.h"

struct ummu_realm_tect_cfg {
	void *tbl_vaddr;
	size_t size;
	size_t delegated;
	size_t undelegated;
	u64 reg_addr;
	u32 reg_cfg;
	refcount_t refs;
};

static struct ummu_realm_tect_cfg ummu_realm_tect;
static DEFINE_MUTEX(ummu_realm_tect_lock);

static int ummu_delegate_realm_tect(struct ummu_device *ummu,
				    struct ummu_realm_tect_cfg *tect, size_t size)
{
	phys_addr_t phys = virt_to_phys(tect->tbl_vaddr);
	size_t off;
	int ret;

	for (off = 0; off < size; off += GRANULE_DELEGATE_SIZE) {
		ret = rmi_granule_delegate(phys + off);
		if (ret)
			goto rollback;
		tect->delegated += GRANULE_DELEGATE_SIZE;
	}
	return 0;

rollback:
	/* Roll back precisely the pages that were successfully delegated. */
	while (off) {
		off -= GRANULE_DELEGATE_SIZE;
		if (rmi_granule_undelegate(phys + off)) {
			dev_err(ummu->dev,
				"retaining Realm TECT allocation after rollback failure\n");
			return ret;
		}
		tect->delegated -= GRANULE_DELEGATE_SIZE;
	}
	free_pages((unsigned long)tect->tbl_vaddr, get_order(size));
	tect->tbl_vaddr = NULL;
	return ret;
}

static int ummu_get_realm_tect_table(struct ummu_device *ummu)
{
	struct ummu_realm_tect_cfg *tect;
	size_t size;
	u8 fmt;
	u32 cfg;
	int ret;

	guard(mutex)(&ummu_realm_tect_lock);

	if (ummu->realm_tect_cfg)
		return 0;
	if (!ummu->realm.tect_l1_slots || !is_power_of_2(ummu->realm.tect_l1_slots))
		return -EINVAL;
	if (ummu->realm.tect_fmt == RMI_PUMMU_REALM_TECT_FMT_2LVL) {
		size = PAGE_ALIGN((size_t)ummu->realm.tect_l1_slots * TECT_L1_ENTRY_BYTES);
		fmt = TECT_BASE_CFG_FMT_2LVL;
	} else {
		size = PAGE_ALIGN((size_t)ummu->realm.tect_l1_slots * TECT_ENTRY_SIZE_BYTES);
		fmt = TECT_BASE_CFG_FMT_LINEAR;
	}
	cfg = FIELD_PREP(TECT_BASE_CFG_FMT, fmt) |
	      FIELD_PREP(TECT_BASE_CFG_LOG2SIZE, fmt == TECT_BASE_CFG_FMT_2LVL ?
		   ilog2(ummu->realm.tect_l1_slots) + TECT_SPLIT :
		   ilog2(ummu->realm.tect_l1_slots));
	if (fmt == TECT_BASE_CFG_FMT_2LVL)
		cfg |= FIELD_PREP(TECT_BASE_CFG_SPLIT, TECT_SPLIT);

	tect = &ummu_realm_tect;
	if (tect->tbl_vaddr) {
		if (tect->size != size || tect->reg_cfg != cfg ||
		    tect->delegated != size || tect->undelegated)
			return -EINVAL;
		refcount_inc(&tect->refs);
	} else {
		tect->tbl_vaddr = (void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO,
							 get_order(size));
		if (!tect->tbl_vaddr)
			return -ENOMEM;
		tect->size = size;
		tect->reg_addr = virt_to_phys(tect->tbl_vaddr) & TECT_BASE_ADDR_MASK;
		tect->reg_cfg = cfg;
		ret = ummu_delegate_realm_tect(ummu, tect, size);
		if (ret && !tect->tbl_vaddr)
			return ret;
		refcount_set(&tect->refs, 1);
		if (ret) {
			/* The probe cleanup owns a partially rolled-back allocation. */
			ummu->realm_tect_cfg = tect;
			return ret;
		}
	}
	ummu->realm_tect_cfg = tect;
	dev_dbg(ummu->dev, "Realm TECT get root=%#llx refs=%u\n",
		tect->reg_addr, refcount_read(&tect->refs));
	return 0;
}

static int ummu_put_realm_tect_table(struct ummu_device *ummu)
{
	struct ummu_realm_tect_cfg *tect;
	int ret;

	guard(mutex)(&ummu_realm_tect_lock);
	tect = ummu->realm_tect_cfg;
	if (!tect)
		return 0;

	/* Keep the last reference if RMM still owns the root. */
	if (refcount_read(&tect->refs) == 1) {
		while (tect->undelegated < tect->delegated) {
			ret = rmi_granule_undelegate(virt_to_phys(tect->tbl_vaddr) +
						    tect->undelegated);
			if (ret) {
				dev_warn(ummu->dev,
					 "Realm TECT root still owned by RMM: %d\n",
					 ret);
				return ret;
			}
			tect->undelegated += GRANULE_DELEGATE_SIZE;
		}
	}
	dev_dbg(ummu->dev, "Realm TECT put root=%#llx refs=%u\n",
		tect->reg_addr, refcount_read(&tect->refs) - 1);
	ummu->realm_tect_cfg = NULL;
	if (refcount_dec_and_test(&tect->refs)) {
		free_pages((unsigned long)tect->tbl_vaddr, get_order(tect->size));
		memset(tect, 0, sizeof(*tect));
	}
	return 0;
}

/* The Host only delivers the interrupt notification. Events stay in RMM. */
static irqreturn_t ummu_realm_gerror_handler(int irq, void *dev)
{
	struct ummu_device *ummu = dev;
	int ret = rmi_pummu_read_gerror(ummu->realm.base_pa);

	if (ret)
		dev_err_ratelimited(ummu->dev, "Realm gerror handling failed: %d\n", ret);
	return IRQ_HANDLED;
}

static irqreturn_t ummu_realm_evtq_thread(int irq, void *dev)
{
	struct ummu_device *ummu = dev;
	u32 drained;
	int ret;

	do {
		ret = rmi_pummu_drain_evtq(ummu->realm.base_pa, &drained);
		if (ret) {
			dev_err_ratelimited(ummu->dev, "Realm event handling failed: %d\n", ret);
			break;
		}
		cond_resched();
	} while (drained);
	return IRQ_HANDLED;
}

static int ummu_realm_init_evtq_irq(struct ummu_device *ummu, int irq)
{
	int ret = devm_request_threaded_irq(ummu->dev, irq, NULL,
						ummu_realm_evtq_thread,
						IRQF_ONESHOT, "ummu-r-evtq",
						ummu);
	if (ret < 0)
		dev_warn(ummu->dev, "failed to enable realm evtq irq\n");
	return ret;
}

static int ummu_realm_init_gerr_irq(struct ummu_device *ummu, int irq)
{
	int ret = devm_request_threaded_irq(ummu->dev, irq, NULL,
						ummu_realm_gerror_handler,
						IRQF_ONESHOT, "ummu-r-gerror",
						ummu);
	if (ret < 0)
		dev_warn(ummu->dev, "failed to enable realm gerror irq\n");
	return ret;
}

static void ummu_realm_write_msi_msg(struct msi_desc *desc, struct msi_msg *msg)
{
	struct ummu_device *ummu = dev_get_drvdata(msi_desc_to_dev(desc));

	if (desc->msi_index >= ummu->realm.irq_idx &&
	    desc->msi_index < ummu->realm.irq_idx + REALM_UMMU_MAX_MSIS) {
		/* RMM programs the cached Platform MSI message on activation. */
		desc->msg = *msg;
		return;
	}

	/* Platform MSI stores one callback per device, including normal IRQs. */
	ummu_write_msi_msg(desc, msg);
}

static int ummu_realm_setup_msis(struct ummu_device *ummu)
{
	int irq_start = REALM_EVTQ_MSI_INDEX + ummu->realm.irq_idx;
	int irq_end = REALM_GERROR_MSI_INDEX + ummu->realm.irq_idx;
	int ret = 0;
	struct device *dev = ummu->dev;

	if (!(ummu->realm.features & UMMU_R_FEAT_USI))
		return -EOPNOTSUPP;

	if (!dev->msi.domain || !ummu->realm.irq_idx)
		return -ENODEV;

	ret = platform_msi_domain_alloc_range_irqs(dev, irq_start, irq_end,
						   ummu_realm_write_msi_msg);
	if (ret) {
		dev_err(dev,
			"failed to allocate realm MSIs. irq_start:%d, irq_end:%d (%d)\n",
			irq_start, irq_end, ret);
		return ret;
	}

	return 0;
}

static int ummu_realm_setup_irqs(struct ummu_device *ummu)
{
	struct platform_device *pdev = to_platform_device(ummu->dev);
	int evtq_irq, gerr_irq, ret;

	ummu->realm.msi = false;
	if (!ummu_realm_setup_msis(ummu)) {
		ummu->realm.msi = true;
		evtq_irq = msi_get_virq(ummu->dev,
					REALM_EVTQ_MSI_INDEX + ummu->realm.irq_idx);
		gerr_irq = msi_get_virq(ummu->dev,
					REALM_GERROR_MSI_INDEX + ummu->realm.irq_idx);
	} else {
		evtq_irq = platform_get_irq_byname_optional(pdev, "r_eventq");
		gerr_irq = platform_get_irq_byname_optional(pdev, "r_gerror");
	}

	if (evtq_irq <= 0 || gerr_irq <= 0) {
		dev_err(ummu->dev, "missing Realm IRQs: event=%d gerror=%d\n",
				evtq_irq, gerr_irq);
		return -ENXIO;
	}
	ret = ummu_realm_init_evtq_irq(ummu, evtq_irq);
	if (ret)
		return ret;
	return ummu_realm_init_gerr_irq(ummu, gerr_irq);
}

void ummu_realm_device_create_kvtable(struct ummu_device *ummu, u32 tag, eid_t eid, u32 kv_index)
{
	u64 eid_low = (u64)eid;
	u64 eid_high = (u64)(eid >> EID_HIGH_SZ_SHIFT);
	int ret;

	if (!(ummu->cap.features & UMMU_FEAT_REALM))
		return;

	pr_info("[%s]:tag %u, eid_high 0x%llx, eid_low 0x%llx, index %u\n",
		__func__, tag, eid_high, eid_low, kv_index);

	ret = rmi_pummu_config_kvtbl(ummu->realm.base_pa, tag, eid_low, eid_high,
								  kv_index, RMI_PUMMU_KVTBL_CREATE);
	if (ret)
		dev_err(ummu->dev, "failed to issue create realm kvtbl cmd(%d)\n", ret);
}

static void ummu_realm_release(void *data);

int ummu_realm_device_init_hash_table(struct ummu_device *ummu)
{
	void *rme_kv_addr, *rme_cam_addr;
	size_t ents, kv_size, cam_size;
	phys_addr_t rme_kv_phys, rme_cam_phys;
	u32 val;
	int ret;

	ents = KV_TABLE_DEPTH * KV_TABLE_BANK_NUM;
	kv_size = PAGE_ALIGN(ents * HASH_ENTRY_SIZE_BYTES);
	cam_size = PAGE_ALIGN(CAM_TABLE_DEPTH * HASH_ENTRY_SIZE_BYTES);

	rme_kv_addr = (void *)devm_get_free_pages(
		ummu->dev, GFP_KERNEL | __GFP_ZERO, get_order(kv_size + cam_size));
	if (!rme_kv_addr) {
		dev_err(ummu->dev, "allocate rme kv table failed (%zu bytes).\n",
			kv_size + cam_size);
		return -ENOMEM;
	}
	rme_kv_phys = virt_to_phys(rme_kv_addr);
	ret = granule_delegate_range(rme_kv_phys, (kv_size + cam_size));
	if (ret) {
		pr_err("failed to delegate (0x%zx)\n", (kv_size + cam_size));
		return ret;
	}
	rme_cam_addr = rme_kv_addr + kv_size;
	rme_cam_phys = rme_kv_phys + kv_size;

	ummu->hash_tbl_cfg.bank_depth = KV_TABLE_DEPTH;
	ummu->hash_tbl_cfg.bank_num = KV_TABLE_BANK_NUM;
	ummu->hash_tbl_cfg.hash_sel = KV_TABLE_HASH_CRC32;
	ummu->hash_tbl_cfg.hash_width = KV_TABLE_HASH_WIDTH_8BIT;

	ummu->hash_tbl_cfg.rme_kv_tbl_vaddr = rme_kv_addr;
	ummu->hash_tbl_cfg.rme_kv_tbl_reg_addr = rme_kv_phys & KV_TABLE_BASE_ADDR_MASK;

	val = FIELD_PREP(KV_TABLE_DEPTH_MASK, KV_TABLE_DEPTH)
			| FIELD_PREP(KV_TABLE_BANK_NUM_MASK, KV_TABLE_BANK_NUM);
	ummu->hash_tbl_cfg.rme_kv_tbl_reg_cfg = val;

	ummu->hash_tbl_cfg.cam_tbl_depth = CAM_TABLE_DEPTH;
	ummu->hash_tbl_cfg.rme_cam_tbl_vaddr = rme_cam_addr;
	ummu->hash_tbl_cfg.rme_cam_tbl_reg_addr = rme_cam_phys & CAM_TABLE_BASE_ADDR_MASK;

	val = FIELD_PREP(CAM_TABLE_DEPTH_MASK, CAM_TABLE_DEPTH);
	ummu->hash_tbl_cfg.rme_cam_tbl_reg_cfg = val;

	/* Cover failures before activation as well as normal device removal. */
	ret = devm_add_action_or_reset(ummu->dev, ummu_realm_release, ummu);
	if (ret)
		return ret;
	ret = ummu_get_realm_tect_table(ummu);
	if (ret)
		return ret;

	return 0;
}

void ummu_realm_device_hw_probe(struct ummu_device *ummu)
{
	struct rmi_pummu_realm_caps caps = {0};
	int ret;

	if (!is_support_rme() || is_realm_world())
		return;

	ret = rmi_pummu_get_realm_caps(ummu->realm.base_pa, &caps);
	if (ret) {
		dev_info(ummu->dev,
			 "Failed to fetch realm-bank caps from RMM (%d). Disabling ummu-cca\n",
			 ret);
		return;
	}

	ummu->cap.features |= UMMU_FEAT_REALM;
	ummu->realm.features = caps.features;
	ummu->realm.tect_fmt = caps.tect_fmt;
	ummu->realm.tect_l1_slots = caps.tect_l1_slots;
}

int ummu_realm_init_structures(struct ummu_device *ummu)
{
	int ret;

	if (!(ummu->cap.features & UMMU_FEAT_REALM))
		return 0;

	ret = ummu_realm_device_init_hash_table(ummu);
	if (ret)
		dev_err(ummu->dev, "init realm hash table failed, ret:%d\n", ret);

	return ret;
}

static int ummu_realm_device_disable(struct ummu_device *ummu)
{
	bool tables_released = false;
	int ret;

	/* Never activated yet: nothing to tear down. */
	if (!ummu->realm.active)
		return 0;

	ret = rmi_pummu_deactivate(ummu->realm.base_pa, &tables_released);
	if (!ret)
		ummu->realm.active = false;
	if (!ret && tables_released)
		rme_ub_release_tect_pages();
	if (ret)
		dev_err(ummu->dev, "rmi_pummu_deactivate failed, ret:%d\n", ret);
	return ret;
}

static int ummu_get_irq_msi_data(int irq, u64 *msi_addr, u64 *msi_data)
{
	struct msi_desc *desc;

	if (!irq)
		return -EINVAL;
	desc = irq_get_msi_desc(irq);
	if (!desc)
		return -EINVAL;
	*msi_addr = (((u64)desc->msg.address_hi) << 32) | desc->msg.address_lo;
	*msi_data = desc->msg.data;
	return 0;
}

static int ummu_pummu_activate(struct ummu_device *ummu)
{
	struct rmi_pummu_params *params;
	int evtq_irq, gerr_irq;
	phys_addr_t params_pa;
	int ret;

	params = (struct rmi_pummu_params *)get_zeroed_page(GFP_KERNEL);
	if (!params)
		return -ENOMEM;

	evtq_irq = msi_get_virq(ummu->dev,
				REALM_EVTQ_MSI_INDEX + ummu->realm.irq_idx);
	gerr_irq = msi_get_virq(ummu->dev,
				REALM_GERROR_MSI_INDEX + ummu->realm.irq_idx);
	if (ummu->realm.msi) {
		ret = ummu_get_irq_msi_data(evtq_irq, &params->eventq_addr,
								   &params->eventq_data);
		if (ret)
			goto out;
		ret = ummu_get_irq_msi_data(gerr_irq, &params->gerr_addr,
								   &params->gerr_data);
		if (ret)
			goto out;
		if (!params->eventq_addr || !params->gerr_addr) {
			dev_err(ummu->dev, "Realm MSI messages are not configured\n");
			ret = -EINVAL;
			goto out;
		}
		params->flags = RMI_PUMMU_FLAG_MSI;
	}

	params->kv_tbl_base = ummu->hash_tbl_cfg.rme_kv_tbl_reg_addr;
	params->kv_tbl_cfg = ummu->hash_tbl_cfg.rme_kv_tbl_reg_cfg;
	params->cam_tbl_base = ummu->hash_tbl_cfg.rme_cam_tbl_reg_addr;
	params->cam_tbl_cfg = ummu->hash_tbl_cfg.rme_cam_tbl_reg_cfg;
	params->tect_base = ummu->realm_tect_cfg->reg_addr;
	params->tect_base_cfg = ummu->realm_tect_cfg->reg_cfg;

	params_pa = virt_to_phys(params);
	ret = rmi_pummu_activate(ummu->realm.base_pa, params_pa);
	if (ret) {
		dev_err(ummu->dev, "rmi_pummu_activate(%pa) failed: %d\n",
				&ummu->realm.base_pa, ret);
	} else {
		ummu->realm.active = true;
	}

out:
	free_page((unsigned long)params);
	return ret;
}

static void ummu_realm_release(void *data)
{
	ummu_realm_device_deinit(data);
}

int ummu_realm_device_reset(struct ummu_device *ummu)
{
	int ret;

	if (!(ummu->cap.features & UMMU_FEAT_REALM))
		return 0;

	ret = ummu_realm_device_disable(ummu);
	if (ret)
		return ret;
	ret = ummu_realm_setup_irqs(ummu);
	if (ret)
		return ret;
	ret = ummu_pummu_activate(ummu);
	if (ret)
		return ret;

	/*
	 * Registered after IRQ resources: stop the Realm bank before IRQ
	 * release, including probe failures after successful activation.
	 */
	return devm_add_action_or_reset(ummu->dev, ummu_realm_release, ummu);
}

static int ummu_realm_undelegate_hash_table(struct ummu_device *ummu)
{
	size_t ents = KV_TABLE_DEPTH * KV_TABLE_BANK_NUM;
	size_t kv_size = PAGE_ALIGN(ents * HASH_ENTRY_SIZE_BYTES);
	size_t cam_size = PAGE_ALIGN(CAM_TABLE_DEPTH * HASH_ENTRY_SIZE_BYTES);
	unsigned long phys = virt_to_phys(ummu->hash_tbl_cfg.rme_kv_tbl_vaddr);

	return granule_undelegate_range(phys, kv_size + cam_size);
}

void ummu_realm_device_deinit(struct ummu_device *ummu)
{
	if (!(ummu->cap.features & UMMU_FEAT_REALM) || is_realm_world() ||
		(!ummu->hash_tbl_cfg.rme_kv_tbl_vaddr &&
							 !ummu->realm_tect_cfg))
		return;

	/*
	 * Best-effort deactivate: when it is skipped (never activated) or fails,
	 * still reclaim the delegated KV/CAM granules below, otherwise devres
	 * frees memory the RMM still owns.
	 */
	(void)ummu_realm_device_disable(ummu);
	if (ummu->hash_tbl_cfg.rme_kv_tbl_vaddr) {
		if (ummu_realm_undelegate_hash_table(ummu)) {
			dev_err(ummu->dev, "failed to undelegate Realm KV/CAM tables\n");
			return;
		}
		/* Normal remove/shutdown and devres actions may all call us. */
		ummu->hash_tbl_cfg.rme_kv_tbl_vaddr = NULL;
		ummu->hash_tbl_cfg.rme_cam_tbl_vaddr = NULL;
	}
	ummu_put_realm_tect_table(ummu);
}

void ummu_realm_device_delete_kvtable(struct ummu_device *ummu, u32 tag,
				    eid_t eid, u32 kv_index)
{
	int ret;

	if (!(ummu->cap.features & UMMU_FEAT_REALM))
		return;
	ret = rmi_pummu_config_kvtbl(ummu->realm.base_pa, tag, (u64)eid,
				   (u64)(eid >> EID_HIGH_SZ_SHIFT), kv_index,
				   RMI_PUMMU_KVTBL_DELETE);
	if (ret)
		dev_err(ummu->dev, "failed to issue delete realm kvtbl cmd(%d)\n", ret);
}

bool ummu_realm_skip_irqs(void)
{
	return is_realm_world();
}

void ummu_realm_prepare_device(struct device *dev)
{
	if (!is_realm_world())
		return;
	dev->coherent_dma_mask = DMA_BIT_MASK(64);
	dev->dma_coherent = true;
}

void ummu_realm_set_base(struct ummu_device *ummu, phys_addr_t base)
{
	ummu->realm.base_pa = base;
}

void ummu_realm_set_msi_index(struct ummu_device *ummu, u32 index)
{
	if (!(ummu->cap.features & UMMU_FEAT_REALM))
		return;
	ummu->realm.irq_idx = index;
}

bool ummu_domain_is_realm(const struct ummu_domain *domain)
{
	return domain->realm && domain->cfgs.stage == UMMU_DOMAIN_S2 &&
	       !is_realm_world();
}

void ummu_realm_attach_prepare(struct ummu_domain *domain, struct device *dev)
{
	if (is_realm_world() && dev_is_ub(dev) &&
	    test_bit(UB_ENTITY_REALM_DEV, &to_ub_entity(dev)->priv_flags))
		domain->realm = true;
}

void ummu_realm_attach_complete(struct ummu_domain *domain, struct device *dev)
{
	if (!domain->realm)
		return;

	/*
	 * A Realm device is attached once per physical UMMU instance, but only
	 * the agent instance carries the mapping vttbr the RMM resolves Realm
	 * MSI/MMIO against.  The dev entry is keyed by device, so registering a
	 * non-agent instance would overwrite the agent's vttbr and break Realm
	 * mapping.  Non-Realm devices never take this path.
	 */
	if (!ummu_domain_is_agent_instance(&domain->base_domain.domain))
		return;

	dev_info(dev, "realm attach_complete: register vttbr=%#llx\n",
		 (unsigned long long)domain->cfgs.s2_cfg.vttbr);
	rme_add_dev_entry(dev, domain->cfgs.s2_cfg.vttbr, true, 0, false);
}

int ummu_realm_validate_domain(struct iommu_domain *domain)
{
	struct ummu_domain *u_domain = to_ummu_domain(domain);
	struct ummu_device *ummu;

	if (!is_support_rme() || is_realm_world())
		return -EOPNOTSUPP;
	if (!u_domain->base_domain.core_dev)
		return -ENODEV;
	ummu = core_to_ummu_device(u_domain->base_domain.core_dev);
	if (!(ummu->cap.features & UMMU_FEAT_REALM))
		return -EOPNOTSUPP;

	guard(mutex)(&u_domain->init_mutex);
	/*
	 * A domain that already built a page table (any stage, including a
	 * normal ARM_64_LPAE_S2) cannot be switched to a Realm domain: the
	 * existing table is not CCA_REALM_S2 and will not be rebuilt, so
	 * collect_s2() would read the wrong union member and context_set()
	 * would skip TECTE.  Refuse any configured domain.
	 */
	if (u_domain->has_cfged)
		return -EBUSY;
	return 0;
}

int ummu_enable_rme(struct iommu_domain *domain)
{
	struct ummu_domain *u_domain = to_ummu_domain(domain);
	int ret;

	ret = ummu_realm_validate_domain(domain);
	if (ret)
		return ret;
	guard(mutex)(&u_domain->init_mutex);
	if (u_domain->has_cfged)
		return -EBUSY;
	u_domain->realm = true;
	u_domain->cfgs.stage = UMMU_DOMAIN_S2;
	return 0;
}

void ummu_realm_configure_pgtable(struct ummu_domain *domain,
				enum io_pgtable_fmt *fmt, struct io_pgtable_cfg *cfg)
{
	if (domain->realm && domain->cfgs.stage == UMMU_DOMAIN_S2)
		*fmt = CCA_REALM_S2;
	if (ummu_domain_is_realm(domain))
		cfg->tlb = NULL;
}

bool ummu_realm_collect_s2(struct ummu_domain *domain, struct io_pgtable_cfg *cfg)
{
	struct ummu_device *ummu;

	if (!domain->realm)
		return false;
	ummu = core_to_ummu_device(domain->base_domain.core_dev);

	/* Software root identifies the Realm for MSI mappings. */
	domain->cfgs.s2_cfg.vttbr = cfg->realm_s2_cfg.vttbr;
	dev_info(ummu->dev, "realm collect_s2: vttbr=%#llx\n",
		 (unsigned long long)domain->cfgs.s2_cfg.vttbr);
	return true;
}

void ummu_realm_get_resv_regions(struct list_head *head, int prot)
{
	struct iommu_resv_region *region;

	if (!is_realm_world())
		return;

	region = iommu_alloc_resv_region(UMMU_REALM_MSI_IOVA_BASE,
					 UMMU_REALM_MSI_IOVA_SIZE, prot,
					 IOMMU_RESV_DIRECT_RELAXABLE, GFP_KERNEL);
	if (region)
		list_add_tail(&region->list, head);
}
