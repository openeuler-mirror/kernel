// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 */
#include <linux/hashtable.h>
#include <linux/pci.h>
#include <linux/vfio.h>
#include <linux/io-64-nonatomic-lo-hi.h>
#include <linux/io-64-nonatomic-hi-lo.h>
#include <asm/rmi_cmds.h>
#include <asm/kvm_emulate.h>
#include <asm/hisi_cca_da.h>
#include <asm/kvm_rme_hisi_cca.h>
#include <kvm/arm_vgic.h>

#ifdef CONFIG_HISI_CCA_UB
#include <asm/realm_ub.h>
#include <ub/ubfi/ubfi.h>
#include <ub/ubus/ubus.h>
#endif

#include "../../../../drivers/iommu/arm/arm-smmu-v3/arm-smmu-v3.h"
#include "../../../../drivers/iommu/arm/arm-smmu-v3/arm-r-smmu-v3.h"
#include "../../../../drivers/pci/pci.h"

#ifdef CONFIG_HISI_CCA_UB
#include "../../../../drivers/iommu/hisilicon/ummu.h"
#endif

#define MAX_REALM_DEV_NUM_ORDER		8
#define PCI_DEVICE_ID_HUAWEI_ZIP_PF	0xa250
#define PCI_DEVICE_ID_HUAWEI_SEC_PF	0xa255
#define PCI_DEVICE_ID_HUAWEI_HPRE_PF	0xa258
#define PCI_BDF_MASK			0xffff

struct dev_hash_entry {
	u16 root_bdf; /* The bdf of the root device: pcie root port, or acc PF */
	bool delegated; /* True if device is delegated to Realm */
	u32 assigned_cnt; /* The count of devs assigned in VMs */
	struct hlist_node node; /* hash table */
};

#ifdef CONFIG_HISI_CCA_UB
enum da_state {
	UB_DA_NONE = 0,
	UB_DA_NORMAL,
	UB_DA_REALM,
};

struct ub_dev_hentry {
	struct device *dev;
	struct kvm *kvm;
	phys_addr_t pummu_pa;
	enum da_state da_state;
	int ref_cnt;
	u32 eid;
	struct hlist_node node;
};
#endif

static DEFINE_HASHTABLE(g_root_dev_htable, MAX_REALM_DEV_NUM_ORDER);
static DEFINE_SPINLOCK(g_dev_htable_lock);

static DEFINE_HASHTABLE(g_realm_dev_htable, MAX_REALM_DEV_NUM_ORDER);
static DEFINE_SPINLOCK(g_realm_dev_lock);

static DECLARE_BITMAP(g_pcipc_ns, (PCI_BDF_MASK + 1));
static DEFINE_SPINLOCK(g_pcipc_ns_lock);

static DECLARE_BITMAP(g_dev_protected, (PCI_BDF_MASK + 1));
static DEFINE_SPINLOCK(g_dev_protected_lock);

/*
 * Global vSMMU capability flag, set once by the SMMU probe. There is a
 * single RMM per system, so every SMMU instance sees the same answer. It
 * selects the CCADA opcode set used by the shared io-pgtable wrappers
 * (rmi_smmu_map etc.), which have no per-instance context available.
 *
 * Kept file-local; the (possibly modular) arm-smmu-v3 driver updates it via
 * rmm_set_vsmmu_mode() and everyone else reads it via rmm_supports_vsmmu().
 */
static bool rmm_vsmmu_mode;

void rmm_set_vsmmu_mode(bool mode)
{
	rmm_vsmmu_mode = mode;
}
EXPORT_SYMBOL_GPL(rmm_set_vsmmu_mode);

bool rmm_supports_vsmmu(void)
{
	return rmm_vsmmu_mode;
}
EXPORT_SYMBOL_GPL(rmm_supports_vsmmu);

bool is_support_rme(void)
{
	return static_branch_unlikely(&kvm_rme_is_available) && (kvm_get_cvm_type() == ARMCCA_CVM);
}
EXPORT_SYMBOL_GPL(is_support_rme);

/*
 * Inject an SPI into a realm's vGIC on behalf of the (possibly modular)
 * SMMU driver, which cannot call kvm_vgic_inject_irq() directly.
 */
int rme_inject_realm_spi(struct kvm *kvm, unsigned int intid, bool level)
{
	return kvm_vgic_inject_irq(kvm, 0, intid, level, NULL);
}
EXPORT_SYMBOL_GPL(rme_inject_realm_spi);

void hisi_pcipc_ns_remove(const struct pci_device_id *id_table)
{
	const struct pci_device_id *ent;
	struct pci_dev *pdev = NULL;
	uint16_t bdf;

	if (!is_support_rme())
		return;

	spin_lock(&g_pcipc_ns_lock);
	for_each_pci_dev(pdev) {
		ent = pci_match_id(id_table, pdev);
		if (!ent)
			continue;
		bdf = pci_dev_id(pdev);
		bitmap_clear(g_pcipc_ns, bdf, 1);
	}
	spin_unlock(&g_pcipc_ns_lock);
}
EXPORT_SYMBOL_GPL(hisi_pcipc_ns_remove);

/*
 * hisi_pcipc_ns_add should be called before pci_register_driver
 */
void hisi_pcipc_ns_add(const struct pci_device_id *id_table)
{
	const struct pci_device_id *ent;
	struct pci_dev *pdev = NULL;
	uint16_t bdf;

	if (!is_support_rme())
		return;

	for_each_pci_dev(pdev) {
		ent = pci_match_id(id_table, pdev);
		if (!ent)
			continue;

		bdf = pci_dev_id(pdev);
		spin_lock(&g_pcipc_ns_lock);
		bitmap_set(g_pcipc_ns, bdf, 1);
		spin_unlock(&g_pcipc_ns_lock);
	}
}
EXPORT_SYMBOL_GPL(hisi_pcipc_ns_add);

bool is_hisi_pcipc_ns(struct device *dev)
{
	bool is_pcipc_ns = false;

	if (!is_support_rme() || !dev)
		return false;

	if (dev_is_pci(dev))
		is_pcipc_ns = bitmap_read(g_pcipc_ns,
					  pci_dev_id(to_pci_dev(dev)), 1);

	return is_pcipc_ns;
}
EXPORT_SYMBOL_GPL(is_hisi_pcipc_ns);

struct realm *rme_get_realm(u64 vttbr)
{
	struct realm_dev_entry *dev_entry;
	struct vfio_device *vfio_device;
	struct device *dev = NULL;
	struct kvm *kvm = NULL;
	int bkt;

	spin_lock(&g_realm_dev_lock);
	hash_for_each(g_realm_dev_htable, bkt, dev_entry, node) {
		if (dev_entry->vttbr == vttbr) {
			dev = dev_entry->dev;
			break;
		}
	}

	if (dev) {
		vfio_device = dev_get_drvdata(dev);
		if (vfio_device && vfio_device->dev == dev &&
		    vfio_device->kvm && kvm_get_kvm_safe(vfio_device->kvm))
			kvm = vfio_device->kvm;
	}
	spin_unlock(&g_realm_dev_lock);

	if (!kvm)
		return NULL;

	return &kvm->arch.realm;
}

void rme_put_realm(struct realm *realm)
{
	struct kvm *kvm = container_of(realm, struct kvm, arch.realm);

	kvm_put_kvm(kvm);
}

static void rme_dev_entry_set(struct realm_dev_entry *dev_entry,
			      struct device *dev, u64 vttbr, bool realm,
			      u64 ns_vttbr, bool pcipc_ns)
{
	dev_entry->dev = dev;
	dev_entry->vttbr = vttbr;
	dev_entry->realm = realm;
	dev_entry->ns_vttbr = ns_vttbr;
	dev_entry->pcipc_ns = pcipc_ns;
	dev_entry->msi_iova = 0;
	dev_entry->msi_page_index = 0;
}

void rme_add_dev_entry(struct device *dev, u64 vttbr, bool realm, u64 ns_vttbr,
		       bool pcipc_ns)
{
	struct realm_dev_entry *dev_entry;

	spin_lock(&g_realm_dev_lock);
	hash_for_each_possible(g_realm_dev_htable, dev_entry, node, (u64)dev) {
		if (dev_entry->dev == dev) {
			rme_dev_entry_set(dev_entry, dev, vttbr, realm, ns_vttbr,
					  pcipc_ns);
			spin_unlock(&g_realm_dev_lock);
			return;
		}
	}
	dev_entry = kzalloc(sizeof(*dev_entry), GFP_ATOMIC);
	if (!dev_entry) {
		spin_unlock(&g_realm_dev_lock);
		pr_err("Alloc realm_dev_entry failed\n");
		return;
	}
	get_device(dev);
	rme_dev_entry_set(dev_entry, dev, vttbr, realm, ns_vttbr, pcipc_ns);
	hash_add(g_realm_dev_htable, &dev_entry->node, (u64)dev);
	spin_unlock(&g_realm_dev_lock);
}
EXPORT_SYMBOL_GPL(rme_add_dev_entry);

void rme_update_msi_iova(u64 vttbr, u64 msi_iova, u64 iova)
{
	struct realm_dev_entry *dev_entry;
	int bkt;

	spin_lock(&g_realm_dev_lock);
	hash_for_each(g_realm_dev_htable, bkt, dev_entry, node) {
		if (dev_entry->vttbr == vttbr && dev_entry->msi_iova == 0) {
			dev_entry->msi_iova = msi_iova;
			dev_entry->msi_page_index = (iova - REALM_MSI_ORIG_IOVA) / MSI_PAGE_SIZE;
			break;
		}
	}
	spin_unlock(&g_realm_dev_lock);
}

static struct realm_dev_entry rme_get_dev_entry(struct device *dev)
{
	struct realm_dev_entry *dev_entry;
	struct realm_dev_entry ret = {0};

	spin_lock(&g_realm_dev_lock);
	hash_for_each_possible(g_realm_dev_htable, dev_entry, node, (u64)dev) {
		if (dev_entry->dev == dev) {
			ret = *dev_entry;
			break;
		}
	}
	spin_unlock(&g_realm_dev_lock);
	return ret;
}

u64 rme_get_msi_iova(struct device *dev, u64 msi_page_index)
{
	struct realm_dev_entry *dev_entry = NULL;
	u64 vttbr = 0;
	int bkt;

	spin_lock(&g_realm_dev_lock);
	hash_for_each(g_realm_dev_htable, bkt, dev_entry, node) {
		if (dev_entry->dev == dev) {
			vttbr = dev_entry->vttbr;
			break;
		}
	}
	if (vttbr == 0)
		goto out;

	hash_for_each(g_realm_dev_htable, bkt, dev_entry, node) {
		if (dev_entry->vttbr == vttbr &&
		    dev_entry->msi_page_index == msi_page_index &&
		    dev_entry->msi_iova) {
			spin_unlock(&g_realm_dev_lock);
			return dev_entry->msi_iova;
		}
	}

out:
	spin_unlock(&g_realm_dev_lock);
	return REALM_MSI_ORIG_IOVA + msi_page_index * MSI_PAGE_SIZE;
}

u64 rme_get_ns_vttbr(struct device *dev)
{
	return rme_get_dev_entry(dev).ns_vttbr;
}
EXPORT_SYMBOL_GPL(rme_get_ns_vttbr);

bool rme_is_realm_dev(struct device *dev)
{
	return rme_get_dev_entry(dev).realm;
}
EXPORT_SYMBOL_GPL(rme_is_realm_dev);

bool rme_is_pcipc_ns_dev(struct device *dev)
{
	struct realm_dev_entry dev_entry = rme_get_dev_entry(dev);

	return !dev_entry.realm && dev_entry.pcipc_ns;
}
EXPORT_SYMBOL_GPL(rme_is_pcipc_ns_dev);

void rme_remove_dev_entry(struct device *dev)
{
	struct hlist_node *next;
	struct realm_dev_entry *dev_entry;

	spin_lock(&g_realm_dev_lock);
	hash_for_each_possible_safe(g_realm_dev_htable, dev_entry, next, node, (u64)dev) {
		if (dev_entry->dev == dev) {
			hash_del(&dev_entry->node);
			put_device(dev_entry->dev);
			kfree(dev_entry);
			break;
		}
	}
	spin_unlock(&g_realm_dev_lock);
}
EXPORT_SYMBOL_GPL(rme_remove_dev_entry);

int realm_smmu_init_l2_strtab(struct arm_smmu_device *smmu, u32 sid)
{
	int ret;
	size_t size;
	struct arm_smmu_ste *l2ptr;
	struct realm_smmu_strtab_cfg *cfg;
	struct arm_smmu_strtab_l1_desc *desc;

	/*
	 * In the vSMMU/PSMMU model the RMM owns the stream table: the host does
	 * not allocate L2 STE pages, it only donates them through the PSMMU
	 * commands.  strtab_cfg/strtab_l2_lock exist only in the legacy layout.
	 */
	if (rmm_supports_vsmmu())
		return 0;

	cfg = &smmu->realm.legacy.strtab_cfg;
	desc = &cfg->l1_desc[sid >> STRTAB_SPLIT];

	mutex_lock(&smmu->realm.legacy.strtab_l2_lock);
	if (desc->l2ptr) {
		mutex_unlock(&smmu->realm.legacy.strtab_l2_lock);
		return 0;
	}

	size = (1 << STRTAB_SPLIT) * sizeof(struct arm_smmu_ste);
	desc->span = STRTAB_SPLIT + 1;

	l2ptr = dma_alloc_coherent(smmu->dev, size, &desc->l2ptr_dma, GFP_KERNEL);
	if (!l2ptr) {
		ret = -ENOMEM;
		goto out_unlock;
	}

	ret = granule_delegate_range(desc->l2ptr_dma, size);
	if (ret) {
		dev_err(smmu->dev,
			"failed to delegate realm l2 stream table for SID %u\n",
			sid);
		goto out_free;
	}

	ret = realm_config_strtab_l2(SMMU_STRTAB_L2_INIT, smmu->realm.ioaddr,
				     cfg->strtab_dma, sid, desc->l2ptr_dma,
				     desc->span);
	if (ret) {
		dev_err(smmu->dev,
			"failed to init realm l2 stream table for SID %u\n",
			sid);
		goto out_undelegate;
	}
	desc->l2ptr = l2ptr;
	mutex_unlock(&smmu->realm.legacy.strtab_l2_lock);
	return 0;

out_undelegate:
	if (WARN_ON(granule_undelegate_range(desc->l2ptr_dma, size))) {
		mutex_unlock(&smmu->realm.legacy.strtab_l2_lock);
		return ret;
	}
out_free:
	dma_free_coherent(smmu->dev, size, l2ptr, desc->l2ptr_dma);
out_unlock:
	mutex_unlock(&smmu->realm.legacy.strtab_l2_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(realm_smmu_init_l2_strtab);

/**
 * get_child_devices_rec - Traverse pcie topology to find child devices
 * If dev is a bridge, get it's children
 * If dev is a regular device, get itself
 * @dev: Device for which to get child devices
 * @devs: All child devices under input dev
 * @max_devs: Max num of devs
 * @ndev: Num of child devices
 */
static int get_child_devices_rec(struct pci_dev *dev, uint16_t *devs,
				  int max_devs, int *ndev, struct pci_dev **pdevs)
{
	struct pci_bus *bus = dev->subordinate;

	if (bus) { /* dev is a bridge */
		struct pci_dev *child;
		int ret = 0;

		down_read(&pci_bus_sem);
		list_for_each_entry(child, &bus->devices, bus_list) {
			ret = get_child_devices_rec(child, devs, max_devs, ndev, pdevs);
			if (ret < 0) {
				up_read(&pci_bus_sem);
				return ret;
			}
		}
		up_read(&pci_bus_sem);
	} else { /* dev is a regular device */
		uint16_t bdf = pci_dev_id(dev);
		int i;
		/* check if bdf is already in devs */
		for (i = 0; i < *ndev; i++) {
			if (devs[i] == bdf)
				return *ndev;
		}
		/* check overflow */
		if (*ndev >= max_devs)
			return -EINVAL;

		devs[*ndev] = bdf;
		if (pdevs)
			pdevs[*ndev] = dev;
		*ndev = *ndev + 1;
	}

	return *ndev;
}

static bool is_hisi_acc_dev(struct pci_dev *pdev)
{
	switch (pdev->vendor) {
	case PCI_VENDOR_ID_HUAWEI:
		switch (pdev->device) {
		case PCI_DEVICE_ID_HUAWEI_ZIP_PF:
		case PCI_DEVICE_ID_HUAWEI_SEC_PF:
		case PCI_DEVICE_ID_HUAWEI_HPRE_PF:
		case PCI_DEVICE_ID_HUAWEI_ZIP_VF:
		case PCI_DEVICE_ID_HUAWEI_SEC_VF:
		case PCI_DEVICE_ID_HUAWEI_HPRE_VF:
			return true;
		default:
			return false;
		}
	default:
		return false;
	}
}

static int get_vf_devices(struct pci_dev *pf_dev, uint16_t *devs,
				    int max_devs, struct pci_dev **pdevs)
{
	struct pci_dev *vf_dev;
	unsigned short vf_device_id;
	int ndev = 0;

	/* Add PF device */
	devs[ndev] = pci_dev_id(pf_dev);
	if (pdevs)
		pdevs[ndev] = pf_dev;
	ndev++;

	/* Get VF device id */
	if (pf_dev->device == PCI_DEVICE_ID_HUAWEI_ZIP_PF)
		vf_device_id = PCI_DEVICE_ID_HUAWEI_ZIP_VF;
	else if (pf_dev->device == PCI_DEVICE_ID_HUAWEI_SEC_PF)
		vf_device_id = PCI_DEVICE_ID_HUAWEI_SEC_VF;
	else
		vf_device_id = PCI_DEVICE_ID_HUAWEI_HPRE_VF;

	/* Loop through all the VFs to find enabled VFs */
	vf_dev = pci_get_device(pf_dev->vendor, vf_device_id, NULL);
	while (vf_dev) {
		if (vf_dev->is_virtfn && (vf_dev->physfn == pf_dev)) {
			if (ndev >= max_devs)
				return -EINVAL;

			devs[ndev] = pci_dev_id(vf_dev);
			if (pdevs)
				pdevs[ndev] = vf_dev;
			ndev++;
		}
		vf_dev = pci_get_device(pf_dev->vendor, vf_device_id, vf_dev);
	}
	return ndev;
}

/**
 * rme_get_all_dev_info - Retrieve all devices under the root port
 * @rp_dev: root port device
 * @params: Assign device parameters
 *
 * Returns:
 * %0 if get all devices under the root port successful
 * %-EINVAL if the total number of devices under the root port exceeds the maximum
 */
static int rme_get_all_dev_info(struct pci_dev *rp_dev,
				struct rmi_dev_delegate_params *params,
				struct pci_dev **pdevs)
{
	int ret;

	params->root_bdf = pci_dev_id(rp_dev);
	if (is_hisi_acc_dev(rp_dev)) {
		/* Only search if we are a PF */
		if (!rp_dev->is_physfn) {
			pci_err(rp_dev, "Root dev is not a PF\n");
			return -EINVAL;
		}

		ret = get_vf_devices(rp_dev, params->devs, MAX_DEV_PER_PORT, pdevs);
	} else {
		int ndev = 0;

		params->devs[ndev] = pci_dev_id(rp_dev);
		ndev++;

		ret = get_child_devices_rec(rp_dev, params->devs,
					    MAX_DEV_PER_PORT, &ndev,
					    pdevs);
	}

	if (ret < 0) {
		pci_err(rp_dev, "Dev nums overflow\n");
		return -EINVAL;
	}
	params->num_dev = (uint16_t)ret;
	return 0;
}

static struct pci_dev *rme_get_root_dev(struct pci_dev *pdev)
{
	if (is_hisi_acc_dev(pdev))
		return pci_physfn(pdev);

	return pcie_find_root_port(pdev);
}

static inline bool is_root_dev_delegated(u16 root_bdf)
{
	struct dev_hash_entry *entry;

	hash_for_each_possible(g_root_dev_htable, entry, node, root_bdf) {
		if (entry->root_bdf == root_bdf && entry->delegated)
			return true;
	}

	return false;
}

bool is_dev_delegated(struct pci_dev *pdev)
{
	struct pci_dev *root_dev;
	unsigned long flags;
	bool is_delegated;

	root_dev = rme_get_root_dev(pdev);
	if (!root_dev)
		return false;

	spin_lock_irqsave(&g_dev_htable_lock, flags);
	is_delegated = is_root_dev_delegated(pci_dev_id(root_dev));
	spin_unlock_irqrestore(&g_dev_htable_lock, flags);

	return is_delegated;
}
EXPORT_SYMBOL_GPL(is_dev_delegated);

int cca_add_protected_virtfn(struct pci_dev *virtfn)
{
	unsigned long flags;
	u16 dev_bdf = pci_dev_id(virtfn);

	if (dev_bdf > PCI_BDF_MASK)
		return -EINVAL;

	spin_lock_irqsave(&g_dev_protected_lock, flags);
	bitmap_set(g_dev_protected, dev_bdf, 1);
	spin_unlock_irqrestore(&g_dev_protected_lock, flags);

	return 0;
}
EXPORT_SYMBOL_GPL(cca_add_protected_virtfn);

static inline struct dev_hash_entry *find_root_dev_entry(u16 root_bdf)
{
	struct dev_hash_entry *entry;

	hash_for_each_possible(g_root_dev_htable, entry, node, root_bdf) {
		if (entry->root_bdf == root_bdf)
			return entry;
	}

	return NULL;
}

static inline struct dev_hash_entry *add_root_dev_entry(u16 root_bdf)
{
	struct dev_hash_entry *entry;

	entry = kzalloc(sizeof(*entry), GFP_ATOMIC);
	if (!entry)
		return NULL;

	entry->root_bdf = root_bdf;
	entry->delegated = false;
	entry->assigned_cnt = 0;

	hash_add(g_root_dev_htable, &entry->node, root_bdf);

	return entry;
}

static int rme_root_dev_delegate(phys_addr_t params_addr)
{
	unsigned long out_dev_bdf = ~0;
	phys_addr_t dev_info_phys;
	void *dev_info;
	int ret;

retry:
	ret = rmi_root_dev_delegate(params_addr, &out_dev_bdf);
	if (ret == RMI_ERROR_DEV_INFO) {
		dev_info = (void *)get_zeroed_page(GFP_ATOMIC);
		if (!dev_info) {
			pr_err("Failed to allocate page for dev %#lx\n",
			       out_dev_bdf);
			return -ENOMEM;
		}

		dev_info_phys = virt_to_phys(dev_info);
		if (rmi_granule_delegate(dev_info_phys)) {
			free_page((unsigned long)dev_info);
			return -ENXIO;
		}
		ret = rmi_dev_init(out_dev_bdf, dev_info_phys);
		if (ret && ret != RMI_ERROR_DEV_EXISTS) {
			if (WARN_ON(rmi_granule_undelegate(dev_info_phys))) {
				/* leak the page */
				return -ENXIO;
			}
			free_page((unsigned long)dev_info);
			return -ENXIO;
		}
		goto retry;
	} else if (ret) {
		return -ENXIO;
	}

	return 0;
}

/* Unbind the drivers before switching to secure state.
 * In SR-IOV scenaios： Unbind all VFs' native drivers.
 * Otherwise: Unbind the PF's native drivers.
 */
static int _realm_unbind_drivers(struct pci_dev **pdevs, uint16_t nr)
{
	bool is_sriov = false;
	bool is_pcipc_ns_driver = false;

	for (uint16_t i = 0; i < nr; i++) {
		if (!pdevs[i] || pdevs[i] == pci_physfn(pdevs[i]))
			continue;
		is_sriov = true;
		/* Only unbind the VF with its own driver */
		if (!pdevs[i]->driver || !strcmp(pdevs[i]->driver->name, "vfio-pci"))
			continue;
		pci_info(pdevs[i], "rme unbind VF driver for device: %x\n", pci_dev_id(pdevs[i]));
		device_release_driver(&pdevs[i]->dev);
		cond_resched();
	}

	if (is_sriov)
		return 0;

	for (uint16_t i = 0; i < nr; i++) {
		if (!pdevs[i] || !pdevs[i]->driver)
			continue;
		if (is_hisi_pcipc_ns(&pdevs[i]->dev)) {
			is_pcipc_ns_driver = true;
			break;
		}
	}

	if (is_pcipc_ns_driver)
		return 0;

	for (uint16_t i = 0; i < nr; i++) {
		if (!pdevs[i] || !pdevs[i]->driver)
			continue;
		if (pdevs[i] == pci_physfn(pdevs[i]) &&
			strcmp(pdevs[i]->driver->name, "vfio-pci")) {
			pci_info(pdevs[i], "rme unbind PF driver for device: %x\n",
				     pci_dev_id(pdevs[i]));
			device_release_driver(&pdevs[i]->dev);
		}
	}
	return 0;
}

static int delegate_root_dev(struct pci_dev *root_dev)
{
	struct rmi_dev_delegate_params *params = NULL;
	unsigned long flags;
	int ret;

	params = (struct rmi_dev_delegate_params *)get_zeroed_page(GFP_ATOMIC);
	if (!params)
		return -ENOMEM;

	ret = rme_get_all_dev_info(root_dev, params, NULL);
	if (ret) {
		free_page((unsigned long)params);
		return ret;
	}

	spin_lock_irqsave(&g_dev_protected_lock, flags);
	for (int i = 0; i < params->num_dev; i++)
		bitmap_set(g_dev_protected, params->devs[i], 1);
	spin_unlock_irqrestore(&g_dev_protected_lock, flags);

	ret = rme_root_dev_delegate(virt_to_phys(params));
	if (ret)
		pci_err(root_dev, "Failed to delegate\n");

	free_page((unsigned long)params);
	return ret;
}

/* Delegate root dev and devs under it to realm, undelegation is not supported */
static int dev_assign_to_realm(struct dev_hash_entry *entry, struct pci_dev *root_dev)
{
	int ret = 0;

	if (!entry->delegated && entry->assigned_cnt != 0) {
		pci_err(root_dev, "Dev is in normal vm use\n");
		return -EBUSY;
	}

	if (entry->delegated) {
		entry->assigned_cnt++;
		return 0;
	}

	ret = delegate_root_dev(root_dev);
	if (ret)
		return ret;

	entry->delegated = true;
	entry->assigned_cnt++;
	return 0;
}

static int dev_assign_to_ns(struct dev_hash_entry *entry, struct pci_dev *root_dev)
{
	if (entry->delegated) {
		pci_err(root_dev, "Dev is delegated to realm\n");
		return -EINVAL;
	}

	entry->assigned_cnt++;
	return 0;
}

static int rme_dev_assign(struct pci_dev *root_dev, struct kvm *kvm)
{
	struct dev_hash_entry *entry;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&g_dev_htable_lock, flags);
	entry = find_root_dev_entry(pci_dev_id(root_dev));
	if (!entry) {
		entry = add_root_dev_entry(pci_dev_id(root_dev));
		if (!entry) {
			spin_unlock_irqrestore(&g_dev_htable_lock, flags);
			return -ENOMEM;
		}
	}

	ret = kvm_is_realm(kvm) ? dev_assign_to_realm(entry, root_dev) :
				  dev_assign_to_ns(entry, root_dev);
	spin_unlock_irqrestore(&g_dev_htable_lock, flags);
	return ret;
}

static void rme_dev_unassign(struct pci_dev *pdev)
{
	struct dev_hash_entry *entry;
	struct pci_dev *root_dev;
	unsigned long flags;

	root_dev = rme_get_root_dev(pdev);
	if (!root_dev)
		return;

	spin_lock_irqsave(&g_dev_htable_lock, flags);
	entry = find_root_dev_entry(pci_dev_id(root_dev));
	if (!entry) {
		spin_unlock_irqrestore(&g_dev_htable_lock, flags);
		return;
	}

	if (entry->assigned_cnt != 0)
		entry->assigned_cnt--;

	if (!entry->delegated && entry->assigned_cnt == 0) {
		hash_del(&entry->node);
		kfree(entry);
	}

	spin_unlock_irqrestore(&g_dev_htable_lock, flags);
}

static int realm_add_dev_to_list(struct pci_dev *pdev, struct kvm *kvm)
{
	struct rdev_node *realm_dev;

	/* Add the dev to list first. Once the RD is created, do rmi_dev_attach */
	realm_dev = kzalloc(sizeof(*realm_dev), GFP_KERNEL);
	if (!realm_dev)
		return -ENOMEM;

	realm_dev->dev_bdf = pci_dev_id(pdev);
	realm_dev->dev = &pdev->dev;
	list_add_tail(&realm_dev->list, &kvm->arch.realm.rdev_list);

	return 0;
}

static void realm_del_dev_from_list(struct pci_dev *pdev, struct kvm *kvm)
{
	struct rdev_node *pos, *n;
	struct realm *realm;

	if (!kvm_is_realm(kvm))
		return;

	realm = &kvm->arch.realm;
	list_for_each_entry_safe(pos, n, &realm->rdev_list, list) {
		if (pos->dev == &pdev->dev) {
			list_del(&pos->list);
			kfree(pos);
			break;
		}
	}
}

static int rme_dev_delegate(struct pci_dev *pdev, struct pci_dev *root_dev)
{
	phys_addr_t dev_info_phys;
	void *dev_info;
	int ret;

	ret = rmi_dev_delegate(pci_dev_id(pdev), pci_dev_id(root_dev));
	/* Handle the case that the device is created after the root port is delegated */
	if (ret == RMI_ERROR_DEV_INFO) {
		dev_info = (void *)get_zeroed_page(GFP_ATOMIC);
		if (!dev_info) {
			pci_err(pdev, "Failed to allocate page for dev\n");
			return -ENOMEM;
		}

		dev_info_phys = virt_to_phys(dev_info);
		if (rmi_granule_delegate(dev_info_phys)) {
			free_page((unsigned long)dev_info);
			return -ENXIO;
		}

		ret = rmi_dev_init(pci_dev_id(pdev), dev_info_phys);
		if (ret && ret != RMI_ERROR_DEV_EXISTS) {
			if (WARN_ON(rmi_granule_undelegate(dev_info_phys))) {
				/* leak the page */
				return -ENXIO;
			}
			free_page((unsigned long)dev_info);
			return -ENXIO;
		}

		ret = rmi_dev_delegate(pci_dev_id(pdev), pci_dev_id(root_dev));
		if (ret)
			return -ENXIO;
	} else if (ret) {
		return -ENXIO;
	}

	return 0;
}

static int realm_unbind_drivers(struct pci_dev *root_dev)
{
	struct rmi_dev_delegate_params *params = NULL;
	struct pci_dev **pdevs;
	int ret;

	params = (struct rmi_dev_delegate_params *)get_zeroed_page(GFP_ATOMIC);
	if (!params)
		return -ENOMEM;

	pdevs = kcalloc(MAX_DEV_PER_PORT, sizeof(struct pci_dev *), GFP_KERNEL);
	if (!pdevs) {
		free_page((unsigned long)params);
		return -ENOMEM;
	}

	ret = rme_get_all_dev_info(root_dev, params, pdevs);
	if (ret)
		goto out;

	ret = _realm_unbind_drivers(pdevs, params->num_dev);

out:
	kfree(pdevs);
	free_page((unsigned long)params);
	return ret;
}

int kvm_rme_assign_device(struct pci_dev *pdev, struct kvm *kvm)
{
	struct pci_dev *root_dev;
	int ret;

	if (!is_support_rme() || !pdev || !kvm)
		return -EINVAL;

	root_dev = rme_get_root_dev(pdev);
	if (!root_dev) {
		/* Integrated PCIe device such as PCIe PMU is not supported to assigned to realm */
		if (kvm_is_realm(kvm))
			return -EINVAL;
		else
			return 0;
	}

	if (kvm_is_realm(kvm)) {
		ret = realm_unbind_drivers(root_dev);
		if (ret) {
			pci_err(pdev, "Failed to unbind drivers\n");
			return ret;
		}
	}

	ret = rme_dev_assign(root_dev, kvm);
	if (ret) {
		pci_err(pdev, "Failed to assign dev\n");
		return ret;
	}

	if (!kvm_is_realm(kvm))
		return 0;

	ret = realm_add_dev_to_list(pdev, kvm);
	if (ret) {
		pci_err(pdev, "Failed to add dev list\n");
		rme_dev_unassign(pdev);
		return ret;
	}

	ret = rme_dev_delegate(pdev, root_dev);
	if (ret) {
		pci_err(pdev, "Failed to delegate dev\n");
		realm_del_dev_from_list(pdev, kvm);
		rme_dev_unassign(pdev);
		ret = -EIO;
	}

	return ret;
}
EXPORT_SYMBOL_GPL(kvm_rme_assign_device);

void kvm_rme_unassign_device(struct pci_dev *pdev, struct kvm *kvm)
{
	struct rdev_node *pos;

	if (!pdev || !kvm || !is_support_rme())
		return;

	if (kvm_is_realm(kvm)) {
		list_for_each_entry(pos, &kvm->arch.realm.rdev_list, list) {
			if (pos->dev == &pdev->dev) {
				if (pos->attached)
					rmi_dev_detach(pos->dev_bdf);
				break;
			}
		}
		/*
		 * Normally, dev_undelegate should be processed in realm_destroy_dev_list.
		 * This handles exception exit flow that dev is delegated but
		 * realm fails to create.
		 */
		if (!kvm_realm_is_created(kvm)) {
			rmi_dev_undelegate(pci_dev_id(pdev));
			realm_del_dev_from_list(pdev, kvm);
		}
	}

	rme_dev_unassign(pdev);
}
EXPORT_SYMBOL_GPL(kvm_rme_unassign_device);

void realm_destroy_dev_list(struct realm *realm)
{
	struct rdev_node *pos, *n;

	list_for_each_entry_safe(pos, n, &realm->rdev_list, list) {
		WARN_ON(rmi_dev_undelegate(pos->dev_bdf));
		list_del(&pos->list);
		kfree(pos);
		cond_resched();
	}
}

/* After RD created, call this to do attach dev */
int realm_attach_devs(struct realm *realm)
{
	struct rdev_node *dev, *tmp, *last_attached = NULL;
	phys_addr_t rd;
	int ret;

	if (!realm || !realm->rd)
		return -EINVAL;

	rd = virt_to_phys(realm->rd);

	list_for_each_entry(dev, &realm->rdev_list, list) {
		struct iommu_domain *domain;
		struct arm_smmu_domain *smmu_domain;
		struct arm_smmu_s2_cfg *s2_cfg;
		struct arm_smmu_device *smmu;
		bool lvl_strtab;
		u64 smmu_addr;

		domain = iommu_get_domain_for_dev(dev->dev);
		if (!domain) {
			ret = -EINVAL;
			goto err_detach;
		}
		smmu_domain = to_smmu_domain(domain);
		if (!smmu_domain) {
			ret = -EINVAL;
			goto err_detach;
		}

		smmu = smmu_domain->smmu;
		smmu_addr = smmu->realm.ioaddr;

		s2_cfg = &smmu_domain->s2_cfg;
		if (rmm_supports_vsmmu()) {
			/* vSMMU model: RMM owns the stream table layout. */
			ret = rmi_dev_attach_vsmmu(dev->dev_bdf, rd, smmu_addr,
						   s2_cfg->vmid);
			if (ret)
				goto err_detach;
		} else {
			/* Legacy model: init the L2 stream table first, then
			 * attach with the lvl_strtab flag (pre-vSMMU RMM).
			 */
			lvl_strtab = !!(smmu->features &
					ARM_SMMU_FEAT_2_LVL_STRTAB);
			if (lvl_strtab) {
				ret = realm_smmu_init_l2_strtab(smmu,
								dev->dev_bdf);
				if (ret)
					goto err_detach;
			}
			ret = rmi_dev_attach(dev->dev_bdf, rd, smmu_addr,
					     s2_cfg->vmid, lvl_strtab);
			if (ret)
				goto err_detach;
		}

		dev->attached = true;
		last_attached = dev;
	}

	return 0;

err_detach:
	if (last_attached) {
		list_for_each_entry_safe(dev, tmp, &realm->rdev_list, list) {
			WARN_ON(rmi_dev_detach(dev->dev_bdf));
			dev->attached = false;
			if (dev == last_attached)
				break;
		}
	}
	realm_destroy_dev_list(realm);

	return ret;
}

#ifdef CONFIG_HISI_CCA_UB
static DEFINE_HASHTABLE(g_ub_dev_htable, MAX_REALM_DEV_NUM_ORDER);
static DEFINE_SPINLOCK(g_ub_dev_lock);

static LIST_HEAD(g_ub_tect_pages);
static DEFINE_MUTEX(g_ub_tect_pages_lock);

/*
 * Release the shared Realm TECT L2 pages.  The pages outlive the devices and
 * Realms that used them, so they are tracked here instead of in the individual
 * attach paths; a page stays in the list until every reference is gone and RMM
 * has returned it.
 */
void rme_ub_release_tect_pages(void)
{
	struct ub_tect_page *page, *next;

	guard(mutex)(&g_ub_tect_pages_lock);
	list_for_each_entry_safe(page, next, &g_ub_tect_pages, node) {
		if (granule_undelegate_range(virt_to_phys(page->addr), RMI_UB_TECT_L2_BYTES)) {
			pr_warn("Realm TECT L2 page still delegated: %pa\n",
					&(phys_addr_t){virt_to_phys(page->addr)});
			continue;
		}
		free_pages((unsigned long)page->addr, get_order(RMI_UB_TECT_L2_BYTES));
		list_del(&page->node);
		kfree(page);
	}
}
EXPORT_SYMBOL_GPL(rme_ub_release_tect_pages);
#endif

void kvm_complete_dev_op(struct kvm_vcpu *vcpu)
{
	struct kvm_run *run = vcpu->run;
	struct realm_rec *rec = vcpu->arch.rec;

	rec->run->enter.dev_bdf = run->rme_dev.dev_bdf;
	rec->run->enter.vfio_dev = run->rme_dev.vfio_dev;
}

#define MMIO_REG_8_BIT 8
#define MMIO_REG_16_BIT 16
#define MMIO_REG_32_BIT 32
#define MMIO_REG_64_BIT 64

static u8 rme_mmio_read8(unsigned long addr, struct pci_dev *pdev)
{
	unsigned long value;
	int ret;

	ret = rmi_dev_mmio_read(addr, MMIO_REG_8_BIT, &value, pci_dev_id(pdev));
	if (ret) {
		pr_err("rmi_dev_mmio_read error, ret = %d\n", ret);
		return 0;
	}

	return value;
}

static u16 rme_mmio_read16(unsigned long addr, struct pci_dev *pdev)
{
	unsigned long value;
	int ret;

	ret = rmi_dev_mmio_read(addr, MMIO_REG_16_BIT, &value, pci_dev_id(pdev));
	if (ret) {
		pr_err("rmi_dev_mmio_read error, ret = %d\n", ret);
		return 0;
	}

	return value;
}

static u32 rme_mmio_read32(unsigned long addr, struct pci_dev *pdev)
{
	unsigned long value;
	int ret;

	ret = rmi_dev_mmio_read(addr, MMIO_REG_32_BIT, &value, pci_dev_id(pdev));
	if (ret) {
		pr_err("rmi_dev_mmio_read error, ret = %d\n", ret);
		return 0;
	}

	return value;
}

static void rme_mmio_write32(unsigned long addr, unsigned long value,
			     struct pci_dev *pdev)
{
	int ret;

	ret = rmi_dev_mmio_write(addr, MMIO_REG_32_BIT, value, pci_dev_id(pdev));
	if (ret)
		pr_err("rmi_dev_mmio_write error, ret = %d\n", ret);
}

static u64 rme_mmio_read64(unsigned long addr, struct pci_dev *pdev)
{
	unsigned long value;
	int ret;

	ret = rmi_dev_mmio_read(addr, MMIO_REG_64_BIT, &value, pci_dev_id(pdev));
	if (ret) {
		pr_err("rmi_dev_mmio_read error, ret = %d\n", ret);
		return 0;
	}

	return value;
}

static int rme_mmio_write64(unsigned long addr, unsigned long value,
			     struct pci_dev *pdev)
{
	int ret;

	ret = rmi_dev_mmio_write(addr, MMIO_REG_64_BIT, value, pci_dev_id(pdev));
	if (ret)
		pr_err("rmi_dev_mmio_write error, ret = %d\n", ret);
	return ret;
}

static inline u64 get_pci_desc_pbase(struct pci_dev *dev, u16 msi_index)
{
	u64 table_pbase, desc_pbase;
	u32 table_offset;
	u8 bir;

	/* Get the MSI-X table physical address */
	pci_read_config_dword(dev, dev->msix_cap + PCI_MSIX_TABLE, &table_offset);
	bir = (u8)(table_offset & PCI_MSIX_TABLE_BIR);
	table_offset &= PCI_MSIX_TABLE_OFFSET;
	table_pbase = pci_resource_start(dev, bir) + table_offset;

	/* Get the MSI-X entry physical address */
	desc_pbase = table_pbase + msi_index * PCI_MSIX_ENTRY_SIZE;

	return desc_pbase;
}

bool rme_dev_pci_read_msi_msg(struct msi_desc *desc, struct msi_msg *msg)
{
	struct pci_dev *dev = msi_desc_to_pci_dev(desc);
	u64 pbase;

	if (!is_support_rme() || !is_dev_delegated(dev))
		return false;

	pbase = get_pci_desc_pbase(dev, desc->msi_index);

	msg->address_lo = rme_mmio_read32(pbase + PCI_MSIX_ENTRY_LOWER_ADDR, dev);
	msg->address_hi = rme_mmio_read32(pbase + PCI_MSIX_ENTRY_UPPER_ADDR, dev);
	msg->data = rme_mmio_read32(pbase + PCI_MSIX_ENTRY_DATA, dev);

	return true;
}
EXPORT_SYMBOL_GPL(rme_dev_pci_read_msi_msg);

static u64 rme_get_msi_addr(struct msi_desc *desc, struct msi_msg *msg)
{
	struct pci_dev *dev = msi_desc_to_pci_dev(desc);
	u64 addr = (u64)msg->address_lo | ((u64)msg->address_hi << 32);
	u64 iova_rel;
	u64 msi_page_index;
	u64 page_offset;

	if (!addr)
		return addr;

	iova_rel = addr - REALM_MSI_ORIG_IOVA;
	msi_page_index = iova_rel / MSI_PAGE_SIZE;
	page_offset = iova_rel % MSI_PAGE_SIZE;

	return rme_get_msi_iova(&dev->dev, msi_page_index) + page_offset;
}

bool rme_dev_pci_write_msg_msi(struct msi_desc *desc, struct msi_msg *msg)
{
	struct pci_dev *dev = msi_desc_to_pci_dev(desc);
	u64 pbase, msi_addr;
	bool unmasked;
	u32 ctrl;

	if (!is_support_rme() || !is_dev_delegated(dev))
		return false;

	msi_addr = rme_get_msi_addr(desc, msg);

	pbase = get_pci_desc_pbase(dev, desc->msi_index);

	ctrl = desc->pci.msix_ctrl;
	unmasked = !(ctrl & PCI_MSIX_ENTRY_CTRL_MASKBIT);

	rme_mmio_write32(pbase + PCI_MSIX_ENTRY_LOWER_ADDR, lower_32_bits(msi_addr), dev);
	rme_mmio_write32(pbase + PCI_MSIX_ENTRY_UPPER_ADDR, upper_32_bits(msi_addr), dev);
	rme_mmio_write32(pbase + PCI_MSIX_ENTRY_DATA, msg->data, dev);

	if (unmasked && desc->pci.msi_attrib.can_mask)
		rme_mmio_write32(pbase + PCI_MSIX_ENTRY_VECTOR_CTRL, ctrl, dev);

	/* Ensure that the writes are visible in the device */
	rme_mmio_read32(pbase + PCI_MSIX_ENTRY_DATA, dev);

	return true;
}
EXPORT_SYMBOL_GPL(rme_dev_pci_write_msg_msi);

void rme_dev_fix_msi_address(struct msi_desc *desc, struct msi_msg *msg)
{
	struct pci_dev *dev = msi_desc_to_pci_dev(desc);
	u64 msi_addr;

	if (!is_support_rme() || !is_dev_delegated(dev))
		return;

	msi_addr = rme_get_msi_addr(desc, msg);
	msg->address_lo = lower_32_bits(msi_addr);
	msg->address_hi = upper_32_bits(msi_addr);
}
EXPORT_SYMBOL_GPL(rme_dev_fix_msi_address);

bool rme_dev_msix_prepare_msi_desc(struct pci_dev *dev, struct msi_desc *desc)
{
	u64 pbase;

	if (!is_support_rme() || !is_dev_delegated(dev))
		return false;

	pbase = get_pci_desc_pbase(dev, desc->msi_index);

	desc->pci.msix_ctrl = rme_mmio_read32(pbase + PCI_MSIX_ENTRY_VECTOR_CTRL, dev);

	return true;
}
EXPORT_SYMBOL_GPL(rme_dev_msix_prepare_msi_desc);

bool rme_dev_pci_msix_write_vector_ctrl(struct msi_desc *desc, u32 ctrl)
{
	struct pci_dev *dev = msi_desc_to_pci_dev(desc);
	u64 pbase;

	if (!is_support_rme() || !is_dev_delegated(dev))
		return false;

	pbase = get_pci_desc_pbase(dev, desc->msi_index);

	if (desc->pci.msi_attrib.can_mask)
		rme_mmio_write32(pbase + PCI_MSIX_ENTRY_VECTOR_CTRL, ctrl, dev);

	return true;
}
EXPORT_SYMBOL_GPL(rme_dev_pci_msix_write_vector_ctrl);

bool rme_dev_pci_msix_mask(struct msi_desc *desc)
{
	struct pci_dev *dev = msi_desc_to_pci_dev(desc);
	u64 pbase;

	if (!is_support_rme() || !is_dev_delegated(dev))
		return false;

	pbase = get_pci_desc_pbase(dev, desc->msi_index);

	/* Flush write to device */
	rme_mmio_read32(pbase, dev);

	return true;
}
EXPORT_SYMBOL_GPL(rme_dev_pci_msix_mask);

bool rme_dev_msix_mask_all(struct pci_dev *dev, int tsize)
{
	u64 pbase;
	u32 ctrl = PCI_MSIX_ENTRY_CTRL_MASKBIT;
	u16 rw_ctrl;
	int i;

	if (!is_support_rme() || !is_dev_delegated(dev))
		return false;

	pbase = get_pci_desc_pbase(dev, 0);

	if (pci_msi_ignore_mask)
		goto out;

	for (i = 0; i < tsize; i++, pbase += PCI_MSIX_ENTRY_SIZE)
		rme_mmio_write32(pbase + PCI_MSIX_ENTRY_VECTOR_CTRL, ctrl, dev);

out:
	pci_read_config_word(dev, dev->msix_cap + PCI_MSIX_FLAGS, &rw_ctrl);
	rw_ctrl &= ~PCI_MSIX_FLAGS_MASKALL;
	pci_write_config_word(dev, dev->msix_cap + PCI_MSIX_FLAGS, rw_ctrl);

	pcibios_free_irq(dev);
	return true;
}
EXPORT_SYMBOL_GPL(rme_dev_msix_mask_all);

/**
 * rme_mmio_va_to_pa - To convert the virtual address of the mmio space
 * to a physical address, it is necessary to implement this interface
 * because the kernel insterface __pa has an error when converting the
 * physical address of the virtual address of the mmio space
 * @addr:	MMIO virtual address
 */
static u64 rme_mmio_va_to_pa(const void *addr)
{
	uint64_t pa, par_el1;
	unsigned long flags;

	local_irq_save(flags);

	asm volatile(
		"AT S1E1W, %0\n"
		::"r"((uint64_t)(addr))
	);
	isb();
	asm volatile(
		"mrs %0, par_el1\n"
		: "=r"(par_el1)
	);

	local_irq_restore(flags);

	pa = ((uint64_t)(addr) & (PAGE_SIZE - 1)) |
		(par_el1 & ULL(0x000ffffffffff000));

	if (par_el1 & UL(1 << 0)) {
		pr_err("Failed to translate va to pa, return va directly\n");
		return (uint64_t)(addr);
	} else {
		return pa;
	}
}

u32 rme_readl_hook(void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev))
		return rme_mmio_read32(rme_mmio_va_to_pa(addr), pdev);

	return readl(addr);
}
EXPORT_SYMBOL_GPL(rme_readl_hook);

int rme_writeq_hook(u64 val, void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev))
		return rme_mmio_write64(rme_mmio_va_to_pa(addr), val, pdev);

	writeq(val, addr);
	return 0;
}
EXPORT_SYMBOL_GPL(rme_writeq_hook);

u32 rme_read32be_hook(void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev)) {
		u32 t = rme_mmio_read32(rme_mmio_va_to_pa(addr), pdev);

		return cpu_to_be32(t);
	}

	return ioread32be(addr);
}
EXPORT_SYMBOL_GPL(rme_read32be_hook);

u16 rme_read16be_hook(void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev)) {
		u16 t = rme_mmio_read16(rme_mmio_va_to_pa(addr), pdev);

		return cpu_to_be16(t);
	}

	return ioread16be(addr);
}
EXPORT_SYMBOL_GPL(rme_read16be_hook);

u8 rme_read8_hook(void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev))
		return rme_mmio_read8(rme_mmio_va_to_pa(addr), pdev);

	return ioread8(addr);
}
EXPORT_SYMBOL_GPL(rme_read8_hook);

void rme_writel_hook(u32 val, void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev))
		return rme_mmio_write32(rme_mmio_va_to_pa(addr),
			   (u32 __force)__cpu_to_le32(val), pdev);

	writel(val, addr);
}
EXPORT_SYMBOL_GPL(rme_writel_hook);

void __rme_raw_writel_hook(u32 val, void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev)) {
		rme_mmio_write32(rme_mmio_va_to_pa(addr), val, pdev);
		return;
	}
	__raw_writel(val, addr);
}
EXPORT_SYMBOL_GPL(__rme_raw_writel_hook);

void rme_write32be_hook(u32 val, void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev))
		return rme_mmio_write32(rme_mmio_va_to_pa(addr), cpu_to_be32(val), pdev);

	iowrite32be(val, addr);
}
EXPORT_SYMBOL_GPL(rme_write32be_hook);

void rme_lo_hi_writeq_hook(__u64 val, void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev)) {
		rme_mmio_write32(rme_mmio_va_to_pa(addr), (u32)val, pdev);
		rme_mmio_write32(rme_mmio_va_to_pa(addr + 4), (u32)(val >> 32), pdev);
		return;
	}
	lo_hi_writeq(val, addr);
}
EXPORT_SYMBOL_GPL(rme_lo_hi_writeq_hook);

void rme_hi_lo_writeq_hook(__u64 val, void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev)) {
		rme_mmio_write32(rme_mmio_va_to_pa(addr + 4), (u32)(val >> 32), pdev);
		rme_mmio_write32(rme_mmio_va_to_pa(addr), (u32)val, pdev);
		return;
	}
	hi_lo_writeq(val, addr);
}
EXPORT_SYMBOL_GPL(rme_hi_lo_writeq_hook);

u64 rme_lo_hi_readq_hook(void __iomem *addr, struct pci_dev *pdev)
{
	if (is_support_rme() && is_dev_delegated(pdev))
		return rme_mmio_read64(rme_mmio_va_to_pa(addr), pdev);

	return lo_hi_readq(addr);
}
EXPORT_SYMBOL_GPL(rme_lo_hi_readq_hook);

int __rme_iowrite64_copy_hook(void __iomem *to, const void *from,
	size_t count, struct pci_dev *pdev)
{
	int ret = 0;

	if (is_support_rme() && is_dev_delegated(pdev)) {
		u64 __iomem *dst = to;
		const u64 *src = from;
		const u64 *end = src + count;

		while (src < end) {
			ret = rme_mmio_write64(rme_mmio_va_to_pa(dst++), *src++, pdev);
			if (ret)
				break;
		}
		return ret;
	}
	__iowrite64_copy(to, from, count);
	return ret;
}
EXPORT_SYMBOL_GPL(__rme_iowrite64_copy_hook);

bool is_realm_device(struct device *dev, struct device_driver *drv)
{
	if (dev_is_pci(dev) && is_support_rme() &&
		is_dev_delegated(to_pci_dev(dev)) &&
		strcmp(drv->name, "vfio-pci"))
		return true;

	return false;
}
EXPORT_SYMBOL_GPL(is_realm_device);

bool is_dev_ecam_protected(u16 dev_bdf)
{
	unsigned long flags;
	bool is_dev_ecam_protected = false;

	spin_lock_irqsave(&g_dev_protected_lock, flags);
	is_dev_ecam_protected = bitmap_read(g_dev_protected, dev_bdf, 1);
	spin_unlock_irqrestore(&g_dev_protected_lock, flags);

	return is_dev_ecam_protected;
}

/* If device is realm dev, read config need transfer to rmm */
int ccada_pci_generic_config_read(void __iomem *addr, unsigned char bus_num,
				   unsigned int devfn, u32 size, u32 *val)
{
	int ret;
	u16 dev_bdf = PCI_DEVID(bus_num, devfn);
	u64 bits = MMIO_RW_32BITS;
	unsigned long ret_val;

	if (MMIO_RW_8BITS * size <= MMIO_RW_16BITS)
		bits = MMIO_RW_8BITS * size;

	ret = rmi_dev_mmio_read(rme_mmio_va_to_pa(addr), bits, &ret_val, dev_bdf);
	if (ret)
		return ret;
	*val = (u32)ret_val;
	return ret;
}

/* If device is realm dev, write config need transfer to rmm */
int ccada_pci_generic_config_write(void __iomem *addr, unsigned char bus_num,
				    unsigned int devfn, u32 size, u32 val)
{
	u16 dev_bdf = PCI_DEVID(bus_num, devfn);
	u64 bits = MMIO_RW_32BITS;

	if (MMIO_RW_8BITS * size <= MMIO_RW_16BITS)
		bits = MMIO_RW_8BITS * size;

	return rmi_dev_mmio_write(rme_mmio_va_to_pa(addr), bits, val, dev_bdf);
}

#ifdef CONFIG_HISI_CCA_UB
int realm_init_vummu(struct realm *realm, u64 base_ipa, u64 top_ipa)
{
	phys_addr_t rd_pa = 0;
	int ret = 0;
	void *vummu = NULL;
	struct rmi_vummu_create_params *vummu_create_params = NULL;
	phys_addr_t vummu_pa = 0;
	phys_addr_t vummu_create_params_pa;
	u64 ipa, rtt_end = base_ipa;

	if (!is_support_rme())
		return -EOPNOTSUPP;
	if (!realm || !realm->rd)
		return -EINVAL;
	if (realm->ummu_event_spi == 0 || realm->ummu_gerror_spi == 0)
		return 0;
	if (top_ipa <= base_ipa)
		return -EINVAL;
	if ((base_ipa & ~PAGE_MASK) || (top_ipa & ~PAGE_MASK))
		return -EINVAL;

	rd_pa = virt_to_phys(realm->rd);

	vummu = (void *)__get_free_page(GFP_KERNEL);
	if (!vummu)
		return -ENOMEM;

	vummu_pa = virt_to_phys(vummu);
	ret = rmi_granule_delegate(vummu_pa);
	if (ret) {
		pr_warn("%s: rmi_granule_delegate(vummu_pa=%pa) failed: %d\n",
			__func__, &vummu_pa, ret);
		rmi_granule_undelegate(vummu_pa);
		__free_page(vummu);
		return ret;
	}
	/* vummu_pa is now delegated to the realm; every failure below must
	 * undelegate it (err_undelegate), and once the RMM vUMMU object and its
	 * RTTs exist they must be torn down too (err_destroy) -- otherwise those
	 * granules stay realm-owned and leak until RMM is reloaded, and a stale
	 * vUMMU object makes rmi_realm_destroy() fail (see _kvm_destroy_realm).
	 */

	vummu_create_params = (struct rmi_vummu_create_params *)__get_free_page(GFP_KERNEL);
	if (!vummu_create_params) {
		ret = -ENOMEM;
		goto err_undelegate;
	}
	vummu_create_params_pa = virt_to_phys(vummu_create_params);
	vummu_create_params->flags = 0;
	vummu_create_params->reg_base = base_ipa;
	vummu_create_params->reg_top = top_ipa;

	ret = rmi_vummu_create(rd_pa, vummu_pa, vummu_create_params_pa);
	if (ret) {
		pr_warn("%s: rmi_vummu_create(rd=%pa, vummu_pa=%pa) failed: %d\n",
			__func__, &rd_pa, &vummu_pa, ret);
		goto err_undelegate;
	}
	/* Record the handle as soon as the RMM vUMMU object exists -- not only on
	 * full success -- so _kvm_destroy_realm() can always reclaim it as a
	 * backstop if the caller tears the realm down before we finish.
	 */
	realm->vummu_pa = vummu_pa;

	for (ipa = base_ipa; ipa < top_ipa; ipa += PAGE_SIZE) {
		rtt_end = ipa + PAGE_SIZE;
		ret = realm_create_rtt_levels(realm, ipa, get_start_level(realm),
						  RMM_RTT_MAX_LEVEL, NULL);
		if (ret) {
			pr_warn("%s: realm_create_rtt_levels failed at ipa=%#llx: %d\n",
				__func__, ipa, ret);
			goto err_destroy;
		}
		cond_resched();
	}
	ret = rmi_rtt_arch_dev_map(rd_pa, vummu_pa, base_ipa, top_ipa);
	if (ret) {
		pr_warn("%s: rmi_rtt_arch_dev_map(rd=%pa, [%#llx, %#llx)) failed: %d\n",
			__func__, &rd_pa, base_ipa, top_ipa, ret);
		goto err_destroy;
	}
	free_page((unsigned long)vummu_create_params);
	return 0;

err_destroy:
	/* Undo the partially-initialised vUMMU. Tear down the RTT levels we
	 * built for [base_ipa, rtt_end) (safe on a partial tree -- missing RTTs
	 * are skipped), then destroy the RMM vUMMU object before undelegating.
	 */
	if (rtt_end > base_ipa)
		WARN_ON(realm_tear_down_rtt_range(realm, base_ipa, rtt_end));
	realm->vummu_pa = 0;
	WARN_ON(rmi_vummu_destroy(rd_pa, vummu_pa));
err_undelegate:
	WARN_ON(rmi_granule_undelegate(vummu_pa));
	__free_page(vummu);
	if (vummu_create_params)
		free_page((unsigned long)vummu_create_params);
	return ret;
}
#endif

#ifdef CONFIG_HISI_CCA_UB
static int realm_attach_one_ub_dev(u32 eid, u32 bi_eid, phys_addr_t rd_pa, phys_addr_t pummu_pa)
{
	struct rmi_ub_dev_attach_params *params;
	struct ub_tect_page *page;
	phys_addr_t params_pa;
	size_t table_bytes;
	size_t offset;
	phys_addr_t pa;
	int ret;

	/* The request block must be a non-secure granule; only its PA is passed. */
	params = (struct rmi_ub_dev_attach_params *)get_zeroed_page(GFP_KERNEL);
	if (!params)
		return -ENOMEM;
	params_pa = virt_to_phys(params);
	params->eid = eid;
	params->rd = rd_pa;
	params->pummu = pummu_pa;
	params->bi_eid = bi_eid;

	guard(mutex)(&g_ub_tect_pages_lock);
	ret = rmi_ub_dev_attach(params_pa);
	if (ret != RMI_UB_ATTACH_NEED_TABLE || params->required != RMI_UB_TECT_L2_BYTES)
		goto out;

	/* The second call rewrites @required, so keep the size we allocated. */
	table_bytes = params->required;
	page = kzalloc(sizeof(*page), GFP_KERNEL);
	if (!page) {
		ret = -ENOMEM;
		goto out;
	}
	page->addr = (void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO,
					      get_order(table_bytes));
	if (!page->addr) {
		kfree(page);
		ret = -ENOMEM;
		goto out;
	}
	pa = virt_to_phys(page->addr);
	for (offset = 0; offset < table_bytes; offset += GRANULE_DELEGATE_SIZE) {
		ret = rmi_granule_delegate(pa + offset);
		if (ret)
			goto rollback;
	}
	params->table_pa = pa;
	params->table_bytes = table_bytes;
	ret = rmi_ub_dev_attach(params_pa);
	if (params->accepted == RMI_UB_TECT_L2_BYTES) {
		/* RMM owns the page even if a later binding step failed. */
		list_add_tail(&page->node, &g_ub_tect_pages);
		goto out;
	}
rollback:
	/* Only undo the granules actually delegated by this attempt. */
	while (offset) {
		offset -= GRANULE_DELEGATE_SIZE;
		if (rmi_granule_undelegate(pa + offset)) {
			pr_err("Cannot reclaim unused Realm TECT allocation at %pa\n", &pa);
			kfree(page); /* Preserve the allocation if ownership is uncertain. */
			if (!ret)
				ret = -EIO;
			goto out;
		}
	}
	free_pages((unsigned long)page->addr, get_order(table_bytes));
	kfree(page);
out:
	free_page((unsigned long)params);
	return ret;
}

int realm_attach_ub_devs(struct realm *realm)
{
	struct ub_dev_hentry *entry;
	struct ub_attach_request *request, *next;
	LIST_HEAD(requests);
	phys_addr_t rd_pa;
	int bkt, ret = 0;

	if (!realm || !realm->rd)
		return -EINVAL;
	rd_pa = virt_to_phys(realm->rd);

	/* Snapshot device references; allocation/delegation/SMCs must run outside the spinlock. */
	scoped_guard(spinlock, &g_ub_dev_lock) {
		hash_for_each(g_ub_dev_htable, bkt, entry, node) {
			if (entry->da_state != UB_DA_REALM || !entry->kvm ||
				&entry->kvm->arch.realm != realm || !entry->pummu_pa)
				continue;
			request = kzalloc(sizeof(*request), GFP_ATOMIC);
			if (!request) {
				ret = -ENOMEM;
				break;
			}
			request->dev = get_device(entry->dev);
			request->eid = entry->eid;
			request->pummu_pa = entry->pummu_pa;
			list_add_tail(&request->node, &requests);
		}
	}
	list_for_each_entry(request, &requests, node) {
		struct ub_entity *udev = to_ub_entity(request->dev);

		if (ret)
			break;

		/* Keep the physical BI stable across allocation and the retry. */
		guard(mutex)(&udev->instance_lock);
		ret = udev->bi ? realm_attach_one_ub_dev(request->eid, udev->bi->info.eid,
							 rd_pa, request->pummu_pa) : -ENODEV;
		if (ret) {
			pr_err("Realm UB attach failed eid=%u: %d\n", request->eid, ret);
			break;
		}
		request->attached = true;
	}

	/*
	 * Roll back the devices this attempt already attached, mirroring
	 * realm_attach_devs().  This has to happen before kvm_destroy_realm():
	 * once the RD is undelegated RMM's ummu_dev_unbind() can no longer find
	 * it, and the vfio close_device path runs too late to reclaim the
	 * realm-bank TECTE and TECT L2 granules.
	 */
	if (ret) {
		list_for_each_entry(request, &requests, node) {
			if (!request->attached)
				continue;
			if (rmi_ub_dev_detach(request->eid))
				pr_err("Realm UB detach rollback failed eid=%u\n",
				       request->eid);
		}
	}

	list_for_each_entry_safe(request, next, &requests, node) {
		put_device(request->dev);
		list_del(&request->node);
		kfree(request);
	}
	return ret;
}
EXPORT_SYMBOL_GPL(realm_attach_ub_devs);
#endif /* CONFIG_HISI_CCA_UB */

#ifdef CONFIG_HISI_CCA_UB
int realm_hisi_ccada_ub_iova_to_ipa(struct kvm *kvm, struct arm_rme_ub_iova_to_ipa *args)
{
	unsigned long ipa = 0;
	int ret;

	if (kvm_realm_state(kvm) != REALM_STATE_ACTIVE)
		return -EAGAIN;

	ret = rmi_vummu_pte_iova_to_ipa(args->eid, args->tid, args->iova, &ipa);
	if (ret)
		return RMI_RETURN_STATUS(ret) == RMI_ERROR_REALM ? -EAGAIN : -EINVAL;

	args->ipa = ipa;
	return 0;
}
#endif

#ifdef CONFIG_HISI_CCA_UB
static struct ub_dev_hentry *ub_dev_hentry_get(struct device *dev)
{
	struct ub_dev_hentry *entry;

	lockdep_assert_held(&g_ub_dev_lock);

	hash_for_each_possible(g_ub_dev_htable, entry, node, (u64)dev) {
		if (entry->dev == dev)
			return entry;
	}
	return NULL;
}

bool is_ub_dev_realm(struct device *dev)
{
	struct ub_dev_hentry *entry;

	if (!dev || !is_support_rme())
		return false;
	guard(spinlock)(&g_ub_dev_lock);

	entry = ub_dev_hentry_get(dev);
	return entry != NULL && entry->da_state == UB_DA_REALM;
}
EXPORT_SYMBOL_GPL(is_ub_dev_realm);

static int rme_ub_dev_mode_init_normal(struct ub_dev_hentry *entry)
{
	int ret = 0;

	switch (entry->da_state) {
	case UB_DA_NONE:
		entry->da_state = UB_DA_NORMAL;
		fallthrough;
	case UB_DA_NORMAL:
		entry->ref_cnt++;
		break;
	case UB_DA_REALM:
		pr_warn_ratelimited("Failed to assign device, state is %u\n",
			entry->da_state);
		ret = -EBUSY;
		break;
	default:
		pr_warn_ratelimited("Invalid assigned state %u\n", entry->da_state);
		ret = -EINVAL;
		break;
	}

	return ret;
}

/*
 * Advance the per-device state machine for a realm assignment.  Caller must
 * hold g_ub_dev_lock.  On the 0->1 reference edge *need_delegate is set so the
 * caller issues the delegate SMC *after* dropping the lock (the EL3/RMM call is
 * long and must not run under a spinlock).
 */
static int rme_ub_dev_mode_init_realm(struct ub_dev_hentry *entry, bool *need_delegate)
{
	int ret = 0;

	switch (entry->da_state) {
	case UB_DA_NONE:
		entry->da_state = UB_DA_REALM;
		fallthrough;
	case UB_DA_REALM:
		entry->ref_cnt++;
		break;
	case UB_DA_NORMAL:
		pr_warn_ratelimited("Failed to assign device, state is %u\n",
			entry->da_state);
		ret = -EBUSY;
		break;
	default:
		pr_warn_ratelimited("Invalid assigned state %u\n", entry->da_state);
		ret = -EINVAL;
		break;
	}

	if (!ret && entry->ref_cnt == 1)
		*need_delegate = true;

	return ret;
}

int rme_ub_dev_mode_init(struct ub_entity *udev, struct kvm *kvm)
{
	struct ub_dev_hentry *udev_entry;
	struct ub_dev_hentry *spare;
	struct ubrt_fwnode *fw;
	phys_addr_t pummu_pa;
	bool need_delegate = false;
	bool is_realm;
	int ret;

	if (!is_support_rme())
		return -EOPNOTSUPP;
	if (!udev || !kvm)
		return -EINVAL;

	if (!udev->ubc)
		return -ENODEV;

	/* Resolve the physical UMMU from the controller's UBRT mapping. */
	fw = ubrt_fwnode_get_by_idx(udev->ubc->attr.ummu_map, UBRT_UMMU);
	if (!fw || !fw->ubrt_node)
		return -ENODEV;

	pummu_pa = ((struct ummu_node *)fw->ubrt_node)->base_addr;
	if (!pummu_pa)
		return -ENODEV;

	if (!dev_is_ub(&udev->dev)) {
		pr_err("%s: dev(%pK) is not a ub device\n", __func__, &udev->dev);
		return -ENODEV;
	}

	is_realm = kvm_is_realm(kvm);

	/*
	 * kzalloc(GFP_KERNEL) may sleep, so the spare entry is allocated before
	 * taking g_ub_dev_lock.  It is published under the lock only when no
	 * entry exists yet, and freed again if a concurrent caller won the race.
	 */
	spare = kzalloc(sizeof(*spare), GFP_KERNEL);
	if (!spare)
		return -ENOMEM;
	spare->dev = &udev->dev;
	spare->ref_cnt = 0;
	spare->da_state = UB_DA_NONE;

	/* Mutate the refcount/state under the lock; keep the SMC outside it. */
	scoped_guard(spinlock, &g_ub_dev_lock) {
		udev_entry = ub_dev_hentry_get(&udev->dev);
		if (!udev_entry) {
			udev_entry = spare;
			spare = NULL;
			hash_add(g_ub_dev_htable, &udev_entry->node, (u64)&udev->dev);
		}
		udev_entry->dev = &udev->dev;
		udev_entry->kvm = kvm;
		udev_entry->eid = udev->eid;
		udev_entry->pummu_pa = pummu_pa;

		if (is_realm)
			ret = rme_ub_dev_mode_init_realm(udev_entry, &need_delegate);
		else
			ret = rme_ub_dev_mode_init_normal(udev_entry);
	}
	kfree(spare);

	if (ret || !need_delegate)
		return ret;

	ret = rmi_ub_dev_delegate(udev->eid);
	if (ret) {
		/* roll back the state we took the 0->1 edge on */
		scoped_guard(spinlock, &g_ub_dev_lock) {
			udev_entry->ref_cnt = 0;
			udev_entry->da_state = UB_DA_NONE;
		}
		return -ENXIO;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(rme_ub_dev_mode_init);

/*
 * Drop one realm reference.  Caller must hold g_ub_dev_lock.  On the 1->0 edge
 * the state is cleared and *need_undelegate is set so the caller issues the
 * undelegate SMC after dropping the lock (the EL3/RMM call must not run under a
 * spinlock).
 */
static int rme_ub_dev_mode_exit_realm(struct ub_dev_hentry *entry, bool *need_undelegate)
{
	if (entry->da_state != UB_DA_REALM)
		return -ENXIO;

	if (--entry->ref_cnt == 0) {
		entry->da_state = UB_DA_NONE;
		*need_undelegate = true;
	}

	return 0;
}

static int rme_ub_dev_mode_exit_normal(struct ub_dev_hentry *entry)
{
	if (entry->da_state != UB_DA_NORMAL)
		return -ENXIO;

	if (--entry->ref_cnt == 0)
		entry->da_state = UB_DA_NONE;

	return 0;
}

int rme_ub_dev_mode_exit(struct ub_entity *udev, struct kvm *kvm)
{
	struct ub_dev_hentry *udev_entry;
	bool need_undelegate = false;
	int ret;

	if (!udev || !kvm)
		return -EINVAL;

	/* Mutate the refcount/state under the lock; keep the SMC outside it. */
	scoped_guard(spinlock, &g_ub_dev_lock) {
		udev_entry = ub_dev_hentry_get(&udev->dev);
		if (!udev_entry || !udev_entry->ref_cnt || udev_entry->kvm != kvm)
			return -ENXIO;

		if (kvm_is_realm(kvm))
			ret = rme_ub_dev_mode_exit_realm(udev_entry, &need_undelegate);
		else
			ret = rme_ub_dev_mode_exit_normal(udev_entry);
	}

	/*
	 * Undelegate the entity back to the host on the 1->0 edge.  The RMM
	 * return is best-effort here: the device is already marked released and
	 * host reclaim is also enforced by the vUMMU/TECTE teardown, so a buggy
	 * EL3 EE switch-back must not wedge teardown.
	 */
	if (!ret && need_undelegate) {
		ret = rmi_ub_dev_detach(udev->eid);
		if (ret) {
			/* Keep the FE in Realm EE if cache teardown has not completed. */
			scoped_guard(spinlock, &g_ub_dev_lock) {
				udev_entry->ref_cnt = 1;
				udev_entry->da_state = UB_DA_REALM;
			}
			return ret;
		}
		rmi_ub_dev_undelegate(udev->eid);
	}

	return ret;
}
EXPORT_SYMBOL_GPL(rme_ub_dev_mode_exit);

int kvm_rme_assign_ub_device(struct ub_entity *uent, struct kvm *kvm)
{
	if (!is_support_rme() || !uent || !kvm)
		return -EINVAL;

	if (!kvm_is_realm(kvm))
		return 0;

	return rme_ub_dev_mode_init(uent, kvm);
}
EXPORT_SYMBOL_GPL(kvm_rme_assign_ub_device);

int kvm_rme_unassign_ub_device(struct ub_entity *uent, struct kvm *kvm)
{
	if (!is_support_rme() || !uent || !kvm)
		return -EINVAL;

	if (!kvm_is_realm(kvm))
		return 0;

	return rme_ub_dev_mode_exit(uent, kvm);
}
EXPORT_SYMBOL_GPL(kvm_rme_unassign_ub_device);

void rme_ub_dev_fix_msi_address(struct msi_desc *desc, struct msi_msg *msg)
{
	u64 msi_addr;

	if (!is_support_rme() || !is_ub_dev_realm(desc->dev))
		return;

	msi_addr = rme_get_msi_addr(desc, msg);
	msg->address_lo = lower_32_bits(msi_addr);
	msg->address_hi = upper_32_bits(msi_addr);
}
EXPORT_SYMBOL_GPL(rme_ub_dev_fix_msi_address);

void kvm_complete_ub_dev_op(struct kvm_vcpu *vcpu)
{
	struct kvm_run *run = vcpu->run;
	struct realm_rec *rec = vcpu->arch.rec;

	rec->run->enter.ub_phys_eid_lo = run->ub_dev.phys_eid_lo;
	rec->run->enter.ub_phys_eid_hi = run->ub_dev.phys_eid_hi;
	rec->run->enter.ub_is_realm = run->ub_dev.is_realm;
	rec->run->enter.vfio_dev = run->ub_dev.vfio_dev;
}
#endif /* CONFIG_HISI_CCA_UB */

/*
 * Create the per-realm vSMMU object and map its register window into the
 * realm's stage-2 tables. Only the vSMMU RMM model needs this; a legacy RMM
 * runs plain device passthrough with no vSMMU IPA window.
 */
int realm_init_vsmmu(struct realm *realm)
{
	phys_addr_t rd_pa = 0;
	phys_addr_t vsmmu_pa = 0;
	phys_addr_t vsmmu_create_params_pa;
	void *vsmmu = NULL;
	struct VsmmuCreateParams *vsmmu_create_params = NULL;
	const u64 base_ipa = 0x09050000;
	const u64 top_ipa = base_ipa + 0x20000;
	u64 ipa, rtt_end = base_ipa;
	int ret = 0;

	if (!realm || !realm->rd)
		return -EINVAL;

	if (!rmm_supports_vsmmu())
		return 0;

	/*
	 * userspace only sends ARM_RME_CONFIG_VSMMU_IRQS when QEMU runs with
	 * iommu=smmuv3. Without it both SPIs stay zero, which means "plain
	 * passthrough", not "use the default SPIs": creating a vSMMU then gives
	 * the realm a window its guest is not built to drive.
	 */
	if (realm->event_spi == 0 || realm->gerror_spi == 0)
		return 0;

	rd_pa = virt_to_phys(realm->rd);

	vsmmu = (void *)__get_free_page(GFP_KERNEL);
	if (!vsmmu)
		return -ENOMEM;

	vsmmu_pa = virt_to_phys(vsmmu);
	ret = rmi_granule_delegate(vsmmu_pa);
	if (ret) {
		__free_page(vsmmu);
		return ret;
	}
	/*
	 * vsmmu_pa is now delegated to the realm; every failure below must
	 * undelegate it (err_undelegate), and once the RMM vSMMU object and its
	 * RTTs exist they must be torn down too (err_destroy) -- otherwise those
	 * granules stay realm-owned and leak until RMM is reloaded, and a stale
	 * vSMMU object makes rmi_realm_destroy() fail (see _kvm_destroy_realm).
	 */

	vsmmu_create_params = (struct VsmmuCreateParams *)__get_free_page(GFP_KERNEL);
	if (!vsmmu_create_params) {
		ret = -ENOMEM;
		goto err_undelegate;
	}
	vsmmu_create_params_pa = virt_to_phys(vsmmu_create_params);
	vsmmu_create_params->flags = 0;
	vsmmu_create_params->reg_base = base_ipa;
	vsmmu_create_params->reg_top = top_ipa;

	ret = rmi_vsmmu_create(rd_pa, vsmmu_pa, vsmmu_create_params_pa);
	if (ret)
		goto err_undelegate;
	/* Record the handle as soon as the RMM vSMMU object exists -- not only
	 * on full success -- so _kvm_destroy_realm() can always reclaim it as a
	 * backstop if the caller tears the realm down before we finish.
	 */
	realm->vsmmu_pa = vsmmu_pa;

	for (ipa = base_ipa; ipa < top_ipa; ipa += PAGE_SIZE) {
		rtt_end = ipa + PAGE_SIZE;
		ret = realm_create_rtt_levels(realm, ipa,
					      get_start_level(realm),
					      RMM_RTT_MAX_LEVEL, NULL);
		if (ret) {
			pr_warn("%s: realm_create_rtt_levels failed at ipa=%#llx: %d\n",
				__func__, ipa, ret);
			goto err_destroy;
		}
		cond_resched();
	}

	ret = rmi_rtt_arch_dev_map(rd_pa, vsmmu_pa, base_ipa, top_ipa);
	if (ret)
		goto err_destroy;

	free_page((unsigned long)vsmmu_create_params);
	return 0;

err_destroy:
	/* Undo the partially-initialised vSMMU: tear down the RTT levels we
	 * built for [base_ipa, rtt_end) (safe on a partial tree -- missing RTTs
	 * are skipped), then destroy the RMM vSMMU object before undelegating.
	 */
	if (rtt_end > base_ipa)
		WARN_ON(realm_tear_down_rtt_range(realm, base_ipa, rtt_end));
	realm->vsmmu_pa = 0;
	WARN_ON(rmi_vsmmu_destroy(rd_pa, vsmmu_pa));
err_undelegate:
	WARN_ON(rmi_granule_undelegate(vsmmu_pa));
	__free_page(vsmmu);
	if (vsmmu_create_params)
		free_page((unsigned long)vsmmu_create_params);
	return ret;
}

/*
 * Translate a host device IOVA to the realm IPA through the PSMMU page
 * tables owned by the RMM.
 *
 * Returns 0 and fills @args->ipa on success, -EAGAIN while the realm is not
 * yet ACTIVE so userspace can retry, and a negative errno when the
 * translation fails.  Keeping the IPA in the argument block instead of the
 * return value leaves room for the full 64-bit IPA.
 */
int realm_hisi_ccada_iova_to_ipa(struct kvm *kvm, struct arm_rme_pte_iova_to_ipa *args)
{
	unsigned long ipa;
	int ret;

	if (kvm_realm_state(kvm) != REALM_STATE_ACTIVE)
		return -EAGAIN;

	ret = rmi_psmmu_pte_iova_to_ipa(args->host_dev_bdf, args->iova, &ipa);
	if (ret)
		return RMI_RETURN_STATUS(ret) == RMI_ERROR_REALM ? -EAGAIN : -EINVAL;

	args->ipa = ipa;
	return 0;
}
