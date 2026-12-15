// SPDX-License-Identifier: GPL-2.0-only
/*
 * HYGON Memory Encryption Support
 *
 * Copyright (C) 2024 Hygon Info Technologies Ltd.
 *
 * Author: Liyang Han <hanliyang@hygon.cn>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */

#define DISABLE_BRANCH_PROFILING

#include <linux/cc_platform.h>
#include <linux/mem_encrypt.h>
#include <linux/printk.h>
#include <linux/init.h>
#include <linux/memblock.h>
#include <linux/cma.h>
#include <linux/minmax.h>
#include <linux/sysfs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/atomic.h>
#include <asm/io.h>
#include <asm/cacheflush.h>
#include <asm/set_memory.h>
#include <asm/csv.h>
#include <asm/processor-hygon.h>

/*
 * CSV migration memory definition.
 * 520MB = 256MB * 2 + 4MB * 2
 */
#define CSV_MIGRATION_MEM_ALIGN		(64ULL << 20)
#define CSV_MIGRATION_MEM_SIZE		(520ULL << 20)
#define CSV_MIGRATION_TRANSFER_SIZE	(256ULL << 20)
#define CSV_MIGRATION_TRANSFER_NUM	2
#define CSV_MIGRATION_GENERAL_SIZE	(4ULL << 20)
#define CSV_MIGRATION_GENERAL_NUM	2

static u32 vendor_ebx __section(".data");
static u32 vendor_ecx __section(".data");
static u32 vendor_edx __section(".data");

void print_hygon_cc_feature_info(void)
{
	/* Secure Memory Encryption */
	if (cc_platform_has(CC_ATTR_HOST_MEM_ENCRYPT)) {
		/*
		 * HYGON SME is mutually exclusive with any of the
		 * HYGON CSV features below.
		 */
		pr_info(" HYGON SME");
		return;
	}

	/* Secure Encrypted Virtualization */
	if (cc_platform_has(CC_ATTR_GUEST_MEM_ENCRYPT))
		pr_info(" HYGON CSV");

	/* Encrypted Register State */
	if (cc_platform_has(CC_ATTR_GUEST_STATE_ENCRYPT))
		pr_info(" HYGON CSV2");

	if (csv3_active())
		pr_info(" HYGON CSV3");
}

/*
 * Check whether host supports CSV3 in hygon platform.
 * Called in the guest, it always returns false.
 */
static bool __init __maybe_unused csv3_check_cpu_support(void)
{
	unsigned int eax, ebx, ecx, edx;
	unsigned long me_mask;
	u64 msr;
	bool csv3_enabled;

	if (!is_x86_vendor_hygon())
		return false;

	if (sev_status)
		return false;

	/* Check for the SME/CSV support leaf */
	eax = 0x80000000;
	ecx = 0;
	native_cpuid(&eax, &ebx, &ecx, &edx);
	if (eax < 0x8000001f)
		return false;

#define HYGON_SME_BIT	BIT(0)
#define HYGON_CSV3_BIT	BIT(30)
	/*
	 * Check for the CSV feature:
	 * CPUID Fn8000_001F[EAX]
	 * - Bit 0  - SME support
	 * - Bit 1  - CSV support
	 * - Bit 3  - CSV2 support
	 * - Bit 30 - CSV3 support
	 */
	eax = 0x8000001f;
	ecx = 0;
	native_cpuid(&eax, &ebx, &ecx, &edx);
	if (!(eax & HYGON_SME_BIT))
		return false;

	csv3_enabled = !!(eax & HYGON_CSV3_BIT);

	me_mask = 1UL << (ebx & 0x3f);

	/* No SME if Hypervisor bit is set */
	eax = 1;
	ecx = 0;
	native_cpuid(&eax, &ebx, &ecx, &edx);
	if (ecx & BIT(31))
		return false;

	/* For SME, check the SYSCFG MSR */
	msr = __rdmsr(MSR_K8_SYSCFG);
	if (!(msr & MSR_K8_SYSCFG_MEM_ENCRYPT))
		return false;

	return !!me_mask && csv3_enabled;
}

/* csv3_active() indicate whether the guest is protected by CSV3 */
bool csv3_active(void)
{
	if (vendor_ebx == 0 || vendor_ecx == 0 || vendor_edx == 0) {
		u32 eax = 0;

		native_cpuid(&eax, &vendor_ebx, &vendor_ecx, &vendor_edx);
	}

	/* HygonGenuine */
	if (vendor_ebx == CPUID_VENDOR_HygonGenuine_ebx &&
	    vendor_ecx == CPUID_VENDOR_HygonGenuine_ecx &&
	    vendor_edx == CPUID_VENDOR_HygonGenuine_edx)
		return !!(sev_status & MSR_CSV3_ENABLED);
	else
		return false;
}
EXPORT_SYMBOL_GPL(csv3_active);

/* Common CSV3 memory protection macros */
#define NUM_SMR_ENTRIES			(8 * 1024)
#define MIN_SMR_ENTRY_SHIFT		23
#define CSV_SMR_INFO_SIZE		(nr_node_ids * sizeof(struct csv_mem))
#define CSV_SMCR_MAX_ENTRIES		64 /* 16GB SMCR */
/* CSV3 CMA macros */
#define CSV_CMA_SHIFT			PUD_SHIFT
#define CSV_CMA_SIZE			(1 << CSV_CMA_SHIFT)
#define MAX_CSV_CMA_PCT			95
#define CSV_CMA_AREAS			2458
/* CSV3 1G hugetlb macros */
#define DEFAULT_MAX_CSV_NUMBER		113 /* This is an empirical value */

/**
 * An array of Secure Memory Regions (SMRs), where each entry records a physical
 * address range within a NUMA node that will be managed by hardware.
 * Each NUMA node has at most one entry, and NUMA nodes without physical memory
 * are not included in the array.
 */
struct csv_mem *csv_smr;
EXPORT_SYMBOL_GPL(csv_smr);
/* Number of entries in the @csv_smr array */
unsigned int csv_smr_num;
EXPORT_SYMBOL_GPL(csv_smr_num);
/**
 * The kernel cmdline parameter 'csv_smcr_size=<N><k|K|m|M|g|G>' can be used to
 * reserve memory for CSV3 VM NPT on the host platform. When this parameter is
 * specified, the kernel reserves physical memory of the given size. These
 * reserved memory are described by @csv_smcr.
 * Optional when CSV3 private memory is allocated from CSV-CMA.
 * Required when CSV3 private memory is allocated from 1G hugetlb pages.
 */
struct csv_mem *csv_smcr;
EXPORT_SYMBOL_GPL(csv_smcr);
/* Number of entries in the @csv_smcr array */
unsigned int csv_smcr_num;
EXPORT_SYMBOL_GPL(csv_smcr_num);
/**
 * @csv_cma_pct specifies the percentage of total system memory to be managed by
 * CMA, while the @csv_cma_size specifies the absolute size of CMA-managed
 * memory.
 * These values can be set via the mutually exclusive kernel cmdline parameter:
 *   - 'csv_mem_percentage=<N>' sets @csv_cma_pct
 *   - 'csv_mem_size=<N><k|K|m|M|g|G>' sets @csv_cma_size.
 * Required when the CSV3 private memory is allocated from CSV-CMA.
 */
static unsigned char csv_cma_pct;
static unsigned long csv_cma_size;
/**
 * Number of CSV3 VMs that the system is intended to support.
 * The kernel cmdline parameter 'csv_use_hugetlb=<N>' specify the value of
 * @csv_use_hugetlb.
 * Required when CSV3 private memory is allocated from 1G hugetlb pages.
 */
static unsigned int csv_use_hugetlb;
/**
 * When CSV3 private memory is allocated from 1G hugetlb, metadata blocks are
 * reserved for per-VM VMSAs.
 * The @csv_use_hugetlb indicates how many metadata blocks to reserve.
 */
struct csv_metadata {
	struct list_head list;
	unsigned long hpa;
	bool used;
};
static LIST_HEAD(csv_metadata_list);
DEFINE_SPINLOCK(csv_metadata_lock);
DEFINE_SPINLOCK(csv_migration_lock);

struct csv_migration_data {
	phys_addr_t mem_paddr;

	/* 256MB block size for transfer buffer. */
	phys_addr_t transfer_buf_paddr;
	u64 transfer_buf_size;
	u64 transfer_bitmap;

	/* 16MB block size for general buffer. */
	phys_addr_t general_buf_paddr;
	u64 general_buf_size;
	u64 general_bitmap;
};

static struct csv_migration_data csv_migration_mem;

/**
 * The memory unit size managed by the hardware. Do not confuse this with
 * @csv_smr or @csv_smr_num.
 */
static unsigned int smr_entry_shift;

#ifdef CONFIG_SYSFS

/**
 * Global counters exposed via /sys/kernel/csv3/meminfo. Updated
 * atomically during VM creation/destruction.
 *
 * csv3_npt_size: total size of NPT tables allocated.
 * csv3_pri_mem: total private memory allocated for CSV guests.
 * csv3_meta: metadata overhead for CSV memory regions.
 * csv3_shared_mem: size of all the CSV3 VMs' shared memory.
 */
atomic_long_t csv3_npt_size = ATOMIC_LONG_INIT(0);
EXPORT_SYMBOL_GPL(csv3_npt_size);

atomic_long_t csv3_pri_mem = ATOMIC_LONG_INIT(0);
EXPORT_SYMBOL_GPL(csv3_pri_mem);

unsigned long csv3_meta;
EXPORT_SYMBOL_GPL(csv3_meta);

atomic_long_t csv3_shared_mem[MAX_NUMNODES];
EXPORT_SYMBOL_GPL(csv3_shared_mem);

#endif	/* CONFIG_SYSFS */

static int __init cmdline_parse_csv_cma_size(char *str)
{
	unsigned long size;
	char *endp;

	if (str) {
		size = memparse(str, &endp);
		csv_cma_size = size;
		if (!csv_cma_size)
			csv_cma_pct = 0;
	}

	return 0;
}
early_param("csv_mem_size", cmdline_parse_csv_cma_size);

static int __init cmdline_parse_csv_cma_pct(char *str)
{
	unsigned char percentage;
	int ret;

	if (!str)
		return 0;

	ret = kstrtou8(str, 10, &percentage);
	if (!ret) {
		csv_cma_pct = min_t(unsigned char, percentage, MAX_CSV_CMA_PCT);
		if (csv_cma_pct != percentage)
			pr_warn("csv_mem_percentage is limited to %d.\n",
				MAX_CSV_CMA_PCT);
	} else {
		/* Disable CSV CMA. */
		csv_cma_pct = 0;
		pr_err("csv_mem_percentage is invalid. [0 - %d] is expected.\n",
		       MAX_CSV_CMA_PCT);
	}

	return ret;
}
early_param("csv_mem_percentage", cmdline_parse_csv_cma_pct);

bool cc_platform_has_csv3(void)
{
	return csv3_active();
}

static int __init cmdline_parse_csv_smcr_size(char *str)
{
	unsigned long size;
	char *endp;

	if (str) {
		size = memparse(str, &endp);
		if (size) {
			csv_smcr_num = size >> CSV_MR_ALIGN_BITS;
			if (csv_smcr_num < 2) {
				csv_smcr_num = 0;
				pr_err("CSV-SMCR: csv_smcr_size must be >= 512MB\n");
			}
			if (csv_smcr_num > CSV_SMCR_MAX_ENTRIES) {
				csv_smcr_num = CSV_SMCR_MAX_ENTRIES;
				pr_warn("CSV-SMCR: csv_smcr_size is limited to 16GB\n");
			}
		} else
			pr_err("CSV-SMCR: csv_smcr_size is invalid\n");
	}

	return 0;
}
early_param("csv_smcr_size", cmdline_parse_csv_smcr_size);

static int __init cmdline_parse_csv_use_hugetlb(char *str)
{
	unsigned int count, limit = 0;
	int ret;

	if (!str) {
		csv_use_hugetlb = DEFAULT_MAX_CSV_NUMBER;
		return 0;
	}

	if (is_x86_vendor_hygon() && boot_cpu_data.x86_model >= 0x4)
		limit = 500;

	ret  = kstrtou32(str, 10, &count);
	if (!ret) {
		if (limit < count) {
			pr_info("csv_use_hugetlb is limited to %d\n", limit);
			count = limit;
		}
		csv_use_hugetlb = count;
	} else {
		/* Disable CSV hugetlb. */
		csv_use_hugetlb = 0;
		pr_err("csv_use_hugetlb is invalid. [0 - %d] is expected.\n", limit);
	}

	return ret;
}
early_param("csv_use_hugetlb", cmdline_parse_csv_use_hugetlb);

static void csv_set_smr_entry_shift(unsigned int shift)
{
	smr_entry_shift = max_t(unsigned int, shift, MIN_SMR_ENTRY_SHIFT);
	pr_info("CSV: SMR entry size is 0x%x\n", 1 << smr_entry_shift);
}

unsigned int csv_get_smr_entry_shift(void)
{
	return smr_entry_shift;
}
EXPORT_SYMBOL_GPL(csv_get_smr_entry_shift);

static void __init csv_smcr_free_mem(void)
{
	unsigned int i;

	if (!csv_smcr || !csv_smcr_num)
		return;

	for (i = 0; i < csv_smcr_num; i++) {
		if (csv_smcr[i].start && csv_smcr[i].size) {
			memblock_free(csv_smcr[i].start, csv_smcr[i].size);
			pr_info("CSV-SMCR: free mem - paddr 0x%016llx, size 0x%016llx\n",
				csv_smcr[i].start, csv_smcr[i].size);
		}
	}

	if (csv_smcr) {
		memblock_free(virt_to_phys(csv_smcr),
			      sizeof(struct csv_mem) * csv_smcr_num);
		csv_smcr = NULL;
		csv_smcr_num = 0;
	}
}

static void __init csv_migration_reserve_mem(void)
{
	if (CSV_MIGRATION_TRANSFER_SIZE * CSV_MIGRATION_TRANSFER_NUM +
	    CSV_MIGRATION_GENERAL_SIZE * CSV_MIGRATION_GENERAL_NUM > CSV_MIGRATION_MEM_SIZE)
	    return;

	csv_migration_mem.mem_paddr = memblock_phys_alloc_try_nid(CSV_MIGRATION_MEM_SIZE,
								CSV_MIGRATION_MEM_ALIGN,
								NUMA_NO_NODE);
	if (csv_migration_mem.mem_paddr) {
		csv_migration_mem.transfer_buf_paddr = csv_migration_mem.mem_paddr;
		csv_migration_mem.transfer_bitmap = 0ULL;
		csv_migration_mem.transfer_buf_size = CSV_MIGRATION_TRANSFER_SIZE *
						      CSV_MIGRATION_TRANSFER_NUM;

		csv_migration_mem.general_buf_paddr = csv_migration_mem.mem_paddr +
						      csv_migration_mem.transfer_buf_size;
		csv_migration_mem.general_bitmap = 0ULL;
		csv_migration_mem.general_buf_size = CSV_MIGRATION_GENERAL_SIZE *
						     CSV_MIGRATION_GENERAL_NUM;

		pr_info("CSV-MIGRATION: reserve mem  - paddr 0x%016llx, size 0x%016llx\n",
			csv_migration_mem.mem_paddr, CSV_MIGRATION_MEM_SIZE);

		pr_info("CSV-MIGRATION: transfer mem - paddr 0x%016llx, size 0x%016llx\n",
			csv_migration_mem.transfer_buf_paddr,
			csv_migration_mem.transfer_buf_size);

		pr_info("CSV-MIGRATION: general mem  - paddr 0x%016llx, size 0x%016llx\n",
			csv_migration_mem.general_buf_paddr,
			csv_migration_mem.general_buf_size);
	} else
		pr_err("CSV-MIGRATION: Fail to reserve memory\n");
}

int csv_alloc_migration_transfer_mem(phys_addr_t *paddr, u64 *size)
{
	phys_addr_t hpa = 0;
	int ret = -EBUSY;
	u64 i = 0;

	if (!csv_migration_mem.transfer_buf_paddr ||
	    !csv_migration_mem.transfer_buf_size ||
	    !csv_migration_mem.mem_paddr)
		return -ENOMEM;

	spin_lock(&csv_migration_lock);

	for (i = 0; i < CSV_MIGRATION_TRANSFER_NUM; i++) {
		if (!((1ull << i) & csv_migration_mem.transfer_bitmap)) {
			hpa = csv_migration_mem.transfer_buf_paddr +
				i * CSV_MIGRATION_TRANSFER_SIZE;
			csv_migration_mem.transfer_bitmap |= (1ull << i);
			ret = 0;
			break;
		}
	}

	spin_unlock(&csv_migration_lock);

	if (paddr)
		*paddr = hpa;

	if (size)
		*size = hpa ? CSV_MIGRATION_TRANSFER_SIZE : 0;

	return ret;
}
EXPORT_SYMBOL_GPL(csv_alloc_migration_transfer_mem);

void csv_free_migration_transfer_mem(phys_addr_t paddr)
{
	u64 i = 0;

	if (!csv_migration_mem.transfer_buf_paddr ||
	    !csv_migration_mem.transfer_buf_size ||
	    !csv_migration_mem.mem_paddr)
		return;

	if (paddr < csv_migration_mem.transfer_buf_paddr ||
	    paddr >= (csv_migration_mem.transfer_buf_paddr + csv_migration_mem.transfer_buf_size))
		return;

	i = (paddr - csv_migration_mem.transfer_buf_paddr) / CSV_MIGRATION_TRANSFER_SIZE;

	spin_lock(&csv_migration_lock);
	csv_migration_mem.transfer_bitmap &= ~(1ull << i);
	spin_unlock(&csv_migration_lock);
}
EXPORT_SYMBOL_GPL(csv_free_migration_transfer_mem);

int csv_alloc_migration_general_mem(phys_addr_t *paddr, u64 *size)
{
	phys_addr_t hpa = 0;
	int ret = -EBUSY;
	u64 i = 0;

	if (!csv_migration_mem.general_buf_paddr ||
	    !csv_migration_mem.general_buf_size ||
	    !csv_migration_mem.mem_paddr)
		return -ENOMEM;

	spin_lock(&csv_migration_lock);

	for (i = 0; i < CSV_MIGRATION_GENERAL_NUM; i++) {
		if (!((1ull << i) & csv_migration_mem.general_bitmap)) {
			hpa = csv_migration_mem.general_buf_paddr + i * CSV_MIGRATION_GENERAL_SIZE;
			csv_migration_mem.general_bitmap |= (1ull << i);
			ret = 0;
			break;
		}
	}

	spin_unlock(&csv_migration_lock);

	if (paddr)
		*paddr = hpa;

	if (size)
		*size = hpa ? CSV_MIGRATION_GENERAL_SIZE : 0;

	return ret;
}
EXPORT_SYMBOL_GPL(csv_alloc_migration_general_mem);

void csv_free_migration_general_mem(phys_addr_t paddr)
{
	u64 i = 0;

	if (!csv_migration_mem.general_buf_paddr ||
	    !csv_migration_mem.general_buf_size ||
	    !csv_migration_mem.mem_paddr)
		return;

	if (paddr < csv_migration_mem.general_buf_paddr ||
	    paddr >= (csv_migration_mem.general_buf_paddr + csv_migration_mem.general_buf_size))
		return;

	i = (paddr - csv_migration_mem.general_buf_paddr) / CSV_MIGRATION_GENERAL_SIZE;

	spin_lock(&csv_migration_lock);
	csv_migration_mem.general_bitmap &= ~(1ull << i);
	spin_unlock(&csv_migration_lock);
}
EXPORT_SYMBOL_GPL(csv_free_migration_general_mem);

static int __init csv_smcr_reserve_mem(void)
{
	unsigned int i;

	if (!csv_smcr_num)
		return 0;

	csv_smcr = memblock_alloc_node(sizeof(struct csv_mem) * csv_smcr_num,
					SMP_CACHE_BYTES, NUMA_NO_NODE);
	if (!csv_smcr) {
		pr_err("CSV-SMCR: Fail to allocate memory\n");
		return -ENOMEM;
	}

	memset(csv_smcr, 0, sizeof(struct csv_mem) * csv_smcr_num);
	for (i = 0; i < csv_smcr_num; i++) {
		csv_smcr[i].size = 1UL << CSV_MR_ALIGN_BITS;
		csv_smcr[i].start = memblock_phys_alloc_try_nid(csv_smcr[i].size,
								csv_smcr[i].size,
								NUMA_NO_NODE);
		if (csv_smcr[i].start == 0) {
			csv_smcr[i].size = 0;
			pr_err("CSV-SMCR: Fail to reserve memory\n");
			goto failure;
		}
		csv_smcr[i].nid = phys_to_target_node(csv_smcr[i].start);

		pr_info("CSV-SMCR: reserve mem - paddr 0x%016llx, size 0x%016llx\n",
			csv_smcr[i].start, csv_smcr[i].size);
	}

	return 0;

failure:
	csv_smcr_free_mem();

	return -ENOMEM;
}

static unsigned long __init smallest_pfn_in_node(int nid)
{
	unsigned long range_start_pfn, range_end_pfn;
	unsigned long smallest = -1;
	int i;

	for_each_mem_pfn_range(i, nid, &range_start_pfn, &range_end_pfn, NULL) {
		if (range_start_pfn < smallest)
			smallest = range_start_pfn;
	}

	return smallest;
}

static unsigned long __init largest_pfn_in_node(int nid)
{
	unsigned long range_start_pfn, range_end_pfn;
	unsigned long largest = 0;
	int i;

	for_each_mem_pfn_range(i, nid, &range_start_pfn, &range_end_pfn, NULL) {
		if (range_end_pfn > largest)
			largest = range_end_pfn;
	}

	return largest;
}

static unsigned long __init largest_pfn(void)
{
	unsigned long range_start_pfn, range_end_pfn;
	unsigned long largest = 0;
	int node, i;

	for_each_node_state(node, N_ONLINE) {
		for_each_mem_pfn_range(i, node, &range_start_pfn, &range_end_pfn, NULL) {
			if (range_end_pfn > largest)
				largest = range_end_pfn;
		}
	}

	return largest;
}

#ifdef CONFIG_CMA

static struct csv_mem * __init find_csv_smcr_mem_nid(int nid)
{
	int i;
	struct csv_mem *smcr = NULL;

	if (!csv_smcr)
		return NULL;

	for (i = 0; i < csv_smcr_num; i++) {
		if (csv_smcr[i].nid == nid) {
			smcr = &csv_smcr[i];
			return smcr;
		}
	}

	return NULL;
}

struct csv_cma {
	int nid;
	int fast;
	struct cma *cma;
};

struct cma_array {
	unsigned long count;
	atomic64_t csv_used_size;
	unsigned int index;
	struct csv_cma csv_cma[];
};

static struct cma_array *csv_contiguous_pernuma_area[MAX_NUMNODES];

static unsigned long __init present_pages_in_node(int nid)
{
	unsigned long range_start_pfn, range_end_pfn;
	unsigned long nr_present = 0;
	int i;

	for_each_mem_pfn_range(i, nid, &range_start_pfn, &range_end_pfn, NULL)
		nr_present += range_end_pfn - range_start_pfn;

	return nr_present;
}

static phys_addr_t __init csv_early_percent_memory_on_node(int nid)
{
	return (present_pages_in_node(nid) * csv_cma_pct / 100) << PAGE_SHIFT;
}

static int __init csv_cma_reserve_mem(void)
{
	int node, i;
	unsigned long size;
	int idx = 0;
	unsigned long count;
	size_t cma_array_size;
	unsigned long max_spanned_size = 0;

	for_each_node_state(node, N_ONLINE) {
		int ret;
		char name[CMA_MAX_NAME];
		struct cma_array *array;
		unsigned long spanned_size;
		unsigned long start = 0, end = 0;
		struct csv_cma *csv_cma;

		size = csv_early_percent_memory_on_node(node);
		count = DIV_ROUND_UP(size, 1 << CSV_CMA_SHIFT);
		if (!count)
			continue;

		cma_array_size = count * sizeof(*csv_cma) + sizeof(*array);
		array = memblock_alloc_node(cma_array_size, SMP_CACHE_BYTES, NUMA_NO_NODE);
		if (!array) {
			pr_err("CSV-CMA: Fail to allocate cma_array\n");
			continue;
		}

		array->count = 0;
		atomic64_set(&array->csv_used_size, 0);
		array->index = 0;
		csv_contiguous_pernuma_area[node] = array;

		for (i = 0; i < count; i++) {
			csv_cma = &array->csv_cma[i];
			csv_cma->fast = 1;
			csv_cma->nid = node;
			snprintf(name, sizeof(name), "csv-n%dc%d", node, i);
			ret = cma_declare_contiguous_nid(0, CSV_CMA_SIZE, 0,
					1 << CSV_MR_ALIGN_BITS, PMD_SHIFT - PAGE_SHIFT,
					false, name, &(csv_cma->cma), node);
			if (ret) {
				pr_warn("CSV-CMA: Fail to reserve memory size 0x%x node %d\n",
					1 << CSV_CMA_SHIFT, node);
				break;
			}

			if (start > cma_get_base(csv_cma->cma) || !start)
				start = cma_get_base(csv_cma->cma);

			if (end < cma_get_base(csv_cma->cma) + cma_get_size(csv_cma->cma))
				end = cma_get_base(csv_cma->cma) + cma_get_size(csv_cma->cma);
		}

		if (!i)
			continue;

		array->count = i;

		/**
		 * If CSV3 private memory is allocated from CSV-CMA and
		 * @csv_smcr is specified, the reserved SMCRs are taken into
		 * account.
		 */
		if (find_csv_smcr_mem_nid(node)) {
			pr_info("CSV-CMA: Node %d has smcr reserved, set all mem as SMR\n", node);
			start = ALIGN(smallest_pfn_in_node(node) << PAGE_SHIFT,
					1ull << CSV_MR_ALIGN_BITS);
			end = ALIGN_DOWN(largest_pfn_in_node(node) << PAGE_SHIFT,
							1ull << CSV_MR_ALIGN_BITS);
		}

		if (start >= end)
			continue;

		spanned_size = end - start;
		if (spanned_size > max_spanned_size)
			max_spanned_size = spanned_size;

		csv_smr[idx].start = start;
		csv_smr[idx].size  = end - start;
		idx++;

		pr_info("CSV-CMA: Node %d - reserve size 0x%016lx, (expected size 0x%016lx)\n",
			node, (unsigned long)i * CSV_CMA_SIZE, size);
	}

	csv_smr_num = idx;
	if (csv_smr_num > 0) {
		WARN_ON((max_spanned_size / NUM_SMR_ENTRIES) < 1);
		if (likely((max_spanned_size / NUM_SMR_ENTRIES) >= 1))
			csv_set_smr_entry_shift(ilog2(max_spanned_size / NUM_SMR_ENTRIES - 1) + 1);
	}

	return csv_smr_num ? 0 : -ENOMEM;
}

phys_addr_t csv_alloc_from_contiguous(size_t size, nodemask_t *nodes_allowed,
				unsigned int align)
{
	int nid;
	int nr_nodes;
	struct page *page = NULL;
	struct cma_array *array = NULL;
	phys_addr_t phys_addr;
	int count;
	struct csv_cma *csv_cma;
	int fast = 1;

	if (!nodes_allowed || size > CSV_CMA_SIZE) {
		pr_err("CSV-CMA: Invalid params, size = 0x%lx, nodes_allowed = %p\n",
			size, nodes_allowed);
		return 0;
	}

	align = min_t(unsigned int, align, get_order(CSV_CMA_SIZE));
retry:
	nr_nodes = nodes_weight(*nodes_allowed);

	/* Traverse from current node */
	nid = numa_node_id();
	if (!node_isset(nid, *nodes_allowed))
		nid = next_node_in(nid, *nodes_allowed);

	for (; nr_nodes > 0; nid = next_node_in(nid, *nodes_allowed), nr_nodes--) {
		array = csv_contiguous_pernuma_area[nid];

		if (!array)
			continue;

		count = array->count;
		while (count) {
			/*
			 * array->count stays constant while "count" shrinks on
			 * every attempt; using the latter as the divisor would
			 * skip some csv_cma entries and revisit others.
			 */
			array->index = (array->index + 1) % array->count;
			csv_cma = &array->csv_cma[array->index];

			/*
			 * The value check of csv_cma->fast is lockless, but
			 * that's ok as this don't affect functional correntness
			 * whatever the value of csv_cma->fast.
			 */
			if (fast && !csv_cma->fast) {
				count--;
				continue;
			}
			page = cma_alloc(csv_cma->cma, PAGE_ALIGN(size) >> PAGE_SHIFT,
							align, true);
			if (page) {
				page->private = (unsigned long)csv_cma;
				if (!csv_cma->fast)
					csv_cma->fast = 1;
				goto success;
			} else
				csv_cma->fast = 0;

			count--;
		}
	}

	if (fast) {
		fast = 0;
		goto retry;
	} else {
		pr_err("CSV-CMA: Fail to alloc secure memory(size = 0x%lx)\n", size);
		return 0;
	}

success:
	atomic64_add(PAGE_ALIGN(size), &array->csv_used_size);
	phys_addr = page_to_phys(page);
	clflush_cache_range(__va(phys_addr), size);

	return phys_addr;
}
EXPORT_SYMBOL_GPL(csv_alloc_from_contiguous);

void csv_release_to_contiguous(phys_addr_t pa, size_t size)
{
	struct csv_cma *csv_cma;
	struct cma_array *array = NULL;
	struct page *page = pfn_to_page(pa >> PAGE_SHIFT);

	WARN_ON(!page);
	if (likely(page)) {
		csv_cma = (struct csv_cma *)page->private;
		WARN_ON(!csv_cma);
		if (likely(csv_cma)) {
			page->private = 0;
			csv_cma->fast = 1;
			cma_release(csv_cma->cma, page, PAGE_ALIGN(size) >> PAGE_SHIFT);
			array = csv_contiguous_pernuma_area[csv_cma->nid];
			atomic64_sub(PAGE_ALIGN(size), &array->csv_used_size);
		}
	}
}
EXPORT_SYMBOL_GPL(csv_release_to_contiguous);

#else	/* !CONFIG_CMA */

phys_addr_t csv_alloc_from_contiguous(size_t size, nodemask_t *nodes_allowed,
				      unsigned int align)
{
	return 0;
}
EXPORT_SYMBOL_GPL(csv_alloc_from_contiguous);

void csv_release_to_contiguous(phys_addr_t pa, size_t size)
{
}
EXPORT_SYMBOL_GPL(csv_release_to_contiguous);

#endif	/* CONFIG_CMA */

static int __init csv_mark_secure_mem_region(void)
{
	int node;
	int idx = 0;
	unsigned long max_spanned_size = 0;

	for_each_node_state(node, N_ONLINE) {
		unsigned long spanned_size;
		unsigned long start = 0, end = 0;

		start = ALIGN(smallest_pfn_in_node(node) << PAGE_SHIFT,
						1ull << CSV_MR_ALIGN_BITS);
		end = ALIGN_DOWN(largest_pfn_in_node(node) << PAGE_SHIFT,
						1ull << CSV_MR_ALIGN_BITS);

		if (start >= end)
			continue;

		spanned_size = end - start;
		if (spanned_size > max_spanned_size)
			max_spanned_size = spanned_size;

		csv_smr[idx].start = start;
		csv_smr[idx].size  = end - start;
		idx++;

		pr_info("CSV: Node %d - secure range 0x%016lx ~ 0x%016lx\n",
			node, start, end);
	}

	csv_smr_num = idx;
	WARN_ON((max_spanned_size / NUM_SMR_ENTRIES) < 1);
	if (likely((max_spanned_size / NUM_SMR_ENTRIES) >= 1))
		csv_set_smr_entry_shift(ilog2(max_spanned_size / NUM_SMR_ENTRIES - 1) + 1);

	return csv_smr_num ? 0 : -ENOMEM;
}

static int __init csv_reserve_metadata(void)
{
	unsigned int i;
	struct csv_metadata *metadata, *cur;
	u64 hpa;
	u64 smr_size;
	struct list_head *pos, *q;

	if (WARN_ON_ONCE(!csv_smr))
		return -EFAULT;

	metadata = memblock_alloc_node(sizeof(*metadata) * csv_use_hugetlb,
					SMP_CACHE_BYTES, NUMA_NO_NODE);
	if (WARN_ON(!metadata))
		return -ENOMEM;

	smr_size = 1 << smr_entry_shift;
	for (i = 0; i < csv_use_hugetlb; i++) {
		hpa = memblock_phys_alloc_range(smr_size, smr_size, 0,
				ALIGN_DOWN((largest_pfn() << PAGE_SHIFT) - PUD_SIZE,
				PUD_SIZE));
		if (WARN_ON(!hpa))
			goto err;

		metadata[i].hpa = hpa;
		metadata[i].used = false;
		list_add_tail(&metadata[i].list, &csv_metadata_list);
	}

	return 0;
err:
	list_for_each_safe(pos, q, &csv_metadata_list) {
		cur = list_entry(pos, struct csv_metadata, list);
		memblock_free(cur->hpa, 1 << smr_entry_shift);
		list_del(&cur->list);
	}
	memblock_free(virt_to_phys(metadata), sizeof(*metadata) * csv_use_hugetlb);

	pr_warn("CSV: Fail to reserve metadata.\n");

	return -ENOMEM;
}

/**
 * The helper functions csv_alloc_metadata() and csv_free_metadata() are used
 * for the VMSA of CSV3 VMs only when CSV3 private memory is allocated from 1G
 * hugetlb pages. In this case, the host should set the kernel cmdline parameter
 * 'csv_use_hugetlb=<N>', which causes the kernel to reserve <N> metadata blocks
 * at boot time. The function csv_alloc_metadata() allocates one block from this
 * reserved pool, and csv_free_metadata() returns it.
 *
 * If CSV3 private memory is allocated from CSV-CMA, the VMSA is allocated
 * from CSV-CMA, and these helper functions are not used. The host must not
 * specify 'csv_use_hugetlb' on the kernel cmdline in this scenario.
 */
phys_addr_t csv_alloc_metadata(void)
{
	struct csv_metadata *metadata;
	struct list_head *pos, *q;
	u64 hpa = 0;

	spin_lock(&csv_metadata_lock);

	list_for_each_safe(pos, q, &csv_metadata_list) {
		metadata = list_entry(pos, struct csv_metadata, list);
		if (metadata) {
			if (!metadata->used) {
				metadata->used = true;
				hpa = metadata->hpa;
				break;
			}
		}
	}

	spin_unlock(&csv_metadata_lock);

	return hpa;
}
EXPORT_SYMBOL_GPL(csv_alloc_metadata);

void csv_free_metadata(u64 hpa)
{
	struct csv_metadata *metadata;
	struct list_head *pos, *q;

	spin_lock(&csv_metadata_lock);

	list_for_each_safe(pos, q, &csv_metadata_list) {
		metadata = list_entry(pos, struct csv_metadata, list);
		if (metadata) {
			if (metadata->hpa == hpa) {
				WARN_ON(metadata->used != true);
				metadata->used = false;
				break;
			}
		}
	}

	spin_unlock(&csv_metadata_lock);
}
EXPORT_SYMBOL_GPL(csv_free_metadata);

void __init early_csv_reserve_mem(void)
{
	unsigned long total_pages;
	int ret;

	/* Only reserve memory on the host that enabled CSV3 feature */
	if (!csv3_check_cpu_support())
		return;

	total_pages = PHYS_PFN(memblock_phys_mem_size());
	if (csv_cma_size) {
		if (csv_cma_size < (total_pages << PAGE_SHIFT)) {
			csv_cma_pct = div64_u64((u64)csv_cma_size * 100,
					(u64)total_pages << PAGE_SHIFT);
			/* Maximum percentage */
			if (csv_cma_pct > MAX_CSV_CMA_PCT)
				csv_cma_pct = MAX_CSV_CMA_PCT;
		} else
			/* Maximum percentage */
			csv_cma_pct = MAX_CSV_CMA_PCT;
	}

	if (!csv_cma_pct && !(csv_smcr_num && csv_use_hugetlb)) {
		pr_warn("CSV: Fail, either kernel param csv_mem_percentage or csv_smcr_size&csv_use_hugetlb is required\n");
		pr_warn("CSV: Don't reserve any memory\n");
		return;
	}

	csv_smr = memblock_alloc_node(CSV_SMR_INFO_SIZE, SMP_CACHE_BYTES, NUMA_NO_NODE);
	if (!csv_smr) {
		pr_err("CSV: Fail to allocate csv_smr\n");
		return;
	}
	memset(csv_smr, 0, CSV_SMR_INFO_SIZE);

	/* SMCR memory for CSV3 NPT/context. */
	ret = csv_smcr_reserve_mem();
	if (ret)
		pr_warn("CSV: Fail to reserve SMCR!\n");

	/**
	 * The kernel cmdline parameter csv_mem_percentage=<N> take precedence
	 * over csv_use_hugetlb=<N>.
	 */
	if (csv_cma_pct) {
#ifdef CONFIG_CMA
		/**
		 * If reach here, the CSV3 private memory should be allocated
		 * from CMA.
		 */
		csv_use_hugetlb = 0;

		ret = cma_alloc_areas(CSV_CMA_AREAS);
		if (ret) {
			pr_err("CSV-CMA: cma_alloc_areas failed, max areas %d\n",
			       CSV_CMA_AREAS);
			goto err_free_smcr;
		}

		ret = csv_cma_reserve_mem();
		if (ret)
			goto err_free_smcr;

		return;
#else
		if (csv_smcr && csv_use_hugetlb) {
			pr_info("CSV: Fallback to csv_use_hugetlb logic\n");
		} else {
			pr_warn("CSV: Fail, csv_mem_percentage depends on CONFIG_CMA\n");
			goto err_free_smcr;
		}
#endif
	}

	/**
	 * If reach here, the CSV3 private memory should be allocated from
	 * 1G hugetlb.
	 */
	csv_cma_pct = 0;

	if (csv_smcr && csv_use_hugetlb) {
		ret = csv_mark_secure_mem_region();
		if (ret)
			goto err_free_smcr;

		ret = csv_reserve_metadata();
		if (ret)
			goto err_free_smcr;

		csv_migration_reserve_mem();
		return;
	}

err_free_smcr:
	csv_smcr_free_mem();

	memblock_free(virt_to_phys(csv_smr), CSV_SMR_INFO_SIZE);
	csv_smr = NULL;
	csv_smr_num = 0;

	csv_cma_pct = 0;
	csv_use_hugetlb = 0;
}

enum csv_smr_source get_csv_smr_source(void)
{
	if (csv_cma_pct)
		return USE_CMA;

	if (csv_use_hugetlb)
		return USE_HUGETLB;

	return NOT_SUPPORTED;
}
EXPORT_SYMBOL_GPL(get_csv_smr_source);

#ifdef CONFIG_SYSFS

/**
 * The meminfo file provides statistics for CSV3 CMA, shared memory, NPT
 * memory, and metadata usage at both the per-NUMA and overall levels.
 */
static ssize_t meminfo_show(struct kobject *kobj,
			    struct kobj_attribute *attr, char *buf)
{
	int node;
	int offset = 0;
	unsigned long cma_cur_used, cma_total_used = 0;
	unsigned long cma_cur, cma_total = 0;
	unsigned long shared_mem, shared_mem_total = 0;
	unsigned long npt_total, priv_mem_total;

	for_each_node_state(node, N_ONLINE) {
#ifdef CONFIG_CMA
		struct cma_array *array = csv_contiguous_pernuma_area[node];
#endif
		cma_cur = 0;
		cma_cur_used = 0;
#ifdef CONFIG_CMA
		if (array) {
			cma_cur = DIV_ROUND_UP(array->count * CSV_CMA_SIZE, SZ_1M);
			cma_cur_used = DIV_ROUND_UP(atomic64_read(&array->csv_used_size),
							SZ_1M);
		}
#endif
		shared_mem = DIV_ROUND_UP(atomic_long_read(&csv3_shared_mem[node]),
							SZ_1M);

		/*
		 * sysfs_emit_at() truncates its output to the space left in
		 * the page, while 64 bytes are enough for a complete line.
		 * Stop emitting once less than that is left.
		 */
		if (offset > PAGE_SIZE - 64)
			break;

		offset += sysfs_emit_at(buf, offset, "Node%d:\n", node);
		offset += sysfs_emit_at(buf, offset,
					" csv3 shared size:%10lu MiB\n", shared_mem);
		offset += sysfs_emit_at(buf, offset,
					" total cma size:%12lu MiB\n", cma_cur);
		offset += sysfs_emit_at(buf, offset,
					" csv3 cma used:%13lu MiB\n",  cma_cur_used);

		shared_mem_total += shared_mem;
		cma_total += cma_cur;
		cma_total_used += cma_cur_used;
	}

	npt_total = DIV_ROUND_UP(atomic_long_read(&csv3_npt_size), SZ_1M);
	priv_mem_total = DIV_ROUND_UP(atomic_long_read(&csv3_pri_mem), SZ_1M);

	/* Keep the summary from being appended to an almost full buffer. */
	if (offset > PAGE_SIZE - 64)
		return offset;

	offset += sysfs_emit_at(buf, offset, "All Nodes:\n");
	offset += sysfs_emit_at(buf, offset,
				" csv3 shared size:%10lu MiB\n", shared_mem_total);
	offset += sysfs_emit_at(buf, offset,
				" total cma size:%12lu MiB\n", cma_total);
	offset += sysfs_emit_at(buf, offset,
				" csv3 cma used:%13lu MiB\n", cma_total_used);
	offset += sysfs_emit_at(buf, offset,
				"  npt table:%16lu MiB\n", npt_total);
	offset += sysfs_emit_at(buf, offset,
				"  csv3 private memory:%6lu MiB\n", priv_mem_total);
	offset += sysfs_emit_at(buf, offset,
				"  meta data:%16lu MiB\n",
				DIV_ROUND_UP(csv3_meta, SZ_1M));

	return offset;
}

static struct kobj_attribute csv_mem_attr = __ATTR(meminfo, 0444, meminfo_show, NULL);

static ssize_t smr_size_show(struct kobject *kobj, struct kobj_attribute *attr,
			     char *buf)
{
	int offset = 0;

	offset += snprintf(buf + offset, PAGE_SIZE - offset, "0x%llx\n",
			   1ull << csv_get_smr_entry_shift());

	return offset;
}

static struct kobj_attribute csv_smr_attr = __ATTR(smr_size, 0444, smr_size_show, NULL);

/*
 * Create a group of attributes so that we can create and destroy them all
 * at once.
 */
static struct attribute *csv_mem_attrs[] = {
	&csv_mem_attr.attr,
	&csv_smr_attr.attr,
	NULL,	/* need to NULL terminate the list of attributes */
};

static const struct attribute_group csv_mem_attr_group = {
	.attrs = csv_mem_attrs,
};

static struct kobject *csv_kobj_root;

static int __init csv_sysfs_init(void)
{
	int err, i;

	if (!is_x86_vendor_hygon() || !boot_cpu_has(X86_FEATURE_CSV3))
		return 0;

	csv_kobj_root = kobject_create_and_add("csv3", kernel_kobj);
	if (!csv_kobj_root)
		return -ENOMEM;

	err = sysfs_create_group(csv_kobj_root, &csv_mem_attr_group);
	if (err)
		goto out;

	for (i = 0; i < MAX_NUMNODES; i++)
		atomic_long_set(&csv3_shared_mem[i], 0);

	return 0;

out:
	kobject_put(csv_kobj_root);
	return err;
}

static void __exit csv_sysfs_exit(void)
{
	if (!is_x86_vendor_hygon() || !boot_cpu_has(X86_FEATURE_CSV3))
		return;

	if (csv_kobj_root) {
		sysfs_remove_group(csv_kobj_root, &csv_mem_attr_group);
		kobject_put(csv_kobj_root);
	}
}

module_init(csv_sysfs_init);
module_exit(csv_sysfs_exit);

#endif	/* CONFIG_SYSFS */
