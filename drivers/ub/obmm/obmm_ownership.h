/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2023-2025. All rights reserved.
 */

#ifndef OBMM_OWNERSHIP_H
#define OBMM_OWNERSHIP_H

#include "obmm_core.h"

/* Per-page ownership counters - r/w kept together for cache locality */
struct obmm_page_state {
	uint16_t r_count;
	uint16_t w_count;
};

struct obmm_ownership_info {
	struct obmm_page_state *page_states;
	int nentries;
};

/* Extract access bits from vm_flags using uapi OBMM_SHM_MEM_* definitions */
static inline uint8_t vm_flags_to_access(vm_flags_t flags)
{
	if (flags & VM_WRITE)
		return OBMM_SHM_MEM_READWRITE;
	if (flags & VM_READ)
		return (flags & VM_EXEC) ? OBMM_SHM_MEM_READEXEC : OBMM_SHM_MEM_READONLY;
	return OBMM_SHM_MEM_NO_ACCESS;
}

static inline bool obmm_access_is_reader(uint8_t access)
{
	return (access & OBMM_SHM_MEM_ACCESS_MASK) != OBMM_SHM_MEM_NO_ACCESS;
}

static inline bool obmm_access_is_writer(uint8_t access)
{
	return (access & OBMM_SHM_MEM_ACCESS_MASK) == OBMM_SHM_MEM_READWRITE;
}

/* Convert pgoff to ownership array index based on mmap granularity */
static inline unsigned long ownership_pgoff_to_index(const struct obmm_region *reg,
						      unsigned long pgoff)
{
	if (reg->mmap_granu == OBMM_MMAP_GRANU_PMD)
		return pgoff >> (PMD_SHIFT - PAGE_SHIFT);
	return pgoff;
}

/* Convert size in bytes to ownership array entry count */
static inline unsigned long ownership_size_to_nentries(const struct obmm_region *reg,
							unsigned long size)
{
	if (reg->mmap_granu == OBMM_MMAP_GRANU_PMD)
		return size >> PMD_SHIFT;
	return size >> PAGE_SHIFT;
}

/* Convert ownership entry count back to VMA page count */
static inline unsigned long ownership_nentries_to_npages(const struct obmm_region *reg,
							 unsigned long nentries)
{
	if (reg->mmap_granu == OBMM_MMAP_GRANU_PMD)
		return nentries << (PMD_SHIFT - PAGE_SHIFT);
	return nentries;
}

/* Check if address is aligned according to mmap granularity */
static inline bool obmm_is_aligned(const struct obmm_region *reg, unsigned long addr)
{
	if (reg->mmap_granu == OBMM_MMAP_GRANU_PMD)
		return IS_ALIGNED(addr, PMD_SIZE);
	return IS_ALIGNED(addr, PAGE_SIZE);
}

/* Convert VM flags to mem_state */
static inline unsigned long vm_flags_to_mem_state(vm_flags_t vm_flags, bool cacheable)
{
	unsigned long access = vm_flags_to_access(vm_flags);

	/*
	 * Keep the cacheability in the initial pgprot even for PROT_NONE:
	 * mprotect() only preserves the memory type already encoded there, so
	 * a non-cacheable mapping must not start from a plain PAGE_NONE.
	 */
	access |= cacheable ? OBMM_SHM_MEM_NORMAL : OBMM_SHM_MEM_NORMAL_NC;

	return access;
}

/* Convert access bits to vm_flags, including executable permission. */
vm_flags_t access_to_vm_flags(uint8_t access);
uint8_t merge_cache_ops(uint8_t ops1, uint8_t ops2);
/*
 * Update R/W counters for a VMA page range.
 *
 * The update is done in a single pass with a compute-then-commit per page:
 * a page whose increment would overflow is left completely untouched and
 * -EOVERFLOW is returned. On failure @done_npages (when non-NULL) reports
 * how many leading pages were already committed, so callers can undo
 * exactly that prefix - never a partially updated page.
 */
int update_vma_perm_count(struct obmm_region *reg,
			  unsigned long region_pgoff,
			  unsigned long npages,
			  uint8_t old_access,
			  uint8_t new_access,
			  uint8_t *cache_ops,
			  unsigned long *done_npages);
int init_ownership_info(struct obmm_region *reg);
void release_ownership_info(struct obmm_region *reg);

#endif
