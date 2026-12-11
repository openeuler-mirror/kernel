// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2023-2026. All rights reserved.
 * Description：OBMM Framework's implementations.
 */

#include <asm/tlbflush.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/pagewalk.h>
#include <linux/pgtable.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include "obmm_cache.h"
#include "obmm_sysfs.h"
#include "obmm_backend.h"
#include "obmm_ownership.h"
#include "obmm_shm_dev.h"

#include <linux/mm_inline.h>

static dev_t obmm_devt;

static const char *obmm_shm_region_name = "OBMM_SHMDEV";
static const char *obmm_shm_rootdev_name = "obmm";
static struct device *obmm_shm_rootdev;

/* VMA operations for obmm-mmaped VMA */
static void obmm_vma_open(struct vm_area_struct *vma)
{
	struct obmm_region *reg = vma->vm_file->private_data;
	struct vm_area_struct *other;
	uint8_t access;
	int ret;

	/* atomic to avoid deadlock: update_range holds state_mutex when calling split_vma */
	atomic_inc(&reg->mmap_count);

	/* userspace-coherence mode has no ownership counters; ->open() only
	 * keeps mmap_count in step with ->close().
	 */
	if (obmm_usp_cc_available())
		return;

	/*
	 * ->open() is only called for a VMA the kernel derived from an
	 * existing one, while ->close() releases the ownership counters of
	 * the VMA's *current* range.  The two derivations need opposite
	 * treatment:
	 *
	 *  - split_vma(): the new VMA is carved out of a VMA that is still in
	 *    the tree.  The parent's range shrinks when the split completes,
	 *    so its later ->close() releases only the remaining range and the
	 *    two closes together partition the range charged at mmap().
	 *    Charging here as well would over-count the carved-out range for
	 *    the rest of the region's life.
	 *
	 *  - copy_vma() (mremap move): the VMA is duplicated at an address
	 *    range copy_vma() verified to be empty, and the source keeps its
	 *    own range.  Until one of them dies the same region pages are
	 *    covered twice, so the copy must own a counter reference;
	 *    otherwise the ->close() that mremap's rollback (or a failed
	 *    vma_link()) runs on the copy would drop the reference the source
	 *    still holds.
	 *
	 * Split and copy are told apart by the address range: at split time
	 * the new VMA is still inside the parent, whereas a copy never
	 * intersects an existing VMA.  (fork() also calls ->open(), after
	 * linking the VMA, but kernel-managed VMAs are VM_DONTCOPY.)
	 */
	other = find_vma_intersection(vma->vm_mm, vma->vm_start, vma->vm_end);
	if (other && other != vma)
		return;

	if (vma->vm_file->f_flags & O_SYNC)
		return;

	access = vm_flags_to_access(vma->vm_flags);
	mutex_lock(&reg->state_mutex);
	ret = update_vma_perm_count(reg, vma->vm_pgoff,
				    (vma->vm_end - vma->vm_start) >> PAGE_SHIFT,
				    OBMM_SHM_MEM_NO_ACCESS, access, NULL, NULL);
	mutex_unlock(&reg->state_mutex);
	if (ret)
		pr_err("vma open: failed to take ownership counters: vma=[%#lx, %#lx) ret=%pe\n",
		       vma->vm_start, vma->vm_end, ERR_PTR(ret));
}

static void vma_close_managed(struct obmm_region *reg, struct vm_area_struct *vma)
{
	uint8_t access = vm_flags_to_access(vma->vm_flags);
	unsigned long region_pgoff = vma->vm_pgoff;
	unsigned long npages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;
	uint8_t cache_ops = OBMM_SHM_CACHE_NONE;
	int ret;

	/* Only cacheable mappings take ownership counters at mmap time.  Use
	 * the VMA's own O_SYNC flag, exactly like the mmap side, so an O_SYNC
	 * VMA on a region that once had a cacheable one cannot decrement the
	 * counters (uint16 wrap to 65535).
	 */
	if (!(vma->vm_file->f_flags & O_SYNC)) {
		(void)update_vma_perm_count(reg, region_pgoff, npages, access,
					    OBMM_SHM_MEM_NO_ACCESS, &cache_ops, NULL);

		/* Skip the flush while a switch is transitional: the backend is
		 * mid-swap and gap-scoped mappings may own the dirty lines (the
		 * decrement above still runs; STRANDED has no backend).
		 */
		if (cache_ops != OBMM_SHM_CACHE_NONE &&
		    !obmm_switch_state_transitional(READ_ONCE(reg->switch_state))) {
			ret = obmm_region_flush_range(reg, region_pgoff << PAGE_SHIFT,
						      npages << PAGE_SHIFT, cache_ops);
			if (ret)
				pr_err("vma close: cache flush failed: %d\n", ret);
		}
	}
}

static void obmm_vma_close(struct vm_area_struct *vma)
{
	struct obmm_region *reg = vma->vm_file->private_data;
	unsigned long region_pgoff = vma->vm_pgoff;
	unsigned long npages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;
	int ret;

	/* Close always serializes with detach/switch/UPDATE_RANGE. The simplified
	 * rollback contract leaves existing PTEs untouched after a rollback
	 * failure; this hook only performs normal counter/cache maintenance.
	 */
	mutex_lock(&reg->state_mutex);

	if (obmm_usp_cc_available()) {
		/* no ownership counters, but still publish at teardown: an
		 * abnormal munmap (kill, crash) cannot rely on the app having
		 * run its userspace maintenance, and dirty lines left behind
		 * would be lost by the unimport INVAL. WB_INVAL is a superset
		 * of every release-side op and near-idempotent on clean lines.
		 */
		if (reg->mmap_mode == OBMM_MMAP_NORMAL &&
		    !obmm_switch_state_transitional(READ_ONCE(reg->switch_state))) {
			ret = obmm_region_flush_range(reg, region_pgoff << PAGE_SHIFT,
						      npages << PAGE_SHIFT,
						      OBMM_SHM_CACHE_WB_INVAL);
			if (ret)
				pr_err("vma close: cache flush failed: %d\n", ret);
		}
	} else {
		vma_close_managed(reg, vma);
	}

	if (atomic_dec_and_test(&reg->mmap_count)) {
		WRITE_ONCE(reg->mmap_mode, OBMM_MMAP_INIT);
		/* promised-cap shrink evaluation point (paired with fops_release) */
		obmm_promised_cap_shrink_maybe(reg);
	}

	mutex_unlock(&reg->state_mutex);
}

static int obmm_vma_may_split(struct vm_area_struct *vma, unsigned long addr)
{
	struct obmm_region *reg = vma->vm_file->private_data;

	if (!obmm_is_aligned(reg, addr)) {
		pr_err("mmap split must be aligned: addr=%#lx\n", addr);
		return -EINVAL;
	}
	return 0;
}

static int obmm_vma_mremap(struct vm_area_struct *vma __always_unused)
{
	pr_warn("mremap not supported\n");
	return -EOPNOTSUPP;
}

static bool validate_update_info(const struct obmm_region *region,
				 const struct obmm_cmd_update_range *update_info,
				 bool cacheable)
{
	if (!cacheable) {
		pr_err("Ownership update is not supported on an O_SYNC fd (region %d).\n",
		       region->regionid);
		return false;
	}
	if (!region->ownership_info) {
		pr_err("error updating ownership: ownership of memdev %d not initialized.\n",
		       region->regionid);
		return false;
	}

	if (update_info->start >= update_info->end) {
		pr_err("invalid range: start=%#llx end=%#llx\n",
		       update_info->start, update_info->end);
		return false;
	}

	if (!obmm_is_aligned(region, update_info->start) ||
	    !obmm_is_aligned(region, update_info->end)) {
		pr_err("ownership update must be aligned: pid=%d start=%#llx end=%#llx\n",
		       current->pid, update_info->start, update_info->end);
		return false;
	}

	return true;
}

static int obmm_vma_mprotect(struct vm_area_struct *vma,
			     unsigned long start, unsigned long end,
			     unsigned long newflags __always_unused)
{
	struct obmm_region *reg = vma->vm_file->private_data;

	/* Kernel-managed mode pairs a permission change with cache maintenance
	 * through OBMM_SHMDEV_UPDATE_RANGE; userspace-coherence mode has neither
	 * counters nor kernel-side cache work to pair, so mprotect is a plain
	 * protection change. Regions with mmap_granu == OBMM_MMAP_GRANU_PMD
	 * require PMD-aligned ranges: a partial range would split the PMD leaf
	 * into PTEs, giving up the PMD-granular mapping, and
	 * obmm_vma_may_split() refuses an unaligned split anyway.
	 */
	if (obmm_usp_cc_available()) {
		if (reg->mmap_granu == OBMM_MMAP_GRANU_PMD &&
		    (!IS_ALIGNED(start, PMD_SIZE) || !IS_ALIGNED(end, PMD_SIZE))) {
			pr_err("mprotect on PMD-granularity mapping must be PMD-aligned: start=%#lx end=%#lx\n",
			       start, end);
			return -EINVAL;
		}
		return 0;
	}

	pr_warn("mprotect not supported\n");
	return -EOPNOTSUPP;
}

static bool obmm_vma_pmd_host(const struct vm_area_struct *vma)
{
	return vma->vm_end - vma->vm_start >= PMD_SIZE &&
	       IS_ALIGNED(vma->vm_start, PMD_SIZE) &&
	       IS_ALIGNED(vma->vm_end, PMD_SIZE);
}

/* Which backend a gap-scoped mmap (OBMM_MMAP_FLAG_SWITCH_OLD/NEW) targets. */
enum obmm_switch_map_target {
	OBMM_SWITCH_MAP_NONE = 0,
	OBMM_SWITCH_MAP_OLD,	/* the detached switch_old backend */
	OBMM_SWITCH_MAP_NEW,	/* the attached incoming backend */
};

/* vm_private_data packs the gap generation that scoped the VMA (upper 32
 * bits) with the vm_flags snapshot update_range stashes for rollback (lower
 * 32 -- every vm_flags bit an OBMM VMA can carry sits below bit 32, and a
 * stray high bit would only cost the tag: the masked restore ignores it).
 */
#define OBMM_VMA_STASH_MASK	((uintptr_t)U32_MAX)

static void *obmm_vma_gap_tag(u32 gen)
{
	return (void *)((uintptr_t)gen << 32);
}

static u32 obmm_vma_gap_gen(const struct vm_area_struct *vma)
{
	return (u32)((uintptr_t)vma->vm_private_data >> 32);
}

/* Fault gate of the three mapping kinds; @target names the gap-scoped ones.
 * switch_lock(read) is held across the pfn derivation and the install, so a
 * swap cannot move the backend being served.
 */
static vm_fault_t obmm_vma_fault_target(struct vm_fault *vmf,
					enum obmm_switch_map_target target)
{
	struct obmm_region *reg = vmf->vma->vm_file->private_data;
	struct obmm_backend *be;
	enum obmm_switch_state state;
	vm_fault_t fret;
	bool is_pmd, scoped, nc;
	int lock_ret;	/* int, never vm_fault_t */

	if (!try_get_obmm_region(reg))		/* fault-gate UAF pin */
		return VM_FAULT_SIGBUS;

	/* A user fault may arrive under the per-VMA lock, where the gap wait
	 * would double-unlock an unheld rwsem. Drop it and let the arch path
	 * re-dispatch under the mmap lock.
	 */
	if (vmf->flags & FAULT_FLAG_VMA_LOCK) {
		vma_end_read(vmf->vma);
		put_obmm_region(reg);
		return VM_FAULT_RETRY;
	}

	/* switch_lock is write-held during a swap: SIGKILL then makes
	 * down_read_killable return nonzero -> SIGBUS, no PTE installed.
	 */
	lock_ret = down_read_killable(&reg->switch_lock);
	if (lock_ret) {
		put_obmm_region(reg);
		return VM_FAULT_SIGBUS;
	}
	for (;;) {
		state = READ_ONCE(reg->switch_state);
		/* Scoped serve only in the gap that authorized this VMA: a
		 * retained OLD/NEW VMA from an earlier gap sleeps the gap out
		 * like a plain mapping and refaults onto the surviving backend
		 * once it closes.
		 */
		scoped = target != OBMM_SWITCH_MAP_NONE &&
			 state == OBMM_SWITCH_AWAIT_READY &&
			 obmm_vma_gap_gen(vmf->vma) == reg->switch_generation;
		if (!obmm_switch_state_transitional(state) || scoped)
			break;

		if (vmf->flags & FAULT_FLAG_ALLOW_RETRY) {
			/* Not scoped to the gap: sleep it out (no kernel-side
			 * timeout, so an abandoned gap blocks faults killably).
			 * Drop switch_lock and mmap_read_lock so mmap_write_lock
			 * acquirers do not stall.
			 */
			up_read(&reg->switch_lock);
			mmap_read_unlock(vmf->vma->vm_mm);
			(void)wait_event_killable(reg->switch_wqh,
					!region_switch_in_flight(reg));
			put_obmm_region(reg);
			/* Normal wake and SIGKILL both return RETRY after the
			 * unlock above; SIGBUS would make the arch fault path
			 * unlock twice.
			 */
			return VM_FAULT_RETRY;
		}

		/* In-kernel fault callers that pass no FAULT_FLAG_ALLOW_RETRY
		 * (fixup_user_fault with unlocked == NULL, e.g. futex PI)
		 * neither tolerate a dropped mmap lock nor VM_FAULT_RETRY:
		 * sleep the gap out under their lock and serve the fault
		 * once a terminal state lands.
		 */
		up_read(&reg->switch_lock);
		(void)wait_event_killable(reg->switch_wqh,
				!region_switch_in_flight(reg));
		lock_ret = down_read_killable(&reg->switch_lock);
		if (lock_ret) {	/* fatal signal: no PTE installed */
			put_obmm_region(reg);
			return VM_FAULT_SIGBUS;
		}
	}

	/* Cacheable mappings freeze mmap_granu as the ownership layout and
	 * UPDATE_RANGE contract; a PMD leaf additionally needs a PMD-congruent
	 * VMA, so the value can only be observed by a VMA that can hold the
	 * whole leaf -- a raced publication can shrink leaves to PTEs, never
	 * overhang one past vm_end. An NC mapping runs no ownership or flush
	 * bookkeeping, so it is not bound by the frozen value.
	 */
	nc = READ_ONCE(reg->mmap_mode) == OBMM_MMAP_OSYNC;
	is_pmd = (nc || READ_ONCE(reg->mmap_granu) == OBMM_MMAP_GRANU_PMD) &&
		 obmm_vma_pmd_host(vmf->vma) &&
		 pmd_none(pmdp_get_lockless(vmf->pmd));

	if (state == OBMM_SWITCH_STRANDED)
		be = NULL;	/* terminal dead: never install */
	else if (scoped && target == OBMM_SWITCH_MAP_OLD)
		be = reg->switch_old;	/* the detached side of the gap */
	else
		be = rcu_dereference_protected(reg->backend,
					       lockdep_is_held(&reg->switch_lock));

	if (!be || !be->ops->fault) {	/* STRANDED or a non-mmappable backend */
		pr_debug_ratelimited("fault: mem_id=%d has no usable backend (state=%d), SIGBUS\n",
				     reg->regionid, state);
		up_read(&reg->switch_lock);
		put_obmm_region(reg);
		return VM_FAULT_SIGBUS;
	}

	if (scoped) {
		/* Sticky until the finisher's terminal transition: every serve of
		 * a gap mapping can leave dirty lines only that gap's terminal
		 * flush will carry, so mark here, not at mmap -- a mapping that
		 * never faults cannot own any.
		 */
		if (target == OBMM_SWITCH_MAP_OLD)
			reg->switch_old_mapped = true;
		else
			reg->switch_new_mapped = true;
	}

	fret = be->ops->fault(be, vmf, is_pmd);
	up_read(&reg->switch_lock);
	put_obmm_region(reg);
	return fret;
}

static vm_fault_t obmm_vma_fault(struct vm_fault *vmf)
{
	return obmm_vma_fault_target(vmf, OBMM_SWITCH_MAP_NONE);
}

static vm_fault_t obmm_vma_fault_old(struct vm_fault *vmf)
{
	return obmm_vma_fault_target(vmf, OBMM_SWITCH_MAP_OLD);
}

static vm_fault_t obmm_vma_fault_new(struct vm_fault *vmf)
{
	return obmm_vma_fault_target(vmf, OBMM_SWITCH_MAP_NEW);
}

/* Custom access handler for ptrace/GDB on PFNMAP VMAs, under state_mutex:
 * the mmap_read_lock -> state_mutex order matches update_range, so there is
 * no inversion. Transitional -EAGAIN, STRANDED -ENOTRECOVERABLE, a PA outside the
 * backend's ranges -EINVAL.
 */
static int obmm_vma_access(struct vm_area_struct *vma, unsigned long addr,
			   void *buf, int len, int write)
{
	struct obmm_region *reg = vma->vm_file->private_data;
	struct obmm_backend *be;
	struct obmm_ext_addr ext = { };
	unsigned long pfn, prot;
	void *kaddr;
	bool is_vmap;
	int offset = offset_in_page(addr);
	enum obmm_switch_state state;
	int ret;

	if (!(vma->vm_flags & (VM_IO | VM_PFNMAP)))
		return -EINVAL;
	/* Check permission from vm_flags */
	if (!(vma->vm_flags & (VM_READ | VM_WRITE)))
		return -EINVAL;
	if (write && !(vma->vm_flags & VM_WRITE))
		return -EINVAL;

	mutex_lock(&reg->state_mutex);
	state = READ_ONCE(reg->switch_state);
	ret = obmm_switch_state_gate_err(state);
	if (ret) {
		pr_debug_ratelimited("access: mem_id=%d blocked by switch (state=%d), ret=%pe\n",
				     reg->regionid, state, ERR_PTR(ret));
		goto out_unlock;
	}

	be = rcu_dereference_protected(reg->backend,
			       lockdep_is_held(&reg->state_mutex));
	if (!be) {
		pr_debug_ratelimited("access: mem_id=%d has no backend, ret=%pe\n",
				     reg->regionid, ERR_PTR(-EINVAL));
		ret = -EINVAL;
		goto out_unlock;
	}

	pr_debug("addr=%#lx len=%d write=%d region=%d backend_type=%d\n",
		 addr, len, write, reg->regionid, be->type);

	/* the page may not be populated yet: ask the backend for the PA */
	ext.offset = (vma->vm_pgoff << PAGE_SHIFT) + (addr - vma->vm_start);
	ret = be->ops->query(be, &ext);
	if (ret) {
		pr_debug_ratelimited("access: mem_id=%d offset=%#llx query failed, ret=%pe\n",
				     reg->regionid, ext.offset, ERR_PTR(ret));
		ret = -EINVAL;		/* keep the ptrace ABI; the cause is logged */
		goto out_unlock;
	}
	pfn = ext.pa >> PAGE_SHIFT;

	/* covers_pa's @out is nullable; range match precedes the channel */
	if (!be->ops->covers_pa(be, pfn << PAGE_SHIFT, PAGE_SIZE, NULL)) {
		pr_debug_ratelimited("access: mem_id=%d pa=%#lx not covered by the backend, ret=%pe\n",
				     reg->regionid, pfn << PAGE_SHIFT,
				     ERR_PTR(-EINVAL));
		ret = -EINVAL;
		goto out_unlock;
	}

	/* Derive prot from vma->vm_page_prot, adjust for kernel access */
	prot = pgprot_val(vma->vm_page_prot);
	prot &= ~(PTE_USER | PTE_NG);
	prot |= (PTE_PXN | PTE_UXN);

	/* Map one page */
	len = min(len, (int)(PAGE_SIZE - offset));

	/* import backends carry remote PAs; export ones carry struct pages */
	if (be->type == OBMM_BACKEND_IMPORT) {
		resource_size_t phys_addr = (resource_size_t)pfn << PAGE_SHIFT;

		kaddr = (__force void *)ioremap_prot(phys_addr, PAGE_SIZE, prot);
		is_vmap = false;
	} else {
		struct page *page;

		if (!pfn_valid(pfn)) {
			ret = -EINVAL;
			goto out_unlock;
		}
		page = pfn_to_page(pfn);
		kaddr = vmap(&page, 1, VM_MAP, __pgprot(prot));
		is_vmap = true;
	}
	if (!kaddr) {
		ret = -ENOMEM;
		goto out_unlock;
	}

	if (write)
		ret = copy_mc_to_kernel(kaddr + offset, buf, len) ? -EFAULT : len;
	else
		ret = copy_mc_to_kernel(buf, kaddr + offset, len) ? -EFAULT : len;

	mutex_unlock(&reg->state_mutex);

	if (is_vmap)
		vunmap(kaddr);
	else
		iounmap((__force void __iomem *)kaddr);
	return ret;

out_unlock:
	mutex_unlock(&reg->state_mutex);
	return ret;
}

static const char *obmm_vma_name(struct vm_area_struct *vma __always_unused)
{
	return "OBMM_SHM";
}

static unsigned long obmm_pagesize(struct vm_area_struct *vma)
{
	struct file *filp = vma->vm_file;
	struct obmm_region *reg = (struct obmm_region *)filp->private_data;

	if (READ_ONCE(reg->mmap_granu) == OBMM_MMAP_GRANU_PMD)
		return PMD_SIZE;
	else
		return PAGE_SIZE;
}

/* The fault kind is the mapping's gap target, carried by the vm_ops identity:
 * a plain VMA sleeps out a gap, SWITCH_OLD/NEW serve the named backend.
 */
#define OBMM_VM_OPS(fault_fn)						\
	{								\
		.open		= obmm_vma_open,			\
		.close		= obmm_vma_close,			\
		.may_split	= obmm_vma_may_split,			\
		.mremap		= obmm_vma_mremap,			\
		.mprotect	= obmm_vma_mprotect,			\
		.fault		= fault_fn,				\
		.access		= obmm_vma_access,			\
		.name		= obmm_vma_name,			\
		.pagesize	= obmm_pagesize,			\
	}

static const struct vm_operations_struct obmm_vm_ops = OBMM_VM_OPS(obmm_vma_fault);
static const struct vm_operations_struct obmm_vm_ops_old = OBMM_VM_OPS(obmm_vma_fault_old);
static const struct vm_operations_struct obmm_vm_ops_new = OBMM_VM_OPS(obmm_vma_fault_new);

static bool obmm_vma_is_region(const struct vm_area_struct *vma)
{
	return vma->vm_ops == &obmm_vm_ops ||
	       vma->vm_ops == &obmm_vm_ops_old ||
	       vma->vm_ops == &obmm_vm_ops_new;
}

static int obmm_shm_fops_open(struct inode *inode, struct file *file)
{
	struct obmm_region *reg;
	bool cacheable;
	int ret = 0;

	reg = container_of(inode->i_cdev, struct obmm_region, cdevice);
	file->private_data = reg;

	pr_debug("obmm_shmdev open: mem_id=%d pid=%d f_mode=%#x f_flags=%#x\n", reg->regionid,
		 current->pid, file->f_mode, file->f_flags);

	if (try_get_obmm_region(reg) == NULL) {
		pr_err("obmm_shmdev open: The device is in creation or destruction process. Open failed.\n");
		return -EAGAIN;
	}
	if (READ_ONCE(reg->switch_state) == OBMM_SWITCH_STRANDED) {
		put_obmm_region(reg);
		return -ENOTRECOVERABLE;
	}

	/* Cacheability check against promised_cap; fd_count is taken under the
	 * same state_mutex, closing the shrink-vs-open TOCTOU.
	 */
	cacheable = !(file->f_flags & O_SYNC);
	mutex_lock(&reg->state_mutex);
	if (READ_ONCE(reg->switch_state) == OBMM_SWITCH_STRANDED) {
		ret = -ENOTRECOVERABLE;
		goto err_mutex_unlock;
	}
	if (cacheable && !(reg->promised_cap & OBMM_MEM_ALLOW_CACHEABLE_MMAP)) {
		pr_err("Noncacheable region %d cannot be mmaped with cachable mode.\n",
		       reg->regionid);
		ret = -EPERM;
		goto err_mutex_unlock;
	}
	if (!cacheable && !(reg->promised_cap & OBMM_MEM_ALLOW_NONCACHEABLE_MMAP)) {
		pr_err("Cacheable region %d cannot be mmaped with noncachable mode.\n",
		       reg->regionid);
		ret = -EPERM;
		goto err_mutex_unlock;
	}
	/* Cache the file's address_space and pin its inode so a switch can
	 * unmap_mapping_range() it (the zap walks i_mmap); the ref keeps it
	 * live until uninit_obmm_region. state_mutex serializes the first
	 * cache against racing opens; after try_get, before fd_count.
	 */
	if (!reg->i_mapping) {
		reg->i_inode = igrab(inode);
		if (reg->i_inode)
			reg->i_mapping = inode->i_mapping;
	} else if (reg->i_mapping != inode->i_mapping) {
		/* A second inode means an alias device node whose i_mapping the
		 * switch zaps never walk: refuse the open.
		 */
		pr_err("obmm_shmdev open: region %d already cached a different inode's mapping; switch zap will not cover this node\n",
		       reg->regionid);
		ret = -EPERM;
		goto err_mutex_unlock;
	}
	atomic_inc(&reg->fd_count);

	mutex_unlock(&reg->state_mutex);

	pr_debug("obmm_shmdev open: mem_id=%d pid=%d completed.\n", reg->regionid, current->pid);

	return 0;

err_mutex_unlock:
	mutex_unlock(&reg->state_mutex);
	put_obmm_region(reg);
	return ret;
}

static int obmm_shm_fops_flush(struct file *file __always_unused, fl_owner_t owner __always_unused)
{
	return 0;
}

static int obmm_shm_fops_release(struct inode *inode __always_unused, struct file *file)
{
	struct obmm_region *reg = (struct obmm_region *)file->private_data;

	pr_debug("obmm_shmdev release: mem_id=%d pid=%d\n", reg->regionid, current->pid);

	mutex_lock(&reg->state_mutex);
	atomic_dec(&reg->fd_count);
	/* Shrink rule: with no fds or mappings left, the promise may shrink to
	 * the attached backend's capability (see vma_close).
	 */
	obmm_promised_cap_shrink_maybe(reg);
	mutex_unlock(&reg->state_mutex);

	put_obmm_region(reg);

	return 0;
}

/* Return page table protection bits.
 * @mem_state must be validated by caller.
 */
static pgprot_t mem_state_to_pgprot(unsigned long mem_state)
{
	pgprot_t pgprot;

	/* initialize pgprot to be normal memory pgprot with certain access rights */
	if ((mem_state & OBMM_SHM_MEM_ACCESS_MASK) == OBMM_SHM_MEM_READONLY) {
		pgprot = PAGE_READONLY;
	} else if ((mem_state & OBMM_SHM_MEM_ACCESS_MASK) == OBMM_SHM_MEM_READEXEC) {
		pgprot = PAGE_READONLY_EXEC;
	} else if ((mem_state & OBMM_SHM_MEM_ACCESS_MASK) == OBMM_SHM_MEM_READWRITE) {
		/* Clear PTE_RDONLY for immediate write access on ARM64 */
		pgprot = PAGE_SHARED;
		pgprot.pgprot &= ~PTE_RDONLY;
	} else {
		pgprot = PAGE_NONE;
	}

	/* mmap can pass NORMAL, NORMAL_NC, or CACHE_RESV for PROT_NONE
	 * (PAGE_NONE); DEVICE never reaches here because mmap does not
	 * produce it and validate_state() rejects it. Only NORMAL_NC needs
	 * write-combine.
	 */
	if ((mem_state & OBMM_SHM_MEM_CACHE_MASK) == OBMM_SHM_MEM_NORMAL_NC)
		pgprot = pgprot_writecombine(pgprot);

	return pgprot;
}

static void print_mmap_param(const struct file *file, const struct vm_area_struct *vma)
{
	const struct obmm_region *reg = (const struct obmm_region *)file->private_data;
	const char *vm_flags_desc, *f_flags_desc;

	pr_debug("obmm_shmdev mmap: mem_id=%d pid=%d vma=[%#lx, %#lx] pgoff=%#lx ", reg->regionid,
		 current->pid, vma->vm_start, vma->vm_end, vma->vm_pgoff);

	if (vma->vm_flags & VM_WRITE)
		vm_flags_desc = "W";
	else if ((vma->vm_flags & VM_READ) && (vma->vm_flags & VM_EXEC))
		vm_flags_desc = "RX";
	else if (vma->vm_flags & VM_READ)
		vm_flags_desc = "R";
	else
		vm_flags_desc = "N";

	if (file->f_flags & O_SYNC)
		f_flags_desc = "O_SYNC";
	else
		f_flags_desc = "not O_SYNC";

	pr_debug("vm_flags=%#lx(%s) f_flags=%#x(%s)\n", vma->vm_flags, vm_flags_desc, file->f_flags,
		 f_flags_desc);
}

static bool validate_perm(struct file *file, vm_flags_t vm_flags)
{
	if (((vm_flags & VM_READ) && !(file->f_mode & FMODE_READ)) ||
	    ((vm_flags & VM_WRITE) && !(file->f_mode & FMODE_WRITE)) ||
	    ((vm_flags & VM_EXEC) && !(file->f_mode & FMODE_READ))) {
		pr_err("%s false: vm_flags: %#lx, f_mode: %#x\n", __func__, vm_flags, file->f_mode);
		return false;
	}
	return true;
}

/* Validate a gap-scoped mmap. Caller holds state_mutex and passes
 * switch_state: AWAIT_READY only; SWITCH_OLD needs keep-old-alive.
 */
static int obmm_validate_switch_gap_mmap(struct obmm_region *reg,
					 enum obmm_switch_map_target target,
					 enum obmm_switch_state sw_state)
{
	if (sw_state != OBMM_SWITCH_AWAIT_READY) {
		pr_err("mmap region %d: SWITCH_OLD/NEW is only valid during a switch gap (state=%d)\n",
		       reg->regionid, sw_state);
		return -EINVAL;
	}
	if (target == OBMM_SWITCH_MAP_OLD && !reg->switch_keep_old_alive) {
		pr_err("mmap region %d: SWITCH_OLD requires a keep-old-alive switch gap\n",
		       reg->regionid);
		return -EINVAL;
	}
	return 0;
}

/* Decode the mmap-offset flag grammar; @offset receives the data offset
 * with all flag bits cleared. Gap rules: obmm_validate_switch_gap_mmap().
 */
static int obmm_mmap_parse_offset(struct obmm_region *reg,
				  struct vm_area_struct *vma,
				  unsigned long *offset,
				  enum obmm_mmap_granu *mmap_granu,
				  enum obmm_switch_map_target *switch_map)
{
	if (*offset & OBMM_MMAP_FLAG_HUGETLB_PMD) {
		pr_debug("trying hugepage mmap\n");
		*offset &= ~OBMM_MMAP_FLAG_HUGETLB_PMD;

		if (!IS_ALIGNED(vma->vm_start, PMD_SIZE) ||
		    !IS_ALIGNED(vma->vm_end, PMD_SIZE)) {
			pr_err("PMD mmap vma not PMD-aligned: start=%#lx end=%#lx\n",
			       vma->vm_start, vma->vm_end);
			return -EINVAL;
		}

		if (!IS_ALIGNED(*offset, PMD_SIZE)) {
			pr_err("PMD mmap offset not PMD-aligned: offset=%#lx\n", *offset);
			return -EINVAL;
		}

		*mmap_granu = OBMM_MMAP_GRANU_PMD;
	} else {
		*mmap_granu = OBMM_MMAP_GRANU_PAGE;
	}

	if (*offset & OBMM_MMAP_FLAG_HUGETLB_PUD) {
		pr_err("mmap region %d: PUD-granularity mapping is reserved, not supported yet\n",
		       reg->regionid);
		return -EOPNOTSUPP;
	}
	if (*offset & OBMM_MMAP_FLAG_SWITCH_OLD)
		*switch_map = OBMM_SWITCH_MAP_OLD;
	if (*offset & OBMM_MMAP_FLAG_SWITCH_NEW) {
		if (*switch_map != OBMM_SWITCH_MAP_NONE) {
			pr_err("mmap region %d: SWITCH_OLD and SWITCH_NEW are mutually exclusive\n",
			       reg->regionid);
			return -EINVAL;
		}
		*switch_map = OBMM_SWITCH_MAP_NEW;
	}
	*offset &= ~(OBMM_MMAP_FLAG_SWITCH_OLD | OBMM_MMAP_FLAG_SWITCH_NEW);

	return 0;
}

static int obmm_shm_fops_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct obmm_region *reg = (struct obmm_region *)file->private_data;
	struct obmm_backend *be;
	unsigned long size, offset;
	vm_flags_t set_flags;
	uint8_t mem_state;
	enum obmm_mmap_mode old_mmap_mode;
	enum obmm_mmap_granu mmap_granu, init_mmap_granu;
	enum obmm_switch_map_target switch_map = OBMM_SWITCH_MAP_NONE;
	unsigned long done_npages;
	uint8_t access;
	int ret;
	bool cacheable, o_sync;

	print_mmap_param(file, vma);

	if (!(vma->vm_flags & VM_MAYSHARE)) {
		pr_err("mmap region %d: MAP_PRIVATE is not supported, use MAP_SHARED\n",
		       reg->regionid);
		return -EINVAL;
	}

	if (!region_allow_mmap(reg)) {
		pr_err("mmap region %d: not allow to be mmaped\n", reg->regionid);
		return -EPERM;
	}

	if (!validate_perm(file, vma->vm_flags)) {
		pr_err("mmap region %d: invalid vma permission\n", reg->regionid);
		return -EPERM;
	}

	o_sync = file->f_flags & O_SYNC;
	size = vma->vm_end - vma->vm_start;
	offset = vma->vm_pgoff << PAGE_SHIFT;

	ret = obmm_mmap_parse_offset(reg, vma, &offset, &mmap_granu, &switch_map);
	if (ret)
		return ret;

	vma->vm_pgoff = offset >> PAGE_SHIFT;

	if (offset >= reg->mem_size || size > reg->mem_size - offset) {
		pr_err("mmap region %d: offset:%#lx, size:%#lx over region size: %#llx",
		       reg->regionid, offset, size, reg->mem_size);
		return -EINVAL;
	}

	/* VM_IO | VM_DONTDUMP mirror remap_pfn_range(); PTEs arrive on fault.
	 * Only MAP_SHARED is supported: keep VM_SHARED even though the kernel
	 * clears it for a shared mapping of a read-only file, otherwise a
	 * later UPDATE_RANGE write grant would turn this PFNMAP VMA into a
	 * COW mapping and trip vmf_insert_pfn's BUG_ON.
	 */
	set_flags = VM_DONTEXPAND | VM_LOCKED | VM_PFNMAP |
		    VM_IO | VM_DONTDUMP | VM_SHARED;
	/* VM_DONTCOPY protects the ownership counters, which are seeded in
	 * mmap only: a forked child's vma_close would drop counters it never
	 * added. userspace-coherence mode has no counters, and its static
	 * cacheable PTEs are inherited verbatim by fork.
	 */
	if (!obmm_usp_cc_available())
		set_flags |= VM_DONTCOPY;
	vm_flags_set(vma, set_flags);
	cacheable = !o_sync;
	mem_state = vm_flags_to_mem_state(vma->vm_flags, cacheable);
	pr_debug("VMA init mem_state: vma_flags=%#lx, cacheable=%d, mem_state=%#x\n",
		 vma->vm_flags, cacheable, mem_state);

	/* initial VMA page prot used by the mapping process -- will be changed later */
	vma->vm_page_prot = mem_state_to_pgprot(mem_state);

	mutex_lock(&reg->state_mutex);
	if (READ_ONCE(reg->switch_state) == OBMM_SWITCH_STRANDED) {
		ret = -ENOTRECOVERABLE;
		goto err_rollback_unlock;
	}
	old_mmap_mode = reg->mmap_mode;

	/* Freeze the granularity here, under state_mutex: concurrent first
	 * mmaps hold only their own mmap_write_lock, so an unfrozen check-then-
	 * set here would let two of them through the mixing gate. Readers stay
	 * lockless (fault path, obmm_pagesize) and are bounded by the fault
	 * gate's VMA congruence check. A failed mmap unfreezes what it froze;
	 * init_ownership_info below needs the value set.
	 */
	init_mmap_granu = READ_ONCE(reg->mmap_granu);
	if (init_mmap_granu == OBMM_MMAP_GRANU_NONE) {
		WRITE_ONCE(reg->mmap_granu, mmap_granu);
	} else if (init_mmap_granu != mmap_granu) {
		pr_err("map with PAGE_SIZE and PMD_SIZE granu should not be mixed on the same region\n");
		ret = -EPERM;
		goto err_mutex_unlock;
	}

	if ((o_sync && reg->mmap_mode == OBMM_MMAP_NORMAL) ||
	    (!o_sync && reg->mmap_mode == OBMM_MMAP_OSYNC)) {
		pr_err("region cannot be mapped to cc and nc at the same time");
		ret = -EPERM;
		goto err_mutex_unlock;
	}

	/* Mode-select capability check at every INIT->mode selection, including
	 * after a keep-old-alive abort restored a weaker backend (STRANDED: none).
	 */
	be = rcu_dereference_protected(reg->backend,
			       lockdep_is_held(&reg->state_mutex));
	if (old_mmap_mode == OBMM_MMAP_INIT && be &&
	    !obmm_mmap_cap_check(be->mem_cap,
				 reg->switch_old ? reg->switch_old->mem_cap : 0,
				 reg->switch_old != NULL, o_sync)) {
		pr_err("mmap region %d: backend capability cannot serve the selected mode\n",
		       reg->regionid);
		ret = -EPERM;
		goto err_mutex_unlock;
	}
	if (reg->mmap_mode == OBMM_MMAP_INIT)
		WRITE_ONCE(reg->mmap_mode,
			   o_sync ? OBMM_MMAP_OSYNC : OBMM_MMAP_NORMAL);

	if (switch_map != OBMM_SWITCH_MAP_NONE) {
		ret = obmm_validate_switch_gap_mmap(reg, switch_map,
						    READ_ONCE(reg->switch_state));
		if (ret)
			goto reset_cur_osync;
	}

	if (reg->mmap_mode == OBMM_MMAP_NORMAL) {
		if (!obmm_usp_cc_available()) {
			ret = init_ownership_info(reg);
			if (ret)
				goto reset_cur_osync;

			access = vm_flags_to_access(vma->vm_flags);
			ret = update_vma_perm_count(reg, vma->vm_pgoff, size >> PAGE_SHIFT,
						    OBMM_SHM_MEM_NO_ACCESS, access, NULL,
						    &done_npages);
			if (ret) {
				pr_err("mmap region %d: failed to update ownership counters. ret=%pe\n",
				       reg->regionid, ERR_PTR(ret));
				/* undo only the prefix of pages that was committed */
				update_vma_perm_count(reg, vma->vm_pgoff, done_npages,
						      access, OBMM_SHM_MEM_NO_ACCESS, NULL, NULL);
				goto reset_cur_osync;
			}
		}
	}

	atomic_inc(&reg->mmap_count);
	/* Tag the VMA with the authorizing gap generation; the fault gate
	 * serves a gap-scoped VMA only while that generation is current.
	 */
	vma->vm_private_data = obmm_vma_gap_tag(reg->switch_generation);
	mutex_unlock(&reg->state_mutex);

	vma->vm_ops = switch_map == OBMM_SWITCH_MAP_OLD ? &obmm_vm_ops_old :
		      switch_map == OBMM_SWITCH_MAP_NEW ? &obmm_vm_ops_new :
		      &obmm_vm_ops;

	pr_debug("obmm_shmdev mmap: mem_id=%d pid=%d vma=[%#lx, %#lx] mapped: mem_state=%#x, PTEs on fault.\n",
		 reg->regionid, current->pid, vma->vm_start, vma->vm_end, mem_state);

	return 0;

reset_cur_osync:
	WRITE_ONCE(reg->mmap_mode, old_mmap_mode);
err_mutex_unlock:
	/* Unfreeze while state_mutex is still held: past the unlock a
	 * concurrent mmap can adopt the frozen value, and this late reset
	 * would clobber a live region's granularity (init was NONE then).
	 */
	if (init_mmap_granu == OBMM_MMAP_GRANU_NONE)
		WRITE_ONCE(reg->mmap_granu, OBMM_MMAP_GRANU_NONE);
	mutex_unlock(&reg->state_mutex);
	return ret;

err_rollback_unlock:
	mutex_unlock(&reg->state_mutex);
	return ret;
}

static bool validate_state(uint8_t mem_state)
{
	uint8_t cache_bits, access;

	if (mem_state & ~(OBMM_SHM_MEM_CACHE_MASK | OBMM_SHM_MEM_ACCESS_MASK)) {
		pr_err("Invalid mem_state: %#x\n", mem_state);
		return false;
	}

	cache_bits = mem_state & OBMM_SHM_MEM_CACHE_MASK;
	access = mem_state & OBMM_SHM_MEM_ACCESS_MASK;

	/* UPDATE_RANGE only supports cacheable mappings: NORMAL, plus
	 * NORMAL_NC for the PROT_NONE encoding libobmm uses. DEVICE was
	 * never produced by mmap and must not be accepted from the raw
	 * ioctl.
	 */
	if (cache_bits == OBMM_SHM_MEM_CACHE_RESV ||
	    cache_bits == OBMM_SHM_MEM_DEVICE) {
		pr_err("Invalid mem_state: %#x -- unsupported cacheability\n", mem_state);
		return false;
	}

	/* Non-cacheable is only valid as PROT_NONE (no access). This also
	 * rejects READEXEC, so NC memory can never be executable.
	 */
	if (cache_bits == OBMM_SHM_MEM_NORMAL_NC &&
	    access != OBMM_SHM_MEM_NO_ACCESS) {
		pr_err("Cannot set cacheable region to accessible but non-cacheable state\n");
		return false;
	}

	return true;
}

struct update_prot_info {
	pgprot_t newprot;
};

static int update_pmd_entry(pmd_t *pmd, unsigned long addr,
			    unsigned long next __always_unused, struct mm_walk *walk)
{
	struct update_prot_info *info = walk->private;
	pgprot_t newprot = info->newprot;
	struct mm_struct *mm = walk->mm;
	spinlock_t *ptl;
	pmd_t old_pmd, new_pmd;

	if (pmd_none(*pmd))
		return 0;

	if (pmd_leaf(*pmd)) {
		ptl = pmd_lock(mm, pmd);
		old_pmd = *pmd;
		if (pmd_leaf(old_pmd)) {
			new_pmd = pfn_pmd(pmd_pfn(old_pmd), newprot);
			new_pmd = pmd_mkspecial(pmd_mkhuge(new_pmd));
			__set_pte((pte_t *)pmd, pmd_pte(new_pmd));
		}
		spin_unlock(ptl);
		/* Skip PTE-level walk and split_huge_pmd for PFN-mapped huge pages */
		walk->action = ACTION_CONTINUE;
		return 0;
	}

	/* Continue to PTE-level walk */
	return 0;
}

static int update_pte_entry(pte_t *pte, unsigned long addr __always_unused,
			    unsigned long next __always_unused, struct mm_walk *walk)
{
	struct update_prot_info *info = walk->private;
	pgprot_t newprot = info->newprot;
	pte_t old_pte, new_pte;

	old_pte = ptep_get(pte);
	if (pte_none(old_pte))
		return 0;

	new_pte = pfn_pte(pte_pfn(old_pte), newprot);
	if (pte_special(old_pte))
		new_pte = pte_mkspecial(new_pte);

	__set_pte(pte, new_pte);
	return 0;
}

/*
 * Bypass VM_PFNMAP skip in walk_page_test -- OBMM PFN mappings
 * have no struct page but do need page table permission updates.
 */
static int obmm_walk_test(unsigned long start __always_unused,
			  unsigned long end __always_unused, struct mm_walk *walk __always_unused)
{
	return 0;
}

static int update_vma_page_range(struct vm_area_struct *vma, uint8_t mem_state)
{
	pgprot_t pgprot = mem_state_to_pgprot(mem_state);
	struct update_prot_info info = { .newprot = pgprot };
	struct mm_struct *mm = vma->vm_mm;
	unsigned long start = vma->vm_start;
	unsigned long end = vma->vm_end;
	struct mm_walk_ops walk_ops = {
		.test_walk = obmm_walk_test,
		.pmd_entry = update_pmd_entry,
		.pte_entry = update_pte_entry,
	};

	return walk_page_range(mm, start, end, &walk_ops, &info);
}

static void print_update_param(const struct obmm_cmd_update_range *update_info)
{
	pr_debug("obmm_set_ownership: pid=%d va=[%#llx, %#llx) mem_state=%#x cache_ops=%#x\n",
		 current->pid, update_info->start, update_info->end, update_info->mem_state,
		 update_info->cache_ops);
}

static bool validate_ownership_perm(struct file *file,
				    const struct obmm_cmd_update_range *update_info)
{
	uint8_t access_param = update_info->mem_state & OBMM_SHM_MEM_ACCESS_MASK;

	return validate_perm(file, access_to_vm_flags(access_param));
}

/* Mask of vm_flags that ownership update is allowed to modify. VM_EXEC is
 * included so an access downgrade drops executable permission exactly like
 * mprotect() would; READEXEC is the only request that sets it again.
 */
#define OBMM_UPDATE_VM_FLAGS_MASK \
	(VM_READ | VM_WRITE | VM_MAYREAD | VM_MAYWRITE | VM_EXEC)

static long update_range_managed(struct file *file,
				 const struct obmm_cmd_update_range *update_info)
{
	struct obmm_region *reg = file->private_data;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	uint8_t old_access, new_access;
	vm_flags_t new_vm_flags, old_vm_flags;
	unsigned long cursor, region_pgoff, npages, modified_end;
	unsigned long region_offset, length, done_npages;
	uint8_t cache_ops, flush_op, old_mem_state, rollback_ops;
	bool cacheable;
	int ret, rollback_ret = 0;

	VMA_ITERATOR(vmi, mm, update_info->start);

	print_update_param(update_info);

	cacheable = !(file->f_flags & O_SYNC);

	if (!validate_update_info(reg, update_info, cacheable))
		return -EINVAL;
	if (!validate_ownership_perm(file, update_info))
		return -EPERM;
	if (!validate_state(update_info->mem_state))
		return -EINVAL;
	if (update_info->cache_ops != OBMM_SHM_CACHE_INFER &&
	    !obmm_is_valid_cache_ops(update_info->cache_ops))
		return -EINVAL;

	/* validate_state() has pinned mem_state down to one of: NORMAL with
	 * any access, or NORMAL_NC | NO_ACCESS (libobmm's PROT_NONE). So the
	 * access bits below are the only part this update can change.
	 */
	new_access = update_info->mem_state & OBMM_SHM_MEM_ACCESS_MASK;
	new_vm_flags = access_to_vm_flags(new_access);

	mmap_write_lock(mm);
	mutex_lock(&reg->state_mutex);

	/* A swap in progress makes the backend unstable for the split, flush
	 * and PTE rewrite below; retry once the gap closes (STRANDED: none).
	 */
	ret = obmm_switch_state_gate_err(READ_ONCE(reg->switch_state));
	if (ret)
		goto err_state_gate;

	/* UPDATE_RANGE only handles cacheable mappings. The ioctl fd's
	 * O_SYNC need not be the fd the target VMAs were mapped with, so
	 * check the region's mode as well: an O_SYNC-mapped region is
	 * refused here. INIT passes so that an unmapped range ends up as
	 * -EFAULT in the traversal below.
	 */
	if (reg->mmap_mode != OBMM_MMAP_INIT &&
	    reg->mmap_mode != OBMM_MMAP_NORMAL) {
		pr_err("update range: fd cacheability does not match mapped mode %d\n",
		       reg->mmap_mode);
		ret = -EPERM;
		goto err_state_gate;
	}

	/*
	 * Phase 1: Single traversal - split, update, and flush per VMA
	 *
	 * We process each VMA in a single pass:
	 * 1. Validate continuity and ownership
	 * 2. Split VMA at range boundaries if needed
	 * 3. Update ownership counters and vm_flags
	 * 4. Revoke the PTE/TLB permissions, then run the cache flush
	 *
	 * Rollback tracks modified_end to know which VMAs need restoration.
	 */
	modified_end = update_info->start;
	cursor = update_info->start;

	for_each_vma_range(vmi, vma, update_info->end) {
		/* Check VMA continuity */
		if (vma->vm_start > cursor) {
			pr_err("VMA gap detected: expected start=%#lx, actual=%#lx\n",
			       cursor, vma->vm_start);
			ret = -EFAULT;
			goto rollback;
		}
		/* Check VMA belongs to this region */
		if (!obmm_vma_is_region(vma) ||
		    !vma->vm_file ||
		    vma->vm_file->private_data != reg) {
			pr_err("VMA does not belong to this region: vma=[%#lx, %#lx)\n",
			       vma->vm_start, vma->vm_end);
			ret = -EFAULT;
			goto rollback;
		}

		/* Split at start boundary if needed */
		if (vma->vm_start < cursor) {
			ret = split_vma(&vmi, vma, cursor, 1);
			if (ret) {
				pr_err("Failed to split VMA at start boundary: addr=%#lx, ret=%d\n",
				       cursor, ret);
				goto rollback;
			}
		}
		/* Split at end boundary if needed */
		if (vma->vm_end > update_info->end) {
			ret = split_vma(&vmi, vma, update_info->end, 0);
			if (ret) {
				pr_err("Failed to split VMA at end boundary: addr=%#llx, ret=%d\n",
				       update_info->end, ret);
				goto rollback;
			}
		}

		/* Executable access needs the VMA to be allowed to become
		 * executable, exactly like mprotect(PROT_EXEC); the PTE rewrite
		 * below installs exec protection from mem_state.
		 */
		if (new_access == OBMM_SHM_MEM_READEXEC &&
		    !(vma->vm_flags & VM_MAYEXEC)) {
			pr_err("update range: VMA is not allowed to be executable\n");
			ret = -EPERM;
			goto rollback;
		}

		/*
		 * Mark this VMA as being modified BEFORE we modify it.
		 * This ensures rollback includes this VMA even if subsequent
		 * operations (counter update, flags change, cache flush) fail.
		 */
		modified_end = vma->vm_end;

		old_access = vm_flags_to_access(vma->vm_flags);
		region_pgoff = vma->vm_pgoff;
		npages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;
		region_offset = region_pgoff << PAGE_SHIFT;
		length = npages << PAGE_SHIFT;

		/*
		 * Stash vm_flags in vm_private_data's low bits for rollback;
		 * the upper bits keep the gap-generation tag the fault gate
		 * checks (switch_generation cannot move here: transitional gaps
		 * are rejected above).
		 */
		vma->vm_private_data =
			(void *)((uintptr_t)obmm_vma_gap_tag(reg->switch_generation) |
				 (vma->vm_flags & OBMM_VMA_STASH_MASK));

		ret = update_vma_perm_count(reg, region_pgoff, npages,
					    old_access, new_access, &cache_ops,
					    &done_npages);
		if (ret) {
			pr_err("Failed to update ownership counters: vma=[%#lx, %#lx) ret=%pe\n",
			       vma->vm_start, vma->vm_end, ERR_PTR(ret));
			/*
			 * Undo the prefix of pages committed inside this VMA;
			 * its vm_flags and page tables are not touched yet, so
			 * shrink modified_end to exclude it from rollback.
			 * VMAs before it were fully updated and are restored
			 * symmetrically by the rollback below.
			 */
			if (done_npages) {
				int undo_ret = update_vma_perm_count(reg, region_pgoff,
								    done_npages, new_access,
								    old_access, NULL, NULL);

				if (undo_ret && !rollback_ret)
					rollback_ret = undo_ret;
			}
			modified_end = vma->vm_start;
			goto rollback;
		}

		vm_flags_clear(vma, OBMM_UPDATE_VM_FLAGS_MASK);
		vm_flags_set(vma, new_vm_flags & OBMM_UPDATE_VM_FLAGS_MASK);
		vma->vm_page_prot = mem_state_to_pgprot(update_info->mem_state);

		/* Determine flush operation for this VMA. The mapping mode is
		 * always NORMAL here: validate_update_info() rejects an O_SYNC
		 * fd, the mode check rejects an OSYNC region, and an INIT region
		 * has no VMA to walk.
		 */
		if (update_info->cache_ops != OBMM_SHM_CACHE_INFER)
			flush_op = update_info->cache_ops;  /* User-specified */
		else if (cache_ops != OBMM_SHM_CACHE_NONE)
			flush_op = cache_ops;  /* INFER: per-VMA precise result */
		else
			flush_op = OBMM_SHM_CACHE_NONE;

		/* Revoke first: rewrite the PTE/PMD and invalidate the TLB
		 * before the cache maintenance below, so a writer using a stale
		 * TLB entry cannot dirty a line after its range was flushed.
		 */
		ret = update_vma_page_range(vma, update_info->mem_state);
		if (ret) {
			pr_err("Failed to update page tables: vma=[%#lx, %#lx) mem_state=%#x ret=%d\n",
			       vma->vm_start, vma->vm_end, update_info->mem_state, ret);
			goto rollback;
		}
		obmm_flush_tlb(mm);

		/* Execute cache flush immediately for this VMA */
		if (flush_op != OBMM_SHM_CACHE_NONE) {
			ret = obmm_region_flush_range(reg, region_offset, length, flush_op);
			if (ret)
				goto rollback;
		}

		cursor = vma->vm_end;
	}

	/* Check if VMAs cover the entire requested range */
	if (cursor < update_info->end) {
		pr_err("VMAs do not cover requested range: expected_end=%#llx actual_end=%#lx\n",
		       update_info->end, cursor);
		ret = -EFAULT;
		goto rollback;
	}

	mutex_unlock(&reg->state_mutex);
	mmap_write_unlock(mm);
	return 0;

err_state_gate:
	mutex_unlock(&reg->state_mutex);
	mmap_write_unlock(mm);
	return ret;

rollback:
	pr_debug("Rolling back ownership update: region=%d range=[%#llx, %#llx) modified_end=%#lx\n",
		 reg->regionid, update_info->start, update_info->end, modified_end);
	/* Restore only the VMAs we actually modified (up to modified_end) */
	cursor = update_info->start;
	while (cursor < modified_end) {
		vma = find_vma(mm, cursor);
		if (WARN_ON(!vma || vma->vm_start > cursor)) {
			if (!rollback_ret)
				rollback_ret = -ENOTRECOVERABLE;
			break;
		}
		old_vm_flags = (vm_flags_t)((uintptr_t)vma->vm_private_data &
					    OBMM_VMA_STASH_MASK);
		old_access = vm_flags_to_access(old_vm_flags);
		region_pgoff = vma->vm_pgoff;
		npages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;

		rollback_ops = OBMM_SHM_CACHE_NONE;
		{
			int restore_ret = update_vma_perm_count(reg, region_pgoff, npages,
								new_access, old_access,
								&rollback_ops, NULL);

			if (restore_ret) {
				pr_err("Failed to restore ownership counters: vma=[%#lx, %#lx)\n",
				       vma->vm_start, vma->vm_end);
				if (!rollback_ret)
					rollback_ret = restore_ret;
			}
		}

		/* Restore vm_flags */
		vm_flags_clear(vma, OBMM_UPDATE_VM_FLAGS_MASK);
		vm_flags_set(vma, old_vm_flags & OBMM_UPDATE_VM_FLAGS_MASK);

		/* Restore vm_page_prot with the region's mapped cacheability,
		 * not this request's: only a cacheable mapping can reach here,
		 * and PROT_NONE arrives as NORMAL_NC | NO_ACCESS -- reusing
		 * cache_bits would install a non-cacheable protection for a
		 * writable VMA during the rollback.
		 */
		old_mem_state = old_access | OBMM_SHM_MEM_NORMAL;
		vma->vm_page_prot = mem_state_to_pgprot(old_mem_state);

		/*
		 * Restore page tables.  If this VMA was not updated yet (failure
		 * before update_vma_page_range()), the rewrite is a no-op;
		 * otherwise it installs the old protection again.
		 */
		{
			int restore_ret = update_vma_page_range(vma, old_mem_state);

			if (restore_ret) {
				pr_err("Failed to restore PTEs: vma=[%#lx, %#lx) ret=%pe\n",
				       vma->vm_start, vma->vm_end, ERR_PTR(restore_ret));
				if (!rollback_ret)
					rollback_ret = restore_ret;
			}
		}

		/* A previous VMA may have been upgraded to writable and dirtied
		 * before this rollback. Revoke its PTE and stale TLB entry first,
		 * then publish the release-side cache operation before restoring
		 * the next VMA.
		 */
		if (rollback_ops != OBMM_SHM_CACHE_NONE) {
			int flush_ret;

			obmm_flush_tlb(mm);
			flush_ret = obmm_region_flush_range(reg,
							region_pgoff << PAGE_SHIFT,
							npages << PAGE_SHIFT,
							rollback_ops);

			if (flush_ret) {
				pr_err("rollback cache flush failed: vma=[%#lx, %#lx) ret=%pe\n",
				       vma->vm_start, vma->vm_end, ERR_PTR(flush_ret));
				if (!rollback_ret)
					rollback_ret = flush_ret;
			}
		}

		cursor = vma->vm_end;
	}

	obmm_flush_tlb(mm);

	if (rollback_ret)
		ret = -ENOTRECOVERABLE;
	mutex_unlock(&reg->state_mutex);
	mmap_write_unlock(mm);
	return ret;
}

static long obmm_shm_update_range(struct file *file,
				  const struct obmm_cmd_update_range *update_info)
{
	/* in userspace-coherence mode caches are maintained in user space and
	 * the ownership machinery was never initialized. Must precede
	 * validate_update_info, whose ownership_info check would misreport
	 * -EINVAL instead of the agreed -EOPNOTSUPP; callers on old libobmm
	 * fail loudly here.
	 */
	if (obmm_usp_cc_available())
		return -EOPNOTSUPP;

	return update_range_managed(file, update_info);
}

static long obmm_shm_fops_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case OBMM_SHMDEV_UPDATE_RANGE: {
		struct obmm_cmd_update_range cmd_update_range;

		if (copy_from_user(&cmd_update_range, (void __user *)arg,
				   sizeof(cmd_update_range))) {
			pr_err("failed to load update_range argument\n");
			return -EFAULT;
		}

		return obmm_shm_update_range(file, &cmd_update_range);
	}
	default:
		pr_err("unknown ioctl command: %#x\n", cmd);
		return -ENOTTY;
	}
}

const struct file_operations obmm_shm_fops = { .owner = THIS_MODULE,
					       .unlocked_ioctl = obmm_shm_fops_ioctl,
					       .mmap = obmm_shm_fops_mmap,
					       .get_unmapped_area = thp_get_unmapped_area,
					       .open = obmm_shm_fops_open,
					       .flush = obmm_shm_fops_flush,
					       .release = obmm_shm_fops_release };

/* Free the region owned by the device core since obmm_shm_dev_init_device(). */
static void obmm_shm_dev_release(struct device *dev)
{
	struct obmm_region *reg = container_of(dev, struct obmm_region, device);
	struct obmm_backend *be;

	/* Defensive: the backend must already be detached; drop the attachment
	 * reference if not -- it may leak rather than free live state.
	 */
	/* region is being freed: exclusive access, no lock needed */
	be = rcu_dereference_protected(reg->backend, true);
	if (WARN_ON_ONCE(be)) {
		pr_err("memid=%d: backend still attached at region free\n", reg->regionid);
		obmm_backend_put(be);
	}
	kfree(reg);

	/* pairs with try_module_get() in obmm_shm_dev_init_device(); must be last */
	module_put(THIS_MODULE);
}

/*
 * Initialize the cdev and the device embedded in @reg. Returns -EPERM with
 * the device left uninitialized when the module is dying. Once initialized,
 * the device core owns @reg's memory -- see the life-cycle rules in
 * obmm_shm_dev.h.
 */
int obmm_shm_dev_init_device(struct obmm_region *reg)
{
	if (!try_module_get(THIS_MODULE)) {
		pr_err("Module is dying. Reject all memory requests\n");
		return -EPERM;
	}

	atomic_set(&reg->mmap_count, 0);
	reg->mmap_mode = OBMM_MMAP_INIT;

	cdev_init(&reg->cdevice, &obmm_shm_fops);
	reg->cdevice.owner = THIS_MODULE;
	reg->device.devt = MKDEV(MAJOR(obmm_devt), reg->regionid);
	reg->device.release = obmm_shm_dev_release;
	reg->device.groups = obmm_region_get_attr_groups(reg);
	reg->sysfs_identity_group = obmm_region_identity_group(reg);
	reg->device.parent = obmm_shm_rootdev;
	device_initialize(&reg->device);

	return 0;
}

/*
 * Publish the device as /dev/obmm_shmdev<regionid> with its sysfs entry.
 * On failure the device stays initialized-but-unpublished.
 */
int obmm_shm_dev_publish(struct obmm_region *reg)
{
	int ret;

	ret = dev_set_name(&reg->device, "obmm_shmdev%d", reg->regionid);
	if (ret) {
		pr_err("Failed to set name for shmdev %d. ret=%pe\n", reg->regionid, ERR_PTR(ret));
		return ret;
	}

	ret = cdev_device_add(&reg->cdevice, &reg->device);
	if (ret) {
		pr_err("Failed to add shm device %d. ret=%pe\n", reg->regionid, ERR_PTR(ret));
		return ret;
	}

	return 0;
}

void obmm_shm_dev_unpublish(struct obmm_region *reg)
{
	cdev_device_del(&reg->cdevice, &reg->device);
}

/* Drop the initial device reference; @reg must not be touched afterwards. */
void obmm_shm_dev_put(struct obmm_region *reg)
{
	put_device(&reg->device);
}

int obmm_shm_dev_init(void)
{
	int ret;

	pr_info("shmdev: root device initialization started\n");
	ret = alloc_chrdev_region(&obmm_devt, OBMM_MIN_VALID_REGIONID, OBMM_REGIONID_MAX_COUNT,
				  obmm_shm_region_name);
	if (ret) {
		pr_err("Failed to allocate char device ID. ret=%pe\n", ERR_PTR(ret));
		goto err_reg_alloc;
	}

	obmm_shm_rootdev = root_device_register(obmm_shm_rootdev_name);
	if (IS_ERR_OR_NULL(obmm_shm_rootdev)) {
		pr_err("error register obmm root device\n");
		ret = -ENOMEM;
		goto err_rootdev;
	}

	pr_info("shmdev: root device initialization completed\n");
	return 0;
err_rootdev:
	unregister_chrdev_region(obmm_devt, OBMM_REGIONID_MAX_COUNT);
err_reg_alloc:
	return ret;
}

void obmm_shm_dev_exit(void)
{
	pr_info("shmdev: root device starts shutting down\n");
	root_device_unregister(obmm_shm_rootdev);
	unregister_chrdev_region(obmm_devt, OBMM_REGIONID_MAX_COUNT);
	pr_info("shmdev: root device shut down completed\n");
}
