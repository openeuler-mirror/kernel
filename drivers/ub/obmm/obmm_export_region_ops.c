// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2023-2026. All rights reserved.
 * Description: export sg_table walk, flush, map and query cores.
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/io.h>

#include "obmm_core.h"
#include "obmm_cache.h"
#include "obmm_backend.h"	/* struct obmm_export_common */
#include "obmm_export_region_ops.h"

/**
 * walk_fn for one sg chunk of an export backend.
 * @start: start physical address.
 * @end: end physical address.
 * @offset: offset of `start` address from the backend's beginning.
 * @arg: private argument.
 */
typedef int (*walk_fn)(phys_addr_t start, phys_addr_t end, unsigned long offset, void *arg);

/*
 * this function stops if walk_fn returns an error.
 */
static int walk_export_memory(const struct sg_table *sgt, unsigned long offset,
			      unsigned long length, walk_fn fn, void *arg)
{
	struct scatterlist *sg;
	/* the offset of current sg from the backend's beginning */
	unsigned long offset_from_head = 0;
	unsigned int i;
	int ret = 0;

	if (length == 0)
		return 0;

	for_each_sgtable_sg(sgt, sg, i) {
		phys_addr_t start, size;

		if (offset >= sg->length) {
			offset -= sg->length;
			offset_from_head += sg->length;
			continue;
		}

		/* now the offset is an intra-sg offset */
		start = page_to_phys(sg_page(sg)) + offset;
		size = min(sg->length, offset + length) - offset;

		ret = fn(start, start + size - 1, offset_from_head + offset, arg);
		if (ret)
			return ret;

		offset = 0;
		length -= size;
		if (length == 0)
			break;

		offset_from_head += sg->length;
	}

	if (length != 0) {
		pr_warn("%s: excessive length: %#lx bytes not walked.\n", __func__, length);
		return -ERANGE;
	}
	return 0;
}

/* Walk the sg_table: the sg chunk count is unbounded, so no segment array. */
int obmm_export_phys_at(const struct sg_table *sgt, u64 off, u64 *phys)
{
	struct scatterlist *sg;
	u64 seg_off = 0;
	unsigned int i;

	for_each_sgtable_sg(sgt, sg, i) {
		u64 delta = off - seg_off;

		if (delta < sg->length) {
			*phys = page_to_phys(sg_page(sg)) + delta;
			return 0;
		}
		seg_off += sg->length;
	}

	return -ERANGE;
}

int obmm_export_phys_linear_at(const struct sg_table *sgt, u64 off, u64 len,
			       u64 *phys)
{
	struct scatterlist *sg;
	u64 seg_off = 0, base = 0, line_end = 0, window_end = off + len;
	unsigned int i;

	for_each_sgtable_sg(sgt, sg, i) {
		u64 seg_start = seg_off, seg_end = seg_off + sg->length;
		u64 chunk_start, chunk_end, chunk_pa;

		if (seg_end <= off) {		/* segment ends before the window */
			seg_off = seg_end;
			continue;
		}

		chunk_start = max(off, seg_start);
		chunk_end = min(window_end, seg_end);
		chunk_pa = page_to_phys(sg_page(sg)) + chunk_start - seg_start;

		if (chunk_start == off)		/* first chunk opens the line */
			base = chunk_pa;
		else if (chunk_pa != line_end)
			return -ERANGE;
		line_end = chunk_pa + chunk_end - chunk_start;

		if (chunk_end == window_end)
			break;
		seg_off = seg_end;
	}

	if (line_end - base != len)		/* window not fully covered */
		return -ERANGE;
	*phys = base;
	return 0;
}

struct flush_cache_info {
	int ret;
	int succ_flush_count;
	int total_flush_count;
	unsigned long cache_ops;
};

static int flush_cache_call(phys_addr_t start, phys_addr_t end,
			    unsigned long offset __always_unused, void *arg)
{
	struct flush_cache_info *info = (struct flush_cache_info *)arg;

	int ret = flush_cache_by_pa(start, end - start + 1, info->cache_ops);

	if (ret == 0)
		info->succ_flush_count++;
	else if (info->ret == 0)
		info->ret = ret;
	else if (info->ret != ret)
		pr_warn("multiple flush error types detected: new flush_ret=%pe.\n", ERR_PTR(ret));
	info->total_flush_count++;

	return 0;
}

/* Per-chunk cache flush of an export sg_table; no export write-queue drain. */
int export_flush_sgt(const struct sg_table *sgt, unsigned long offset, unsigned long length,
		     unsigned long cache_ops)
{
	struct flush_cache_info info = { 0 };
	int ret;

	info.cache_ops = cache_ops;
	ret = walk_export_memory(sgt, offset, length, flush_cache_call, &info);
	if (!info.ret)
		info.ret = ret;

	pr_debug("export region flushed: flush_offset:0x%lx, flush_len:0x%lx, cache_ops:%lu, flush_round:%d, flush_succ_round:%d, flush_retval:%pe.\n",
		 offset, length, cache_ops, info.total_flush_count, info.succ_flush_count,
		 ERR_PTR(info.ret));
	return info.ret;
}

struct kernel_pgtable_info {
	int ret;
	bool set_inval;
	bool changed;
};

static int kernel_pgtable_invalid_call(phys_addr_t start, phys_addr_t end,
				       unsigned long offset __always_unused, void *arg)
{
	struct kernel_pgtable_info *info = (struct kernel_pgtable_info *)arg;
	int ret;
	unsigned long start_pfn = start >> PAGE_SHIFT;
	unsigned long end_pfn = (end + 1) >> PAGE_SHIFT;

	pr_debug("call external: set_linear_mapping_invalid(set_inval=%d)\n", info->set_inval);
	ret = set_linear_mapping_invalid(start_pfn, end_pfn, info->set_inval);
	if (!ret)
		info->changed = true;
	if (ret < 0) {
		pr_err("error calling set_linear_mapping_invalid(set_inval=%d): ret=%pe\n",
			info->set_inval, ERR_PTR(ret));
	} else {
		pr_debug("external called: set_linear_mapping_invalid(set_inval=%d, ret=%pe)\n",
			 info->set_inval, ERR_PTR(ret));
	}

	if (ret && !info->ret)
		info->ret = ret;
	return 0;
}

/*
 * @changed reports whether at least one chunk was actually modified.
 *
 * The walk is not atomic: a chunk precheck (alignment/PFN range) can fail
 * before any page table changes.  A caller must not reverse-restore the
 * whole range in that case because the reverse call can fail on the same
 * unchanged chunk and turn a clean failure into a permanent pin/mm leak.
 * Only a forward call needs this state; pass NULL for a reverse call.
 */
int kernel_pgtable_set_export_invalid(const struct sg_table *sgt, unsigned long offset,
				      unsigned long length, bool set_inval, bool *changed)
{
	struct kernel_pgtable_info info = { 0 };
	int ret;

	if (changed)
		*changed = false;
	if (offset % OBMM_BASIC_GRANU != 0 || length % OBMM_BASIC_GRANU != 0) {
		pr_err("%s: invalid param: offset=%#lx length=%#lx", __func__, offset, length);
		return -EINVAL;
	}

	info.set_inval = set_inval;
	ret = walk_export_memory(sgt, offset, length, kernel_pgtable_invalid_call, &info);
	if (!info.ret)
		info.ret = ret;
	if (changed)
		*changed = info.changed;
	pr_debug("%s: [flush_offset=0x%lx, flush_len=0x%lx, set_inval=%d, changed=%d, ret=%pe]\n",
		 __func__, offset, length, set_inval, info.changed, ERR_PTR(info.ret));
	return info.ret;
}

static void export_fill_ext_addr(const struct obmm_export_common *exp, u32 regionid,
				 u64 offset, u64 pa, struct obmm_ext_addr *ext_addr)
{
	ext_addr->region_type = OBMM_EXPORT_REGION;
	ext_addr->regionid = regionid;
	ext_addr->offset = offset;
	ext_addr->tid = exp->tokenid;
	ext_addr->uba = exp->uba + offset;
	ext_addr->numa_id = NUMA_NO_NODE;
	ext_addr->pa = pa;
}

/* By-offset query shared by both export backends. */
int export_query(struct obmm_backend *be, struct obmm_ext_addr *out)
{
	struct obmm_export_common *exp = obmm_backend_to_export_common(be);
	u64 pa;

	if (!be->shell)
		return -EINVAL;
	if (out->offset >= be->mem_size) {
		pr_err("%s: invalid offset 0x%llx\n", __func__, out->offset);
		return -EINVAL;
	}

	if (obmm_export_phys_at(&exp->sgt, out->offset, &pa)) {
		pr_err("%s: internal bug encountered\n", __func__);
		return -ENODATA;
	}

	export_fill_ext_addr(exp, be->shell->regionid, out->offset, pa, out);
	return 0;
}

/* [pa, pa+len) must fit one sg chunk; the table is not PA-sorted, so test
 * containment per chunk.
 */
bool export_covers_pa(struct obmm_backend *be, u64 pa, u64 len,
		      struct obmm_ext_addr *out)
{
	const struct obmm_export_common *exp = obmm_backend_to_export_common(be);
	const struct sg_table *sgt = &exp->sgt;
	struct scatterlist *sg;
	u64 offset = 0;
	unsigned int i;

	for_each_sgtable_sg(sgt, sg, i) {
		u64 start = page_to_phys(sg_page(sg));

		if (pa >= start && pa - start < sg->length &&
		    len <= sg->length - (pa - start)) {
			if (out)
				export_fill_ext_addr(exp, be->regionid,
						     offset + (pa - start), pa, out);
			return true;
		}
		offset += sg->length;
	}

	return false;
}
