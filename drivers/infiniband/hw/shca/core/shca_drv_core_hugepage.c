// SPDX-License-Identifier: GPL-2.0-only

#include "shca_config.h"

#include <linux/vmalloc.h>
#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/mm.h>

#include <linux/mman.h>
#include <linux/hugetlb.h>
#include <linux/falloc.h>
#include <uapi/linux/memfd.h>
#include <linux/dma-mapping.h>
#include <linux/bitmap.h>
#ifdef CONFIG_X86
#ifdef HAVE_SET_MEMORY_UC_IN_CACHEFLUSH
#include <asm/cacheflush.h>
#else
#include <asm/set_memory.h>
#endif
#endif

#include "shca_drv_core_icm.h"
#include "shca_drv_core_hugepage.h"
#include "shca_drv_log.h"

STATIC S32 drv_core_hugetlb_ops_init(struct shca_core_dev *core_dev, S32 hugepages_num)
{
	S32 ret = 0;
	struct	huge_page_ops *hpo = &core_dev->priv.hpo;

	hpo->index = 0;
	hpo->hg_file = NULL;
	hpo->cnt = (ULong)hugepages_num;

	hpo->hugetlb_file_setup = drv_core_kallsyms_lookup_name("hugetlb_file_setup");
	if (!hpo->hugetlb_file_setup) {
		ret = -1;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "Failed to get hugetlb_file_setup function address\n");
		goto end;
	}

	mutex_init(&hpo->huge_page_mutex);

end:
	return ret;
}

STATIC void drv_core_hugetlb_file_setup(struct shca_core_dev *core_dev)
{
	S64 total_offset;
	struct file *hg_file;
	struct user_struct *user	 = NULL;
	struct	huge_page_ops *hpo	 = &core_dev->priv.hpo;

	hpo->hugepage_size = SHCA_PAGE_SIZE_2M;
	total_offset = hpo->cnt * hpo->hugepage_size;

	hg_file = hpo->hugetlb_file_setup(HUGETLB_ANON_FILE, total_offset,
				VM_HUGETLB, &user, HUGETLB_ANONHUGE_INODE, SHCA_HUGE_PAGE_LOG);
	if (!hg_file) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "hugetlb: hg_file create failed.\n");
		goto end;
	}

	if (hg_file->f_op->fallocate(hg_file, 0, 0, total_offset)) {
		filp_close(hg_file, 0);
		LOG_DEV_ERROR(DEV_BDF(core_dev), "hugetlb: fallocate error.\n");
		goto end;
	}

	hpo->hg_file = hg_file;
	hpo->hugetlbfs_enable = SHCA_TRUE;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "hugetlb: created anon file address 0x%p\n", hg_file);

end:
	return;
}

void drv_core_hugetlb_init(struct shca_core_dev *core_dev)
{
		S32 ret;
		struct hstate *h;
		S32 hugepages_num			 = 0;
		ULong free_hugepages_num	 = 0;
	U32 ctx_page_type = 0;
		U32 pbl_page_type = 0;
		struct file *hg_file		 = NULL;
		struct user_struct *user	 = NULL;
		struct	huge_page_ops *hpo	 = &core_dev->priv.hpo;

		hpo->hugetlbfs_enable		 = SHCA_FALSE;

		shca_drv_core_icm_region_type_get(core_dev, &ctx_page_type, &pbl_page_type);
		hugepages_num = drv_core_icm_page_num(core_dev, ctx_page_type, pbl_page_type);
		if (hugepages_num <= 0) {
			ret = -EINVAL;
			LOG_DEV_WARN(DEV_BDF(core_dev), "hugetlb: get hugepages num is %d, use general mode.\n",
							hugepages_num);
			goto end;
		}

		ret = drv_core_hugetlb_ops_init(core_dev, hugepages_num);
		if (ret)
			goto end;

		hg_file = hpo->hugetlb_file_setup(HUGETLB_ANON_FILE, 0,
								VM_HUGETLB, &user, HUGETLB_ANONHUGE_INODE, SHCA_HUGE_PAGE_LOG);
		if (!hg_file) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "hugetlb: create anon file failed.\n");
			goto end;
		}
		h = hstate_inode(file_inode(hg_file));
		if (!h->free_huge_pages) {
			filp_close(hg_file, 0);
			LOG_DEV_ERROR(DEV_BDF(core_dev), "hugetlb: no free hugepages.\n");
			goto end;
		}

		free_hugepages_num = h->free_huge_pages;
		filp_close(hg_file, 0);

		if (hpo->cnt > free_hugepages_num) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "hugetlb: need %lu pages, but only %lu free.\n",
							hpo->cnt, free_hugepages_num);
			goto end;
		}

		drv_core_hugetlb_file_setup(core_dev);

end:
	return;
}

BOOL drv_core_get_hugetlb_enabled(struct shca_core_dev *core_dev)
{
	struct huge_page_ops *hpo = &core_dev->priv.hpo;

	return hpo->hugetlbfs_enable;
}

void *drv_core_alloc_page(struct shca_core_dev *core_dev, enum huge_page_type page_type, size_t size,
									dma_addr_t *dma_handle, gfp_t flag, enum dma_data_direction direction)
{
#ifdef CONFIG_X86
	int ret;
#endif
	void *vaddr = NULL;
	struct inode *hgf_inode;
	struct page *hugetlb_page	 = NULL;
	struct huge_page_ops *hpo	 = &core_dev->priv.hpo;

	if (page_type != hpo->hugepage_size)
		goto dma_alloc;

	if (hpo->hugetlbfs_enable == SHCA_FALSE)
		goto dma_alloc;

	if (size != hpo->hugepage_size) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "the argument size must be 2M.\n");
		goto end;
	} else {
		mutex_lock(&hpo->huge_page_mutex);
		hgf_inode = file_inode(hpo->hg_file);
		hugetlb_page = find_get_page(hgf_inode->i_mapping, hpo->index);
		hpo->index += size / hpo->hugepage_size;
		mutex_unlock(&hpo->huge_page_mutex);

		vaddr = page_address(hugetlb_page);
		*dma_handle = dma_map_single(drv_core_dma_dev(core_dev), vaddr, size, direction);
		if (dma_mapping_error(core_dev->dev, *dma_handle)) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "dma_map_single error.\n");
			dma_handle = NULL;
			vaddr = NULL;
		}
	}
	goto end;

dma_alloc:
	vaddr = dma_alloc_coherent(drv_core_dma_dev(core_dev), size, dma_handle, flag);
#ifdef CONFIG_X86
	if (g_pbl_mem_cache_mode == MEM_CACHE_MODE_UC) {
		ret = set_memory_uc((ULong)vaddr, (size + PAGE_SIZE - 1) >> PAGE_SHIFT);
		if (ret) {
			LOG_DEV_WARN(DEV_BDF(core_dev), "0x%lx: dma alloc set mem uncacheable%d(%pe)\n",
				(ULong)vaddr, ret, ERR_PTR(ret));
		}
	}
#else
#endif

end:
	return vaddr;
}

void drv_core_dealloc_page(struct shca_core_dev *core_dev, enum huge_page_type page_type, size_t size,
									void *kvaddr, dma_addr_t dma_handle, enum dma_data_direction direction)
{
#ifdef CONFIG_X86
	int ret;
#endif
	struct page *free_page;
	struct	huge_page_ops *hpo = &core_dev->priv.hpo;

	if (page_type != hpo->hugepage_size || hpo->hugetlbfs_enable == SHCA_FALSE) {
#ifdef CONFIG_X86
		if (g_pbl_mem_cache_mode == MEM_CACHE_MODE_UC) {
			ret = set_memory_wb((ULong)kvaddr, (size + PAGE_SIZE - 1) >> PAGE_SHIFT);
			if (ret) {
				LOG_DEV_WARN(DEV_BDF(core_dev), "0x%lx:restore memory attr%d(%pe)\n",
					(ULong)kvaddr, ret, ERR_PTR(ret));
			}
		}
#else
#endif
		dma_free_coherent(drv_core_dma_dev(core_dev), size, kvaddr, dma_handle);
	} else {
		if (size != hpo->hugepage_size) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "the argument size must be 2M.\n");
			goto end;
		}
		dma_unmap_single(drv_core_dma_dev(core_dev), dma_handle, size, direction);
		free_page = virt_to_page(kvaddr);
		put_page(free_page);
	}
end:
	return;
}

S32 drv_core_hugetlb_uninit(struct shca_core_dev *core_dev)
{
	S32 ret = 0;
	struct	huge_page_ops *hpo	 = &core_dev->priv.hpo;
	struct file *hg_file		 = hpo->hg_file;
	S64 total_offset = hpo->cnt * hpo->hugepage_size;

	if (hpo->hugetlbfs_enable == SHCA_FALSE)
		goto end;
	mutex_lock(&hpo->huge_page_mutex);
	hpo->hugetlbfs_enable = SHCA_FALSE;
	ret = hg_file->f_op->fallocate(hg_file, FALLOC_FL_KEEP_SIZE|FALLOC_FL_PUNCH_HOLE, 0, total_offset);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "uninit hugetlb failed, total_offset = 0x%llx.\n", total_offset);
		mutex_unlock(&hpo->huge_page_mutex);
		SHCA_BUG_ON(SHCA_TRUE);
		goto err_fallocate;
	}

	hpo->index = 0;
	hpo->hg_file = NULL;
	hpo->cnt = 0;
	mutex_unlock(&hpo->huge_page_mutex);

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "uninit hugetlb success, total_offset = 0x%llx, free hugepages = %lu.\n",
				total_offset, hpo->cnt);

err_fallocate:
	filp_close(hg_file, 0);
end:
	return ret;
}
