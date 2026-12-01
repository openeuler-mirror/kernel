// SPDX-License-Identifier: GPL-2.0-only

#include <linux/kref.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/bitmap.h>
#include <linux/scatterlist.h>
#include <linux/bug.h>
#include <linux/dma-mapping.h>
#include <linux/cache.h>
#include <rdma/ib_umem.h>
#include "shca_types.h"
#include "shca_drv_ib.h"
#include "shca_driver.h"
#include "shca_drv_log.h"

struct drv_ib_db_pgdir {
	struct list_head list;
	ULong *bitmap;
	S32 *db_page;
	dma_addr_t db_dma;
};

struct drv_ib_user_db_page {
	struct list_head list;
	struct ib_umem *umem;
	ULong user_virt;
	S32 refcnt;
	struct mm_struct *mm;
};

S32 shca_drv_ib_db_map_user(struct shca_ib_ucontext *ctx,
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA) || defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA) || \
defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
								struct ib_udata *udata,
#endif
								ULong virt, struct drv_ib_db *db)
{
	S32 ret = 0;
	struct drv_ib_user_db_page *page;
	struct shca_ib_dev *dev = to_dev(ctx->ibucontext.device);

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "user map dbrec virt:%#lx\n", virt);
	mutex_lock(&ctx->db_page_mutex);

	list_for_each_entry(page, &ctx->db_page_list, list) {
		if (page && (current->mm == page->mm) &&
			(page->user_virt == (virt & PAGE_MASK))) {
			goto found;
		}
	}

	page = kmalloc(sizeof(*page), GFP_KERNEL);
	if (unlikely(!page)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"user map dbrec page alloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	page->user_virt = (virt & PAGE_MASK);
	page->refcnt	= 0;

	page->umem =
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE)
	ib_umem_get_peer(ctx->ibucontext.device, virt & PAGE_MASK, PAGE_SIZE, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
	ib_umem_get_peer(udata, virt & PAGE_MASK, PAGE_SIZE, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UCONTEXT)
	ib_umem_get(&ctx->ibucontext, virt & PAGE_MASK, PAGE_SIZE, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA)
	ib_umem_get(udata, virt & PAGE_MASK, PAGE_SIZE, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_DEVICE)
	ib_umem_get(&dev->ib_dev, virt & PAGE_MASK, PAGE_SIZE, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
	ib_umem_get(udata, virt & PAGE_MASK, PAGE_SIZE, 0, 0);
#else
#error NO IB_UMEM_GET MATCH
#endif

	if (IS_ERR(page->umem)) {
		ret = PTR_ERR(page->umem);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "dbrec ib_umem_get_peer failed, virt:%#lx, errno:%d(%pe)\n",
			virt, ret, ERR_PTR(ret));
		kfree(page);
		goto out;
	}
#ifdef SHCA_SUPPORT_DEBUG
	drv_ib_umem_dump(dev->core_dev, page->umem);
#endif
	mmgrab(current->mm);
	page->mm = current->mm;

	list_add(&page->list, &ctx->db_page_list);
	drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_DBR_USER,
								  CMR_RSC_CNT_OPT_TYPE_ADD,
								  sizeof(*page)+CMR_RSC_USER_SIZE_DBR, 0, 0);

found:

#ifdef SHCA_HAVE_SG_APPEND_TABLE
	db->dma =
		sg_dma_address(page->umem->sgt_append.sgt.sgl) + (virt & ~PAGE_MASK);
#else
	db->dma = sg_dma_address(page->umem->sg_head.sgl) + (virt & ~PAGE_MASK);
#endif
	db->user_page = page;
++page->refcnt;
out:
	mutex_unlock(&ctx->db_page_mutex);

	return ret;
}

VOID shca_drv_ib_db_unmap_user(struct shca_ib_ucontext *ctx,
							   struct drv_ib_db *db)
{
	struct shca_ib_dev *dev = to_dev(ctx->ibucontext.device);

	mutex_lock(&ctx->db_page_mutex);

	if (db->user_page && (!(--db->user_page->refcnt))) {
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "dbrec page free\n");
		list_del(&db->user_page->list);
		mmdrop(db->user_page->mm);
		ib_umem_release(db->user_page->umem);
		kfree(db->user_page);
		db->user_page = NULL;
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_DBR_USER,
			CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*db->user_page)+CMR_RSC_USER_SIZE_DBR, 0, 0);
	}

	mutex_unlock(&ctx->db_page_mutex);
}

STATIC struct drv_ib_db_pgdir *drv_ib_alloc_db_pgdir(struct shca_core_dev *dev,
													 S32 node)
{
	U32 db_per_page = PAGE_SIZE / cache_line_size();
	struct drv_ib_db_pgdir *pgdir;

	pgdir = kzalloc_node(sizeof(*pgdir), GFP_KERNEL, node);
	if (unlikely(!pgdir)) {
		CMR_LOG_ERROR(DEV_BDF(dev), "db pgdir ctrl alloc failed, size:%lu\n", sizeof(*pgdir));
		goto end;
	}

#if defined(SHCA_HAVE_BITMAP_ZALLOC_NODE)
	pgdir->bitmap = bitmap_zalloc_node(db_per_page, GFP_KERNEL, node);
#else
	pgdir->bitmap = bitmap_zalloc(db_per_page, GFP_KERNEL);
#endif
	if (unlikely(!pgdir->bitmap)) {
		CMR_LOG_ERROR(DEV_BDF(dev), "db pgdir bitmap alloc failed, size:%u\n", db_per_page);
		goto free;
	}

	bitmap_fill(pgdir->bitmap, db_per_page);

	pgdir->db_page = shca_drv_core_dma_zalloc_coherent_node(
		dev, PAGE_SIZE, &pgdir->db_dma, node);
	if (unlikely(!pgdir->db_page)) {
		CMR_LOG_ERROR(DEV_BDF(dev), "db pgdir page alloc failed\n");
		goto clear;
	}

	drv_core_cmr_rsc_cnt_info_set(dev, CMR_RSC_CNT_TYPE_DBR,
		CMR_RSC_CNT_OPT_TYPE_ADD,
		sizeof(struct drv_ib_db)+sizeof(*pgdir) + db_per_page + PAGE_SIZE,
		0, 0);
	goto end;

clear:
	bitmap_free(pgdir->bitmap);
free:
	kfree(pgdir);
	pgdir = NULL;
end:
	return pgdir;
}

STATIC S32 drv_ib_alloc_db_from_pgdir(struct drv_ib_db_pgdir *pgdir, struct drv_ib_db *db)
{
	U32 db_per_page = PAGE_SIZE / cache_line_size();
	U32 offset;
	U32 i;
	S32 ret = 0;

	i = find_first_bit(pgdir->bitmap, db_per_page);
	if (unlikely(i >= db_per_page)) {
		ret = -ENOMEM;
		goto end;
	}

	__clear_bit(i, pgdir->bitmap);

	db->pgdir = pgdir;
	db->index = i;
	offset = db->index * cache_line_size();
	db->db = pgdir->db_page + offset / sizeof(*pgdir->db_page);
	db->dma = pgdir->db_dma + offset;

	db->db[0] = 0;
	db->db[1] = 0;

end:
	return ret;
}

STATIC S32 drv_ib_db_alloc_node(struct shca_core_dev *dev, struct drv_ib_db *db,
								S32 node)
{
	S32 ret = 0;
	struct drv_ib_db_pgdir *pgdir;

	mutex_lock(&dev->priv.pgdir_mutex);
	list_for_each_entry(pgdir, &dev->priv.pgdir_list, list) {
		if (pgdir && !drv_ib_alloc_db_from_pgdir(pgdir, db))
			goto out;
	}

	pgdir = drv_ib_alloc_db_pgdir(dev, node);
	if (unlikely(!pgdir)) {
		ret = -ENOMEM;
		goto out;
	}

	list_add(&pgdir->list, &dev->priv.pgdir_list);

	ret = drv_ib_alloc_db_from_pgdir(pgdir, db);
	WARN_ON(ret < 0);
	if (unlikely(ret < 0)) {
		ret = -ENOMEM;
		goto out;
	}

out:
	mutex_unlock(&dev->priv.pgdir_mutex);

	return ret;
}

S32 shca_drv_ib_db_alloc(struct shca_core_dev *dev, struct drv_ib_db *db)
{
	return drv_ib_db_alloc_node(dev, db, dev->priv.numa_node);
}

VOID shca_drv_ib_db_free(struct shca_core_dev *dev, struct drv_ib_db *db)
{
	U32 db_per_page = PAGE_SIZE / cache_line_size();

	mutex_lock(&dev->priv.pgdir_mutex);

	__set_bit(db->index, db->pgdir->bitmap);

	if (bitmap_full(db->pgdir->bitmap, db_per_page)) {
		drv_core_cmr_rsc_cnt_info_set(dev, CMR_RSC_CNT_TYPE_DBR,
			CMR_RSC_CNT_OPT_TYPE_DEL,
			sizeof(*db)+sizeof(*db->pgdir) + db_per_page + PAGE_SIZE,
			0, 0);
		dma_free_coherent(drv_core_dma_dev(dev), PAGE_SIZE,
						  db->pgdir->db_page, db->pgdir->db_dma);
		list_del(&db->pgdir->list);
		bitmap_free(db->pgdir->bitmap);
		kfree(db->pgdir);
		db->pgdir = NULL;
	}

	mutex_unlock(&dev->priv.pgdir_mutex);
}
