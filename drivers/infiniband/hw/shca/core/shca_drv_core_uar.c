// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitmap.h>
#include <linux/atomic.h>
#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_core_uar.h"
#include "shca_drv_log.h"
#include "shca_drv_core_icm.h"

S32 shca_drv_core_uarn_alloc(struct shca_core_dev *core_dev, U32 *uarn)
{
	S32 ret = 0;

	*uarn = shca_bitmap_alloc(&core_dev->priv.uar_bitmap);
	if (*uarn == SHCA_CORE_INVALID_BIT) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "uarn get failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
	}

	return ret;
}
EXPORT_SYMBOL(shca_drv_core_uarn_alloc);

VOID shca_drv_core_uarn_free(struct shca_core_dev *core_dev, U32 uarn)
{
	shca_bitmap_free(core_dev, &core_dev->priv.uar_bitmap, uarn);
}
EXPORT_SYMBOL(shca_drv_core_uarn_free);

S32 shca_drv_core_uar_init(struct shca_core_dev *core_dev)
{
	return shca_bitmap_init(core_dev, &core_dev->priv.uar_bitmap, SHCA_DRV_CORE_UAR_NUM,
							SHCA_DRV_CORE_BAR0_UAR_OFFSET_INDEX);
}

VOID shca_drv_core_uar_uninit(struct shca_core_dev *core_dev)
{
	shca_bitmap_cleanup(&core_dev->priv.uar_bitmap);
}

STATIC VOID drv_core_uarpage_release_func(struct kref *kref)
{
	struct shca_uar_page *uar_page =
		container_of(kref, struct shca_uar_page, ref_count);

	drv_core_cmr_rsc_cnt_info_set(uar_page->core_dev, CMR_RSC_CNT_TYPE_UAR,
								  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*uar_page),
								  PAGE_SIZE, 0);
	list_del(&uar_page->list);
	iounmap(uar_page->map);
	shca_drv_core_uarn_free(uar_page->core_dev, uar_page->index);
	bitmap_free(uar_page->reg_bitmap);
	kfree(uar_page);
}

STATIC struct shca_uar_page *
drv_core_uars_page_alloc(struct shca_core_dev *core_dev, BOOL map_wc)
{
	struct shca_uar_page *uar_page;
	S32 err = -ENOMEM;
	phys_addr_t pfn;

	uar_page =
		kzalloc_node(sizeof(*uar_page), GFP_KERNEL, core_dev->priv.numa_node);
	if (unlikely(!uar_page)) {
		uar_page = ERR_PTR(err);
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"uar_page kzalloc failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto end;
	}

	uar_page->core_dev = core_dev;
#if defined(SHCA_HAVE_BITMAP_ZALLOC_NODE)
	uar_page->reg_bitmap = bitmap_zalloc_node(SHCA_FWB_REGS_PER_UAR, GFP_KERNEL, core_dev->priv.numa_node);
#else
	uar_page->reg_bitmap = bitmap_zalloc(SHCA_FWB_REGS_PER_UAR, GFP_KERNEL);
#endif
	if (unlikely(!uar_page->reg_bitmap)) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"reg_bitmap zalloc failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto free_uar;
	}

	uar_page->fwb_reg_num = SHCA_FWB_REGS_PER_UAR;
	uar_page->reg_avail	  = SHCA_FWB_REGS_PER_UAR;

	err = shca_drv_core_uarn_alloc(core_dev, &uar_page->index);
	if (err)
		goto free_bitmap;

	pfn = (core_dev->bar_addr >> PAGE_SHIFT) + uar_page->index;
	if (map_wc) {
		uar_page->map = ioremap_wc(pfn << PAGE_SHIFT, PAGE_SIZE);
		if (!uar_page->map) {
			err = -EAGAIN;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"uar_page->map ioremap_wc failed, errno:%d(%pe)\n", err, ERR_PTR(err));
			goto free_uarn;
		}
	} else {
		uar_page->map = ioremap(pfn << PAGE_SHIFT, PAGE_SIZE);
		if (!uar_page->map) {
			err = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"uar_page->map ioremap failed, errno:%d(%pe)\n", err, ERR_PTR(err));
			goto free_uarn;
		}
	}
	kref_init(&uar_page->ref_count);
	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				  "allocated UAR page: index %d, fwb_reg_num %d\n",
				  uar_page->index, uar_page->fwb_reg_num);

	drv_core_cmr_rsc_cnt_info_set(core_dev, CMR_RSC_CNT_TYPE_UAR,
								  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*uar_page),
								  PAGE_SIZE, 0);
	goto end;

free_uarn:
	shca_drv_core_uarn_free(core_dev, uar_page->index);
free_bitmap:
	bitmap_free(uar_page->reg_bitmap);
free_uar:
	kfree(uar_page);
	uar_page = ERR_PTR(err);
end:
	return uar_page;
}

struct shca_uar_page *shca_drv_core_uar_page_get(struct shca_core_dev *core_dev)
{
	struct shca_uar_page *uar_page;
	struct shca_fwb_reg_head *reg_head = &core_dev->priv.fwb_regs.reg_head;

	mutex_lock(&reg_head->lock);
	if (!list_empty(&reg_head->list)) {
		uar_page =
			list_first_entry(&reg_head->list, struct shca_uar_page, list);
		kref_get(&uar_page->ref_count);
		goto out;
	}
	uar_page = drv_core_uars_page_alloc(core_dev, SHCA_FALSE);
	if (IS_ERR(uar_page))
		goto out;
	list_add(&uar_page->list, &reg_head->list);
out:
	mutex_unlock(&reg_head->lock);

	return uar_page;
}
EXPORT_SYMBOL(shca_drv_core_uar_page_get);

VOID shca_drv_core_uar_page_put(struct shca_core_dev *core_dev,
								struct shca_uar_page *uar_page)
{
	mutex_lock(&core_dev->priv.fwb_regs.reg_head.lock);
	kref_put(&uar_page->ref_count, drv_core_uarpage_release_func);
	mutex_unlock(&core_dev->priv.fwb_regs.reg_head.lock);
}
EXPORT_SYMBOL(shca_drv_core_uar_page_put);

STATIC S32 drv_core_fwb_reg_alloc(struct shca_core_dev *core_dev,
								  struct shca_sq_fwb_reg *fwb_reg, BOOL map_wc)
{
	struct shca_fwb_reg_data *fwb_regs;
	struct shca_uar_page *uar_page;
	struct list_head *head;
	struct mutex *lock;
	S32 dbi;
	S32 ret = 0;

	fwb_regs = &core_dev->priv.fwb_regs;
	if (map_wc) {
		head = &fwb_regs->wc_head.list;
		lock = &fwb_regs->wc_head.lock;
	} else {
		head = &fwb_regs->reg_head.list;
		lock = &fwb_regs->reg_head.lock;
	}
	mutex_lock(lock);
	if (list_empty(head)) {
		uar_page = drv_core_uars_page_alloc(core_dev, map_wc);
		if (IS_ERR(uar_page)) {
			mutex_unlock(lock);
			ret = PTR_ERR(uar_page);
			goto end;
		}
		list_add(&uar_page->list, head);
	} else {
		uar_page = list_entry(head->next, struct shca_uar_page, list);
		kref_get(&uar_page->ref_count);
	}

	dbi = find_first_zero_bit(uar_page->reg_bitmap, uar_page->fwb_reg_num);
	set_bit(dbi, uar_page->reg_bitmap);
	uar_page->reg_avail--;
	if (uar_page->reg_avail == 0)
		list_del(&uar_page->list);

	fwb_reg->map =
		uar_page->map + dbi * SHCA_FWB_REG_SIZE + SHCA_DEV_CORE_FWB_OFFSET;
	fwb_reg->uar_page = uar_page;
	fwb_reg->wc		  = map_wc;
	fwb_reg->index	  = uar_page->index;
	mutex_unlock(lock);

end:
	return ret;
}

S32 shca_drv_core_fwb_reg_alloc(struct shca_core_dev *core_dev,
								struct shca_sq_fwb_reg *fwb_reg, BOOL map_wc)
{
	S32 err;

	err = drv_core_fwb_reg_alloc(core_dev, fwb_reg, map_wc);

	if (err == -EAGAIN && map_wc) {
		err = drv_core_fwb_reg_alloc(core_dev, fwb_reg, SHCA_FALSE);
		if (err != 0) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"alloc fwb reg second failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		}
	}

	return err;
}
EXPORT_SYMBOL(shca_drv_core_fwb_reg_alloc);

VOID shca_drv_core_fwb_reg_free(struct shca_core_dev *core_dev,
								struct shca_sq_fwb_reg *fwb_reg)
{
	struct shca_fwb_reg_data *fwb_regs;
	struct shca_uar_page *uar_page;
	struct mutex *lock;
	U32 dbi;
	struct list_head *head;

	fwb_regs = &core_dev->priv.fwb_regs;
	if (fwb_reg->wc) {
		head = &fwb_regs->wc_head.list;
		lock = &fwb_regs->wc_head.lock;
	} else {
		head = &fwb_regs->reg_head.list;
		lock = &fwb_regs->reg_head.lock;
	}
	uar_page = fwb_reg->uar_page;
	dbi		 = ((uintptr_t)fwb_reg->map - (uintptr_t)uar_page->map -
			SHCA_DEV_CORE_FWB_OFFSET) / SHCA_FWB_REG_SIZE;

	mutex_lock(lock);
	(uar_page->reg_avail)++;
	clear_bit(dbi, uar_page->reg_bitmap);
	if (uar_page->reg_avail == 1)
		list_add_tail(&uar_page->list, head);

	kref_put(&uar_page->ref_count, drv_core_uarpage_release_func);
	mutex_unlock(lock);
}
EXPORT_SYMBOL(shca_drv_core_fwb_reg_free);
