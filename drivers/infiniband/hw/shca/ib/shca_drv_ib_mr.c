// SPDX-License-Identifier: GPL-2.0-only

#include <linux/delay.h>
#include <linux/timer.h>
#include <linux/bug.h>
#include <linux/sched.h>
#include <linux/atomic.h>
#include <linux/dma-mapping.h>
#include <rdma/uverbs_ioctl.h>
#include <rdma/ib_verbs.h>
#include <rdma/ib_umem.h>
#include "shca_drv_ib.h"
#include "shca_drv_log.h"
#include "shca_drv_core_icm.h"
#include "cmr/shca_ib_abi.h"
#include "shca_define.h"
#include "linux/rcupdate.h"
#include "linux/sysfs.h"
#include "shca_traceid.h"
#include "shca_drv_ib_mr.h"
#include <linux/byteorder/generic.h>

S32 g_shca_ib_cache_mr_init_enable = SHCA_TRUE;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(cache_mr_init_enable, g_shca_ib_cache_mr_init_enable, int,
				   0400);
MODULE_PARM_DESC(cache_mr_init_enable,
				 "cache mr init switch.  1 - init cache mr,0 - do NOT init cache mr. default 1");
#endif

#define SHCA_MR_PAGE_SHIFT_MAX (30)

STATIC VOID drv_ib_debug_print_mr(struct shca_core_dev *core_dev, struct shca_ib_mr *mr, U64 ctx_vaddr)
{

	struct shca_icm_mpt *mpt = NULL;

	mpt = (struct shca_icm_mpt *)ctx_vaddr;

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
		"mr reg success, mkey:%#x, mkey_7_0:%#x, ctx_paddr:%#llx, access_flags:%#x, "
		"length64:%#x, start_addr:%#llx, len:%#llx, free:%#x, pd:%#x, "
		"pbl_mode:%#x, pbl_index:%#llx, pbl_entry_cnt:%#llx, lr:%#x, lw:%#x, "
		"rr:%#x, rw:%#x, translations_octword_size:%#x, log_page_size:%#x\n",
		mr->mmkey.key, mpt->mkey_7_0, ctx_vaddr, mr->access_flags,
		mpt->length64, mpt->start_addr, mpt->len, mpt->free, mpt->pd,
		mpt->pbl_mode, mpt->pbl_index, mr->pbl_entry_cnt,
		mpt->lr, mpt->lw, mpt->rr, mpt->rw,
		mpt->translations_octword_size, mpt->log_page_size);

	LOG_DEBUG_DATA_DUMP(mpt, sizeof(*mpt), "mpt hex data");
}

static inline ULong drv_ib_mr_get_page_size_bitmap(U32 log_pgsz_bits, U32 pgsz_shift)
{
	U32 largest_pg_shift = min_t(
		ULong, (1ULL << log_pgsz_bits) - 1 + pgsz_shift, BITS_PER_LONG - 1);

	largest_pg_shift = min_t(U32, SHCA_MR_PAGE_SHIFT_MAX, largest_pg_shift);

	pgsz_shift = max_t(U32, SHCA_ADAPTER_PAGE_SHIFT, pgsz_shift);

	return GENMASK(largest_pg_shift, pgsz_shift);
}

#define shca_drv_ib_mr_umem_find_best_pgsz(umem, pgsz_shift, iova)					\
	ib_umem_find_best_pgsz(umem, \
		drv_ib_mr_get_page_size_bitmap(shca_get_pgsz_width(), pgsz_shift), \
		iova)

STATIC void drv_ib_queue_adjust_cache_locked(struct shca_cache_ent *ent)
{
	lockdep_assert_held(&ent->mkeys.xa_lock);

	if (ent->disabled || READ_ONCE(ent->dev->fill_delay))
		goto end;

	if (ent->stored < ent->limit) {
		ent->fill_to_high_water = SHCA_TRUE;
		mod_delayed_work(ent->dev->cache.wq, &ent->dwork,
						 0);
	} else if (ent->fill_to_high_water &&
			   ent->reserved < SHCA_DRV_IB_MR_LIMIT * ent->limit) {
		mod_delayed_work(ent->dev->cache.wq, &ent->dwork, 0);
	} else if (ent->stored == SHCA_DRV_IB_MR_LIMIT * ent->limit) {
		ent->fill_to_high_water = SHCA_FALSE;
	} else if (ent->stored >
			   SHCA_DRV_IB_MR_LIMIT * ent->limit) {
		ent->fill_to_high_water = SHCA_FALSE;
		if (ent->stored !=
			ent->reserved) {
			cancel_delayed_work(&ent->dwork);
			queue_delayed_work(ent->dev->cache.wq, &ent->dwork,
							   msecs_to_jiffies(SHCA_DRV_IB_REL_TIMEOUT));
		} else {
			mod_delayed_work(ent->dev->cache.wq, &ent->dwork, 0);
		}
	}
end:
	return;
}

STATIC BOOL drv_ib_someone_adding(struct shca_mkey_cache *cache)
{
	U32 idx;
	BOOL is_adding;
	struct shca_cache_ent *ent;

	for (idx = 0; idx < MAX_MKEY_CACHE_ENTRIES; idx++) {
		ent = &cache->ent[idx];

		xa_lock(&ent->mkeys);
		is_adding = ent->stored < ent->limit;
		xa_unlock(&ent->mkeys);
		if (is_adding == SHCA_TRUE)
			goto end;
	}

	is_adding = SHCA_FALSE;

end:
	return is_adding;
}

STATIC BOOL drv_ib_someone_releasing(struct shca_mkey_cache *cache)
{
	U32 idx;
	BOOL is_releasing;

	for (idx = 0; idx < MAX_MKEY_CACHE_ENTRIES; idx++) {
		if (cache->ent[idx].stored >
			SHCA_DRV_IB_MR_LIMIT * cache->ent[idx].limit) {
			is_releasing = SHCA_TRUE;
			goto end;
		}
	}
	is_releasing = SHCA_FALSE;

end:
	return is_releasing;
}

STATIC U32 drv_ib_pop_stored_mkey(struct shca_cache_ent *ent)
{
	void *old;
	void *xa_mkey;
	U32 mkey;

	ent->stored--;
	ent->reserved--;

	if (ent->stored == ent->reserved) {
		xa_mkey = __xa_erase(&ent->mkeys, ent->stored);
		WARN_ON(!xa_mkey);
		mkey = (U32)xa_to_value(xa_mkey);
		goto end;
	}

	xa_mkey = __xa_store(&ent->mkeys, ent->stored, XA_ZERO_ENTRY, GFP_KERNEL);
	WARN_ON(!xa_mkey || xa_is_err(xa_mkey));
	old = __xa_erase(&ent->mkeys, ent->reserved);
	WARN_ON(old);
	mkey = (U32)xa_to_value(xa_mkey);

end:
	return mkey;
}

STATIC void drv_ib_destory_mkey_pbl(struct shca_core_dev *dev, U32 mkey,
									U8 access_mode, U64 pbl_index, U8 pbl_mode,
									U64 pbl_entry_cnt)
{
	if (access_mode == SHCA_MPT_ACCESS_MODE_PA)
		goto end;
	if (pbl_mode == SHCA_ICM_PBL_HYBRID_MODE)
		shca_icm_fpt_free(dev, pbl_index, pbl_entry_cnt);
	else
		shca_icm_pbl_free(dev, pbl_index, pbl_entry_cnt);

end:
	shca_icm_context_num_put(dev, SHCA_CONTEXT_TYPE_MR, mkey);
}

void drv_ib_remove_cache_mkey_locked(struct shca_cache_ent *ent)
{
	U32 mkey;
	U64 ctx_vaddr			 = 0;
	struct shca_icm_mpt *mpt = NULL;
	struct shca_ib_dev *dev	 = ent->dev;

	lockdep_assert_held(&ent->mkeys.xa_lock);
	if (ent->stored == 0) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "stored is 0; order:%u\n",
					  ent->order);
		goto end;
	}

	mkey = shca_get_mkey(drv_ib_pop_stored_mkey(ent));
	xa_unlock(&ent->mkeys);
	shca_icm_context_num2vaddr(ent->dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey,
							   &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;
	drv_ib_destory_mkey_pbl(ent->dev->core_dev, mkey, mpt->access_mode,
							mpt->pbl_index >> SHCA_PBL_INDEX2ADDR_SHIFT,
							mpt->pbl_mode, ent->pbl_entry_cnt);
	drv_core_cmr_rsc_cnt_info_set(ent->dev->core_dev, CMR_RSC_CNT_TYPE_MR,
								  CMR_RSC_CNT_OPT_TYPE_DEL, 0, 0,
								  ent->pbl_entry_cnt);
	xa_lock(&ent->mkeys);

end:
	return;
}

STATIC S32 drv_ib_push_mkey(struct shca_cache_ent *ent, BOOL limit_pendings,
							void *to_store)
{
	XA_STATE(xas, &ent->mkeys, 0);
	void *curr;
	S32 err					= 0;
	struct shca_ib_dev *dev = ent->dev;

	xa_lock(&ent->mkeys);
	if (limit_pendings && (ent->reserved - ent->stored) > MAX_PENDING_REG_MR) {
		xa_unlock(&ent->mkeys);
		err = -EAGAIN;
		CMR_LOG_ERROR(
			DEV_BDF(dev->core_dev),
			"drv_ib_push_mkey failed, reserved:%llu, stored:%llu, errno:%d(%pe)\n",
			ent->reserved, ent->stored, err, ERR_PTR(err));
		goto end;
	}

	while (1) {
		xas_set(&xas, ent->reserved);
		curr = xas_load(&xas);
		if (!curr) {
			if (to_store && ent->stored == ent->reserved)
				xas_store(&xas, to_store);
			else
				xas_store(&xas, XA_ZERO_ENTRY);
			if (xas_valid(&xas)) {
				ent->reserved++;
				if (to_store) {
					if (ent->stored != ent->reserved) {
						(VOID) __xa_store(&ent->mkeys, ent->stored, to_store,
										  GFP_KERNEL);
					}
					ent->stored++;
					drv_ib_queue_adjust_cache_locked(ent);
					WRITE_ONCE(ent->dev->cache.last_add, jiffies);
				}
			}
		}
		xa_unlock(&ent->mkeys);

		if (!xas_nomem(&xas, GFP_KERNEL))
			break;
		xa_lock(&ent->mkeys);
	}
	if (xas_error(&xas)) {
		err = xas_error(&xas);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "drv_ib_push_mkey failed, errno:%d(%pe)\n",
					  err, ERR_PTR(err));
		goto end;
	}
	if (WARN_ON(curr))
		err = -EINVAL;
end:
	return err;
}

STATIC void drv_ib_undo_push_reserve_mkey(struct shca_cache_ent *ent)
{
	void *old;

	ent->reserved--;
	old = __xa_erase(&ent->mkeys, ent->reserved);
	WARN_ON(old);
}

STATIC void drv_ib_push_to_reserved(struct shca_cache_ent *ent, U32 mkey)
{
	void *old;

	old = __xa_store(&ent->mkeys, ent->stored, xa_mk_value(mkey), 0);
	WARN_ON(old);
	ent->stored++;
}

STATIC S32 drv_ib_create_cache_mkey(struct shca_cache_ent *ent, U32 *mkey)
{
	S32 err;
	U8 pbl_mode;
	U64 pbl_index;
	U8 key;
	U64 ctx_vaddr			 = 0;
	struct shca_icm_mpt *mpt = NULL;
	struct shca_ib_dev *dev	 = ent->dev;

	err = shca_icm_context_num_get(ent->dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mkey get failed, mkey 0x%x, errno:%d(%pe)\n", *mkey, err, ERR_PTR(err));
		goto end;
	}

	err = shca_icm_pbl_alloc(ent->dev->core_dev, SHCA_CONTEXT_TYPE_MR,
							 ent->pbl_entry_cnt, &pbl_mode, &pbl_index);
	if (err || (pbl_index == INVALID_U64)) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mr icm pbl alloc failed, pbl_index:%#llx, errno:%d(%pe)\n",
			pbl_index, err, ERR_PTR(err));
		goto err_pbl_alloc;
	}

	shca_icm_context_num2vaddr(ent->dev->core_dev, SHCA_CONTEXT_TYPE_MR, *mkey, &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;
	memset(mpt, 0, sizeof(*mpt));
	key				 = atomic_inc_return(&ent->dev->mkey_var);
	mpt->access_mode = SHCA_MPT_ACCESS_MODE_MTT;
	mpt->free		 = SHCA_DRV_IB_MPT_INVALID;
	mpt->mkey_7_0	 = key;
	mpt->pbl_index	 = pbl_index << SHCA_PBL_INDEX2ADDR_SHIFT;
	mpt->pbl_mode	 = pbl_mode;

	*mkey = shca_idx_to_mkey(*mkey) | key;
	WRITE_ONCE(ent->dev->cache.last_add, jiffies);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev),
		"cache mkey:%#x, ctx_paddr:%#llx, pbl_mode:%#x, pbl_index:%#llx, ent->order:%#x, ent->stored:%#llx\n",
		*mkey, ctx_vaddr, pbl_mode, pbl_index, ent->order, ent->stored);

	drv_core_cmr_rsc_cnt_info_set(ent->dev->core_dev, CMR_RSC_CNT_TYPE_MR,
								  CMR_RSC_CNT_OPT_TYPE_ADD, 0, 0,
								  ent->pbl_entry_cnt);
	goto end;

err_pbl_alloc:
	shca_icm_context_num_put(ent->dev->core_dev, SHCA_CONTEXT_TYPE_MR, *mkey);
end:
	return err;
}

S32 drv_ib_add_keys(struct shca_cache_ent *ent, U32 num)
{
	S32 err = 0;
	U32 idx;
	U32 mkey				= 0;

	for (idx = 0; idx < num; idx++) {
		err = drv_ib_push_mkey(ent, SHCA_TRUE, NULL);
		if (err)
			goto end;

		err = drv_ib_create_cache_mkey(ent, &mkey);
		if (err)
			goto err_create_mkey;

		xa_lock(&ent->mkeys);
		drv_ib_push_to_reserved(ent, mkey);
		drv_ib_queue_adjust_cache_locked(ent);
		xa_unlock(&ent->mkeys);
	}

	goto end;
err_create_mkey:
	xa_lock(&ent->mkeys);
	drv_ib_undo_push_reserve_mkey(ent);
	WRITE_ONCE(ent->dev->fill_delay, 1);
	xa_unlock(&ent->mkeys);
	mod_timer(&ent->dev->delay_timer, jiffies + HZ);
end:
	return err;
}

STATIC void drv_ib_cache_work_func(struct shca_cache_ent *ent)
{
	struct shca_ib_dev *dev		  = ent->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	S64 dtime;
	S32 err;
	BOOL need_delay;

	xa_lock(&ent->mkeys);
	if (ent->disabled)
		goto out;

	if (ent->fill_to_high_water &&
		ent->reserved < SHCA_DRV_IB_MR_LIMIT * ent->limit &&
		!READ_ONCE(dev->fill_delay)) {
		xa_unlock(&ent->mkeys);
		err = drv_ib_add_keys(ent, 1);
		xa_lock(&ent->mkeys);
		if (ent->disabled)
			goto out;
		if (err) {
			if (err != -EAGAIN) {
				cancel_delayed_work(&ent->dwork);
				queue_delayed_work(cache->wq, &ent->dwork,
								   msecs_to_jiffies(SHCA_DRV_IB_REL_TIMEOUT));
			}
		}
	} else if (ent->stored > SHCA_DRV_IB_MR_LIMIT * ent->limit) {
		xa_unlock(&ent->mkeys);
		dtime = (cache->last_add + (S64)cache->rel_timeout * HZ) - jiffies;
		need_delay =
			cache->rel_imm || (!need_resched() && cache->rel_timeout >= 0 &&
							   !drv_ib_someone_adding(cache) && dtime <= 0);
		xa_lock(&ent->mkeys);
		if (ent->disabled)
			goto out;
		if (!need_delay && cache->rel_timeout >= 0) {
			dtime = max_t(S64, dtime, 0);
			dtime = min_t(S64, dtime, (MAX_MR_RELEASE_TIMEOUT * HZ));
			cancel_delayed_work(&ent->dwork);
			queue_delayed_work(cache->wq, &ent->dwork, dtime);
			goto out;
		}
		drv_ib_remove_cache_mkey_locked(ent);
		drv_ib_queue_adjust_cache_locked(ent);
	} else if (cache->rel_imm && !drv_ib_someone_releasing(cache))
		cache->rel_imm = 0;
out:
	xa_unlock(&ent->mkeys);
}

S32 shca_ib_reg_mr_wr_handle(struct ib_mr *ibmr)
{
	U32 mkey;
	S32 ret			= 0;
	U64 ctx_vaddr	= 0;
	U8 destroy_mpt_flag;
	struct shca_icm_mpt *mpt	= NULL;
	struct shca_ib_mr *mr		= to_smr(ibmr);
	struct shca_ib_dev *dev		= to_dev(ibmr->device);

	if (shca_get_send_option_mode() == SHCA_DRV_SEND_OPTION_BOTH)
		mkey = shca_get_inv_mkey(mr->mmkey.key);
	else
		mkey = shca_get_mkey(mr->mmkey.key);

	shca_icm_context_num2vaddr(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey, &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;

	mpt->start_addr	= mr->ibmr.iova;
	mpt->len		= mr->ibmr.length;
	mpt->mkey_7_0	= ibmr->lkey & 0xFF;

	destroy_mpt_flag = SHCA_CAP_GEN(dev->core_dev, quick_destroy_mpt_flag);
	ret = shca_icm_context_destroy_mr(dev->core_dev, mkey, destroy_mpt_flag);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"destroy hw cache failed, mkey:%#x, destroy_mpt_flag %d, errno:%d(%pe)\n",
			mr->mmkey.key, destroy_mpt_flag, ret, ERR_PTR(ret));
	}

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
		"mkey is %#x, len is %#llx, iova %#llx\n",
		mpt->mkey_7_0, mpt->len, mpt->start_addr);

	return ret;
}

STATIC void drv_ib_delayed_cache_work_func(struct work_struct *work)
{
	struct shca_cache_ent *ent;

	ent = container_of(work, struct shca_cache_ent, dwork.work);
	drv_ib_cache_work_func(ent);
}

#if defined(SHCA_HAVE_TIMER_SETUP)
STATIC void drv_ib_delay_time_func(struct timer_list *t)
{
	struct shca_ib_dev *dev = from_timer(dev, t, delay_timer);
#else
STATIC void drv_ib_delay_time_func(ULong ctx)
{
	struct shca_ib_dev *dev = (struct shca_ib_dev *)ctx;
#endif

	WRITE_ONCE(dev->fill_delay, 0);
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "fill_delay is 0\n");
}

S32 shca_drv_ib_mkey_cache_init(struct shca_ib_dev *dev)
{
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent;
	S32 idx;
	S32 ret = 0;

	mutex_init(&dev->slow_path_mutex);
	if (g_shca_ib_cache_mr_init_enable != SHCA_TRUE) {
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "cache mr do NOT need init\n");
		goto end;
	}
	cache->rel_timeout = SHCA_DRV_IB_REL_TIMEOUT;
	cache->wq		   = alloc_ordered_workqueue("mkey_cache", WQ_MEM_RECLAIM);
	if (!cache->wq) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"failed to create work queue, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}
#if defined(SHCA_HAVE_TIMER_SETUP)
	timer_setup(&dev->delay_timer, drv_ib_delay_time_func, 0);
#else
	setup_timer(&dev->delay_timer, drv_ib_delay_time_func, (ULong)dev);
#endif

	for (idx = 0; idx < MAX_MKEY_CACHE_ENTRIES; idx++) {
		ent = &cache->ent[idx];
		memset(ent, 0, sizeof(*ent));
		xa_init(&ent->mkeys);
		ent->order = idx + SHCA_DRV_IB_MR_LIMIT;
		ent->dev   = dev;
		ent->limit = 0;

		INIT_DELAYED_WORK(&ent->dwork, drv_ib_delayed_cache_work_func);

		ent->pbl_entry_cnt = 1 << ent->order;
		ent->access_mode   = SHCA_MPT_ACCESS_MODE_MTT;
		if (dev->core_dev->profile.mask & SHCA_PROF_MASK_MR_CACHE)
			ent->limit = dev->core_dev->profile.mr_cache[idx].limit;
		else
			ent->limit = 0;
		xa_lock(&ent->mkeys);
		drv_ib_queue_adjust_cache_locked(ent);
		xa_unlock(&ent->mkeys);
	}
	atomic_set(&dev->mkey_var, 0);
	shca_mkey_cache_sysfs_init(dev);
end:
	return ret;
}

STATIC void drv_ib_clean_keys(struct shca_ib_dev *dev, U32 idx)
{
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[idx];
	U32 mkey;
	U64 ctx_vaddr			 = 0;
	struct shca_icm_mpt *mpt = NULL;

	cancel_delayed_work(&ent->dwork);
	xa_lock(&ent->mkeys);
	while (ent->stored) {
		mkey = shca_get_mkey(drv_ib_pop_stored_mkey(ent));
		xa_unlock(&ent->mkeys);
		shca_icm_context_num2vaddr(ent->dev->core_dev, SHCA_CONTEXT_TYPE_MR,
								   mkey, &ctx_vaddr);
		mpt = (struct shca_icm_mpt *)ctx_vaddr;
		drv_ib_destory_mkey_pbl(ent->dev->core_dev, mkey, mpt->access_mode,
								mpt->pbl_index >> SHCA_PBL_INDEX2ADDR_SHIFT,
								mpt->pbl_mode, ent->pbl_entry_cnt);
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR,
									  CMR_RSC_CNT_OPT_TYPE_DEL, 0,
									  0, ent->pbl_entry_cnt);
		xa_lock(&ent->mkeys);
	}
	xa_unlock(&ent->mkeys);
}

void shca_drv_ib_mkey_cache_cleanup(struct shca_ib_dev *dev)
{
	U32 idx;
	struct shca_cache_ent *ent;

	mutex_destroy(&dev->slow_path_mutex);
	if (g_shca_ib_cache_mr_init_enable != SHCA_TRUE) {
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "cache mr do NOT need cleanup\n");
		goto end;
	}

	if (!dev->cache.wq)
		goto end;

	for (idx = 0; idx < MAX_MKEY_CACHE_ENTRIES; idx++) {
		ent = &dev->cache.ent[idx];

		xa_lock(&ent->mkeys);
		ent->disabled = SHCA_TRUE;
		xa_unlock(&ent->mkeys);
		cancel_delayed_work_sync(&ent->dwork);
	}

	for (idx = 0; idx < MAX_MKEY_CACHE_ENTRIES; idx++)
		drv_ib_clean_keys(dev, idx);

	destroy_workqueue(dev->cache.wq);
	del_timer_sync(&dev->delay_timer);
	shca_mkey_cache_sysfs_cleanup(dev);
end:
	return;
}

#if (defined SHCA_SUPPORT_OFED) || (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)) \
	|| (defined SHCA_HAVE_SG_APPEND_TABLE)
STATIC void shca_ib_populate_pbl(struct shca_core_dev *core_dev,
								 struct ib_umem *umem, ULong page_size,
								 U64 pbl_index)
{
	struct ib_block_iter biter;
	U64 pbl_entry;
	ULong delay_ms		 = 500;
	S32 i				 = 0;
	ULong end			 = jiffies + msecs_to_jiffies(delay_ms);

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "set mr pbl start, umem->length = %zu, page_size=%zu\n",
		umem->length, page_size);

	rdma_umem_for_each_dma_block(umem, &biter, page_size) {
		pbl_entry = rdma_block_iter_dma_address(&biter);
		shca_icm_pbl_set(core_dev, pbl_index, pbl_entry);
		pbl_index++;
		i++;

		if (time_after(jiffies, end)) {
			cond_resched();
			end = jiffies + msecs_to_jiffies(delay_ms);
		}
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "set mr pbl end, pbl_count=%d\n", i);
}

STATIC void shca_ib_populate_fpt(struct shca_core_dev *core_dev,
								 struct ib_umem *umem, ULong page_size,
								 U64 fpt_index, U64 *pas, U64 fpt_entry_cnt)
{
	struct ib_block_iter biter;
	U64 *save_pas;

	save_pas = pas;
	rdma_umem_for_each_dma_block(umem, &biter, page_size) {
		*pas = rdma_block_iter_dma_address(&biter);
		pas++;
	}

	shca_icm_fpt_set(core_dev, fpt_index, fpt_entry_cnt, save_pas);
}
#endif

STATIC void drv_ib_set_mr_fields(struct shca_ib_dev *dev, struct shca_ib_mr *mr,
								 U64 length, S32 access_flags, U64 iova)
{
	mr->ibmr.lkey	   = mr->mmkey.key;
	mr->ibmr.rkey	   = mr->mmkey.key;
	mr->ibmr.length	   = length;
	mr->ibmr.device	   = &dev->ib_dev;
	mr->ibmr.iova	   = iova;
	mr->ibmr.page_size = 1 << mr->page_shift;
	mr->access_flags   = access_flags;
}

STATIC void drv_ib_set_mpt_access_pd_addr_len(struct shca_icm_mpt *mpt,
											  struct shca_ib_mr *mr)
{
#ifdef SHCA_SUPPORT_INJECT
	struct shca_ib_dev *dev = to_dev(mr->ibmr.device);
#endif
	S32 inject_mode		= -1;

	mpt->a	= !!(mr->access_flags & IB_ACCESS_REMOTE_ATOMIC);
	mpt->rw = !!(mr->access_flags & IB_ACCESS_REMOTE_WRITE);
	mpt->rr = !!(mr->access_flags & IB_ACCESS_REMOTE_READ);
	mpt->lw = !!(mr->access_flags & IB_ACCESS_LOCAL_WRITE);
	mpt->lr			 = 1;
	mpt->pd			 = to_spd(mr->ibmr.pd)->pdn;
	mpt->start_addr	 = mr->ibmr.iova;

	INJECT_START(dev->core_dev, "ib_mr_inject_mpt_accessmode", &inject_mode)
	INJECT_END
	if (inject_mode != -1)
		mpt->access_mode = inject_mode & BM5;
	else
		mpt->access_mode = SHCA_MPT_ACCESS_MODE_MTT;
	mpt->len		 = mr->ibmr.length;
	mpt->translations_octword_size =
		DIV_ROUND_UP(mr->pbl_entry_cnt, SHCA_IB_PBL_OCTOWORD / sizeof(U64));
	mpt->log_page_size = mr->page_shift;
	mpt->free		   = SHCA_DRV_IB_MPT_VALID;
}

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
	&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
STATIC struct shca_ib_mr *drv_ib_reg_mr(struct ib_pd *pd,
										struct ib_umem *umem,
										U64 iova, S32 access_flags,
										ULong page_size, S32 best_page_cnt,
										BOOL cacheable_pbl)
#else
STATIC struct shca_ib_mr *drv_ib_reg_mr(struct ib_pd *pd,
											struct ib_umem *umem,
											U64 iova, S32 access_flags,
											ULong page_size, BOOL cacheable_pbl)
#endif
{
	struct shca_ib_dev *dev = to_dev(pd->device);
	struct shca_ib_mr *mr;
	S32 err;
	U32 mkey;
	U64 pbl_index = 0;
	U8 pbl_mode;
	U64 ctx_vaddr			 = 0;
	struct shca_icm_mpt *mpt = NULL;
	U8 key;
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	U32 i;
	U64 tmp_index;
	U64 *tmp_pbl;
#endif
	U64 *pbl_entry;
	U64 pbl_entry_cnt;
	U8 destroy_mpt_flag;
	S32 ret;

	mr = kzalloc(sizeof(*mr), GFP_KERNEL);
	if (!mr) {
		mr = ERR_PTR(-ENOMEM);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"kzalloc mr failed, errno:%ld(%pe)\n", PTR_ERR(mr), ERR_PTR(PTR_ERR(mr)));
		goto end;
	}

	err = shca_icm_context_num_get(dev->core_dev, SHCA_CONTEXT_TYPE_MR, &mkey);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mkey get failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto err_get_mkey;
	}

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	pbl_entry_cnt = best_page_cnt;
#else
	pbl_entry_cnt = ib_umem_num_dma_blocks(umem, page_size);
#endif

	pbl_entry = kvzalloc(sizeof(U64) * pbl_entry_cnt, GFP_KERNEL);
	if (!pbl_entry) {
		err = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mr fpt entry alloc failed, pbl_entry_cnt:%#llx, errno:%d(%pe)\n",
			pbl_entry_cnt, err, ERR_PTR(err));
		goto err_pbl_alloc;
	}

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	shca_ib_populate_pas(dev, umem, order_base_2(page_size), pbl_entry);
#endif

	if (cacheable_pbl == SHCA_TRUE) {
		pbl_index = shca_icm_fpt_alloc(dev->core_dev, SHCA_CONTEXT_TYPE_MR,
									   pbl_entry_cnt, &pbl_mode);
		if (pbl_index == INVALID_U64)
			CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "mr icm fpt alloc failed\n");
	}

	if (cacheable_pbl == SHCA_FALSE ||
		((cacheable_pbl == SHCA_TRUE) && (pbl_index == INVALID_U64))) {
		err = shca_icm_pbl_alloc(dev->core_dev, SHCA_CONTEXT_TYPE_MR,
								 pbl_entry_cnt, &pbl_mode, &pbl_index);
		if (err || (pbl_index == INVALID_U64)) {
			CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
				"mr icm pbl alloc failed, pbl_index:%#llx, errno:%d(%pe)\n",
				pbl_index, err, ERR_PTR(err));
			goto free_fpt;
		}
	}

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	if (pbl_mode == SHCA_ICM_PBL_HYBRID_MODE) {
		shca_icm_fpt_set(dev->core_dev, pbl_index, pbl_entry_cnt, pbl_entry);
	} else {
		tmp_index = pbl_index;
		tmp_pbl = pbl_entry;
		for (i = 0; i < pbl_entry_cnt; ++i) {
			shca_icm_pbl_set(dev->core_dev, tmp_index, *tmp_pbl);
			tmp_index++;
			tmp_pbl++;
		}
	}
#else
	if (pbl_mode == SHCA_ICM_PBL_HYBRID_MODE) {
		shca_ib_populate_fpt(dev->core_dev, umem, page_size, pbl_index,
							 pbl_entry, pbl_entry_cnt);
	} else {
		shca_ib_populate_pbl(dev->core_dev, umem, page_size, pbl_index);
	}
#endif

	mr->ibmr.pd		 = pd;
	mr->access_flags = access_flags;
	mr->page_shift	 = order_base_2(page_size);
	key			  = atomic_inc_return(&dev->mkey_var);
	mr->mmkey.key = shca_idx_to_mkey(mkey) | key;
	drv_ib_set_mr_fields(dev, mr, umem->length, access_flags, iova);
	mr->pbl_entry_cnt = roundup(pbl_entry_cnt, SHCA_DRV_IB_MR_ROUND_UP_BASE);
	mr->umem		  = umem;

	shca_icm_context_num2vaddr(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey, &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;
	memset(mpt, 0, sizeof(*mpt));
	mpt->mkey_7_0  = key;
	mpt->pbl_index = pbl_index << SHCA_PBL_INDEX2ADDR_SHIFT;
	mpt->pbl_mode  = pbl_mode;
	drv_ib_set_mpt_access_pd_addr_len(mpt, mr);
	memcpy(&mr->mpt, mpt, sizeof(mr->mpt));
	drv_ib_debug_mr_add(dev->core_dev, mr);
	drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR,
								  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*mr),
								  0, pbl_entry_cnt);
	destroy_mpt_flag = SHCA_CAP_GEN(dev->core_dev, quick_destroy_mpt_flag);
	ret = shca_icm_context_destroy_mr(dev->core_dev, mkey, destroy_mpt_flag);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"destroy hardware cache failed, mkey:%#x, destroy_mpt_flag %d, errno:%d(%pe)\n",
			mr->mmkey.key, destroy_mpt_flag, ret, ERR_PTR(ret));
	}

	drv_ib_debug_print_mr(dev->core_dev, mr, ctx_vaddr);

	kvfree(pbl_entry);
	pbl_entry = NULL;
	goto end;

free_fpt:
	kvfree(pbl_entry);
	pbl_entry = NULL;
	shca_icm_fpt_free(dev->core_dev, pbl_index, pbl_entry_cnt);
err_pbl_alloc:
	shca_icm_context_num_put(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey);
err_get_mkey:
	kfree(mr);
	mr = ERR_PTR(err);
end:
	return mr;
}

STATIC U32 drv_ib_order_to_max_search(U32 order)
{
	if (order <=
		SHCA_CACHE_MR_THIRD_ORDER)
		return SHCA_CACHE_MR_SEARCH_ORDER_THREE_NUM;
	if (order <=
		SHCA_CACHE_MR_FIFTH_ORDER)
		return SHCA_CACHE_MR_SEARCH_ORDER_TWO_NUM;
	if (order <=
		SHCA_CACHE_MR_TENTH_ORDER)
		return SHCA_CACHE_MR_SEARCH_ORDER_ONE_NUM;
	return SHCA_CACHE_MR_SEARCH_ORDER_NUM;
}

struct shca_ib_mr *drv_ib_mr_cache_alloc(struct shca_ib_dev *dev,
										 struct shca_cache_ent *ent)
{
	U32 max_order;
	struct shca_cache_ent *save_ent = ent;
	struct shca_ib_mr *mr;
	S32 err;
	U32 idx;

	mr = kzalloc(sizeof(*mr), GFP_KERNEL);
	if (!mr) {
		mr = ERR_PTR(-ENOMEM);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"kzalloc mr failed, errno:%ld(%pe)\n",
			PTR_ERR(mr), ERR_PTR(PTR_ERR(mr)));
		goto end;
	}

	max_order = drv_ib_order_to_max_search(ent->order);

	for (idx = 0;
		 (idx <= max_order && ent != &dev->cache.ent[MAX_MKEY_CACHE_ENTRIES]);
		 ent++, idx++) {
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "order %u, stored:%llu\n",
					  ent->order, ent->stored);
		xa_lock(&ent->mkeys);
		if (ent->stored) {
			ent->in_use++;
			mr->mmkey.key = drv_ib_pop_stored_mkey(ent);
			drv_ib_queue_adjust_cache_locked(ent);
			xa_unlock(&ent->mkeys);
			mr->mmkey.cache_ent = ent;
			goto end;
		}
		drv_ib_queue_adjust_cache_locked(ent);
		xa_unlock(&ent->mkeys);
	}

	ent = save_ent;
	xa_lock(&ent->mkeys);
	ent->in_use++;

	if (likely(!ent->stored)) {
		drv_ib_queue_adjust_cache_locked(ent);
		ent->miss++;
		xa_unlock(&ent->mkeys);
		err = drv_ib_create_cache_mkey(ent, &mr->mmkey.key);
		if (err) {
			xa_lock(&ent->mkeys);
			ent->in_use--;
			xa_unlock(&ent->mkeys);
			kfree(mr);
			mr = ERR_PTR(err);
			goto end;
		}
	} else {
		mr->mmkey.key = drv_ib_pop_stored_mkey(ent);
		drv_ib_queue_adjust_cache_locked(ent);
		xa_unlock(&ent->mkeys);
	}

	mr->mmkey.cache_ent = ent;

end:
	if (!IS_ERR(mr)) {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR,
									  CMR_RSC_CNT_OPT_TYPE_REF_ADD, sizeof(*mr),
									  0, 0);
	}
	return mr;
}

STATIC struct shca_cache_ent *
drv_ib_mkey_cache_ent_from_order(struct shca_ib_dev *dev, U32 order)
{
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = NULL;

	if (order < cache->ent[0].order) {
		ent = &cache->ent[0];
		goto end;
	}
	order = order - cache->ent[0].order;
	if (order > MKEY_CACHE_LAST_STD_ENTRY)
		goto end;

	ent = &cache->ent[order];
end:
	return ent;
}

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
	&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
STATIC struct shca_ib_mr *drv_ib_alloc_cacheable_mr(struct ib_pd *pd,
													struct ib_umem *umem,
													U64 iova, S32 access_flags,
													ULong page_size, S32 best_page_cnt)
#else
STATIC struct shca_ib_mr *drv_ib_alloc_cacheable_mr(struct ib_pd *pd,
													struct ib_umem *umem,
													U64 iova, S32 access_flags,
													ULong page_size)
#endif
{
	S32 ret;
	U32 mkey;
	U64 ctx_vaddr = 0;
	struct shca_ib_dev *dev = to_dev(pd->device);
	struct shca_cache_ent *ent;
	struct shca_ib_mr *mr = NULL;
	struct shca_icm_mpt *mpt = NULL;
	U8 destroy_mpt_flag;
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	U32 i;
	U64 tmp_index = 0;
	U64 *pbl_entry;
	U64 *tmp_pbl;
	U64 pbl_entry_cnt = best_page_cnt;

	pbl_entry = kvcalloc(pbl_entry_cnt, sizeof(U64), GFP_KERNEL);
	if (!pbl_entry) {
		mr = ERR_PTR(-ENOMEM);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mr fpt entry alloc failed, pbl_entry_cnt:%#llx\n",
			pbl_entry_cnt);
		goto end;
	}
#else
	U64 pbl_entry_cnt = ib_umem_num_dma_blocks(umem, page_size);
#endif

	ent = drv_ib_mkey_cache_ent_from_order(dev, order_base_2(pbl_entry_cnt));
	if ((g_shca_ib_cache_mr_init_enable != SHCA_TRUE) || !ent ||
		ent->limit == 0) {
		mutex_lock(&dev->slow_path_mutex);

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
			&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
		mr = drv_ib_reg_mr(pd, umem, iova, access_flags, page_size, best_page_cnt, SHCA_FALSE);
#else
		mr = drv_ib_reg_mr(pd, umem, iova, access_flags, page_size, SHCA_FALSE);
#endif
		mutex_unlock(&dev->slow_path_mutex);
		goto free_entry;
	}

	mr = drv_ib_mr_cache_alloc(dev, ent);
	if (IS_ERR(mr))
		goto free_entry;

	mr->ibmr.pd	   = pd;
	mr->umem	   = umem;
	mr->page_shift = order_base_2(page_size);
	drv_ib_set_mr_fields(dev, mr, umem->length, access_flags, iova);
	mr->pbl_entry_cnt = roundup(pbl_entry_cnt, SHCA_DRV_IB_MR_ROUND_UP_BASE);

	mkey = shca_get_mkey(mr->mmkey.key);
	shca_icm_context_num2vaddr(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey, &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	shca_ib_populate_pas(dev, umem, order_base_2(page_size), pbl_entry);

	tmp_index = mpt->pbl_index >> SHCA_PBL_INDEX2ADDR_SHIFT;
	tmp_pbl = pbl_entry;
	for (i = 0; i < pbl_entry_cnt; ++i) {
		shca_icm_pbl_set(dev->core_dev, tmp_index, *tmp_pbl);
		tmp_index++;
		tmp_pbl++;
	}
#else
	shca_ib_populate_pbl(dev->core_dev, umem, page_size,
						 mpt->pbl_index >> SHCA_PBL_INDEX2ADDR_SHIFT);
#endif
	drv_ib_set_mpt_access_pd_addr_len(mpt, mr);
	memcpy(&mr->mpt, mpt, sizeof(mr->mpt));
	drv_ib_debug_mr_add(dev->core_dev, mr);
	destroy_mpt_flag = SHCA_CAP_GEN(dev->core_dev, quick_destroy_mpt_flag);
	ret = shca_icm_context_destroy_mr(dev->core_dev, mkey, destroy_mpt_flag);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"destroy hardware cache failed, mkey:%#x destroy_mpt_flag:%d, errno:%d(%pe)\n",
			mr->mmkey.key, destroy_mpt_flag, ret, ERR_PTR(ret));
	}

	drv_ib_debug_print_mr(dev->core_dev, mr, ctx_vaddr);

free_entry:
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	kvfree(pbl_entry);
	pbl_entry = NULL;
end:
#endif
	return mr;
}

#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE) || defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
STATIC void shca_invalidate_umem(struct ib_umem *umem, void *priv)
{
	struct shca_ib_mr *mr = priv;
	U32 mkey;
	S32 ret;
	U64 ctx_vaddr = 0;
	U8 destroy_mpt_flag;
	struct shca_icm_mpt *mpt = NULL;
	struct shca_ib_dev *dev	 = to_dev(mr->ibmr.device);

	(void)umem;
	mkey = shca_get_mkey(mr->mmkey.key);
	shca_icm_context_num2vaddr(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey, &ctx_vaddr);
	mpt		  = (struct shca_icm_mpt *)ctx_vaddr;
	mpt->free = SHCA_DRV_IB_MPT_INVALID;

	destroy_mpt_flag = SHCA_CAP_GEN(dev->core_dev, quick_destroy_mpt_flag);
	ret = shca_icm_context_destroy_mr(dev->core_dev, mkey, destroy_mpt_flag);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"%s -->destroy hardware cache failed, mkey:%#x  destroy_mpt_flag %d, errno:%d(%pe)\n",
			__func__, mr->mmkey.key, destroy_mpt_flag, ret, ERR_PTR(ret));
	}
}
#endif

STATIC struct ib_mr *drv_ib_create_real_mr(struct ib_pd *pd,
										   struct ib_umem *umem, U64 iova,
										   U64 start, S32 access_flags,
										   U64 cacheable_pbl_pagesize)
{
	struct shca_ib_dev *dev = to_dev(pd->device);
	struct shca_ib_mr *mr	= NULL;
	U8 app_mode				= 0;
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	S32 best_page_cnt;
	S32 best_page_shift;
#endif
	ULong page_size;
	struct ib_mr *ibmr = NULL;

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	drv_ib_cont_pages(umem, start, SHCA_MR_PAGE_SHIFT_MAX, &best_page_shift, &best_page_cnt);
	page_size = 1 << best_page_shift;
#else
	(void)start;
	page_size = shca_drv_ib_mr_umem_find_best_pgsz(umem, SHCA_ADAPTER_PAGE_SHIFT, iova);
	if (WARN_ON(!page_size)) {
		ibmr = ERR_PTR(-EINVAL);
		goto end;
	}
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "g_shca_ib_pgsz_width %u, page_size %lu\n",
				shca_get_pgsz_width(), page_size);
#endif

	app_mode = SHCA_CAP_GEN(dev->core_dev, app_mode);
	if ((app_mode == SHCA_ICM_APP_MOD_ALL_FLASH) &&
		(page_size >= cacheable_pbl_pagesize)) {
		mutex_lock(&dev->slow_path_mutex);

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
			&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
		mr = drv_ib_reg_mr(pd, umem, iova, access_flags, page_size, best_page_cnt, SHCA_TRUE);
#else
		mr = drv_ib_reg_mr(pd, umem, iova, access_flags, page_size, SHCA_TRUE);
#endif
		mutex_unlock(&dev->slow_path_mutex);
	} else {
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
			&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
		mr = drv_ib_alloc_cacheable_mr(pd, umem, iova, access_flags, page_size, best_page_cnt);
#else
		mr = drv_ib_alloc_cacheable_mr(pd, umem, iova, access_flags, page_size);
#endif
	}

	if (IS_ERR(mr)) {
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE) || defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
		if (umem->is_peer)
			ib_umem_stop_invalidation_notifier(umem);
#endif
		ibmr = ERR_CAST(mr);
		goto end;
	}

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "mkey 0x%x\n", mr->mmkey.key);

	atomic_add(ib_umem_num_pages(umem), &dev->core_dev->priv.reg_pages);

#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE) || defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
	if (umem->is_peer) {
		ib_umem_activate_invalidation_notifier(umem, shca_invalidate_umem, mr);
	}
#endif

	ibmr = &mr->ibmr;

end:
	return ibmr;
}

struct ib_mr *shca_ib_reg_user_mr(struct ib_pd *pd, U64 start, U64 length,
								  U64 iova, S32 access_flags,
								  struct ib_udata *udata)
{
	struct ib_umem *umem;
	struct shca_ib_reg_mr ucmd;
	size_t ucmdlen;
	struct ib_mr *mr;
	struct shca_ib_dev *dev = to_dev(pd->device);

#if defined(HAVE_IB_UMEM_GET_WITH_IB_UCONTEXT)
#if defined(HAVE_RDMA_UDATA_TO_DRV_CONTEXT)
	struct shca_ib_ucontext *ctx =
		rdma_udata_to_drv_context(udata, struct shca_ib_ucontext, ibucontext);
#else
	struct shca_ib_ucontext *ctx = to_sucontext(pd->uobject->context);
#endif
#endif

	ucmdlen = min(udata->inlen, sizeof(ucmd));
	if (ucmdlen < sizeof(ucmd)) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"user cmd len(%lu) and kernel struct(%lu) mismatch\n", udata->inlen, sizeof(ucmd));
		mr = ERR_PTR(-EINVAL);
		goto end;
	}

	if (ib_copy_from_udata(&ucmd, udata, ucmdlen)) {
		mr = ERR_PTR(-EFAULT);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"user cmd(len %lu) copy to kernel failed\n", ucmdlen);
		goto end;
	}

	if (!udata)
		drv_ib_cmr_trace_id_gen();
	else
		drv_trace_id_set(ucmd.trace_id);

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
				  "start %#llx, iova %#llx, length %#llx, access_flags %#x, cacheable_pbl_pagesize %#llx\n",
				  start, iova, length, access_flags,
				  ucmd.cacheable_pbl_pagesize);
	umem =
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE)
		ib_umem_get_peer(&(dev->ib_dev), start, length, access_flags,
							IB_PEER_MEM_INVAL_SUPP);
#elif defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
		ib_umem_get_peer(udata, start, length, access_flags,
							IB_PEER_MEM_INVAL_SUPP);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UCONTEXT)
		ib_umem_get(&ctx->ibucontext, start, length, access_flags, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA)
		ib_umem_get(udata, start, length, access_flags);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_DEVICE)
		ib_umem_get(&dev->ib_dev, start, length, access_flags);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
		ib_umem_get(udata, start, length, access_flags, 0);
#else
#error NO IB_UMEM_GET MATCH
#endif

	if (IS_ERR(umem)) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mr ib_umem_get failed, start %#llx, length %#llx, access_flags %#x, errno:%ld(%pe)\n",
			start, length, access_flags, PTR_ERR(umem), ERR_PTR(PTR_ERR(umem)));
		mr = ERR_CAST(umem);
		goto end;
	}
#ifdef SHCA_SUPPORT_DEBUG
	drv_ib_umem_dump(dev->core_dev, umem);
#endif

	mr = drv_ib_create_real_mr(pd, umem, iova, start, access_flags,
							   ucmd.cacheable_pbl_pagesize);
	if (IS_ERR(mr)) {
		ib_umem_release(umem);
		goto end;
	}

	if (udata) {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR_USER,
									  CMR_RSC_CNT_OPT_TYPE_ADD,
									  CMR_RSC_USER_SIZE_MR, 0, 0);
	}

end:
	return mr;
}

STATIC S32 shca_ib_set_page(struct ib_mr *ibmr, u64 addr)
{
	U32 mkey;
	S32 ret = 0;
	U64 ctx_vaddr	= 0;
	struct shca_icm_mpt *mpt;
	struct shca_core_dev *core_dev = NULL;
	struct shca_ib_mr *mr	= (struct shca_ib_mr *)ibmr;

	core_dev = to_dev(mr->ibmr.device)->core_dev;
	mkey = shca_get_mkey(mr->mmkey.key);

	shca_icm_context_num2vaddr(core_dev, SHCA_CONTEXT_TYPE_MR, mkey, &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;

	if (mr->pbl_idx - (mpt->pbl_index >> SHCA_PBL_INDEX2ADDR_SHIFT) == mr->pbl_entry_cnt) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"MR PBL count insufficient, pbl_idx:%#x, addr:%#llx, mkey:%#x, errno:%d(%pe)\n",
			mr->pbl_idx, addr, mr->mmkey.key, ret, ERR_PTR(ret));
		goto end;
	}

	shca_icm_pbl_set(core_dev, mr->pbl_idx, addr);
	mr->pbl_idx++;

end:
	return ret;
}

S32 shca_ib_map_mr_sg(struct ib_mr *ibmr, struct scatterlist *sgl, S32 sg_nents,
							U32 *sg_offset)
{
	S32 ret;
	U32 mkey;
	U64 ctx_vaddr	= 0;
	struct shca_icm_mpt *mpt;
	struct shca_core_dev *core_dev = NULL;
	struct shca_ib_mr *mr	= (struct shca_ib_mr *)ibmr;

	if (!ibmr) {
		ret = -EINVAL;
		goto end;
	}

	core_dev = to_dev(mr->ibmr.device)->core_dev;

	mkey = shca_get_mkey(mr->mmkey.key);
	shca_icm_context_num2vaddr(core_dev, SHCA_CONTEXT_TYPE_MR, mkey, &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;

	mr->pbl_idx =  mpt->pbl_index >> SHCA_PBL_INDEX2ADDR_SHIFT;

	ret = ib_sg_to_pages(ibmr, sgl, sg_nents, sg_offset,
						shca_ib_set_page);
	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "mkey:%#x sg to pages failed, errno:%d(%pe)\n",
			mr->mmkey.key, ret, ERR_PTR(ret));
		goto end;
	}

	drv_ib_set_mpt_access_pd_addr_len(mpt, mr);
	memcpy(&mr->mpt, mpt, sizeof(mr->mpt));
	WARN_ON(shca_icm_context_destroy_mr(core_dev, mr->mmkey.key >> 8, BAR_DESTROY_MPT));

end:
	return ret;
}

STATIC struct ib_mr *shca_ib_alloc_mr_slow_path(struct ib_pd *pd, U32 pbl_entry, U32 len, U32 acc)
{
	S32 err;
	U8 key;
	U32 mkey;
	U8 pbl_mode;
	U64 pbl_index;
	U64 ctx_vaddr	= 0;
	struct ib_mr *ib_mr = NULL;
	struct shca_ib_mr *mr;
	struct shca_icm_mpt *mpt = NULL;
	struct shca_ib_dev *dev = to_dev(pd->device);

	mr = kzalloc(sizeof(*mr), GFP_KERNEL);
	if (!mr) {
		mr = ERR_PTR(-ENOMEM);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"kzalloc mr failed, errno:%ld(%pe)\n", PTR_ERR(mr), ERR_PTR(PTR_ERR(mr)));
		goto end;
	}

	err = shca_icm_context_num_get(dev->core_dev, SHCA_CONTEXT_TYPE_MR, &mkey);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mkey get failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto err_get_mkey;
	}

	err = shca_icm_pbl_alloc(dev->core_dev, SHCA_CONTEXT_TYPE_MR,
							 pbl_entry, &pbl_mode, &pbl_index);
	if (err || (pbl_index == INVALID_U64)) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mr icm pbl alloc failed, pbl_index:%#llx, errno:%d(%pe)\n",
			pbl_index, err, ERR_PTR(err));
		goto err_pbl_alloc;
	}

	mr->ibmr.pd	 = pd;
	mr->access_flags = acc;
	mr->page_shift	 = order_base_2(PAGE_SIZE);
	key		  = atomic_inc_return(&dev->mkey_var);
	mr->mmkey.key = shca_idx_to_mkey(mkey) | key;
	drv_ib_set_mr_fields(dev, mr, len, acc, 0);
	mr->pbl_entry_cnt = roundup(pbl_entry, SHCA_DRV_IB_MR_ROUND_UP_BASE);
	mr->umem		  = NULL;

	shca_icm_context_num2vaddr(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey,
							   &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;
	memset(mpt, 0, sizeof(*mpt));
	mpt->mkey_7_0  = key;
	mpt->pbl_index = pbl_index << SHCA_PBL_INDEX2ADDR_SHIFT;
	mpt->pbl_mode  = pbl_mode;
	ib_mr = &mr->ibmr;

	drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR,
								  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*mr),
								  0, mr->pbl_entry_cnt);
	goto end;

err_pbl_alloc:
	shca_icm_context_num_put(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey);
err_get_mkey:
	kfree(mr);
	ib_mr = ERR_PTR(err);
end:
	return ib_mr;
}

#ifdef HAVE_DEVICE_OPS_ALLOC_MR_HAS_PARAM_UDATA
struct ib_mr *shca_ib_alloc_mr(struct ib_pd *pd, enum ib_mr_type mr_type,
										U32 max_num_sg, struct ib_udata *udata)
#else
struct ib_mr *shca_ib_alloc_mr(struct ib_pd *pd, enum ib_mr_type mr_type,
										U32 max_num_sg)
#endif
{
	struct ib_mr *ib_mr = NULL;
	struct shca_ib_mr *mr;
	struct shca_cache_ent *ent;
	struct shca_ib_dev *dev = to_dev(pd->device);
	S32 acc = IB_ACCESS_REMOTE_WRITE | IB_ACCESS_REMOTE_READ | IB_ACCESS_LOCAL_WRITE;
	U32 len = ALIGN(max_num_sg, 4) * PAGE_SIZE;
	U32 pbl_entry = len/PAGE_SIZE + 1;

#ifdef HAVE_DEVICE_OPS_ALLOC_MR_HAS_PARAM_UDATA
	(void)udata;
#endif
	if (mr_type != IB_MR_TYPE_MEM_REG) {
		ib_mr = ERR_PTR(-EINVAL);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"invalid mr type, type:%d, errno:%ld(%pe)\n", mr_type, PTR_ERR(ib_mr), ERR_PTR(PTR_ERR(ib_mr)));
		goto end;
	}

	ent = drv_ib_mkey_cache_ent_from_order(dev, order_base_2(pbl_entry));
	if ((g_shca_ib_cache_mr_init_enable != SHCA_TRUE) || !ent ||
		ent->limit == 0) {
		goto slow_path;
	}

	mr = drv_ib_mr_cache_alloc(dev, ent);
	if (IS_ERR(mr))
		goto slow_path;

	mr->ibmr.pd	   = pd;
	mr->umem	   = NULL;
	mr->page_shift = order_base_2(PAGE_SIZE);
	drv_ib_set_mr_fields(dev, mr, len, acc, 0);
	mr->pbl_entry_cnt = roundup(pbl_entry, SHCA_DRV_IB_MR_ROUND_UP_BASE);
	ib_mr = &mr->ibmr;
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "alloc mr success, mkey:%#x, sg_num %#x\n", mr->mmkey.key, max_num_sg);
	goto end;

slow_path:
	ib_mr = shca_ib_alloc_mr_slow_path(pd, pbl_entry, len, acc);

end:
	return ib_mr;

}

struct ib_mr *shca_ib_get_dma_mr(struct ib_pd *pd, S32 acc)
{
	struct shca_ib_dev *dev = to_dev(pd->device);
	struct shca_ib_mr *mr;
	S32 err;
	U8 key;
	U64 ctx_vaddr			 = 0;
	struct shca_icm_mpt *mpt = NULL;
	U32 mkey;
	struct ib_mr *ibmr;
	U8 destroy_mpt_flag;

	drv_ib_cmr_trace_id_gen();

	mr = kzalloc(sizeof(*mr), GFP_KERNEL);
	if (!mr) {
		ibmr = ERR_PTR(-ENOMEM);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mr alloc failed, errno:%ld(%pe)\n", PTR_ERR(ibmr), ERR_PTR(PTR_ERR(ibmr)));
		goto end;
	}
	mr->access_flags = acc;

	err = shca_icm_context_num_get(dev->core_dev, SHCA_CONTEXT_TYPE_MR, &mkey);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"mkey get failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto err_get_mkey;
	}

	shca_icm_context_num2vaddr(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey,
							   &ctx_vaddr);
	mpt = (struct shca_icm_mpt *)ctx_vaddr;
	memset(mpt, 0, sizeof(*mpt));
	key				 = atomic_inc_return(&dev->mkey_var);
	mpt->access_mode = SHCA_MPT_ACCESS_MODE_PA;
	mpt->mkey_7_0	 = key;
	mpt->length64	 = 1;
	mpt->a			 = !!(mr->access_flags & IB_ACCESS_REMOTE_ATOMIC);
	mpt->rw			 = !!(mr->access_flags & IB_ACCESS_REMOTE_WRITE);
	mpt->rr			 = !!(mr->access_flags & IB_ACCESS_REMOTE_READ);
	mpt->lw			 = !!(mr->access_flags & IB_ACCESS_LOCAL_WRITE);
	mpt->lr			 = 1;
	mpt->pd			 = to_spd(pd)->pdn;
	mpt->free		 = SHCA_DRV_IB_MPT_VALID;

	mr->mmkey.key = shca_idx_to_mkey(mkey) |
					key;
	mr->ibmr.lkey	= mr->mmkey.key;
	mr->ibmr.rkey	= mr->mmkey.key;
	mr->ibmr.device = &dev->ib_dev;
	mr->ibmr.pd		= pd;
	mr->umem		= NULL;
	memcpy(&mr->mpt, mpt, sizeof(mr->mpt));
	drv_ib_debug_mr_add(dev->core_dev, mr);
	drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR_DMA,
								  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*mr), 0, 0);

	destroy_mpt_flag = SHCA_CAP_GEN(dev->core_dev, quick_destroy_mpt_flag);
	err = shca_icm_context_destroy_mr(dev->core_dev, mkey, destroy_mpt_flag);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"destroy hardware cache failed, mkey:%#x, destroy_mpt_flag %d, errno:%d(%pe)\n",
			mr->mmkey.key, destroy_mpt_flag, err, ERR_PTR(err));
	}

	drv_ib_debug_print_mr(dev->core_dev, mr, ctx_vaddr);
	ibmr = &mr->ibmr;
	goto end;

err_get_mkey:
	kfree(mr);
	ibmr = ERR_PTR(err);
end:
	return ibmr;
}

#ifdef HAVE_DEVICE_OPS_DEREG_MR_HAS_PARAM_UDATA
S32 shca_ib_dereg_mr(struct ib_mr *ibmr, struct ib_udata *udata)
#else
S32 shca_ib_dereg_mr(struct ib_mr *ibmr)
#endif
{
	struct shca_ib_mr *mr	 = to_smr(ibmr);
	struct shca_ib_dev *dev	 = to_dev(ibmr->device);
	U64 ctx_vaddr			 = 0;
	struct shca_icm_mpt *mpt = NULL;
	U32 mkey;
	S32 ret;
	U8 destroy_mpt_flag;

	drv_ib_cmr_trace_id_gen();

	mkey = shca_get_mkey(mr->mmkey.key);
	shca_icm_context_num2vaddr(dev->core_dev, SHCA_CONTEXT_TYPE_MR, mkey, &ctx_vaddr);
	mpt		  = (struct shca_icm_mpt *)ctx_vaddr;
	mpt->free = SHCA_DRV_IB_MPT_INVALID;
	destroy_mpt_flag = SHCA_CAP_GEN(dev->core_dev, quick_destroy_mpt_flag);
	ret = shca_icm_context_destroy_mr(dev->core_dev, mkey, destroy_mpt_flag);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"destroy hardware cache failed, mkey:%#x, destroy_mpt_flag %d, errno:%d(%pe)\n",
			mr->mmkey.key, destroy_mpt_flag, ret, ERR_PTR(ret));
	}

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
		"mr dereg success, mkey:%#x, mkey_7_0:%#x\n", mr->mmkey.key, mpt->mkey_7_0);

	drv_ib_debug_mr_remove(dev->core_dev, mr);

	if (mr->mmkey.cache_ent) {
		xa_lock(&mr->mmkey.cache_ent->mkeys);
		mr->mmkey.cache_ent->in_use--;
		xa_unlock(&mr->mmkey.cache_ent->mkeys);

		if (drv_ib_push_mkey(mr->mmkey.cache_ent, SHCA_FALSE,
							 xa_mk_value(mr->mmkey.key))) {
			mr->pbl_entry_cnt	= mr->mmkey.cache_ent->pbl_entry_cnt;
			mr->mmkey.cache_ent = NULL;
		} else {
			drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR,
										  CMR_RSC_CNT_OPT_TYPE_REF_DEL,
										  sizeof(*mr), 0, 0);
		}
	}

#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE) || defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
	if (mr->umem && mr->umem->is_peer)
		ib_umem_stop_invalidation_notifier(mr->umem);
#endif

	if (mr->mmkey.cache_ent == NULL) {
		drv_ib_destory_mkey_pbl(dev->core_dev, mkey, mpt->access_mode,
								mpt->pbl_index >> SHCA_PBL_INDEX2ADDR_SHIFT,
								mpt->pbl_mode, mr->pbl_entry_cnt);
		if (mpt->length64 == 1) {
			drv_core_cmr_rsc_cnt_info_set(
				dev->core_dev, CMR_RSC_CNT_TYPE_MR_DMA,
				CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*mr), 0, 0);
		} else {
			drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR,
										  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*mr),
										  0, mr->pbl_entry_cnt);
		}

	}

	if (mr->umem) {
		atomic_sub(ib_umem_num_pages(mr->umem), &dev->core_dev->priv.reg_pages);
		ib_umem_release(mr->umem);
		mr->umem = NULL;
	}

#ifdef HAVE_DEVICE_OPS_DEREG_MR_HAS_PARAM_UDATA
	if (udata) {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR_USER,
									  CMR_RSC_CNT_OPT_TYPE_DEL,
									  CMR_RSC_USER_SIZE_MR, 0, 0);
	}
#else
	if (ibmr->uobject) {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_MR_USER,
									  CMR_RSC_CNT_OPT_TYPE_DEL,
									  CMR_RSC_USER_SIZE_MR, 0, 0);
	}

#endif

	kfree(mr);
	mr = NULL;
	return 0;
}
