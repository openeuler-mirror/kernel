// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include <linux/delay.h>
#include "shca_ifc.h"
#include "shca_drv_core_icm.h"
#include "shca_drv_ib.h"
#include "linux/rcupdate.h"
#include "linux/sysfs.h"
#include "shca_drv_ib_mr.h"

enum {
	MPT_DFX_FILEDS = 0,
};

STATIC S8 *mr_fields[] = {
	[MPT_DFX_FILEDS]   = "dfx_fields",
};

#define SHCA_SYSFS_BUF_SIZE			  (20)
#define PERMISION_0644				  (0644)
#define PERMISION_0444				  (0444)
#define SHCA_DEBUG_MR_DELAY_TIME_DOWN (3000)
#define SHCA_DEBUG_MR_DELAY_TIME_UP	  (5000)

#define ORDER_ATTR(_name)                                                      \
	struct order_attribute order_attr_##_name = __ATTR(\
		_name, PERMISION_0644, drv_ib_##_name##_show, drv_ib_##_name##_store)
#define ORDER_ATTR_RO(_name)                                                   \
	struct order_attribute order_attr_##_name =                                \
		__ATTR(_name, PERMISION_0444, drv_ib_##_name##_show, NULL)

#define CACHE_ATTR(_name)                                                      \
	struct cache_attribute cache_attr_##_name = __ATTR(\
		_name, PERMISION_0644, drv_ib_##_name##_show, drv_ib_##_name##_store)

STATIC ssize_t drv_ib_order_attr_show(struct kobject *kobj,
									  struct attribute *attr, S8 *buf);
STATIC ssize_t drv_ib_order_attr_store(struct kobject *kobj,
									   struct attribute *attr, const S8 *buf,
									   size_t size);
STATIC ssize_t drv_ib_cur_show(struct cache_order *co,
							   struct order_attribute *oa, S8 *buf);
STATIC ssize_t drv_ib_limit_show(struct cache_order *co,
								 struct order_attribute *oa, S8 *buf);
STATIC ssize_t drv_ib_miss_show(struct cache_order *co,
								struct order_attribute *oa, S8 *buf);
STATIC ssize_t drv_ib_size_show(struct cache_order *co,
								struct order_attribute *oa, S8 *buf);
STATIC ssize_t drv_ib_limit_store(struct cache_order *co,
								  struct order_attribute *oa, const S8 *buf,
								  size_t count);

STATIC ssize_t drv_ib_size_store(struct cache_order *co,
								 struct order_attribute *oa, const S8 *buf,
								 size_t count);
STATIC ssize_t drv_ib_miss_store(struct cache_order *co,
								 struct order_attribute *oa, const S8 *buf,
								 size_t count);

static ORDER_ATTR_RO(
	cur);
static ORDER_ATTR(limit);
static ORDER_ATTR(miss);
static ORDER_ATTR(size);

STATIC const struct sysfs_ops order_sysfs_ops = {
	.show  = drv_ib_order_attr_show,
	.store = drv_ib_order_attr_store,
};

STATIC struct attribute *order_default_attrs[] = {
	&order_attr_cur.attr,
	&order_attr_limit.attr, &order_attr_miss.attr, &order_attr_size.attr, NULL};

#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
ATTRIBUTE_GROUPS(order_default);
#endif

STATIC struct kobj_type order_type = {.sysfs_ops = &order_sysfs_ops,
#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
									  .default_groups = order_default_groups
#else
									  .default_attrs = order_default_attrs
#endif
};

STATIC ssize_t drv_ib_cache_attr_show(struct kobject *kobj,
									  struct attribute *attr, S8 *buf);
STATIC ssize_t drv_ib_cache_attr_store(struct kobject *kobj,
									   struct attribute *attr, const S8 *buf,
									   size_t size);
STATIC ssize_t drv_ib_rel_imm_show(struct shca_ib_dev *dev, S8 *buf);
STATIC ssize_t drv_ib_rel_imm_store(struct shca_ib_dev *dev, const S8 *buf,
									size_t count);
STATIC ssize_t drv_ib_rel_timeout_show(struct shca_ib_dev *dev, S8 *buf);
STATIC ssize_t drv_ib_rel_timeout_store(struct shca_ib_dev *dev, const S8 *buf,
										size_t count);

static
CACHE_ATTR(rel_imm);
static CACHE_ATTR(
	rel_timeout);

STATIC const struct sysfs_ops cache_sysfs_ops = {
	.show  = drv_ib_cache_attr_show,
	.store = drv_ib_cache_attr_store,
};

STATIC struct attribute *cache_default_attrs[] = {
	&cache_attr_rel_imm.attr, &cache_attr_rel_timeout.attr, NULL};

#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
ATTRIBUTE_GROUPS(cache_default);
#endif

STATIC struct kobj_type cache_type = {.sysfs_ops = &cache_sysfs_ops,
#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
									  .default_groups = cache_default_groups
#else
									  .default_attrs = cache_default_attrs
#endif
};

S32 drv_ib_mr_debugfs_init(struct shca_core_dev *dev)
{
	S32 ret = 0;

	dev->priv.mr_debugfs = shca_debugfs_create_dir("MRs", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dev->priv.mr_debugfs)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "%s  create file failed\n", __func__);
		ret = -ENOMEM;
	}

	return ret;
}

VOID drv_ib_mr_debugfs_cleanup(struct shca_core_dev *dev)
{
	debugfs_remove_recursive(dev->priv.mr_debugfs);
}

S32 drv_ib_mr_read_field(struct shca_core_dev *dev, VOID *data, S32 index, S8 *out_buf)
{
	struct shca_ib_mr *mr	 = (struct shca_ib_mr *)data;
	S32 len				 = 0;
	struct shca_icm_mpt *mpt = &mr->mpt;

	switch (index) {
	case MPT_DFX_FILEDS:
		len = snprintf(out_buf, SHCA_DEBUG_READ_BUF_LEN,
			"mkey:%#x\n"
			"ctx_paddr:%p\n"
			"access_flags:%#x\n"
			"MPT mkey_7_0:%#x\n"
			"length64:%#x\n"
			"start_addr:%#llx\n"
			"len:%#llx\n"
			"free:%#x\n"
			"pd:%#x\n"
			"pbl_mode:%#x\n"
			"pbl_index:%#llx\n"
			"pbl_entry_cnt:%#llx\n"
			"lr:%#x\n"
			"lw:%#x\n"
			"rr:%#x\n"
			"rw:%#x\n"
			"atomic:%#x\n"
			"translations_octword_size:%#x\n"
			"log_page_size:%#x\n",
			mr->mmkey.key, mpt, mr->access_flags, mpt->mkey_7_0,
			mpt->length64, mpt->start_addr, mpt->len, mpt->free, mpt->pd,
			mpt->pbl_mode, mpt->pbl_index, mr->pbl_entry_cnt,
			mpt->lr, mpt->lw, mpt->rr, mpt->rw, mpt->a,
			mpt->translations_octword_size, mpt->log_page_size);
		break;
	default:
		CMR_LOG_DEBUG(DEV_BDF(dev), "invalid index %d\n", index);
		break;
	}

	return len;
}
EXPORT_SYMBOL(drv_ib_mr_read_field);

S32 drv_ib_debug_mr_add(struct shca_core_dev *dev, struct shca_ib_mr *mr)
{
	S32 ret = 0;

	if (!shca_drv_debugfs_get_dev_root(dev)) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist\n");
		goto end;
	}

	mr->dbg = drv_core_add_res_tree(
		dev, SHCA_DBG_RSC_MR, dev->priv.mr_debugfs, drv_ib_mr_read_field,
		shca_get_mkey(mr->mmkey.key), mr_fields, ARRAY_SIZE(mr_fields), mr);
	if (!mr->dbg) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "debug res tree add failed\n");
		goto end;
	}

end:
	return ret;
}

VOID drv_ib_debug_mr_remove(struct shca_core_dev *dev, struct shca_ib_mr *mr)
{
	if (!shca_drv_debugfs_get_dev_root(dev)) {
		CMR_LOG_DEBUG(NULL, "root dir not exist\n");
		goto end;
	}

	if (mr->dbg) {
		drv_core_rm_res_tree(mr->dbg);
		mr->dbg = NULL;
	}

end:
	return;
}

STATIC S32 drv_ib_resize_available_mrs(struct shca_cache_ent *ent, U32 target,
									   BOOL limit_fill) __acquires(&ent->mkeys)
	__releases(&ent->mkeys)
{
	S32 err = 0;

	lockdep_assert_held(&ent->mkeys.xa_lock);

	while (SHCA_TRUE) {
		if (limit_fill) {
			target = ent->limit * SHCA_DRV_IB_MR_LIMIT;
		}

		if (target == ent->reserved)
			goto end;

		if (target > ent->reserved) {
			U32 todo = target -
					   ent->reserved;

			xa_unlock(&ent->mkeys);
			err = drv_ib_add_keys(ent, todo);
			if (err == -EAGAIN) {
				usleep_range(SHCA_DEBUG_MR_DELAY_TIME_DOWN,
							 SHCA_DEBUG_MR_DELAY_TIME_UP);
			}
			xa_lock(&ent->mkeys);
			if (err) {
				CMR_LOG_DEBUG(NULL, "drv_ib_resize_available_mrs err : %d\n", err);
				if (err != -EAGAIN)
					goto end;
			} else
				goto end;
		} else {
			drv_ib_remove_cache_mkey_locked(ent);
		}
	}

end:
	return err;
}

STATIC ssize_t drv_ib_cur_show(struct cache_order *co,
							   struct order_attribute *oa, S8 *buf)
{
	struct shca_ib_dev *dev		  = co->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[co->index];
	S32 err;
	(void)oa;

	err = snprintf(buf, SHCA_SYSFS_BUF_SIZE, "%llu\n", ent->stored);
	return err;
}

STATIC ssize_t drv_ib_miss_show(struct cache_order *co,
								struct order_attribute *oa, S8 *buf)
{
	struct shca_ib_dev *dev		  = co->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[co->index];
	S32 err;
	(void)oa;

	err = snprintf(buf, SHCA_SYSFS_BUF_SIZE, "%u\n", ent->miss);
	return err;
}

STATIC ssize_t drv_ib_miss_store(struct cache_order *co,
								 struct order_attribute *oa, const S8 *buf,
								 size_t count)
{
	struct shca_ib_dev *dev		  = co->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[co->index];
	U32 var;
	S32 err = 0;
	(void)oa;

	if (kstrtouint(buf, 0, &var)) {
		err = -EINVAL;
		goto end;
	}

	if (var != 0) {
		err = -EINVAL;
		goto end;
	}

	ent->miss = var;
	err		  = count;
end:
	return err;
}

STATIC ssize_t drv_ib_size_store(struct cache_order *co,
								 struct order_attribute *oa, const S8 *buf,
								 size_t count)
{
	struct shca_ib_dev *dev		  = co->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[co->index];
	U32 target;
	S32 err = 0;
	(void)oa;

	err = kstrtouint(buf, 0, &target);
	if (err)
		goto end;

	xa_lock(&ent->mkeys);
	if (target < ent->in_use) {
		err = -EINVAL;
		goto err_unlock;
	}
	target = target - ent->in_use;
	if (target < ent->limit || target > ent->limit * SHCA_DRV_IB_MR_LIMIT) {
		err = -EINVAL;
		goto err_unlock;
	}
	err = drv_ib_resize_available_mrs(ent, target, SHCA_FALSE);
	if (err) {
		CMR_LOG_DEBUG(NULL, "drv_ib_resize_available_mrs %d\n", err);
		goto err_unlock;
	}
	xa_unlock(&ent->mkeys);

	err = count;
	goto end;
err_unlock:
	xa_unlock(&ent->mkeys);
end:
	return err;
}

STATIC ssize_t drv_ib_size_show(struct cache_order *co,
								struct order_attribute *oa, S8 *buf)
{
	struct shca_ib_dev *dev		  = co->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[co->index];
	S32 err;

	(void)oa;
	err =
		snprintf(buf, SHCA_SYSFS_BUF_SIZE, "%llu\n", ent->stored + ent->in_use);
	return err;
}

STATIC ssize_t drv_ib_limit_store(struct cache_order *co,
								  struct order_attribute *oa, const S8 *buf,
								  size_t count)
{
	struct shca_ib_dev *dev		  = co->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[co->index];
	U32 var;
	S32 err = 0;
	(void)oa;

	err = kstrtouint(buf, 0, &var);
	if (err)
		goto end;

	xa_lock(&ent->mkeys);
	ent->limit = var;
	err		   = drv_ib_resize_available_mrs(ent, 0, SHCA_TRUE);
	xa_unlock(&ent->mkeys);
	if (err) {
		CMR_LOG_DEBUG(NULL, "drv_ib_limit_store err : %d\n", err);
		goto end;
	}

	err = count;
end:
	return err;
}

STATIC ssize_t drv_ib_limit_show(struct cache_order *co,
								 struct order_attribute *oa, S8 *buf)
{
	struct shca_ib_dev *dev		  = co->dev;
	struct shca_mkey_cache *cache = &dev->cache;
	struct shca_cache_ent *ent	  = &cache->ent[co->index];
	S32 err;
	(void)oa;

	err = snprintf(buf, SHCA_SYSFS_BUF_SIZE, "%d\n", ent->limit);
	return err;
}

STATIC ssize_t drv_ib_order_attr_show(struct kobject *kobj,
									  struct attribute *attr, S8 *buf)
{
	S32 err;
	struct order_attribute *oa =
		container_of(attr, struct order_attribute, attr);
	struct cache_order *co = container_of(kobj, struct cache_order, kobj);

	if (!oa->show) {
		err = -EIO;
		goto end;
	}

	err = oa->show(co, oa, buf);

end:
	return err;
}

STATIC ssize_t drv_ib_order_attr_store(struct kobject *kobj,
									   struct attribute *attr, const S8 *buf,
									   size_t size)
{
	S32 err;
	struct order_attribute *oa =
		container_of(attr, struct order_attribute, attr);
	struct cache_order *co = container_of(kobj, struct cache_order, kobj);

	if (!oa->store) {
		err = -EIO;
		goto end;
	}

	err = oa->store(co, oa, buf, size);
end:
	return err;
}

STATIC ssize_t drv_ib_rel_imm_show(struct shca_ib_dev *dev, S8 *buf)
{
	struct shca_mkey_cache *cache = &dev->cache;
	S32 err;

	err = snprintf(buf, SHCA_SYSFS_BUF_SIZE, "%d\n", cache->rel_imm);
	return err;
}

STATIC ssize_t drv_ib_rel_imm_store(struct shca_ib_dev *dev, const S8 *buf,
									size_t count)
{
	struct shca_mkey_cache *cache = &dev->cache;
	U32 var;
	S32 i;
	S32 found = 0;
	S32 err	  = 0;

	if (kstrtouint(buf, 0, &var)) {
		CMR_LOG_DEBUG(NULL, "get var failed\n");
		err = -EINVAL;
		goto end;
	}

	if (var > 1) {
		err = -EINVAL;
		goto end;
	}

	if (var == cache->rel_imm)
		goto end;

	cache->rel_imm = var;
	if (cache->rel_imm == 1) {
		for (i = 0; i < MAX_MKEY_CACHE_ENTRIES; i++) {
			if (cache->ent[i].stored >
				SHCA_DRV_IB_MR_LIMIT * cache->ent[i].limit) {
				mod_delayed_work(cache->wq, &cache->ent[i].dwork, 0);
				found = 1;
			}
		}

		if (!found)
			cache->rel_imm = 0;
	}

	err = count;
end:
	return err;
}

STATIC ssize_t drv_ib_rel_timeout_show(struct shca_ib_dev *dev, S8 *buf)
{
	struct shca_mkey_cache *cache = &dev->cache;
	S32 err;

	err = snprintf(buf, SHCA_SYSFS_BUF_SIZE, "%d\n", cache->rel_timeout);
	return err;
}

STATIC ssize_t drv_ib_rel_timeout_store(struct shca_ib_dev *dev, const S8 *buf,
										size_t count)
{
	struct shca_mkey_cache *cache = &dev->cache;
	S32 var;
	S32 i;
	S32 err = 0;

	if (kstrtoint(buf, 0, &var)) {
		err = -EINVAL;
		goto end;
	}

	if (var < -1 || var > MAX_MR_RELEASE_TIMEOUT) {
		err = -EINVAL;
		goto end;
	}

	if (var == cache->rel_timeout)
		goto end;
	if (cache->rel_timeout == -1 || (var < cache->rel_timeout && var != -1)) {
		cache->rel_timeout = var;
		for (i = 0; i < MAX_MKEY_CACHE_ENTRIES; i++) {
			if (cache->ent[i].stored >
				SHCA_DRV_IB_MR_LIMIT * cache->ent[i].limit)
				mod_delayed_work(cache->wq, &cache->ent[i].dwork, 0);
		}
	} else
		cache->rel_timeout = var;

	err = count;
end:
	return err;
}

STATIC ssize_t drv_ib_cache_attr_show(struct kobject *kobj,
									  struct attribute *attr, S8 *buf)
{
	S32 err = 0;

	struct cache_attribute *ca =
		container_of(attr, struct cache_attribute, attr);
	struct shca_ib_dev *dev = container_of(kobj, struct shca_ib_dev, mr_cache);

	if (!ca->show) {
		CMR_LOG_DEBUG(NULL, "invalid show func name %s\n", ca->attr.name);
		err = -EIO;
		goto end;
	}

	err = ca->show(dev, buf);

end:
	return err;
}

STATIC ssize_t drv_ib_cache_attr_store(struct kobject *kobj,
									   struct attribute *attr, const S8 *buf,
									   size_t size)
{
	S32 err = 0;

	struct cache_attribute *ca =
		container_of(attr, struct cache_attribute, attr);
	struct shca_ib_dev *dev = container_of(kobj, struct shca_ib_dev, mr_cache);

	if (!ca->store) {
		err = -EIO;
		goto end;
	}

	err = ca->store(dev, buf, size);

end:
	return err;
}

VOID shca_mkey_cache_sysfs_init(struct shca_ib_dev *dev)
{
	struct shca_mkey_cache *cache = &dev->cache;
	struct device *device		  = &dev->ib_dev.dev;
	struct cache_order *co;
	S32 order;
	S32 i;
	S32 err;

	err = kobject_init_and_add(&dev->mr_cache, &cache_type, &device->kobj,
							   "mr_cache");
	if (err) {
		CMR_LOG_DEBUG(NULL, "mr kobj init and add failed\n");
		goto end;
	}

	for (order = 2, i = 0; i < MAX_MKEY_CACHE_ENTRIES; order++, i++) {
		co		  = &cache->ent[i].co;
		co->order = order;
		co->index = i;
		co->dev	  = dev;
		err = kobject_init_and_add(&co->kobj, &order_type, &dev->mr_cache, "%d",
								   order);
		if (err)
			goto err_put;

		kobject_uevent(&co->kobj, KOBJ_ADD);
	}

	goto end;

err_put:
	for (; i >= 0; i--) {
		co = &cache->ent[i].co;
		kobject_put(&co->kobj);
	}
	kobject_put(&dev->mr_cache);
end:
	return;
}

VOID shca_mkey_cache_sysfs_cleanup(struct shca_ib_dev *dev)
{
	struct shca_mkey_cache *cache = &dev->cache;
	struct cache_order *co;
	S32 i;

	for (i = MAX_MKEY_CACHE_ENTRIES - 1; i >= 0; i--) {
		co = &cache->ent[i].co;
		kobject_put(&co->kobj);
	}
	kobject_put(&dev->mr_cache);
}
