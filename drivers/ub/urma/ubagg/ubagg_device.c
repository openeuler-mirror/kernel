// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 *
 * Description: ubagg device helper implementation file
 */

#include <linux/kref.h>
#include <linux/list.h>
#include <linux/lockdep.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include <ub/urma/ubcore_api.h>
#include <ub/urma/ubcore_uapi.h>

#include "ubagg_bitmap.h"
#include "ubagg_device.h"
#include "ubagg_hash_table.h"
#include "ubagg_ioctl.h"
#include "ubagg_log.h"
#include "ubagg_session.h"

#define UBAGG_DEVICE_MAX_EID_CNT 128

static LIST_HEAD(g_ubagg_dev_list);
static DEFINE_SPINLOCK(g_ubagg_dev_list_lock);
/* Serialize registration and teardown; lookups take only the list lock. */
static DEFINE_MUTEX(g_ubagg_dev_mutex);

static struct ubagg_ht_param g_ubagg_ht_params[] = {
	[UBAGG_HT_SEGMENT_HT] = { UBAGG_BITMAP_SIZE,
				  sizeof(struct ubagg_seg_hash_node) -
					  sizeof(struct hlist_node),
				  sizeof(struct ubcore_target_seg),
				  sizeof(uint32_t) },
	[UBAGG_HT_JETTY_HT] = { UBAGG_BITMAP_SIZE,
				sizeof(struct ubagg_jetty_hash_node) -
					sizeof(struct hlist_node),
				sizeof(struct ubcore_jetty), sizeof(uint32_t) },
	[UBAGG_HT_JFR_HT] = { UBAGG_BITMAP_SIZE,
			      sizeof(struct ubagg_jfr_hash_node) -
				      sizeof(struct hlist_node),
			      sizeof(struct ubcore_jfr), sizeof(uint32_t) },
	[UBAGG_HT_JFS_HT] = { UBAGG_BITMAP_SIZE,
			       sizeof(struct ubagg_jfs) -
				       sizeof(struct hlist_node),
			       sizeof(struct ubcore_jfs), sizeof(uint32_t) },
	[UBAGG_HT_JFC_HT] = { UBAGG_BITMAP_SIZE,
			       sizeof(struct ubagg_jfc) -
				       sizeof(struct hlist_node),
			       sizeof(struct ubcore_jfc), sizeof(uint32_t) },
};

static void ubagg_dev_release(struct kref *kref)
{
	struct ubagg_device *dev = container_of(kref, struct ubagg_device, ref);
	int i;

	/* Creation may have allocated only a subset of these resources. */
	ubagg_bitmap_free(dev->segment_bitmap);
	ubagg_bitmap_free(dev->jetty_bitmap);
	ubagg_bitmap_free(dev->jfr_bitmap);
	ubagg_bitmap_free(dev->jfs_bitmap);
	ubagg_bitmap_free(dev->jfc_bitmap);
	for (i = 0; i < UBAGG_HT_MAX; i++)
		ubagg_hash_table_free(&dev->ubagg_ht[i]);
	kfree(dev);
}

void ubagg_put_device(struct ubagg_device *dev)
{
	kref_put(&dev->ref, ubagg_dev_release);
}

static struct ubagg_device *find_by_name_locked(const char *name)
{
	struct ubagg_device *dev;

	lockdep_assert_held(&g_ubagg_dev_list_lock);
	list_for_each_entry(dev, &g_ubagg_dev_list, list_node) {
		if (!strncmp(name, dev->master_dev_name, UBAGG_MAX_DEV_NAME_LEN))
			return dev;
	}
	return NULL;
}

struct ubagg_device *ubagg_get_device_by_name(const char *name)
{
	struct ubagg_device *dev;
	unsigned long flags;

	spin_lock_irqsave(&g_ubagg_dev_list_lock, flags);
	dev = find_by_name_locked(name);
	if (dev)
		kref_get(&dev->ref);
	spin_unlock_irqrestore(&g_ubagg_dev_list_lock, flags);
	return dev;
}

static struct ubagg_device *find_by_eid_locked(const union ubcore_eid *eid)
{
	struct ubagg_device *dev;

	lockdep_assert_held(&g_ubagg_dev_list_lock);
	list_for_each_entry(dev, &g_ubagg_dev_list, list_node) {
		if (!memcmp(&dev->bonding_eid, eid, sizeof(*eid)))
			return dev;
	}
	return NULL;
}

struct ubagg_device *ubagg_get_device_by_eid(const union ubcore_eid *eid)
{
	struct ubagg_device *dev;
	unsigned long flags;

	if (eid == NULL)
		return NULL;

	spin_lock_irqsave(&g_ubagg_dev_list_lock, flags);
	dev = find_by_eid_locked(eid);
	if (dev)
		kref_get(&dev->ref);
	spin_unlock_irqrestore(&g_ubagg_dev_list_lock, flags);
	return dev;
}

bool ubagg_device_exists(const struct ubagg_device *dev)
{
	unsigned long flags;
	bool listed;

	spin_lock_irqsave(&g_ubagg_dev_list_lock, flags);
	listed = !list_empty(&dev->list_node);
	spin_unlock_irqrestore(&g_ubagg_dev_list_lock, flags);
	return listed;
}

/* The list takes ownership of the initial reference. */
static void publish_device(struct ubagg_device *dev)
{
	unsigned long flags;

	/* The mutex keeps the pre-registration uniqueness check valid. */
	lockdep_assert_held(&g_ubagg_dev_mutex);
	spin_lock_irqsave(&g_ubagg_dev_list_lock, flags);
	list_add_tail(&dev->list_node, &g_ubagg_dev_list);
	spin_unlock_irqrestore(&g_ubagg_dev_list_lock, flags);
}

static void ubagg_reserve_jetty_id(struct ubagg_device *dev)
{
	if (ubagg_bitmap_alloc_idx(dev->jfs_bitmap) != 0)
		ubagg_log_err("Failed to reserve jfs id = 0.\n");

	if (ubagg_bitmap_alloc_idx(dev->jfr_bitmap) != 0)
		ubagg_log_err("Failed to reserve jfr id = 0.\n");

	if (ubagg_bitmap_alloc_idx(dev->jetty_bitmap) != 0)
		ubagg_log_err("Failed to reserve jetty id = 0.\n");
}

static int init_ubagg_res(struct ubagg_device *dev)
{
	int i, ret;

	dev->jfc_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (!dev->jfc_bitmap)
		return -ENOMEM;
	dev->jfs_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (!dev->jfs_bitmap)
		return -ENOMEM;
	dev->jfr_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (!dev->jfr_bitmap)
		return -ENOMEM;
	dev->jetty_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (!dev->jetty_bitmap)
		return -ENOMEM;
	dev->segment_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (!dev->segment_bitmap)
		return -ENOMEM;

	dev->jfr_bitmap->alloc_idx = UBAGG_BITMAP_OFFSET;
	dev->jetty_bitmap->alloc_idx = UBAGG_BITMAP_OFFSET;
	ubagg_reserve_jetty_id(dev);
	for (i = 0; i < UBAGG_HT_MAX; i++) {
		ret = ubagg_hash_table_alloc(&dev->ubagg_ht[i], &g_ubagg_ht_params[i]);
		if (ret)
			return ret;
	}
	return 0;
}

static int add_slave(struct ubagg_device *dev, const char *raw)
{
	struct ubcore_device *slave;
	union ubcore_eid eid;

	if (ubagg_eid_empty(raw))
		return 0;

	memcpy(eid.raw, raw, sizeof(eid.raw));
	slave = ubcore_get_device_by_eid(&eid, UBCORE_TRANSPORT_UB);
	if (!slave) {
		ubagg_log_err_rl("slave dev not found, eid: " EID_FMT "\n",
				 EID_ARGS(eid));
		return -ENODEV;
	}
	if (!dev->slave_dev_num)
		dev->ub_dev.attr.dev_cap = slave->attr.dev_cap;
	memcpy(dev->slave_dev_name[dev->slave_dev_num], slave->dev_name,
	       UBAGG_MAX_DEV_NAME_LEN);
	dev->slave_dev_num++;
	ubcore_put_device(slave);
	return 0;
}

static int init_slaves(struct ubagg_device *dev, const struct ubagg_topo_agg_dev *topo)
{
	int i, j, ret;

	static_assert(IODIE_NUM * (1 + MAX_PORT_NUM) <= UBAGG_MAX_DEV_NUM);
	static_assert(EID_LEN == UBCORE_EID_SIZE);

	/* Primary devices precede port devices; the first supplies the capabilities. */
	for (i = 0; i < IODIE_NUM; i++) {
		ret = add_slave(dev, topo->ues[i].primary_eid);
		if (ret)
			return ret;
	}
	for (i = 0; i < IODIE_NUM; i++) {
		for (j = 0; j < MAX_PORT_NUM; j++) {
			ret = add_slave(dev, topo->ues[i].port_eid[j]);
			if (ret)
				return ret;
		}
	}
	return dev->slave_dev_num ? 0 : -ENODEV;
}

static int register_device(struct ubagg_device *dev)
{
	struct ubcore_device *ub_dev = &dev->ub_dev;
	int ret;

	strscpy(ub_dev->dev_name, dev->master_dev_name, sizeof(ub_dev->dev_name));
	ub_dev->ops = &g_ubagg_dev_ops;
	ub_dev->attr.tp_maintainer = false;
	ub_dev->attr.dev_cap.max_eid_cnt = UBAGG_DEVICE_MAX_EID_CNT;
	ret = ubcore_register_device(ub_dev);
	if (ret)
		return ret;

	spin_lock(&ub_dev->eid_table.lock);
	ub_dev->eid_table.eid_entries[0].eid_index = 0;
	ub_dev->eid_table.eid_entries[0].net = &init_net;
	ub_dev->eid_table.eid_entries[0].eid = dev->bonding_eid;
	ub_dev->eid_table.eid_entries[0].valid = true;
	spin_unlock(&ub_dev->eid_table.lock);
	return 0;
}

static void ubagg_unregister_device(struct ubagg_device *dev)
{
	ubagg_session_shutdown(dev);
	ubcore_unregister_device(&dev->ub_dev);
}

int ubagg_create_device(const char *name, const struct ubagg_topo_agg_dev *topo)
{
	struct ubagg_device *dev;
	union ubcore_eid eid;
	unsigned long flags;
	bool exists;
	int ret;

	memcpy(eid.raw, topo->agg_eid, sizeof(eid.raw));
	mutex_lock(&g_ubagg_dev_mutex);
	spin_lock_irqsave(&g_ubagg_dev_list_lock, flags);
	exists = find_by_name_locked(name) || find_by_eid_locked(&eid);
	spin_unlock_irqrestore(&g_ubagg_dev_list_lock, flags);
	if (exists) {
		ret = -EEXIST;
		goto unlock;
	}

	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev) {
		ret = -ENOMEM;
		goto unlock;
	}
	kref_init(&dev->ref);
	INIT_LIST_HEAD(&dev->list_node);
	strscpy(dev->master_dev_name, name, sizeof(dev->master_dev_name));
	dev->bonding_eid = eid;

	ret = init_slaves(dev, topo);
	if (ret) {
		ubagg_log_err("failed to initialize slaves for %s\n", name);
		goto put_dev;
	}
	ret = init_ubagg_res(dev);
	if (ret) {
		ubagg_log_err("failed to initialize resources for %s\n", name);
		goto put_dev;
	}
	ret = register_device(dev);
	if (ret) {
		ubagg_log_err("failed to register %s\n", name);
		goto put_dev;
	}
	publish_device(dev);
	goto unlock;

put_dev:
	ubagg_put_device(dev);
unlock:
	mutex_unlock(&g_ubagg_dev_mutex);
	return ret;
}

int ubagg_delete_device(const union ubcore_eid *eid)
{
	struct ubagg_device *dev;
	unsigned long flags;

	mutex_lock(&g_ubagg_dev_mutex);
	/* Take the list reference before draining sessions outside the list lock. */
	spin_lock_irqsave(&g_ubagg_dev_list_lock, flags);
	dev = find_by_eid_locked(eid);
	if (dev)
		list_del_init(&dev->list_node);
	spin_unlock_irqrestore(&g_ubagg_dev_list_lock, flags);
	if (!dev) {
		mutex_unlock(&g_ubagg_dev_mutex);
		return -ENODEV;
	}

	ubagg_unregister_device(dev);
	ubagg_log_notice("Finish to delete ubagg device: %s.\n", dev->master_dev_name);
	ubagg_put_device(dev);
	mutex_unlock(&g_ubagg_dev_mutex);
	return 0;
}

static struct ubagg_device *pop_device(void)
{
	struct ubagg_device *dev;
	unsigned long flags;

	spin_lock_irqsave(&g_ubagg_dev_list_lock, flags);
	dev = list_first_entry_or_null(&g_ubagg_dev_list, struct ubagg_device,
				       list_node);
	if (dev)
		list_del_init(&dev->list_node);
	spin_unlock_irqrestore(&g_ubagg_dev_list_lock, flags);
	return dev;
}

void ubagg_clear_devices(void)
{
	struct ubagg_device *dev;

	mutex_lock(&g_ubagg_dev_mutex);
	while ((dev = pop_device()) != NULL) {
		ubagg_unregister_device(dev);
		ubagg_put_device(dev);
	}
	mutex_unlock(&g_ubagg_dev_mutex);
}
