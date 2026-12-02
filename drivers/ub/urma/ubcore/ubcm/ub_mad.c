// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ub_mad implementation
 * Author: Chen Yutao
 * Create: 2025-01-10
 * Note:
 * History: 2025-01-10: create file
 */

#include <linux/list.h>
#include <linux/jhash.h>
#include <ub/urma/ubcore_uapi.h>
#include <ub/urma/ubcore_api.h>
#include "ubcore_tp.h"
#include "ubcore_log.h"
#include "ub_mad_priv.h"
#include "ubcore_log.h"
#include "ubcore_main_ue_eid.h"

#define SIZE_4MB (4 * 1024 * 1024)
#define ORDER_4MB (get_order(SIZE_4MB))

// udma jetty id starts from 1 currently
#define WK_JETTY_ID_INITIALIZER                  \
	{                                            \
		UBMAD_WK_JETTY_ID_0, UBMAD_WK_JETTY_ID_1 \
	}
static const uint32_t g_ubmad_wk_jetty_id[UBMAD_WK_JETTY_NUM] =
	WK_JETTY_ID_INITIALIZER;

static struct list_head g_ubmad_device_list;
static DEFINE_SPINLOCK(g_ubmad_device_list_lock);

static struct list_head g_ubmad_agent_list;
static DEFINE_SPINLOCK(g_ubmad_agent_list_lock);
static DEFINE_MUTEX(g_ubc_eid_lock);

/* forward declaration */
// device
static int
ubmad_create_device_priv_resources(struct ubmad_device_priv *dev_priv);
static void
ubmad_destroy_device_priv_resources(struct ubmad_device_priv *dev_priv);
static struct ubmad_device_priv *
ubmad_get_device_priv_lockless(struct ubcore_device *device);

/* common */
struct ubmad_bitmap *ubmad_create_bitmap(uint32_t bitmap_size)
{
	struct ubmad_bitmap *bitmap;

	bitmap = kcalloc(1, sizeof(struct ubmad_bitmap), GFP_KERNEL);
	if (IS_ERR_OR_NULL(bitmap))
		return ERR_PTR(-ENOMEM);
	bitmap->size = bitmap_size;
	bitmap->bits = kcalloc(BITS_TO_LONGS(bitmap_size),
			       sizeof(unsigned long), GFP_KERNEL);
	if (IS_ERR_OR_NULL(bitmap->bits)) {
		kfree(bitmap);
		return ERR_PTR(-ENOMEM);
	}
	spin_lock_init(&bitmap->lock);
	return bitmap;
}

void ubmad_destroy_bitmap(struct ubmad_bitmap *bitmap)
{
	if (bitmap->bits != NULL)
		kfree(bitmap->bits);
	kfree(bitmap);
}

uint32_t ubmad_bitmap_get_id(struct ubmad_bitmap *bitmap)
{
	uint32_t id;

	spin_lock(&bitmap->lock);
	id = find_first_zero_bit(bitmap->bits, bitmap->size);
	if (id >= bitmap->size) {
		spin_unlock(&bitmap->lock);
		ubcore_log_err_rl("bitmap find zero bit failed\n");
		return id;
	}
	set_bit(id, bitmap->bits);
	spin_unlock(&bitmap->lock);
	return id;
}

int ubmad_bitmap_put_id(struct ubmad_bitmap *bitmap, uint32_t id)
{
	spin_lock(&bitmap->lock);
	if (id >= bitmap->size) {
		spin_unlock(&bitmap->lock);
		ubcore_log_err_rl("invalid id %u\n", id);
		return -EINVAL;
	}
	clear_bit(id, bitmap->bits);
	spin_unlock(&bitmap->lock);
	return 0;
}

bool ubmad_bitmap_test_id(struct ubmad_bitmap *bitmap, uint32_t id)
{
	bool result;

	spin_lock(&bitmap->lock);
	if (id >= bitmap->size) {
		spin_unlock(&bitmap->lock);
		ubcore_log_err_rl("invalid id %u\n", id);
		return false;
	}
	result = test_bit(id, bitmap->bits) == 0;
	set_bit(id, bitmap->bits);
	spin_unlock(&bitmap->lock);

	return result;
}

int ubmad_bitmap_set_id(struct ubmad_bitmap *bitmap, uint32_t id)
{
	spin_lock(&bitmap->lock);
	if (id >= bitmap->size) {
		spin_unlock(&bitmap->lock);
		ubcore_log_err_rl("invalid id %u\n", id);
		return -1;
	}

	set_bit(id, bitmap->bits);
	spin_unlock(&bitmap->lock);
	return 0;
}

/* ubcore event ops */
// re-create dev resources when add eid after open dev
static void ubmad_event_cb(struct ubcore_event *event,
			   struct ubcore_event_handler *handler)
{
	switch (event->event_type) {
	case UBCORE_EVENT_EID_CHANGE:
		ubcore_log_info_rl("No need to handle eid event.\n");
		break;
	default:
		ubcore_log_err_rl("Invalid event_type: %d, dev_name: %s.\n",
			     event->event_type, event->ub_dev->dev_name);
		break;
	}
}

static int ubmad_check_eid_in_dev(struct ubcore_device *dev,
				  struct ubcore_eid_info *eid_info)
{
	int i;

	if (IS_ERR_OR_NULL(eid_info) || IS_ERR_OR_NULL(dev->eid_table.eid_entries))
		return -1;

	spin_lock(&dev->eid_table.lock);
	for (i = 0; i < dev->eid_table.eid_cnt; i++) {
		if (memcmp(&dev->eid_table.eid_entries[i].eid, &eid_info->eid,
			   sizeof(union ubcore_eid)) == 0 &&
		    dev->eid_table.eid_entries[i].eid_index ==
			    eid_info->eid_index) {
			spin_unlock(&dev->eid_table.lock);
			return 0;
		}
	}
	spin_unlock(&dev->eid_table.lock);
	return -1;
}

static int ubmad_get_eid_info_by_eid(struct ubcore_device *dev,
				     const union ubcore_eid *eid,
				     struct ubcore_eid_info *eid_info)
{
	int i;

	if (IS_ERR_OR_NULL(dev) || IS_ERR_OR_NULL(eid) ||
	    IS_ERR_OR_NULL(eid_info) || IS_ERR_OR_NULL(dev->eid_table.eid_entries))
		return -EINVAL;

	spin_lock(&dev->eid_table.lock);
	for (i = 0; i < dev->eid_table.eid_cnt; i++) {
		if (!dev->eid_table.eid_entries[i].valid)
			continue;

		if (memcmp(&dev->eid_table.eid_entries[i].eid, eid,
			   sizeof(union ubcore_eid)) == 0) {
			eid_info->eid = dev->eid_table.eid_entries[i].eid;
			eid_info->eid_index =
				dev->eid_table.eid_entries[i].eid_index;
			spin_unlock(&dev->eid_table.lock);
			return 0;
		}
	}
	spin_unlock(&dev->eid_table.lock);
	return -ENOENT;
}

static int ubmad_find_main_eid_from_dev(struct ubcore_device *device,
					 struct ubcore_eid_info *eid_info)
{
	struct ubcore_eid_info *eid_list = NULL;
	union ubcore_eid main_ue_eid;
	uint32_t cnt = 0;
	uint32_t i;
	int ret = -ENOENT;

	eid_list = ubcore_get_eid_list(device, &cnt);
	if (eid_list == NULL || cnt == 0)
		return -ENOENT;

	for (i = 0; i < cnt; i++) {
		int lookup_ret;

		lookup_ret = ubcore_lookup_main_ue_eid(&eid_list[i].eid,
						       &main_ue_eid);
		if (lookup_ret != 0)
			continue;
		if (memcmp(&eid_list[i].eid, &main_ue_eid,
			   sizeof(union ubcore_eid)) != 0)
			continue;
		*eid_info = eid_list[i];
		ret = 0;
		break;
	}

	ubcore_free_eid_list(eid_list);
	return ret;
}

static int
ubmad_update_device_priv_resources(struct ubmad_device_priv *dev_priv,
				   struct ubcore_eid_info *eid_info)
{
	int ret;

	if (memcmp(&dev_priv->eid_info.eid, &eid_info->eid,
		   sizeof(union ubcore_eid)) == 0 &&
	    dev_priv->eid_info.eid_index == eid_info->eid_index) {
		ubcore_log_warn_rl(
			"eid_info is not changed, no need to update rsrc\n");
		return 0;
	}
	ubmad_destroy_device_priv_resources(dev_priv);
	dev_priv->has_create_jetty_rsrc = false;

	(void)memcpy(&dev_priv->eid_info.eid, &eid_info->eid,
		     sizeof(union ubcore_eid));
	dev_priv->eid_info.eid_index = eid_info->eid_index;
	ret = ubmad_create_device_priv_resources(dev_priv);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to create device resources, ret: %d.\n",
			     ret);
		return ret;
	}
	dev_priv->has_create_jetty_rsrc = true;
	ubcore_log_info_rl(
		"Success to update priv resources: dev: %s eid_idx %d, eid: " EID_FMT,
		dev_priv->device->dev_name, dev_priv->eid_info.eid_index,
		EID_ARGS(dev_priv->eid_info.eid));
	return 0;
}

static int ubmad_ubc_eid_ops_inner(struct ubcore_device *dev,
				   struct ubcore_eid_info *eid_info,
				   enum ubcore_mgmt_event_type event_type)
{
	struct ubmad_device_priv *dev_priv;
	unsigned long flag;
	int ret;

	spin_lock_irqsave(&g_ubmad_device_list_lock, flag);
	dev_priv = ubmad_get_device_priv_lockless(dev);
	spin_unlock_irqrestore(&g_ubmad_device_list_lock, flag);
	if (IS_ERR_OR_NULL(dev_priv)) {
		ubcore_log_err_rl("Failed to get dev_priv, dev_name: %s\n",
			     dev->dev_name);
		return -1;
	}
	switch (event_type) {
	case UBCORE_MGMT_EVENT_EID_ADD:
		if (dev_priv->has_create_jetty_rsrc) {
			ret = ubmad_update_device_priv_resources(dev_priv,
								 eid_info);
			if (ret != 0)
				ubcore_log_err_rl(
					"Failed to update device resources, ret: %d.\n",
					ret);
		} else {
			(void)memcpy(&dev_priv->eid_info.eid, &eid_info->eid,
				     sizeof(union ubcore_eid));
			dev_priv->eid_info.eid_index = eid_info->eid_index;
			ret = ubmad_create_device_priv_resources(dev_priv);
			if (ret != 0)
				ubcore_log_err_rl(
					"Failed to create device resources, ret: %d.\n",
					ret);
			else
				dev_priv->has_create_jetty_rsrc = true;
		}
		break;
	case UBCORE_MGMT_EVENT_EID_RMV:
		ubmad_destroy_device_priv_resources(dev_priv);
		dev_priv->has_create_jetty_rsrc = false;
		ret = 0;
		break;
	default:
		ubcore_log_err_rl("Invali event_type: %d.\n", event_type);
		ret = -EINVAL;
	}
	ubcore_log_info_rl("Finish to handle new eid, ret: %d, event_type: %d.\n",
		      ret, (int)event_type);
	ubmad_put_device_priv(dev_priv);
	return ret;
}

// re-create dev resources when dispatch management event
static int ubmad_ubc_eid_ops(struct ubcore_device *dev,
			     struct ubcore_eid_info *eid_info,
			     enum ubcore_mgmt_event_type event_type)
{
	union ubcore_eid main_primary_eid = {0};
	int ret;

	mutex_lock(&g_ubc_eid_lock);
	if (ubmad_check_eid_in_dev(dev, eid_info) != 0) {
		mutex_unlock(&g_ubc_eid_lock);
		ubcore_log_err_rl("Eid is not in dev, dev_name: %s, eid: " EID_FMT
			     ", eid_index: %u.\n",
			     dev->dev_name, EID_ARGS(eid_info->eid),
			     eid_info->eid_index);
		return -1;
	}

	ret = ubcore_lookup_main_ue_eid(&eid_info->eid, &main_primary_eid);
	if (ret != 0) {
		mutex_unlock(&g_ubc_eid_lock);
		ubcore_log_warn_rl("Invalid eid "EID_FMT".\n", EID_ARGS(eid_info->eid));
		return -1;
	}

	if (memcmp(&eid_info->eid, &main_primary_eid,
		sizeof(union ubcore_eid)) != 0) {
		mutex_unlock(&g_ubc_eid_lock);
		ubcore_log_warn_rl("No need to operate current eid "EID_FMT".\n",
			EID_ARGS(eid_info->eid));
		return 0;
	}

	ret = ubmad_ubc_eid_ops_inner(dev, eid_info, event_type);
	if (ret != 0) {
		mutex_unlock(&g_ubc_eid_lock);
		ubcore_log_err_rl("Failed to handle eid_ops_called, ret: %d.\n",
			     ret);
		return ret;
	}
	mutex_unlock(&g_ubc_eid_lock);
	return 0;
}

static void ubmad_on_main_ue_eid_event(
	const union ubcore_eid *main_ue_eid,
	enum ubcore_main_ue_eid_event_type event_type)
{
	struct ubcore_device *dev;
	struct ubcore_eid_info eid_info = { 0 };
	enum ubcore_mgmt_event_type mgmt_event_type;
	int ret;

	switch (event_type) {
	case UBCORE_MAIN_UE_EID_FIRST_ADD:
		mgmt_event_type = UBCORE_MGMT_EVENT_EID_ADD;
		break;
	case UBCORE_MAIN_UE_EID_LAST_DEL:
		mgmt_event_type = UBCORE_MGMT_EVENT_EID_RMV;
		break;
	default:
		return;
	}

	dev = ubcore_get_device_by_eid((union ubcore_eid *)main_ue_eid,
				       UBCORE_TRANSPORT_UB);
	if (dev == NULL)
		return;

	ret = ubmad_get_eid_info_by_eid(dev, main_ue_eid, &eid_info);
	if (ret != 0) {
		ubcore_put_device(dev);
		return;
	}

	mutex_lock(&g_ubc_eid_lock);
	ret = ubmad_ubc_eid_ops_inner(dev, &eid_info, mgmt_event_type);
	mutex_unlock(&g_ubc_eid_lock);
	if (ret != 0)
		ubcore_log_err_rl("Failed to handle main ue eid event, eid " EID_FMT
			       ", event_type: %d, ret: %d.\n",
			       EID_ARGS(*main_ue_eid), event_type, ret);
	ubcore_put_device(dev);
}

/* jetty ops */
static struct ubcore_jfc *ubmad_create_jfc_s(struct ubcore_device *device)
{
	struct ubcore_jfc_cfg jfc_cfg = { 0 };
	struct ubcore_jfc *jfc = NULL;
	int rearm_ret;

	jfc_cfg.depth = UBMAD_JFS_DEPTH;
	jfc = ubcore_create_jfc(device, &jfc_cfg, ubmad_jfce_handler_s, NULL,
				NULL);
	if (IS_ERR_OR_NULL(jfc)) {
		ubcore_log_err_rl("create jfc_s failed\n");
		return jfc;
	}

	rearm_ret = ubcore_rearm_jfc(jfc, false);
	if (rearm_ret != 0) {
		ubcore_log_err_rl("rearm jfc_s failed. ret %d\n", rearm_ret);
		return NULL;
	}

	return jfc;
}

static struct ubcore_jfc *ubmad_create_jfc_r(struct ubcore_device *device)
{
	struct ubcore_jfc_cfg jfc_cfg = { 0 };
	struct ubcore_jfc *jfc = NULL;
	int rearm_ret;

	jfc_cfg.depth = UBMAD_JFR_DEPTH;
	jfc = ubcore_create_jfc(device, &jfc_cfg, ubmad_jfce_handler_r, NULL,
				NULL);
	if (IS_ERR_OR_NULL(jfc)) {
		ubcore_log_err_rl("create jfc_r failed\n");
		return jfc;
	}

	rearm_ret = ubcore_rearm_jfc(jfc, false);
	if (rearm_ret != 0) {
		ubcore_log_err_rl("rearm jfc_r failed. ret %d\n", rearm_ret);
		return NULL;
	}

	return jfc;
}

static struct ubcore_jfr *ubmad_create_jfr(struct ubmad_device_priv *dev_priv,
					   struct ubcore_jfc *jfc_r)
{
	struct ubcore_jfr_cfg jfr_cfg = { 0 };

	jfr_cfg.id = 0U;
	jfr_cfg.depth = UBMAD_JFR_DEPTH;
	jfr_cfg.flag.bs.token_policy = UBCORE_TOKEN_NONE;
	jfr_cfg.trans_mode = UBCORE_TP_UM;
	jfr_cfg.eid_index = dev_priv->eid_info.eid_index;
	jfr_cfg.max_sge = UBMAD_JFR_MAX_SGE_NUM;
	jfr_cfg.jfc = jfc_r;

	return ubcore_create_jfr(dev_priv->device, &jfr_cfg, NULL, NULL);
}

static int ubmad_jetty_set_priority(struct ubmad_device_priv *dev_priv,
		  struct ubcore_jetty_cfg *jetty_cfg)
{
	struct ubcore_device_attr attr = {0};
	int set_priority_ret = 0;
	int ret = 0;
	int i;

	ret = ubcore_query_device_attr(dev_priv->device, &attr);
	if (ret == 0) {
		for (i = 0; i < UBCORE_MAX_PRIORITY_CNT; ++i) {
			/* No priority supports utp currently, so rtp priority used */
			if (attr.dev_cap.priority_info[i].tp_type.bs.rtp == 1) {
				jetty_cfg->priority = i;
				ubcore_log_info_rl(
					"ubmad create jetty set priority : %d, tp_type : ctp\n", i);
				set_priority_ret = 1;
				break;
			}
		}
		if (set_priority_ret == 0) {
			ubcore_log_err_rl("set priority default value : 0\n");
			return -EINVAL;
		}
	} else {
		ubcore_log_err_rl("Failed to ubcore get dev_attr!\n");
		return -EINVAL;
	}
	return 0;
}

static struct ubcore_jetty *
ubmad_create_jetty(struct ubmad_device_priv *dev_priv, struct ubcore_jfc *jfc_s,
		   struct ubcore_jfc *jfc_r, struct ubcore_jfr *jfr,
		   uint32_t jetty_id)
{
	struct ubcore_jetty_cfg jetty_cfg = { 0 };
	int ret = 0;

	jetty_cfg.id = jetty_id;
	jetty_cfg.flag.bs.share_jfr = 1;
	jetty_cfg.trans_mode = UBCORE_TP_UM;
	jetty_cfg.eid_index = dev_priv->eid_info.eid_index;
	jetty_cfg.jfs_depth = UBMAD_JFS_DEPTH;
	jetty_cfg.priority = 0;
	ret = ubmad_jetty_set_priority(dev_priv, &jetty_cfg);
	if (ret)
		ubcore_log_info_rl("ubmad create jetty set priority : 0\n");
	jetty_cfg.max_send_sge = UBMAD_JFS_MAX_SGE_NUM;
	jetty_cfg.max_send_rsge = UBMAD_JFS_MAX_SGE_NUM;
	jetty_cfg.jfr_depth = UBMAD_JFR_DEPTH;
	jetty_cfg.max_recv_sge = UBMAD_JFR_MAX_SGE_NUM;
	jetty_cfg.send_jfc = jfc_s;
	jetty_cfg.recv_jfc = jfc_r;
	jetty_cfg.jfr = jfr;
	jetty_cfg.err_timeout = UBMAD_JETTY_ERR_TIMEOUT;

	return ubcore_create_jetty(dev_priv->device, &jetty_cfg, NULL, NULL);
}

struct ubmad_tjetty *
ubmad_get_tjetty_lockless(struct ubmad_jetty_resource *rsrc, uint32_t hash,
			  union ubcore_eid *dst_eid)
{
	struct ubmad_tjetty *tjetty;
	struct hlist_node *next;

	hlist_for_each_entry_safe(tjetty, next, &rsrc->tjetty_hlist[hash],
				  node) {
		if (memcmp(&tjetty->tjetty->cfg.id.eid, dst_eid,
			   sizeof(union ubcore_eid)) == 0) {
			kref_get(&tjetty->kref);
			return tjetty;
		}
	}
	return NULL;
}

struct ubmad_tjetty *ubmad_get_tjetty(union ubcore_eid *dst_eid,
				      struct ubmad_jetty_resource *rsrc)
{
	unsigned long flag;
	uint32_t hash = jhash(dst_eid, sizeof(union ubcore_eid), 0) %
			UBMAD_MAX_TJETTY_NUM;
	struct ubmad_tjetty *tjetty = NULL;

	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	tjetty = ubmad_get_tjetty_lockless(rsrc, hash, dst_eid);
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);

	return tjetty;
}

static void ubmad_release_tjetty(struct kref *kref)
{
	struct ubmad_tjetty *tjetty =
		container_of(kref, struct ubmad_tjetty, kref);
	int ret;
	struct ubmad_ini_rtbuffer *ini_rtbuffer;
	struct ubmad_tgt_hash_node *tgt_hash_node;
	struct hlist_node *next;
	unsigned long flag;
	uint32_t idx;

	/*
	 * kref is zero, no concurrent access to ini_rt_hlist.
	 * vfree() may sleep, so do not hold spinlock across it.
	 */
	for (idx = 0; idx < UBMAD_INI_RTBUFFER_SIZE; idx++) {
		hlist_for_each_entry_safe(ini_rtbuffer, next,
					  &tjetty->ini_rt_hlist[idx], node) {
			hlist_del(&ini_rtbuffer->node);
			vfree(ini_rtbuffer);
		}
	}

	spin_lock_irqsave(&tjetty->tgt_hash_lock, flag);
	for (idx = 0; idx < UBMAD_TGT_HASH_SIZE; idx++) {
		hlist_for_each_entry_safe(tgt_hash_node, next,
					  &tjetty->tgt_hash_hlist[idx], node) {
			hlist_del(&tgt_hash_node->node);
			kfree(tgt_hash_node);
		}
	}
	spin_unlock_irqrestore(&tjetty->tgt_hash_lock, flag);

	ubmad_uninit_msn_mgr(&tjetty->recv_msn_mgr);
	ubmad_uninit_msn_mgr(&tjetty->msn_mgr);

	ret = ubcore_unimport_jetty(tjetty->tjetty);
	if (ret != 0)
		ubcore_log_err_rl("Failed to unimport jetty, ret: %d.\n", ret);
	vfree(tjetty);
}

void ubmad_put_tjetty(struct ubmad_tjetty *tjetty)
{
	kref_put(&tjetty->kref, ubmad_release_tjetty);
}

/* need to put twice to release tjetty.
 * First put for kref_get() is called by user after finish using tjetty locally.
 * Second put for kref_init() is in ubmad_unimport_jetty().
 */
struct ubmad_tjetty *ubmad_import_jetty(struct ubcore_device *device,
					struct ubmad_jetty_resource *rsrc,
					union ubcore_eid *dst_eid)
{
	unsigned long flag;
	uint32_t hash = jhash(dst_eid, sizeof(union ubcore_eid), 0) %
			UBMAD_MAX_TJETTY_NUM;
	struct ubmad_tjetty *tjetty = NULL, *new_tjetty = NULL;
	struct ubcore_tjetty *new_target = NULL;
	struct ubcore_tjetty_cfg tjetty_cfg = { 0 };

	/* get first */
	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	tjetty = ubmad_get_tjetty_lockless(rsrc, hash, dst_eid); // put by user
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);
	if (!IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_info_rl("tjetty0 already imported. eid " EID_FMT "\n",
			      EID_ARGS(*dst_eid));
		return tjetty;
	}

	/* not exist, import then */
	new_tjetty = vzalloc(sizeof(struct ubmad_tjetty));
	if (IS_ERR_OR_NULL(new_tjetty))
		return ERR_PTR(-ENOMEM);
	kref_init(&new_tjetty->kref); // put in ubmad_unimport_jetty()

	tjetty_cfg.id.id = rsrc->jetty_id;
	tjetty_cfg.id.eid = *dst_eid;
	tjetty_cfg.flag.bs.token_policy = UBCORE_TOKEN_NONE;
	tjetty_cfg.trans_mode = UBCORE_TP_UM;
	tjetty_cfg.type = UBCORE_JETTY;
	tjetty_cfg.eid_index = rsrc->jetty->jetty_cfg.eid_index;
	tjetty_cfg.tp_type = UBCORE_UTP;
	new_target = ubcore_import_jetty(device, &tjetty_cfg, NULL);
	if (IS_ERR_OR_NULL(new_target)) {
		ubcore_log_err_rl("import tjetty: %u failed. eid " EID_FMT "\n",
			     rsrc->jetty_id, EID_ARGS(*dst_eid));
		goto free;
	}
	new_tjetty->tjetty = new_target;

	int idx;

	for (idx = 0; idx < UBMAD_INI_RTBUFFER_SIZE; idx++)
		INIT_HLIST_HEAD(&new_tjetty->ini_rt_hlist[idx]);
	spin_lock_init(&new_tjetty->ini_rt_spinlock);
	for (idx = 0; idx < UBMAD_TGT_HASH_SIZE; idx++)
		INIT_HLIST_HEAD(&new_tjetty->tgt_hash_hlist[idx]);
	for (idx = 0; idx < UBMAD_TGT_RTBUFFER_SIZE; idx++)
		new_tjetty->tgt_rt_buffer[idx].msn = 0;
	spin_lock_init(&new_tjetty->tgt_hash_lock);
	atomic64_set(&new_tjetty->tgt_idx_gen, 1);
	new_tjetty->rsrc = rsrc;

	ubmad_init_msn_mgr(&new_tjetty->msn_mgr);
	ubmad_init_msn_mgr(&new_tjetty->recv_msn_mgr);

	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	/* get again in case of concurrence */
	tjetty = ubmad_get_tjetty_lockless(rsrc, hash, dst_eid); // put by user
	if (!IS_ERR_OR_NULL(tjetty)) {
		spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);
		ubcore_log_info_rl(
			"tjetty0 already imported. dev_name: %s, deid " EID_FMT
			".\n",
			device->dev_name, EID_ARGS(*dst_eid));
		goto uninit_msn_mgr;
	}

	/* still not exist, use new_tjetty */
	// kref_get for new imported tjetty to unify put logics with tjetty got from hlist
	kref_get(&new_tjetty->kref);

	// add to hlist
	INIT_HLIST_NODE(&new_tjetty->node);
	hlist_add_head(&new_tjetty->node, &rsrc->tjetty_hlist[hash]);
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);

	ubcore_log_info_rl(
		"import tjetty0 and add to hlist succeeded. dev_name: %s, deid " EID_FMT
		".\n",
		device->dev_name, EID_ARGS(*dst_eid));
	return new_tjetty;

uninit_msn_mgr:
	ubmad_uninit_msn_mgr(&new_tjetty->recv_msn_mgr);
	ubmad_uninit_msn_mgr(&new_tjetty->msn_mgr);
	ubcore_unimport_jetty(new_target);
free:
	vfree(new_tjetty);
	return tjetty;
}

static void ubmad_unimport_jetty(struct ubmad_tjetty *tjetty)
{
	ubmad_put_tjetty(tjetty); // second put for ubmad_import_jetty()
}

void ubmad_remove_tjetty(union ubcore_eid *seid,
			 struct ubmad_jetty_resource *rsrc)
{
	uint32_t hash =
		jhash(seid, sizeof(union ubcore_eid), 0) % UBMAD_MAX_TJETTY_NUM;
	struct ubmad_tjetty *tjetty;
	struct hlist_node *next;
	unsigned long flag;

	ubcore_log_info_rl("Remove tjetty, leid: " EID_FMT ", reid: " EID_FMT ".\n",
		      EID_ARGS(rsrc->jetty->jetty_id.eid), EID_ARGS(*seid));
	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	hlist_for_each_entry_safe(tjetty, next, &rsrc->tjetty_hlist[hash],
				  node) {
		if (memcmp(&tjetty->tjetty->cfg.id.eid, seid,
			   sizeof(union ubcore_eid)) == 0) {
			hlist_del(&tjetty->node);
			ubmad_unimport_jetty(tjetty);
		}
	}
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);
}

/* seg ops */
static struct ubcore_target_seg *ubmad_register_seg(struct ubcore_device *dev,
						    uint32_t num_sge)
{
	void *seg_va = NULL;
	union ubcore_reg_seg_flag flag = { 0 };
	uint64_t seg_len = UBMAD_SGE_MAX_LEN * num_sge;
	struct ubcore_seg_cfg cfg = { 0 };
	struct ubcore_target_seg *ret;

#ifdef MIRROR_ENABLE
	struct page *pages;
#endif

#ifdef MIRROR_ENABLE
	ubcore_log_info_rl("enable mirror memory.\n");
	pages = alloc_pages_node(dev_to_node(dev->dev.parent),
			GFP_HIGHUSER_MOVABLE | __GFP_ZERO | __GFP_COMP, ORDER_4MB);
	if (!pages) {
		ubcore_log_err_rl("Failed to alloc %llu bytes (order=%u).\n",
				(uint64_t)SIZE_4MB, ORDER_4MB);
		return ERR_PTR(-ENOMEM);
	}
	seg_va = page_address(pages);
	if (!seg_va) {
		ubcore_log_err_rl("page_address return null.\n");
		ret = ERR_PTR(-EFAULT);
		goto free;
	}
#else
	seg_va = vzalloc(seg_len);
	if (IS_ERR_OR_NULL(seg_va))
		return ERR_PTR(-ENOMEM);
#endif
	flag.bs.token_policy = UBCORE_TOKEN_NONE;
	flag.bs.cacheable = UBCORE_NON_CACHEABLE;
	flag.bs.access = UBCORE_ACCESS_LOCAL_ONLY;
	cfg.va = (uint64_t)seg_va;
	cfg.len = seg_len;
	cfg.flag = flag;

	ret = ubcore_register_seg(dev, &cfg, NULL);
	if (IS_ERR_OR_NULL(ret)) {
		ubcore_log_err_rl("reg seg failed\n");
		goto free;
	}
	ubcore_log_info_rl("Finish to register seg, va: 0x%llx, len: %llu", cfg.va,
		      seg_len);
	return ret;

free:
#ifdef MIRROR_ENABLE
	if (pages)
		__free_pages(pages, ORDER_4MB);
#else
	vfree(seg_va);
#endif
	return ret;
}

static void ubmad_unregister_seg(struct ubcore_target_seg *seg)
{
	uint64_t va = seg->seg.ubva.va;

	(void)ubcore_unregister_seg(seg);
#ifdef MIRROR_ENABLE
	free_pages((unsigned long)va, ORDER_4MB);
#else
	vfree((void *)va);
#endif
}

static int ubmad_create_seg(struct ubmad_jetty_resource *rsrc,
			    struct ubcore_device *device)
{
	// send_seg
	rsrc->send_seg = ubmad_register_seg(device, UBMAD_SEND_SGE_NUM);
	if (IS_ERR_OR_NULL(rsrc->send_seg)) {
		ubcore_log_err_rl("register send_seg failed.\n");
		return -1;
	}
	rsrc->send_seg_bitmap = ubmad_create_bitmap(UBMAD_SEND_SGE_NUM);
	if (IS_ERR_OR_NULL(rsrc->send_seg_bitmap)) {
		ubcore_log_err_rl("alloc send_seg_bitmap failed\n");
		goto unreg_send_seg;
	}

	// recv_seg
	rsrc->recv_seg = ubmad_register_seg(device, UBMAD_RECV_SGE_NUM);
	if (IS_ERR_OR_NULL(rsrc->recv_seg)) {
		ubcore_log_err_rl("register recv_seg failed\n");
		goto free_send_seg_bitmap;
	}
	rsrc->recv_seg_bitmap = ubmad_create_bitmap(UBMAD_RECV_SGE_NUM);
	if (IS_ERR_OR_NULL(rsrc->recv_seg_bitmap)) {
		ubcore_log_err_rl("alloc recv_seg_bitmap failed\n");
		rsrc->recv_seg_bitmap = NULL;
		goto unreg_recv_seg;
	}

	return 0;

unreg_recv_seg:
	ubmad_unregister_seg(rsrc->recv_seg);
	rsrc->recv_seg = NULL;
free_send_seg_bitmap:
	ubmad_destroy_bitmap(rsrc->send_seg_bitmap);
	rsrc->send_seg_bitmap = NULL;
unreg_send_seg:
	ubmad_unregister_seg(rsrc->send_seg);
	rsrc->send_seg = NULL;
	return -1;
}

static void ubmad_destroy_seg(struct ubmad_jetty_resource *rsrc)
{
	ubmad_destroy_bitmap(rsrc->recv_seg_bitmap);
	rsrc->recv_seg_bitmap = NULL;
	ubmad_unregister_seg(rsrc->recv_seg);
	rsrc->recv_seg = NULL;

	ubmad_destroy_bitmap(rsrc->send_seg_bitmap);
	rsrc->send_seg_bitmap = NULL;
	ubmad_unregister_seg(rsrc->send_seg);
	rsrc->send_seg = NULL;
}

/* jetty rsrc */
static int ubmad_init_jetty_rsrc(struct ubmad_jetty_resource *rsrc,
				 struct ubmad_device_priv *dev_priv)
{
	struct ubcore_device *device = dev_priv->device;
	struct ubcore_jetty *jetty;
	struct ubcore_jfc *jfc_s;
	struct ubcore_jfc *jfc_r;
	struct ubcore_jfr *jfr;
	uint32_t idx;
	int ret;

	/* create jetty */
	jfc_s = ubmad_create_jfc_s(device);
	if (IS_ERR_OR_NULL(jfc_s)) {
		ubcore_log_err_rl("fail to create jfc_s. dev_name: %s\n",
			     device->dev_name);
		return -1;
	}
	rsrc->jfc_s = jfc_s;

	jfc_r = ubmad_create_jfc_r(device);
	if (IS_ERR_OR_NULL(jfc_r)) {
		ubcore_log_err_rl("fail to create jfc_r. dev_name: %s\n",
			     device->dev_name);
		ret = -1;
		goto del_jfc_s;
	}
	rsrc->jfc_r = jfc_r;

	jfr = ubmad_create_jfr(dev_priv, jfc_r);
	if (IS_ERR_OR_NULL(jfr)) {
		ubcore_log_err_rl("fail to create jfr. dev_name: %s\n",
			     device->dev_name);
		ret = -1;
		goto del_jfc_r;
	}
	rsrc->jfr = jfr;

	jetty = ubmad_create_jetty(dev_priv, jfc_s, jfc_r, jfr, rsrc->jetty_id);
	if (IS_ERR_OR_NULL(jetty)) {
		ubcore_log_err_rl("fail to create wk jetty. dev_name: %s, id: %u.\n",
			     device->dev_name, rsrc->jetty_id);
		ret = -1;
		goto del_jfr;
	}
	atomic_set(&rsrc->tx_in_queue, 0);

	ubcore_log_info_rl("well-known jetty id %u eid " EID_FMT ", jfr id: %u.\n",
		      jetty->jetty_id.id, EID_ARGS(jetty->jetty_id.eid),
		      jfr->jfr_id.id);
	rsrc->jetty = jetty;

	/* create seg */
	ret = ubmad_create_seg(rsrc, device);
	if (ret != 0) {
		ubcore_log_err_rl("create seg failed. device %s.\n",
			     device->dev_name);
		goto del_jetty;
	}

	/* first batch of post_recv */
	for (idx = 0; idx < UBMAD_JFR_DEPTH; idx++) {
		ret = ubmad_post_recv(rsrc);
		if (ret != 0) {
			ubcore_log_err_rl(
				"No. %u post recv in the first batch failed. device %s ret %d\n",
				idx, device->dev_name, ret);
			goto destroy_seg;
		}
	}

	/* tjetty */
	for (idx = 0; idx < UBMAD_MAX_TJETTY_NUM; idx++)
		INIT_HLIST_HEAD(&rsrc->tjetty_hlist[idx]);
	spin_lock_init(&rsrc->tjetty_hlist_lock);

	return 0;
destroy_seg:
	ubmad_destroy_seg(rsrc);
del_jetty:
	(void)ubcore_delete_jetty(jetty);
del_jfr:
	(void)ubcore_delete_jfr(jfr);
del_jfc_r:
	(void)ubcore_delete_jfc(jfc_r);
del_jfc_s:
	(void)ubcore_delete_jfc(jfc_s);
	return ret;
}

static void ubmad_delete_jetty(struct ubcore_jetty *jetty)
{
	uint32_t jetty_id = jetty->jetty_id.id;
	int ret;

	ret = ubcore_delete_jetty(jetty);
	if (ret != 0)
		ubcore_log_err_rl("Failed to delete jetty, id: %u, ret: %d.\n",
			jetty_id, ret);
}

static void ubmad_delete_jfr(struct ubcore_jfr *jfr)
{
	uint32_t jfr_id = jfr->jfr_id.id;
	int ret;

	ret = ubcore_delete_jfr(jfr);
	if (ret != 0)
		ubcore_log_err_rl("Failed to delete jfr, id: %u, ret: %d.\n",
			jfr_id, ret);
}

static void ubmad_delete_jfc(struct ubcore_jfc *jfc)
{
	uint32_t jfc_id = jfc->id;
	int ret;

	ret = ubcore_delete_jfc(jfc);
	if (ret != 0)
		ubcore_log_err_rl("Failed to delete jfc, id: %u, ret: %d.\n",
			jfc_id, ret);
}

static void ubmad_uninit_jetty_rsrc(struct ubmad_jetty_resource *rsrc)
{
	struct ubmad_tjetty *tjetty;
	struct hlist_node *next;
	unsigned long flag;
	int i;

	/* tjetty */
	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	for (i = 0; i < UBMAD_MAX_TJETTY_NUM; i++) {
		hlist_for_each_entry_safe(tjetty, next, &rsrc->tjetty_hlist[i],
					  node) {
			hlist_del(&tjetty->node);
			ubmad_unimport_jetty(tjetty);
		}
	}
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);

	ubmad_destroy_seg(rsrc);
	ubmad_delete_jetty(rsrc->jetty);
	rsrc->jetty = NULL;

	ubmad_delete_jfr(rsrc->jfr);
	rsrc->jfr = NULL;

	ubmad_delete_jfc(rsrc->jfc_r);
	rsrc->jfc_r = NULL;

	ubmad_delete_jfc(rsrc->jfc_s);
	rsrc->jfc_s = NULL;
}

static int ubmad_init_jetty_rsrc_array(struct ubmad_jetty_resource *rsrc_array,
				       struct ubmad_device_priv *dev_priv)
{
	int i, j;
	int ret;

	for (i = 0; i < UBMAD_WK_JETTY_NUM; i++) {
		rsrc_array[i].jetty_id = g_ubmad_wk_jetty_id[i];
		ret = ubmad_init_jetty_rsrc(&rsrc_array[i], dev_priv);
		if (ret != 0) {
			ubcore_log_err_rl(
				"Failed to init jetty rsrc, index: %d, ret: %d.\n",
				i, ret);
			goto uninit_rsrc;
		}
	}
	ubcore_log_info_rl("Finish to init jetty resource.\n");

	return 0;
uninit_rsrc:
	for (j = 0; j < i; j++)
		ubmad_uninit_jetty_rsrc(&rsrc_array[j]);
	return ret;
}

static void
ubmad_uninit_jetty_rsrc_array(struct ubmad_jetty_resource *rsrc_array)
{
	int i;

	for (i = 0; i < UBMAD_WK_JETTY_NUM; i++)
		ubmad_uninit_jetty_rsrc(&rsrc_array[i]);
}

struct ubmad_jetty_resource *
ubmad_get_jetty_rsrc_by_jfc_s(struct ubmad_device_priv *dev_priv,
			      struct ubcore_jfc *jfc_s)
{
	int i;

	/* No need to lock as dev_priv kref_put, so jetty resources are valid */
	for (i = 0; i < UBMAD_WK_JETTY_NUM; i++) {
		if (dev_priv->jetty_rsrc[i].jfc_s == jfc_s)
			return &dev_priv->jetty_rsrc[i];
	}

	return NULL;
}

struct ubmad_jetty_resource *
ubmad_get_jetty_rsrc_by_jfc_r(struct ubmad_device_priv *dev_priv,
			      struct ubcore_jfc *jfc_r)
{
	int i;

	/* No need to lock as dev_priv kref_put, so jetty resources are valid */
	for (i = 0; i < UBMAD_WK_JETTY_NUM; i++) {
		if (dev_priv->jetty_rsrc[i].jfc_r == jfc_r)
			return &dev_priv->jetty_rsrc[i];
	}

	return NULL;
}

/* device */
static int
ubmad_create_device_priv_resources(struct ubmad_device_priv *dev_priv)
{
	struct ubcore_device *device = dev_priv->device;
	struct ubcore_eid_info *eid_list = NULL;
	uint32_t cnt = 0;
	int ret;

	/* check */
	if (dev_priv->valid) {
		ubcore_log_warn_rl("dev_priv rsrc already inited. dev_name: %s\n",
			      device->dev_name);
		return 0;
	}

	eid_list = ubcore_get_eid_list(device, &cnt);
	if (eid_list == NULL || cnt == 0) {
		ubcore_log_warn_rl(
			"No eid_list in device: %s, do not create wk-jetty resource.\n",
			device->dev_name);
		return -ENODEV;
	}

	ret = ubmad_init_jetty_rsrc_array(dev_priv->jetty_rsrc, dev_priv);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to init jetty rsrc array, ret: %d.\n",
			     ret);
		return ret;
	}

	dev_priv->valid = true;
	return 0;
}

static void
ubmad_destroy_device_priv_resources(struct ubmad_device_priv *dev_priv)
{
	if (!dev_priv->valid)
		return;

	dev_priv->valid = false;

	ubmad_uninit_jetty_rsrc_array(dev_priv->jetty_rsrc);
}

static struct ubmad_device_priv *
ubmad_get_device_priv_lockless(struct ubcore_device *device)
{
	struct ubmad_device_priv *dev_priv, *next;

	list_for_each_entry_safe(dev_priv, next, &g_ubmad_device_list, node) {
		if (dev_priv->device == device) {
			kref_get(&dev_priv->kref);
			return dev_priv;
		}
	}
	return NULL;
}

struct ubmad_device_priv *ubmad_get_device_priv(struct ubcore_device *device)
{
	struct ubmad_device_priv *dev_priv;
	unsigned long flag;

	spin_lock_irqsave(&g_ubmad_device_list_lock, flag);
	dev_priv = ubmad_get_device_priv_lockless(device);
	spin_unlock_irqrestore(&g_ubmad_device_list_lock, flag);

	return dev_priv;
}

static void ubmad_release_device_priv(struct kref *kref)
{
	struct ubmad_device_priv *dev_priv =
		container_of(kref, struct ubmad_device_priv, kref);

	/* retransmission */
	drain_workqueue(dev_priv->rt_wq);
	destroy_workqueue(dev_priv->rt_wq);

	/* connection */
	drain_workqueue(dev_priv->conn_wq);
	destroy_workqueue(dev_priv->conn_wq);

	/* rsrc */
	ubmad_destroy_device_priv_resources(dev_priv);

	/* basic */
	ubcore_unregister_event_handler(dev_priv->device, &dev_priv->handler);
	kfree(dev_priv);
}

void ubmad_put_device_priv(struct ubmad_device_priv *dev_priv)
{
	kref_put(&dev_priv->kref, ubmad_release_device_priv);
}

/* device resources are created lazily on main ue eid events */
static int ubmad_open_device(struct ubcore_device *device)
{
	struct ubmad_device_priv *dev_priv;
	unsigned long flag;

	/* basic */
	dev_priv = kzalloc(sizeof(struct ubmad_device_priv), GFP_KERNEL);
	if (dev_priv == NULL)
		return -ENOMEM;
	kref_init(&dev_priv->kref);
	dev_priv->device = device;
	dev_priv->handler.event_callback = ubmad_event_cb;
	ubcore_register_event_handler(device, &dev_priv->handler);

	/* reliable communication */
	dev_priv->rt_wq = alloc_workqueue("%s",
		WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM, 0, "ubmad rt_wq");
	if (IS_ERR_OR_NULL(dev_priv->rt_wq)) {
		ubcore_log_err_rl("create rt_wq failed. dev_name: %s\n",
			     device->dev_name);
		ubcore_unregister_event_handler(dev_priv->device,
						&dev_priv->handler);
		kfree(dev_priv);
		return -1;
	}

	dev_priv->conn_wq = alloc_workqueue("%s",
		WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM, 0, "ubmad conn_wq");
	if (IS_ERR_OR_NULL(dev_priv->conn_wq)) {
		ubcore_log_err_rl("create conn_wq failed. dev_name: %s\n",
			     device->dev_name);
		drain_workqueue(dev_priv->rt_wq);
		destroy_workqueue(dev_priv->rt_wq);
		ubcore_unregister_event_handler(dev_priv->device,
						&dev_priv->handler);
		kfree(dev_priv);
		return -1;
	}

	/* add to list */
	spin_lock_irqsave(&g_ubmad_device_list_lock, flag);
	list_add_tail(&dev_priv->node, &g_ubmad_device_list);
	spin_unlock_irqrestore(&g_ubmad_device_list_lock, flag);

	return 0;
}

static void ubmad_rsrc_notify_close(struct ubmad_jetty_resource *rsrc)
{
	struct ubmad_tjetty *tjetty;
	struct hlist_node *next;
	unsigned long flag;
	int i;

	if (IS_ERR_OR_NULL(rsrc->jetty) || IS_ERR_OR_NULL(rsrc->send_seg) ||
	    IS_ERR_OR_NULL(rsrc->send_seg_bitmap)) {
		ubcore_log_warn_rl("Invalid parameter.\n");
		return;
	}

	spin_lock_irqsave(&rsrc->tjetty_hlist_lock, flag);
	for (i = 0; i < UBMAD_MAX_TJETTY_NUM; i++) {
		hlist_for_each_entry_safe(tjetty, next, &rsrc->tjetty_hlist[i],
					  node)
			ubmad_post_send_close_req(rsrc, tjetty->tjetty);
	}
	spin_unlock_irqrestore(&rsrc->tjetty_hlist_lock, flag);
}

// send close request to all tjetty before remove kmod
static void ubmad_notify_close(struct ubcore_device *device)
{
	struct ubmad_device_priv *dev_priv;
	unsigned long flag;
	int i;

	spin_lock_irqsave(&g_ubmad_device_list_lock, flag);
	dev_priv = ubmad_get_device_priv_lockless(device);
	spin_unlock_irqrestore(&g_ubmad_device_list_lock, flag);
	if (dev_priv == NULL) {
		ubcore_log_err_rl("Failed to get dev_priv, dev_name: %s\n",
			     device->dev_name);
		return;
	}

	if (!dev_priv->valid) {
		ubmad_put_device_priv(dev_priv);
		return;
	}

	for (i = 0; i < UBMAD_WK_JETTY_NUM; i++)
		ubmad_rsrc_notify_close(&dev_priv->jetty_rsrc[i]);

	ubmad_put_device_priv(dev_priv);
}

static int ubmad_close_device(struct ubcore_device *device)
{
	struct ubmad_device_priv *dev_priv;
	unsigned long flag;

	/* remove from list */
	spin_lock_irqsave(&g_ubmad_device_list_lock, flag);
	dev_priv = ubmad_get_device_priv_lockless(device);
	if (dev_priv == NULL) {
		spin_unlock_irqrestore(&g_ubmad_device_list_lock, flag);
		ubcore_log_err_rl("Failed to get dev_priv, dev_name: %s\n",
			     device->dev_name);
		return -ENODEV;
	}
	list_del(&dev_priv->node);
	spin_unlock_irqrestore(&g_ubmad_device_list_lock, flag);
	ubmad_put_device_priv(dev_priv); // put for get above

	/* left triggered by put */
	ubmad_put_device_priv(
		dev_priv); // put for kref_init() in ubmad_open_device()
	return 0;
}

static void ubmad_try_create_rsrc_on_open(struct ubcore_device *device)
{
	struct ubmad_device_priv *dev_priv;
	struct ubcore_eid_info eid_info = { 0 };
	int ret;

	dev_priv = ubmad_get_device_priv(device);
	if (IS_ERR_OR_NULL(dev_priv))
		return;

	if (dev_priv->has_create_jetty_rsrc) {
		ubmad_put_device_priv(dev_priv);
		return;
	}

	if (ubmad_find_main_eid_from_dev(device, &eid_info) != 0) {
		/* main ue eid not provisioned yet, keep lazy semantics and
		 * wait for the FIRST_ADD event */
		ubmad_put_device_priv(dev_priv);
		return;
	}

	mutex_lock(&g_ubc_eid_lock);
	if (!dev_priv->has_create_jetty_rsrc && !dev_priv->valid) {
		(void)memcpy(&dev_priv->eid_info, &eid_info,
			     sizeof(struct ubcore_eid_info));
		ret = ubmad_create_device_priv_resources(dev_priv);
		if (ret != 0) {
			ubcore_log_err_rl(
				"Failed to eagerly create rsrc, dev: %s, ret: %d.\n",
				device->dev_name, ret);
			(void)memset(&dev_priv->eid_info, 0,
				     sizeof(dev_priv->eid_info));
		} else {
			dev_priv->has_create_jetty_rsrc = true;
			ubcore_log_info_rl(
				"Eagerly created wk-jetty rsrc, dev: %s, eid_idx: %u.\n",
				device->dev_name,
				dev_priv->eid_info.eid_index);
		}
	}
	mutex_unlock(&g_ubc_eid_lock);

	ubmad_put_device_priv(dev_priv);
}

static int ubmad_add_device(struct ubcore_device *device)
{
	/* Use main device, do not use namespace logic device */
	int ret;

	ret = ubmad_open_device(device);
	if (ret != 0) {
		ubcore_log_err_rl(
			"fail to open mad device, dev_name: %s, ret: %d.\n",
			device->dev_name, ret);
		return ret;
	}

	ubmad_try_create_rsrc_on_open(device);

	return 0;
}

static void ubmad_remove_device(struct ubcore_device *device, void *client_ctx)
{
	int ret;

	ubmad_notify_close(device);

	ret = ubmad_close_device(device);
	if (ret != 0)
		ubcore_log_err_rl("Failed to close ubmad device, dev_name: %s.\n",
			     device->dev_name);
}

static struct ubcore_client g_ubmad_client = {
	.list_node = LIST_HEAD_INIT(g_ubmad_client.list_node),
	.client_name = "ubmad",
	.add = ubmad_add_device,
	.remove = ubmad_remove_device
};

int ubmad_init(void)
{
	int ret;

	INIT_LIST_HEAD(&g_ubmad_device_list);
	INIT_LIST_HEAD(&g_ubmad_agent_list);

	ret = ubcore_register_main_ue_eid_event_cb(ubmad_on_main_ue_eid_event);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register main ue eid event cb, ret: %d.\n",
			       ret);
		return ret;
	}

	ret = ubcore_register_client(&g_ubmad_client);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register ub_mad client, ret: %d.\n",
			     ret);
		(void)ubcore_unregister_main_ue_eid_event_cb(
			ubmad_on_main_ue_eid_event);
		return ret;
	}

	ubcore_register_cm_eid_ops(ubmad_ubc_eid_ops);

	return 0;
}

void ubmad_uninit(void)
{
	(void)ubcore_unregister_main_ue_eid_event_cb(ubmad_on_main_ue_eid_event);
	ubcore_unregister_client(&g_ubmad_client);
}

/* agent ops */
static struct ubmad_agent_priv *
ubmad_get_agent_priv_lockless(struct ubcore_device *device)
{
	struct ubmad_agent_priv *agent_priv, *next;

	list_for_each_entry_safe(agent_priv, next, &g_ubmad_agent_list, node) {
		if (agent_priv->agent.device == device) {
			kref_get(&agent_priv->kref);
			return agent_priv;
		}
	}

	return NULL;
}

struct ubmad_agent_priv *ubmad_get_agent_priv(struct ubcore_device *device)
{
	struct ubmad_agent_priv *agent_priv;
	unsigned long flag;

	spin_lock_irqsave(&g_ubmad_agent_list_lock, flag);
	agent_priv = ubmad_get_agent_priv_lockless(device);
	spin_unlock_irqrestore(&g_ubmad_agent_list_lock, flag);

	return agent_priv;
}

static void ubmad_release_agent_priv(struct kref *kref)
{
	struct ubmad_agent_priv *agent_priv =
		container_of(kref, struct ubmad_agent_priv, kref);

	drain_workqueue(agent_priv->jfce_wq_s);
	destroy_workqueue(agent_priv->jfce_wq_s);
	drain_workqueue(agent_priv->jfce_wq_r);
	destroy_workqueue(agent_priv->jfce_wq_r);

	kfree(agent_priv);
}

void ubmad_put_agent_priv(struct ubmad_agent_priv *agent_priv)
{
	kref_put(&agent_priv->kref, ubmad_release_agent_priv);
}

struct ubmad_agent *ubmad_register_agent(struct ubcore_device *device,
					 ubmad_send_handler send_handler,
					 ubmad_recv_handler recv_handler,
					 void *usr_ctx)
{
	struct ubmad_agent *agent;
	struct ubmad_agent_priv *agent_priv;
	unsigned long flag;

	/* check inputs */
	if (IS_ERR_OR_NULL(device)) {
		ubcore_log_err_rl("device nullptr\n");
		return ERR_PTR(-EINVAL);
	}
	if (IS_ERR_OR_NULL(send_handler))
		ubcore_log_warn_rl("send_handler null\n");
	if (IS_ERR_OR_NULL(recv_handler))
		ubcore_log_warn_rl("recv_handler null\n");

	/* create agent_priv */
	agent_priv = kzalloc(sizeof(struct ubmad_agent_priv), GFP_KERNEL);
	if (IS_ERR_OR_NULL(agent_priv))
		return ERR_PTR(-ENOMEM);
	kref_init(&agent_priv->kref);

	agent_priv->jfce_wq_s = alloc_workqueue("%s",
		WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM, 0, "ubmad jfce_wq_s");
	if (IS_ERR_OR_NULL(agent_priv->jfce_wq_s)) {
		ubcore_log_err_rl("alloc agent_priv workqueue_s failed.\n");
		goto err_alloc_wq_s;
	}
	agent_priv->jfce_wq_r = alloc_workqueue("%s",
		WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM, 0, "ubmad jfce_wq_r");
	if (IS_ERR_OR_NULL(agent_priv->jfce_wq_r)) {
		ubcore_log_err_rl("alloc agent_priv workqueue_r failed.\n");
		goto err_alloc_wq_r;
	}

	/* init agent */
	agent = &agent_priv->agent;
	agent->device = device;
	agent->send_handler = send_handler;
	agent->recv_handler = recv_handler;
	agent->usr_ctx = usr_ctx;

	/* add to list */
	INIT_LIST_HEAD(&agent_priv->node);
	spin_lock_irqsave(&g_ubmad_agent_list_lock, flag);
	list_add_tail(&agent_priv->node, &g_ubmad_agent_list);
	spin_unlock_irqrestore(&g_ubmad_agent_list_lock, flag);

	return agent;

err_alloc_wq_r:
	if (agent_priv->jfce_wq_s && !IS_ERR(agent_priv->jfce_wq_s))
		destroy_workqueue(agent_priv->jfce_wq_s);

err_alloc_wq_s:
	kfree(agent_priv);
	return ERR_PTR(-ENOMEM);
}

int ubmad_unregister_agent(struct ubmad_agent *agent)
{
	unsigned long flag;
	struct ubmad_agent_priv *agent_priv;

	if (IS_ERR_OR_NULL(agent)) {
		ubcore_log_err_rl("agent nullptr\n");
		return -EINVAL;
	}

	/* remove from list */
	agent_priv = container_of(agent, struct ubmad_agent_priv, agent);
	spin_lock_irqsave(&g_ubmad_agent_list_lock, flag);
	list_del(&agent_priv->node);
	spin_unlock_irqrestore(&g_ubmad_agent_list_lock, flag);

	ubmad_put_agent_priv(agent_priv); // put for kref_init()

	return 0;
}
