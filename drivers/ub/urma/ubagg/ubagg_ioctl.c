// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ubagg kernel module
 * Author: Dongxu Li
 * Create: 2025-1-14
 * Note:
 * History: 2025-1-14: Create file
 */
#include <linux/module.h>
#include <linux/list.h>
#include <linux/string.h>
#include <linux/kref.h>
#include <linux/kstrtox.h>
#include <linux/vmalloc.h>

#include <ub/urma/ubcore_api.h>
#include <ub/urma/ubcore_uapi.h>
#include <ub/urma/ubcore_types.h>

#include "ubagg_log.h"
#include "ubagg_jetty.h"
#include "ubagg_seg.h"
#include "ubagg_bitmap.h"
#include "ubagg_hash_table.h"
#include "ubagg_device.h"
#include "ubagg_session.h"

#include "ubagg_ioctl.h"

#define UBAGG_DEVICE_MAX_EID_CNT 128
#define BITMAP_OFFSET 1025
#define UBAGG_DEV_NAME_PREFIX "bonding_dev_"
#define UBAGG_DEV_ID_NUM 8192

struct seg_info_req {
	struct ubcore_ubva ubva;
	uint64_t len;
	uint32_t token_id;
};

struct jetty_info_req {
	struct ubcore_jetty_id jetty_id;
	bool is_jfr;
};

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

int query_eid_idx(struct ubcore_device *dev, union ubcore_eid *eid, uint32_t *eid_idx)
{
	spin_lock(&dev->eid_table.lock);
	for (int32_t i = 0; i < dev->eid_table.eid_cnt; i++) {
		struct ubcore_eid_entry *eid_entity;

		eid_entity = &dev->eid_table.eid_entries[i];
		if (memcmp(eid, &eid_entity->eid, sizeof(*eid)) == 0) {
			*eid_idx = eid_entity->eid_index;
			spin_unlock(&dev->eid_table.lock);
			return 0;
		}
	}
	spin_unlock(&dev->eid_table.lock);
	return -ENOENT;
}

int get_physical_device(struct ubagg_device *ubagg_dev,
			       struct ubagg_physical_device_out *out,
			       union ubcore_eid *bonding_eid)
{
	struct ubagg_topo_agg_dev topo_agg_dev;
	int ret;

	ret = ubagg_topo_get_local_agg(bonding_eid, &topo_agg_dev);
	if (ret)
		return ret;

	out->physical_dev_num = IODIE_NUM;
	for (int i = 0; i < IODIE_NUM; i++) {
		struct ubagg_topo_ue *topo_ue;
		struct ubagg_physical_device *pdev;
		union ubcore_eid *primary_eid;
		struct ubcore_device *dev;

		topo_ue = &topo_agg_dev.ues[i];

		primary_eid = (union ubcore_eid *)&topo_ue->primary_eid;
		dev = ubcore_get_device_by_eid(primary_eid, UBCORE_TRANSPORT_UB);
		if (IS_ERR_OR_NULL(dev)) {
			ubagg_log_err("Failed to query primary dev, eid: "EID_FMT"\n",
				EID_RAW_ARGS(topo_ue->primary_eid));
			return -ENOENT;
		}

		pdev = &out->physical_devs[i];
		pdev->chip_id = topo_ue->chip_id;
		(void)memcpy(pdev->dev_name, dev->dev_name, UBCORE_MAX_DEV_NAME);

		ret = query_eid_idx(dev, primary_eid, &pdev->primary_eid_idx);
		if (ret != 0) {
			ubagg_log_err("Failed to query primary eid information, eid: "
				EID_FMT"\n", EID_ARGS(*bonding_eid));
			pdev->primary_eid_idx = UINT32_MAX;
		}
		for (int j = 0; j < MAX_PORT_NUM; j++) {
			union ubcore_eid *port_eid;

			port_eid = (union ubcore_eid *)&topo_ue->port_eid[j];
			if (!is_eid_valid(port_eid->raw)) {
				pdev->port_eid_idx[j] = UINT32_MAX;
				continue;
			}
			ret = query_eid_idx(dev, port_eid, &pdev->port_eid_idx[j]);
			if (ret != 0) {
				ubagg_log_err("Failed to query port eid information, eid: "
					EID_FMT"\n", EID_ARGS(*bonding_eid));
				pdev->port_eid_idx[j] = UINT32_MAX;
				continue;
			}
		}
		ubcore_put_device(dev);
	}
	return 0;
}

static int ubagg_get_physical_device(struct ubcore_device *dev,
				  struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_physical_device_out out = {0};
	struct ubagg_device *ubagg_dev;
	int ret;

	ubagg_dev = ubagg_get_device_by_name(dev->dev_name);
	if (ubagg_dev == NULL) {
		ubagg_log_err("Bonding device not exist.");
		return -ENXIO;
	}

	if (get_physical_device(ubagg_dev, &out, &ubagg_dev->bonding_eid) != 0) {
		ubagg_log_err("Failed to get physical device:%s", dev->dev_name);
		ubagg_put_device(ubagg_dev);
		return -ENXIO;
	}

	if (user_ctl->out.len < sizeof(struct ubagg_physical_device_out)) {
		ubagg_log_err(
			"ubagg user ctl has no enough space, buffer size:%u, needed size:%lu",
			user_ctl->out.len, sizeof(struct ubagg_physical_device_out));
		ubagg_put_device(ubagg_dev);
		return -ENOSPC;
	}

	ret = copy_to_user((void __user *)user_ctl->out.addr,
			   (void *)&out, sizeof(out));
	if (ret != 0) {
		ubagg_log_err("copy to user fail, ret:%d", ret);
		ubagg_put_device(ubagg_dev);
		return -EFAULT;
	}
	ubagg_put_device(ubagg_dev);
	return 0;
}

static int ubagg_get_topo_info(struct ubcore_device *dev,
			       struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_topo_info_out __user *out =
		(void __user *)(uintptr_t)user_ctl->out.addr;
	u32 node_num;
	int ret;

	if (user_ctl->out.len < sizeof(*out))
		return -ENOSPC;
	/* Keep the legacy prefix usable while userspace is upgraded in stages. */
	ret = ubagg_topo_export_legacy_user(out->topo_info,
					    UBAGG_USER_CTL_MAX_NODE_NUM, &node_num);
	if (ret)
		return ret;
	/* Preserve the fixed ABI's zero-filled unused entries. */
	if (clear_user(&out->topo_info[node_num],
		       sizeof(out->topo_info[0]) *
		       (UBAGG_USER_CTL_MAX_NODE_NUM - node_num)) ||
	    put_user(node_num, &out->node_num))
		return -EFAULT;
	return 0;
}

static int ubagg_get_topo_by_eid_user_ctl(struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_topo_by_eid_out out;
	struct ubagg_topo_by_eid_in in;
	int ret;

	if (user_ctl->in.addr == 0 ||
	    user_ctl->in.len < sizeof(struct ubagg_topo_by_eid_in)) {
		ubagg_log_err("Invalid get topo by eid input, addr:%llu, len:%u\n",
			      user_ctl->in.addr, user_ctl->in.len);
		return -EINVAL;
	}

	if (copy_from_user(&in,
			   (void __user *)(uintptr_t)user_ctl->in.addr,
			   sizeof(in)) != 0) {
		ubagg_log_err("Failed to copy get topo by eid input\n");
		return -EFAULT;
	}

	if (user_ctl->out.addr == 0) {
		ubagg_log_err("Invalid get topo by eid output addr\n");
		return -EINVAL;
	}
	if (user_ctl->out.len < sizeof(out)) {
		ubagg_log_err(
			"ubagg user ctl has no enough space, buffer size:%u, needed size:%lu",
			user_ctl->out.len, sizeof(out));
		user_ctl->out.len = sizeof(out);
		return -ENOSPC;
	}

	ret = ubagg_get_topo_by_eid(&in.eid, &out);
	if (ret != 0) {
		ubagg_log_err("Failed to get topo by eid: " EID_FMT ", ret:%d\n",
			      EID_ARGS(in.eid), ret);
		return ret;
	}

	if (copy_to_user((void __user *)(uintptr_t)user_ctl->out.addr,
			 &out, sizeof(out)) != 0) {
		ubagg_log_err("Failed to copy get topo by eid output\n");
		return -EFAULT;
	}

	user_ctl->out.len = sizeof(out);
	return 0;
}

static int ubagg_get_jfr_id(struct ubcore_device *dev,
			    struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_device *ubagg_dev = to_ubagg_dev(dev);
	uint32_t id;
	int ret;

	if ((ubagg_dev == NULL) || (ubagg_dev->jfr_bitmap == NULL)) {
		ubagg_log_err("ubagg_dev->jfr_bitmap NULL");
		return -1;
	}
	id = ubagg_bitmap_alloc_idx(ubagg_dev->jfr_bitmap);
	ret = copy_to_user((void __user *)user_ctl->out.addr, (void *)&id,
			   sizeof(uint32_t));
	if (ret != 0) {
		ubagg_log_err("copy to user fail, ret:%d", ret);
		return -EFAULT;
	}
	return ret;
}

static int ubagg_get_jetty_id(struct ubcore_device *dev,
			      struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_device *ubagg_dev = to_ubagg_dev(dev);
	uint32_t id;
	int ret;

	if ((ubagg_dev == NULL) || (ubagg_dev->jetty_bitmap == NULL)) {
		ubagg_log_err("ubagg_dev->jfr_bitmap NULL");
		return -EINVAL;
	}
	id = ubagg_bitmap_alloc_idx(ubagg_dev->jetty_bitmap);
	ret = copy_to_user((void __user *)user_ctl->out.addr, (void *)&id,
			   sizeof(uint32_t));
	if (ret != 0) {
		ubagg_log_err("copy to user fail, ret:%d", ret);
		return -EFAULT;
	}
	return ret;
}

static int ubagg_get_rjetty(struct ubcore_device *dev,
			    struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_device *ubagg_dev = to_ubagg_dev(dev);
	struct ubagg_jetty_id jetty_id;
	struct ubagg_hash_table *ht = NULL;
	struct ubagg_jetty_hash_node *node = NULL;
	struct ubagg_jetty_exchange_info *jetty_info = NULL;
	bool (*connected)[UBAGG_DEV_MAX_NUM] = NULL;
	char *out_buf = NULL;
	size_t out_size;
	int ret = 0;

	if (ubagg_dev == NULL || user_ctl == NULL) {
		ubagg_log_err("Invalid parameter.\n");
		return -EINVAL;
	}
	if (user_ctl->uctx == NULL)
		return -EACCES;

	if (user_ctl->in.addr != 0 &&
	    user_ctl->in.len >= sizeof(struct ubagg_jetty_id)) {
		if (!access_ok((void __user *)(uintptr_t)user_ctl->in.addr,
			       sizeof(struct ubagg_jetty_id))) {
			ubagg_log_err("Failed to access jetty id from user.\n");
			return -EFAULT;
		}
		if (copy_from_user(&jetty_id, (void __user *)(uintptr_t)user_ctl->in.addr,
				   sizeof(struct ubagg_jetty_id)) != 0) {
			ubagg_log_err("Failed to copy jetty id from user.\n");
			return -EFAULT;
		}
	} else {
		ubagg_log_err("Invalid input addr or len, addr:%llu, len:%u.\n",
			      user_ctl->in.addr, user_ctl->in.len);
		return -EINVAL;
	}

	out_size = sizeof(struct ubagg_jetty_exchange_info) +
		   sizeof(bool) * UBAGG_DEV_MAX_NUM * UBAGG_DEV_MAX_NUM;

	ht = &ubagg_dev->ubagg_ht[UBAGG_HT_JETTY_HT];

	out_buf = kzalloc(out_size, GFP_KERNEL);
	if (out_buf == NULL) {
		ubagg_log_err("Failed to alloc memory for rjetty out buf, size:%zu.\n",
			      out_size);
		return -ENOMEM;
	}

	jetty_info = (struct ubagg_jetty_exchange_info *)out_buf;
	connected = (bool (*)[UBAGG_DEV_MAX_NUM])
		(out_buf + sizeof(struct ubagg_jetty_exchange_info));

	spin_lock(&ht->lock);
	node = ubagg_hash_table_lookup_nolock(ht, jetty_id.id, &jetty_id.id);
	if (node == NULL) {
		spin_unlock(&ht->lock);
		ubagg_log_err("Failed to find jetty, id:%u.\n", jetty_id.id);
		kfree(out_buf);
		return -ENOENT;
	}
	if (node->base.uctx != user_ctl->uctx) {
		spin_unlock(&ht->lock);
		kfree(out_buf);
		return -EACCES;
	}
	*jetty_info = node->ex_info;
	spin_unlock(&ht->lock);

	ret = find_linked_port(&jetty_id.eid, connected);
	if (ret != 0) {
		ubagg_log_err("Failed to find linked port for jetty, id:%u.\n", jetty_id.id);
		kfree(out_buf);
		return ret;
	}

	if (user_ctl->out.addr != 0) {
		if (user_ctl->out.len < out_size) {
			ubagg_log_err("ubagg user ctl has no enough space, buffer size:%u, needed size:%zu\n",
				      user_ctl->out.len, out_size);
			kfree(out_buf);
			return -ENOSPC;
		}
		if (copy_to_user((void __user *)(uintptr_t)user_ctl->out.addr,
				 out_buf, out_size) != 0) {
			ubagg_log_err("Failed to copy rjetty info to user.\n");
			ret = -EFAULT;
		}
	}

	kfree(out_buf);
	user_ctl->out.len = (uint32_t)out_size;
	return ret;
}

static int ubagg_get_seg_ctx(struct ubcore_device *dev,
			     struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_device *ubagg_dev = to_ubagg_dev(dev);
	struct ubagg_seg_info seg;
	struct ubagg_hash_table *ht = NULL;
	struct ubagg_seg_hash_node *node = NULL;
	struct ubagg_seg_exchange_info *seg_info = NULL;
	bool (*connected)[UBAGG_DEV_MAX_NUM] = NULL;
	char *out_buf = NULL;
	size_t out_size;
	int ret = 0;
	bool found = false;

	if (ubagg_dev == NULL || user_ctl == NULL) {
		ubagg_log_err("Invalid parameter.\n");
		return -EINVAL;
	}
	if (user_ctl->uctx == NULL)
		return -EACCES;

	if (user_ctl->in.addr != 0 &&
	    user_ctl->in.len >= sizeof(struct ubagg_seg_info)) {
		if (!access_ok((void __user *)(uintptr_t)user_ctl->in.addr,
			       sizeof(struct ubagg_seg_info))) {
			ubagg_log_err("Failed to access seg from user.\n");
			return -EFAULT;
		}
		if (copy_from_user(&seg, (void __user *)(uintptr_t)user_ctl->in.addr,
				   sizeof(struct ubagg_seg_info)) != 0) {
			ubagg_log_err("Failed to copy seg from user.\n");
			return -EFAULT;
		}
	} else {
		ubagg_log_err("Invalid input addr or len, addr:%llu, len:%u.\n",
			      user_ctl->in.addr, user_ctl->in.len);
		return -EINVAL;
	}

	out_size = sizeof(struct ubagg_seg_exchange_info) +
		   sizeof(bool) * UBAGG_DEV_MAX_NUM * UBAGG_DEV_MAX_NUM;

	ht = &ubagg_dev->ubagg_ht[UBAGG_HT_SEGMENT_HT];

	out_buf = kzalloc(out_size, GFP_KERNEL);
	if (out_buf == NULL) {
		ubagg_log_err("Failed to alloc memory for seg ctx out buf, size:%zu.\n",
			      out_size);
		return -ENOMEM;
	}

	seg_info = (struct ubagg_seg_exchange_info *)out_buf;
	connected = (bool (*)[UBAGG_DEV_MAX_NUM])
		(out_buf + sizeof(struct ubagg_seg_exchange_info));

	spin_lock(&ht->lock);
	node = ubagg_hash_table_lookup_nolock(ht, seg.token_id, &seg.token_id);
	if (node != NULL) {
		if (node->ubagg_seg.uctx != user_ctl->uctx) {
			spin_unlock(&ht->lock);
			kfree(out_buf);
			return -EACCES;
		}
		*seg_info = node->ex_info;
		found = true;
	}
	spin_unlock(&ht->lock);

	if (!found) {
		ubagg_log_err("Failed to find seg, token:%u.\n", seg.token_id);
		kfree(out_buf);
		return -ENOENT;
	}

	ret = find_linked_port(&seg.ubva.eid, connected);
	if (ret != 0) {
		ubagg_log_err("Failed to find linked port for seg, token:%u.\n",
			      seg.token_id);
		kfree(out_buf);
		return ret;
	}

	if (user_ctl->out.addr != 0) {
		if (user_ctl->out.len < out_size) {
			ubagg_log_err("ubagg user ctl has no enough space, buffer size:%u, needed size:%zu\n",
				      user_ctl->out.len, out_size);
			kfree(out_buf);
			return -ENOSPC;
		}
		if (copy_to_user((void __user *)(uintptr_t)user_ctl->out.addr,
				 out_buf, out_size) != 0) {
			ubagg_log_err("Failed to copy seg ctx to user.\n");
			ret = -EFAULT;
		}
	}

	kfree(out_buf);
	user_ctl->out.len = (uint32_t)out_size;
	return ret;
}

/*
 * Kernel-only protocol; keep in sync with the temporary compatibility
 * definitions beside ubcore_get_path_set() in ubcore_device.c.
 * uctx must be NULL and in/out.addr must point to kernel buffers.
 * The output buffer contains struct ubcore_path_set.
 */
enum ubagg_kernel_ctl_opcode {
	UBAGG_KERNEL_CTL_GET_PATH_SET = 0x10000,
};

struct ubagg_get_path_set_in {
	union ubcore_eid src_bonding_eid;
	union ubcore_eid dst_bonding_eid;
	enum ubcore_tp_type tp_type;
	bool iodie_level;
};

static int ubagg_get_path_set_user_ctl(struct ubcore_user_ctl *user_ctl)
{
	struct ubagg_get_path_set_in *in;
	struct ubcore_path_set *out;
	int ret;

	/* uburma always supplies a ucontext; never dereference user addresses. */
	if (user_ctl->uctx != NULL)
		return -EOPNOTSUPP;
	if (user_ctl->in.addr == 0 || user_ctl->out.addr == 0 ||
	    user_ctl->in.len != sizeof(*in) || user_ctl->out.len < sizeof(*out))
		return -EINVAL;

	in = (struct ubagg_get_path_set_in *)(uintptr_t)user_ctl->in.addr;
	out = (struct ubcore_path_set *)(uintptr_t)user_ctl->out.addr;
	ret = ubagg_get_path_set(&in->src_bonding_eid, &in->dst_bonding_eid,
				in->tp_type, in->iodie_level, out);
	if (ret == 0)
		user_ctl->out.len = sizeof(*out);
	return ret;
}

int ubagg_user_ctl(struct ubcore_device *dev, struct ubcore_user_ctl *user_ctl)
{
	int ret = 0;

	if (dev == NULL || user_ctl == NULL) {
		ubagg_log_err("Invalid parameter.\n");
		return -1;
	}

	switch (user_ctl->in.opcode) {
	case UBAGG_KERNEL_CTL_GET_PATH_SET:
		ret = ubagg_get_path_set_user_ctl(user_ctl);
		break;
	case GET_PHYSICAL_DEVICE:
		ret = ubagg_get_physical_device(dev, user_ctl);
		break;
	case GET_TOPO_INFO:
		ret = ubagg_get_topo_info(dev, user_ctl);
		break;
	case GET_JFR_ID:
		ret = ubagg_get_jfr_id(dev, user_ctl);
		break;
	case GET_JETTY_ID:
		ret = ubagg_get_jetty_id(dev, user_ctl);
		break;
	case GET_RJETTY:
		ret = ubagg_get_rjetty(dev, user_ctl);
		break;
	case GET_SEG_CTX:
		ret = ubagg_get_seg_ctx(dev, user_ctl);
		break;
	case GET_TOPO_BY_EID:
		ret = ubagg_get_topo_by_eid_user_ctl(user_ctl);
		break;
	default:
		ubagg_log_err("unsupported ubagg userctl opcde:%u",
			      user_ctl->in.opcode);
		ret = -ENXIO;
	}

	return ret;
}

int ubagg_config_device(struct ubcore_device *dev,
			struct ubcore_device_cfg *cfg)
{
	(void)dev;
	(void)cfg;
	return 0;
}

static int ubagg_query_device_attr(struct ubcore_device *dev,
				   struct ubcore_device_attr *attr)
{
	*attr = dev->attr;
	return 0;
}

struct ubcore_jfc *ubagg_create_jfc(struct ubcore_device *ub_dev,
				    struct ubcore_jfc_cfg *cfg,
				    struct ubcore_udata *udata)
{
	struct ubagg_device *ubagg_dev =
		ubagg_container_of(ub_dev, struct ubagg_device, ub_dev);
	struct ubagg_hash_table *ubagg_jfc_ht = NULL;
	struct ubagg_jfc *tmp_jfc = NULL;
	struct ubagg_jfc *jfc;
	int id;

	if (ubagg_dev == NULL || ub_dev == NULL || cfg == NULL ||
	    udata == NULL || udata->uctx == NULL)
		return NULL;

	jfc = kzalloc(sizeof(struct ubagg_jfc), GFP_KERNEL);
	if (jfc == NULL)
		return NULL;
	jfc->base.jfc_cfg.depth = cfg->depth;
	spin_lock(&ubagg_dev->jfc_bitmap->lock);
	id = ubagg_bitmap_alloc_idx_from_offset_nolock(
		ubagg_dev->jfc_bitmap, ubagg_dev->jfc_bitmap->alloc_idx);
	if (id == -1) {
		spin_unlock(&ubagg_dev->jfc_bitmap->lock);
		ubagg_log_err("failed to alloc jfc_id");
		kfree(jfc);
		return NULL;
	}

	jfc->base.id = id;
	jfc->token_id = (uint32_t)id;
	ubagg_dev->jfc_bitmap->alloc_idx =
		(jfc->base.id + 1) % UBAGG_BITMAP_MAX_SIZE;
	spin_unlock(&ubagg_dev->jfc_bitmap->lock);

	if (udata != NULL && udata->udrv_data != NULL &&
	    udata->udrv_data->in_addr != 0 &&
	    udata->udrv_data->in_len >= sizeof(struct ubagg_jetty_id)) {
		if (copy_from_user(jfc->slaves,
				   (void __user *)udata->udrv_data->in_addr,
				   min(udata->udrv_data->in_len,
				       sizeof(jfc->slaves))) != 0)
			ubagg_log_err("ubagg jfc fail to copy from user.\n");
	}

	ubagg_jfc_ht = &ubagg_dev->ubagg_ht[UBAGG_HT_JFC_HT];
	spin_lock(&ubagg_jfc_ht->lock);
	tmp_jfc = ubagg_hash_table_lookup_nolock(ubagg_jfc_ht, (uint32_t)id, &id);
	if (tmp_jfc != NULL) {

		ubagg_hash_table_remove_nolock(ubagg_jfc_ht, &tmp_jfc->hnode);
		spin_unlock(&ubagg_jfc_ht->lock);
		ubagg_log_err("jfc id:%u already exists.\n", id);
		kfree(tmp_jfc);
		goto FREE_JFC;
	}

	ubagg_hash_table_add_nolock(ubagg_jfc_ht, &jfc->hnode, (uint32_t)id);
	spin_unlock(&ubagg_jfc_ht->lock);

	ubagg_log_info("ubagg jfc created successfully, id: %u.\n",
		       jfc->base.id);
	return &jfc->base;

FREE_JFC:
	kfree(jfc);
	(void)ubagg_bitmap_free_idx(ubagg_dev->jfc_bitmap, id);
	ubagg_log_err("ubagg fail to create jfc.\n");
	return NULL;
}

int ubagg_destroy_jfc(struct ubcore_jfc *jfc)
{
	struct ubagg_device *ubagg_dev;
	struct ubagg_jfc *ubagg_jfc;
	int id;

	if (jfc == NULL || jfc->ub_dev == NULL)
		return -EINVAL;
	ubagg_dev = (struct ubagg_device *)jfc->ub_dev;
	ubagg_jfc = ubagg_container_of(jfc, struct ubagg_jfc, base);

	id = jfc->id;
	ubagg_hash_table_remove(&ubagg_dev->ubagg_ht[UBAGG_HT_JFC_HT],
				 &ubagg_jfc->hnode);
	(void)ubagg_bitmap_free_idx(ubagg_dev->jfc_bitmap, id);
	kfree(ubagg_jfc);
	ubagg_log_info("ubagg jfc destroyed successfully, id: %u.\n", id);
	return 0;
}

struct ubcore_jfs *ubagg_create_jfs(struct ubcore_device *ub_dev,
				    struct ubcore_jfs_cfg *cfg,
				    struct ubcore_udata *udata)
{
	struct ubagg_device *ubagg_dev =
		ubagg_container_of(ub_dev, struct ubagg_device, ub_dev);
	struct ubagg_hash_table *ubagg_jfs_ht = NULL;
	struct ubagg_jfs *tmp_jfs = NULL;
	struct ubagg_jfs *jfs;
	int id;

	if (ub_dev == NULL || cfg == NULL || udata == NULL ||
	    udata->uctx == NULL)
		return NULL;
	spin_lock(&ubagg_dev->jfs_bitmap->lock);
	id = ubagg_bitmap_alloc_idx_from_offset_nolock(
		ubagg_dev->jfs_bitmap, ubagg_dev->jfs_bitmap->alloc_idx);
	if (id == -1) {
		spin_unlock(&ubagg_dev->jfs_bitmap->lock);
		ubagg_log_err("failed to alloc jfs_id: id has been used up.\n");
		return NULL;
	}
	ubagg_dev->jfs_bitmap->alloc_idx = (id + 1) % UBAGG_BITMAP_MAX_SIZE;
	spin_unlock(&ubagg_dev->jfs_bitmap->lock);

	jfs = kzalloc(sizeof(struct ubagg_jfs), GFP_KERNEL);
	if (IS_ERR_OR_NULL(jfs)) {
		(void)ubagg_bitmap_free_idx(ubagg_dev->jfs_bitmap, id);
		return NULL;
	}

	jfs->base.jfs_cfg.depth = cfg->depth;
	jfs->base.jfs_cfg.max_sge = cfg->max_sge;
	jfs->base.jfs_cfg.max_rsge = cfg->max_rsge;
	jfs->base.jfs_cfg.max_inline_data = cfg->max_inline_data;
	jfs->base.jfs_cfg.trans_mode = cfg->trans_mode;
	jfs->base.jfs_id.id = id;
	jfs->token_id = (uint32_t)id;

	if (udata != NULL && udata->udrv_data != NULL &&
	    udata->udrv_data->in_addr != 0 &&
	    udata->udrv_data->in_len >= sizeof(struct ubagg_jetty_id)) {
		if (copy_from_user(jfs->slaves,
				   (void __user *)udata->udrv_data->in_addr,
				   min(udata->udrv_data->in_len,
				       sizeof(jfs->slaves))) != 0)
			ubagg_log_err("ubagg jfs fail to copy from user.\n");
	}

	ubagg_jfs_ht = &ubagg_dev->ubagg_ht[UBAGG_HT_JFS_HT];
	spin_lock(&ubagg_jfs_ht->lock);
	tmp_jfs = ubagg_hash_table_lookup_nolock(ubagg_jfs_ht, (uint32_t)id, &id);
	if (tmp_jfs != NULL) {
		ubagg_hash_table_remove_nolock(ubagg_jfs_ht, &tmp_jfs->hnode);
		spin_unlock(&ubagg_jfs_ht->lock);
		ubagg_log_err("jfs id:%u already exists.\n", id);
		kfree(tmp_jfs);
		goto FREE_JFS;
	}

	ubagg_hash_table_add_nolock(ubagg_jfs_ht, &jfs->hnode, (uint32_t)id);
	spin_unlock(&ubagg_jfs_ht->lock);

	ubagg_log_info("ubagg create jfs successfully, id: %u.\n",
		       jfs->base.jfs_id.id);
	return &jfs->base;

FREE_JFS:
	kfree(jfs);
	(void)ubagg_bitmap_free_idx(ubagg_dev->jfs_bitmap, id);
	ubagg_log_err("ubagg fail to create jfs.\n");
	return NULL;
}

int ubagg_destroy_jfs(struct ubcore_jfs *jfs)
{
	struct ubagg_device *ubagg_dev;
	struct ubagg_jfs *ubagg_jfs;
	int id;

	if (jfs == NULL || jfs->ub_dev == NULL || jfs->uctx == NULL)
		return -EINVAL;
	ubagg_dev = (struct ubagg_device *)jfs->ub_dev;
	ubagg_jfs = ubagg_container_of(jfs, struct ubagg_jfs, base);
	id = jfs->jfs_id.id;
	ubagg_hash_table_remove(&ubagg_dev->ubagg_ht[UBAGG_HT_JFS_HT],
				 &ubagg_jfs->hnode);
	(void)ubagg_bitmap_free_idx(ubagg_dev->jfs_bitmap, id);
	kfree(ubagg_jfs);
	ubagg_log_info("ubagg destroy jfs_ctx successfully, id: %u.\n", id);
	return 0;
}

struct ubcore_jfr *ubagg_create_jfr(struct ubcore_device *ub_dev,
				    struct ubcore_jfr_cfg *cfg,
				    struct ubcore_udata *udata)
{
	struct ubagg_device *ubagg_dev =
		ubagg_container_of(ub_dev, struct ubagg_device, ub_dev);
	struct ubagg_hash_table *ubagg_jfr_ht = NULL;
	struct ubagg_jfr_hash_node *tmp_jfr = NULL;
	struct ubagg_jfr_hash_node *jfr = NULL;
	int ret = 0;
	int id;

	if (ub_dev == NULL || cfg == NULL || udata == NULL ||
	    udata->uctx == NULL || cfg->id >= UBAGG_BITMAP_MAX_SIZE)
		return NULL;

	id = cfg->id;
	if (id == 0) {
		spin_lock(&ubagg_dev->jfr_bitmap->lock);
		id = ubagg_bitmap_alloc_idx_from_offset_nolock(
			ubagg_dev->jfr_bitmap,
			ubagg_dev->jfr_bitmap->alloc_idx);
		if (id == -1) {
			spin_unlock(&ubagg_dev->jfr_bitmap->lock);
			ubagg_log_err(
				"failed to alloc jfr_id: id has been used up.\n");
			return NULL;
		}
		ubagg_dev->jfr_bitmap->alloc_idx =
			(id + 1) % UBAGG_BITMAP_MAX_SIZE == 0 ?
				      BITMAP_OFFSET :
				      (id + 1) % UBAGG_BITMAP_MAX_SIZE;
		spin_unlock(&ubagg_dev->jfr_bitmap->lock);
	} else {
		if (ubagg_bitmap_use_id(ubagg_dev->jfr_bitmap, id) != 0) {
			ubagg_log_err(
				"failed to alloc jfr_id: id has been set.\n");
			return NULL;
		}
	}

	if (id == -1) {
		ubagg_log_err("failed to alloc jfr_id: id has been used up.\n");
		return NULL;
	}

	jfr = kzalloc(sizeof(struct ubagg_jfr_hash_node), GFP_KERNEL);
	if (jfr == NULL)
		goto FREE_ID;

	jfr->base.jfr_cfg.depth = cfg->depth;
	jfr->base.jfr_cfg.max_sge = cfg->max_sge;
	jfr->base.jfr_id.id = id;
	jfr->token_id = id;

	if (udata->udrv_data->in_len > sizeof(jfr->ex_info) ||
	    (udata->udrv_data->in_addr == 0 && udata->udrv_data->in_len != 0)) {
		ubagg_log_err(
			"invalid udrv_data in_addr or in_len.\n");
		goto FREE_JFR;
	}
	ret = copy_from_user(&jfr->ex_info,
			     (void __user *)udata->udrv_data->in_addr,
			     udata->udrv_data->in_len);
	if (ret != 0) {
		ubagg_log_err("ubagg fail to copy from user, ret:%d.\n", ret);
		goto FREE_JFR;
	}

	ubagg_jfr_ht = &ubagg_dev->ubagg_ht[UBAGG_HT_JFR_HT];
	spin_lock(&ubagg_jfr_ht->lock);
	tmp_jfr = ubagg_hash_table_lookup_nolock(ubagg_jfr_ht, id, &id);
	if (tmp_jfr != NULL) {
		ubagg_log_err("id:%u already exists.\n", id);
		// should remove it
		ubagg_hash_table_remove_nolock(ubagg_jfr_ht, &tmp_jfr->hnode);
		spin_unlock(&ubagg_jfr_ht->lock);
		kfree(tmp_jfr);
		goto FREE_JFR;
	}

	ubagg_hash_table_add_nolock(ubagg_jfr_ht, &jfr->hnode, id);
	spin_unlock(&ubagg_jfr_ht->lock);

	ubagg_log_info("ubagg create jfr_ctx successfully, id: %u.\n",
		       jfr->base.jfr_id.id);
	return &jfr->base;

FREE_JFR:
	kfree(jfr);
FREE_ID:
	(void)ubagg_bitmap_free_idx(ubagg_dev->jfr_bitmap, id);

	ubagg_log_err("ubagg fail to create jfr.\n");
	return NULL;
}

int ubagg_destroy_jfr(struct ubcore_jfr *jfr)
{
	struct ubagg_device *ubagg_dev;
	struct ubagg_jfr_hash_node *ubagg_jfr;
	int id;

	if (jfr == NULL || jfr->ub_dev == NULL || jfr->uctx == NULL)
		return -EINVAL;
	ubagg_dev = (struct ubagg_device *)jfr->ub_dev;
	ubagg_jfr = ubagg_container_of(jfr, struct ubagg_jfr_hash_node, base);
	id = jfr->jfr_id.id;
	ubagg_hash_table_remove(&ubagg_dev->ubagg_ht[UBAGG_HT_JFR_HT],
				&ubagg_jfr->hnode);
	(void)ubagg_bitmap_free_idx(ubagg_dev->jfr_bitmap, id);
	kfree(ubagg_jfr);
	ubagg_log_info("ubagg destroy jfr_ctx successfully, id: %u.\n", id);
	return 0;
}

struct ubcore_jetty *ubagg_create_jetty(struct ubcore_device *dev,
					struct ubcore_jetty_cfg *cfg,
					struct ubcore_udata *udata)
{
	struct ubagg_device *ubagg_dev =
		ubagg_container_of(dev, struct ubagg_device, ub_dev);
	struct ubagg_hash_table *ubagg_jetty_ht = NULL;
	struct ubagg_jetty_hash_node *tmp_jetty = NULL;
	struct ubagg_jetty_hash_node *jetty = NULL;
	int ret;
	int id;

	if (dev == NULL || cfg == NULL || udata == NULL ||
	    cfg->id >= UBAGG_BITMAP_MAX_SIZE)
		return NULL;

	id = cfg->id;
	if (id == 0) {
		spin_lock(&ubagg_dev->jetty_bitmap->lock);
		id = ubagg_bitmap_alloc_idx_from_offset_nolock(
			ubagg_dev->jetty_bitmap,
			ubagg_dev->jetty_bitmap->alloc_idx);
		ubagg_log_info("jetty alloc bitmap, idx = %d\n", id);
		if (id <= 0) {
			spin_unlock(&ubagg_dev->jetty_bitmap->lock);
			ubagg_log_err("failed to alloc jetty_id.\n");
			return NULL;
		}
		ubagg_dev->jetty_bitmap->alloc_idx =
			(id + 1) % UBAGG_BITMAP_MAX_SIZE == 0 ?
				      BITMAP_OFFSET :
				      (id + 1) % UBAGG_BITMAP_MAX_SIZE;
		spin_unlock(&ubagg_dev->jetty_bitmap->lock);
	} else {
		if (ubagg_bitmap_use_id(ubagg_dev->jetty_bitmap, id) != 0) {
			ubagg_log_err(
				"failed to alloc jetty_id: id has been set.\n");
			return NULL;
		}
	}

	if (id == -1) {
		ubagg_log_err(
			"failed to alloc jetty_id: id has been used up.\n");
		return NULL;
	}

	jetty = kzalloc(sizeof(struct ubagg_jetty_hash_node), GFP_KERNEL);
	if (jetty == NULL)
		goto FREE_ID;

	jetty->base.jetty_cfg = *cfg;
	jetty->base.jetty_id.id = id;
	jetty->token_id = id;
	if (udata->udrv_data->in_len > sizeof(jetty->ex_info) ||
	    (udata->udrv_data->in_addr == 0 && udata->udrv_data->in_len != 0)) {
		ubagg_log_err(
			"invalid udrv_data in_addr or in_len.\n");
		goto FREE_JETTY;
	}
	ret = copy_from_user(&jetty->ex_info,
			     (void __user *)udata->udrv_data->in_addr,
			     udata->udrv_data->in_len);
	if (ret != 0) {
		ubagg_log_err("ubagg fail to copy from user, ret:%d.\n", ret);
		goto FREE_JETTY;
	}

	ubagg_jetty_ht = &ubagg_dev->ubagg_ht[UBAGG_HT_JETTY_HT];
	spin_lock(&ubagg_jetty_ht->lock);
	tmp_jetty = ubagg_hash_table_lookup_nolock(ubagg_jetty_ht, id, &id);
	if (tmp_jetty != NULL) {
		ubagg_log_err("id:%u already exists.\n", id);
		// should remove it
		ubagg_hash_table_remove_nolock(ubagg_jetty_ht,
					       &tmp_jetty->hnode);
		spin_unlock(&ubagg_jetty_ht->lock);
		kfree(tmp_jetty);
		goto FREE_JETTY;
	}

	ubagg_hash_table_add_nolock(ubagg_jetty_ht, &jetty->hnode, id);
	spin_unlock(&ubagg_jetty_ht->lock);

	ubagg_log_info("ubagg create jetty_ctx successfully, jetty_id: %d\n",
		       jetty->base.jetty_id.id);
	return &jetty->base;

FREE_JETTY:
	kfree(jetty);
FREE_ID:
	(void)ubagg_bitmap_free_idx(ubagg_dev->jetty_bitmap, id);

	ubagg_log_err("ubagg fail to create jetty_ctx.\n");
	return NULL;
}

int ubagg_destroy_jetty(struct ubcore_jetty *jetty)
{
	struct ubagg_jetty_hash_node *ubagg_jetty;
	struct ubagg_device *ubagg_dev;
	int id;

	if (jetty == NULL)
		return -EINVAL;
	ubagg_dev = (struct ubagg_device *)jetty->ub_dev;
	ubagg_jetty =
		ubagg_container_of(jetty, struct ubagg_jetty_hash_node, base);
	id = jetty->jetty_id.id;
	ubagg_hash_table_remove(&ubagg_dev->ubagg_ht[UBAGG_HT_JETTY_HT],
				&ubagg_jetty->hnode);
	(void)ubagg_bitmap_free_idx(ubagg_dev->jetty_bitmap, id);
	kfree(ubagg_jetty);
	ubagg_log_info("ubagg destroy jetty successfully, id: %u.\n", id);
	return 0;
}

int ubagg_query_device_status(struct ubcore_device *dev,
			      struct ubcore_device_status *status)
{
	int i;

	for (i = 0; i < UBCORE_MAX_PORT_CNT; ++i) {
		status->port_status[i].state = UBCORE_PORT_ACTIVE;
		status->port_status[i].active_mtu = UBCORE_MTU_4096;
		status->port_status[i].active_speed = UBCORE_SP_400G;
		status->port_status[i].active_width = UBCORE_LINK_X16;
	}
	return 0;
}

static struct ubcore_ops g_ubagg_dev_ops = {
	.owner = THIS_MODULE,
	.driver_name = "ub_agg",
	.abi_version = 0,
	.user_ctl = ubagg_user_ctl,
	.config_device = ubagg_config_device,
	.alloc_ucontext = ubagg_alloc_ucontext,
	.free_ucontext = ubagg_free_ucontext,
	.query_device_attr = ubagg_query_device_attr,
	.register_seg = ubagg_register_seg,
	.unregister_seg = ubagg_unregister_seg,
	.import_seg = ubagg_import_seg,
	.unimport_seg = ubagg_unimport_seg,
	.create_jfs = ubagg_create_jfs,
	.destroy_jfs = ubagg_destroy_jfs,
	.create_jfr = ubagg_create_jfr,
	.destroy_jfr = ubagg_destroy_jfr,
	.create_jetty = ubagg_create_jetty,
	.destroy_jetty = ubagg_destroy_jetty,
	.create_jfc = ubagg_create_jfc,
	.destroy_jfc = ubagg_destroy_jfc,
	.import_jfr = ubagg_import_jfr,
	.unimport_jfr = ubagg_unimport_jfr,
	.import_jetty = ubagg_import_jetty,
	.unimport_jetty = ubagg_unimport_jetty,
	.query_device_status = ubagg_query_device_status,
};

static void ubagg_reserve_jetty_id(struct ubagg_device *dev)
{
	if (ubagg_bitmap_alloc_idx(dev->jfs_bitmap) != 0)
		ubagg_log_err("Failed to reserve jfs id = 0.\n");

	if (ubagg_bitmap_alloc_idx(dev->jfr_bitmap) != 0)
		ubagg_log_err("Failed to reserve jfr id = 0.\n");

	if (ubagg_bitmap_alloc_idx(dev->jetty_bitmap) != 0)
		ubagg_log_err("Failed to reserve jetty id = 0.\n");
}

static int alloc_ubagg_dev_bitmap(struct ubagg_device *ubagg_dev)
{
	ubagg_dev->jfc_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (ubagg_dev->jfc_bitmap == NULL) {
		ubagg_log_err("failed alloc jfc bitmap.\n");
		return -1;
	}
	ubagg_dev->jfs_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (ubagg_dev->jfs_bitmap == NULL) {
		ubagg_log_err("failed alloc jfs bitmap.\n");
		goto free_jfc_bitmap;
	}
	ubagg_dev->jfr_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (ubagg_dev->jfr_bitmap == NULL) {
		ubagg_log_err("failed alloc jfr bitmap.\n");
		goto free_jfs_bitmap;
	}
	ubagg_dev->jfr_bitmap->alloc_idx = BITMAP_OFFSET;
	ubagg_dev->jetty_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (ubagg_dev->jetty_bitmap == NULL) {
		ubagg_log_err("failed alloc jetty bitmap.\n");
		goto free_jfr_bitmap;
	}
	ubagg_dev->jetty_bitmap->alloc_idx = BITMAP_OFFSET;
	ubagg_dev->segment_bitmap = ubagg_bitmap_alloc(UBAGG_BITMAP_MAX_SIZE);
	if (ubagg_dev->segment_bitmap == NULL) {
		ubagg_log_err("failed alloc seg bitmap.\n");
		goto free_jetty_bitmap;
	}
	ubagg_reserve_jetty_id(ubagg_dev);

	return 0;
free_jetty_bitmap:
	if (ubagg_dev->jetty_bitmap != NULL) {
		kfree(ubagg_dev->jetty_bitmap);
		ubagg_dev->jetty_bitmap = NULL;
	}
free_jfr_bitmap:
	if (ubagg_dev->jfr_bitmap != NULL) {
		kfree(ubagg_dev->jfr_bitmap);
		ubagg_dev->jfr_bitmap = NULL;
	}
free_jfs_bitmap:
	if (ubagg_dev->jfs_bitmap != NULL) {
		kfree(ubagg_dev->jfs_bitmap);
		ubagg_dev->jfs_bitmap = NULL;
	}
free_jfc_bitmap:
	if (ubagg_dev->jfc_bitmap != NULL) {
		kfree(ubagg_dev->jfc_bitmap);
		ubagg_dev->jfc_bitmap = NULL;
	}
	return -1;
}

static void free_ubagg_dev_bitmap(struct ubagg_device *ubagg_dev)
{
	ubagg_bitmap_free(ubagg_dev->segment_bitmap);
	ubagg_bitmap_free(ubagg_dev->jetty_bitmap);
	ubagg_bitmap_free(ubagg_dev->jfr_bitmap);
	ubagg_bitmap_free(ubagg_dev->jfs_bitmap);
	ubagg_bitmap_free(ubagg_dev->jfc_bitmap);
	ubagg_dev->segment_bitmap = NULL;
	ubagg_dev->jetty_bitmap = NULL;
	ubagg_dev->jfr_bitmap = NULL;
	ubagg_dev->jfs_bitmap = NULL;
	ubagg_dev->jfc_bitmap = NULL;
}

static void
set_ubagg_device_attr_by_ubcore_cap(struct ubcore_device *dev,
				    struct ubcore_device_cap *dev_cap)
{
	dev->attr.dev_cap = *dev_cap;
}

static int init_ubagg_dev(struct ubagg_device *ubagg_dev,
			  const char *master_dev_name,
			  const struct ubagg_topo_agg_dev *agg_dev)
{
	struct ubcore_device *dev = NULL;
	union ubcore_eid eid = { 0 };
	int slave_dev_idx = 0;
	int i, j, k;

	// init ubagg device
	(void)memcpy(ubagg_dev->master_dev_name, master_dev_name,
		     UBAGG_MAX_DEV_NAME_LEN);
	(void)memcpy(&ubagg_dev->bonding_eid, agg_dev->agg_eid, EID_LEN);
	ubagg_log_info("master dev name: %s, eid : " EID_FMT "\n",
		ubagg_dev->master_dev_name,
		EID_RAW_ARGS(agg_dev->agg_eid));
	for (i = 0; i < IODIE_NUM; i++) {
		if (!is_eid_valid(agg_dev->ues[i].primary_eid)) {
			ubagg_log_info("primary slave %d eid is invalid\n", i);
			continue;
		}

		(void)memcpy(eid.raw, agg_dev->ues[i].primary_eid, EID_LEN);
		dev = ubcore_get_device_by_eid(&eid, UBCORE_TRANSPORT_UB);
		if (dev == NULL) {
			ubagg_log_err_rl("primary slave %d dev not exist, eid: " EID_FMT
					 "\n", i, EID_ARGS(eid));
			return -1;
		}
		if (slave_dev_idx == 0)
			set_ubagg_device_attr_by_ubcore_cap(&ubagg_dev->ub_dev,
							    &dev->attr.dev_cap);

		(void)memcpy(ubagg_dev->slave_dev_name[slave_dev_idx],
			     dev->dev_name, UBAGG_MAX_DEV_NAME_LEN);
		ubcore_put_device(dev);
		slave_dev_idx++;
	}

	for (j = 0; j < IODIE_NUM; j++) {
		for (k = 0; k < MAX_PORT_NUM; k++) {
			if (!is_eid_valid(agg_dev->ues[j].port_eid[k])) {
				ubagg_log_info("port slave %d_%d eid is invalid\n", j, k);
				continue;
			}

			(void)memcpy(eid.raw, agg_dev->ues[j].port_eid[k],
				     EID_LEN);
			dev = ubcore_get_device_by_eid(&eid, UBCORE_TRANSPORT_UB);
			if (dev == NULL) {
				ubagg_log_err_rl("port slave %d_%d dev not exist, eid: " EID_FMT
						 "\n", j, k, EID_ARGS(eid));
				return -1;
			}
			if (slave_dev_idx == 0)
				set_ubagg_device_attr_by_ubcore_cap(
					&ubagg_dev->ub_dev, &dev->attr.dev_cap);

			(void)memcpy(ubagg_dev->slave_dev_name[slave_dev_idx],
				     dev->dev_name, UBAGG_MAX_DEV_NAME_LEN);
			ubcore_put_device(dev);
			slave_dev_idx++;
		}
	}

	if (slave_dev_idx == 0) {
		ubagg_log_err("slave devs is null\n");
		return -1;
	}

	ubagg_dev->slave_dev_num = slave_dev_idx;
	return 0;
}

static int init_ubagg_res(struct ubagg_device *ubagg_dev)
{
	int ret = 0;
	int i = 0;
	int j = 0;

	ret = alloc_ubagg_dev_bitmap(ubagg_dev);
	if (ret != 0) {
		return ret;
	}

	for (i = 0; i < UBAGG_HT_MAX; i++) {
		ret = ubagg_hash_table_alloc(&ubagg_dev->ubagg_ht[i],
					     &g_ubagg_ht_params[i]);
		if (ret != 0) {
			ubagg_log_err("Fail to init hash map:%d, ret: %d\n", i, ret);
			goto FREE_HMAP;
		}
	}

	return 0;

FREE_HMAP:
	for (j = 0; j < i; j++)
		ubagg_hash_table_free(&ubagg_dev->ubagg_ht[j]);
	free_ubagg_dev_bitmap(ubagg_dev);

	return -ENOMEM;
}

void ubagg_uninit_device_res(struct ubagg_device *ubagg_dev)
{
	int i = 0;

	free_ubagg_dev_bitmap(ubagg_dev);
	for (i = 0; i < UBAGG_HT_MAX; i++)
		ubagg_hash_table_free(&ubagg_dev->ubagg_ht[i]);
}

static int init_ubagg_ubcore_dev(struct ubagg_device *ubagg_dev,
				 const char *master_dev_name,
				 const struct ubagg_topo_agg_dev *agg_dev)
{
	int ret = 0;

	(void)memcpy(ubagg_dev->ub_dev.dev_name, master_dev_name,
		     UBAGG_MAX_DEV_NAME_LEN);
	ubagg_dev->ub_dev.ops = &g_ubagg_dev_ops;
	ubagg_dev->ub_dev.attr.tp_maintainer = false;
	ubagg_dev->ub_dev.attr.dev_cap.max_eid_cnt = UBAGG_DEVICE_MAX_EID_CNT;

	ret = ubcore_register_device(&ubagg_dev->ub_dev);
	if (ret != 0) {
		ubagg_log_err("ubcore register device fail, name:%s\n",
			      master_dev_name);
		return ret;
	}

	ubagg_dev->ub_dev.eid_table.eid_entries[0].eid_index = 0;
	ubagg_dev->ub_dev.eid_table.eid_entries[0].net = &init_net;
	(void)memcpy(&ubagg_dev->ub_dev.eid_table.eid_entries[0].eid,
		     agg_dev->agg_eid, UBAGG_EID_SIZE);
	ubagg_dev->ub_dev.eid_table.eid_entries[0].valid = true;

	return 0;
}

static void ubagg_unregister_device(struct ubagg_device *dev)
{
	ubagg_session_shutdown(dev);
	ubcore_unregister_device(&dev->ub_dev);
}

static int add_dev_from_topo(const char *master_dev_name,
			     const struct ubagg_topo_agg_dev *agg_dev)
{
	struct ubagg_device *ubagg_dev = NULL;

	ubagg_dev = ubagg_get_device_by_name(master_dev_name);
	if (ubagg_dev != NULL) {
		ubagg_put_device(ubagg_dev);
		ubagg_log_err("ubagg dev already exist, name:%s\n",
			      master_dev_name);
		return -EEXIST;
	}

	ubagg_dev = kzalloc(sizeof(struct ubagg_device), GFP_KERNEL);
	if (ubagg_dev == NULL)
		return -ENOMEM;
	kref_init(&ubagg_dev->ref);
	INIT_LIST_HEAD(&ubagg_dev->list_node);

	if (init_ubagg_dev(ubagg_dev, master_dev_name, agg_dev) != 0) {
		ubagg_log_err("init ubagg dev fail, name:%s\n",
			      master_dev_name);
		goto PUT_DEV;
	}

	if (init_ubagg_res(ubagg_dev) != 0) {
		ubagg_log_err("init ubagg res fail, name:%s\n",
			      master_dev_name);
		goto PUT_DEV;
	}

	if (init_ubagg_ubcore_dev(ubagg_dev, master_dev_name, agg_dev) != 0) {
		ubagg_log_err("init ubagg ubcore fail, name:%s\n",
			      master_dev_name);
		goto UNINIT_UBAGG_RES;
	}

	if (ubagg_add_dev_to_list(ubagg_dev) != 0) {
		ubagg_log_err("add dev to list fail, name:%s\n",
			      master_dev_name);
		goto UNINIT_UBCORE_DEV;
	}

	ubagg_put_device(ubagg_dev);
	return 0;

UNINIT_UBCORE_DEV:
	ubagg_unregister_device(ubagg_dev);
UNINIT_UBAGG_RES:
	ubagg_uninit_device_res(ubagg_dev);
PUT_DEV:
	ubagg_put_device(ubagg_dev);

	return -ENODEV;
}

static bool is_eid_empty(const char *eid)
{
	int i;

	for (i = 0; i < EID_LEN; i++) {
		if (eid[i] != 0)
			return false;
	}
	return true;
}

static int ubagg_cmd_set_topo_info(struct ubagg_cmd_hdr *hdr)
{
	struct ubagg_set_topo_info arg;
	struct ubagg_topo_node *nodes;
	int ret;

	if (hdr->args_len != sizeof(struct ubagg_set_topo_info)) {
		ubagg_log_err(
			"set topo info, args_len is invalid, args_len:%u\n",
			hdr->args_len);
		return -EINVAL;
	}

	ret = copy_from_user(&arg, (void __user *)hdr->args_addr,
			     hdr->args_len);
	if (ret != 0) {
		ubagg_log_err("copy_from_user fail.");
		return ret;
	}
	if (arg.in.topo == NULL || arg.in.topo_num == 0 ||
	    arg.in.topo_num > MAX_NODE_NUM) {
		ubagg_log_err("Invalid set_topo_info param\n");
		return -EINVAL;
	}

	nodes = vzalloc(array_size(arg.in.topo_num, sizeof(*nodes)));
	if (nodes == NULL)
		return -ENOMEM;
	if (copy_from_user(nodes, (void __user *)arg.in.topo,
			   sizeof(*nodes) * arg.in.topo_num)) {
		vfree(nodes);
		return -EFAULT;
	}
	ret = ubagg_topo_update(nodes, arg.in.topo_num);
	vfree(nodes);
	if (ret)
		ubagg_log_err("Failed to update topo info, ret:%d\n", ret);
	return ret;
}

static int ubagg_cmd_get_topo_info_legacy(struct ubagg_cmd_hdr *hdr)
{
	struct ubagg_get_topo_info_legacy_arg __user *uarg =
		(void __user *)hdr->args_addr;
	struct ubagg_get_topo_info_legacy_arg arg;
	int ret;

	if (hdr->args_len != sizeof(arg))
		return -EINVAL;
	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	if (arg.out.topo == NULL)
		return -EINVAL;
	ret = ubagg_topo_export_legacy_user((void __user *)arg.out.topo,
		UBAGG_USER_CTL_MAX_NODE_NUM, &arg.out.topo_num);
	if (ret)
		return ret;
	if (put_user(arg.out.topo_num, &uarg->out.topo_num))
		return -EFAULT;
	return 0;
}

static int ubagg_cmd_get_topo_info(struct ubagg_cmd_hdr *hdr)
{
	struct ubagg_get_topo_info_arg __user *uarg =
		(void __user *)hdr->args_addr;
	struct ubagg_get_topo_info_arg arg;
	int ret;

	/* The legacy layout has no capacity; its buffer holds 1024 nodes. */
	if (hdr->args_len == sizeof(struct ubagg_get_topo_info_legacy_arg))
		return ubagg_cmd_get_topo_info_legacy(hdr);

	if (hdr->args_len != sizeof(struct ubagg_get_topo_info_arg)) {
		ubagg_log_err(
			"get topo info, args_len is invalid, args_len:%u\n",
			hdr->args_len);
		return -EINVAL;
	}

	ret = copy_from_user(&arg, (void __user *)hdr->args_addr,
			     hdr->args_len);
	if (ret != 0) {
		ubagg_log_err("copy_from_user fail.");
		return -EFAULT;
	}

	ret = ubagg_topo_export_user((void __user *)arg.out.topo,
				     arg.in.cap, &arg.out.topo_num);
	if (ret != 0 && ret != -ENOSPC)
		return ret;
	if (put_user(arg.out.topo_num, &uarg->out.topo_num))
		return -EFAULT;
	return ret;
}

/* uburma requires canonical device names to derive stable minor numbers. */
static int ubagg_validate_dev_name(const char *dev_name)
{
	char canonical[UBAGG_MAX_DEV_NAME_LEN];
	const char *suffix;
	unsigned int dev_id;
	size_t prefix_len;
	int ret;

	prefix_len = strlen(UBAGG_DEV_NAME_PREFIX);
	if (strncmp(dev_name, UBAGG_DEV_NAME_PREFIX, prefix_len))
		return -EINVAL;

	suffix = dev_name + prefix_len;
	ret = kstrtouint(suffix, 10, &dev_id);
	if (ret)
		return ret;

	if (dev_id >= UBAGG_DEV_ID_NUM)
		return -ERANGE;

	scnprintf(canonical, sizeof(canonical), "%s%u",
		  UBAGG_DEV_NAME_PREFIX, dev_id);
	if (strcmp(dev_name, canonical))
		return -EINVAL;

	return 0;
}

static int ubagg_create_dev(const char *dev_name,
			    const union ubcore_eid *agg_eid)
{
	struct ubagg_topo_agg_dev agg_dev;
	struct ubagg_device *dev;
	uint32_t dev_name_len = 0;
	int ret;

	if (is_eid_empty(agg_eid->raw)) {
		ubagg_log_err("agg_eid is empty\n");
		return -EINVAL;
	}

	dev_name_len = strnlen(dev_name, UBAGG_MAX_DEV_NAME_LEN);
	if (dev_name_len == 0 || dev_name_len >= UBAGG_MAX_DEV_NAME_LEN) {
		ubagg_log_err("dev_name is invalid\n");
		return -EINVAL;
	}

	ret = ubagg_validate_dev_name(dev_name);
	if (ret) {
		ubagg_log_err("dev_name format is invalid, ret:%d\n", ret);
		return ret;
	}

	dev = ubagg_get_device_by_eid(agg_eid);
	if (dev != NULL) {
		ubagg_put_device(dev);
		ubagg_log_err("has add dev by aggr eid: " EID_FMT "\n",
				   EID_RAW_ARGS(agg_eid->raw));
		return -EEXIST;
	}

	ret = ubagg_topo_get_local_agg(agg_eid, &agg_dev);
	if (ret)
		return ret;

	ret = add_dev_from_topo(dev_name, &agg_dev);
	if (ret != 0) {
		ubagg_log_err("add ubagg dev from topo failed, ret:%d\n", ret);
		return ret;
	}

	ubagg_log_notice("Finish to create ubagg device: %s.\n", dev_name);
	return 0;
}

static int ubagg_cmd_create_dev(struct ubagg_cmd_hdr *hdr)
{
	struct ubagg_create_dev_arg arg;
	int ret;

	if (hdr->args_len != sizeof(struct ubagg_create_dev_arg)) {
		ubagg_log_err("create dev, args_len invalid: %u\n",
				  hdr->args_len);
		return -EINVAL;
	}

	ret = copy_from_user(&arg, (void __user *)hdr->args_addr, hdr->args_len);
	if (ret != 0) {
		ubagg_log_err("copy_from_user fail.\n");
		return -EFAULT;
	}

	ret = ubagg_create_dev(arg.in.dev_name, &arg.in.agg_eid);
	if (ret != 0) {
		ubagg_log_err("ubagg_create_dev failed, ret:%d\n", ret);
		return ret;
	}

	return 0;
}

static int ubagg_delete_dev(const union ubcore_eid *agg_eid)
{
	struct ubagg_device *dev;

	if (is_eid_empty(agg_eid->raw)) {
		ubagg_log_err("agg_eid is empty\n");
		return -EINVAL;
	}

	dev = ubagg_get_device_by_eid(agg_eid);
	if (dev == NULL) {
		ubagg_log_err("ubagg dev not exist by agg eid: " EID_FMT "\n",
							EID_RAW_ARGS(agg_eid->raw));
		return -ENODEV;
	}

	if (!ubagg_remove_dev_from_list(dev)) {
		ubagg_put_device(dev);
		return -ENODEV;
	}
	ubagg_unregister_device(dev);

	ubagg_log_notice("Finish to delete ubagg device: %s.\n",
		dev->master_dev_name);

	ubagg_put_device(dev);

	return 0;
}

static int ubagg_cmd_delete_dev(struct ubagg_cmd_hdr *hdr)
{
	struct ubagg_delete_dev_arg arg;
	int ret;

	if (hdr->args_len != sizeof(struct ubagg_delete_dev_arg)) {
		ubagg_log_err("delete dev, args_len invalid: %u\n",
				  hdr->args_len);
		return -EINVAL;
	}

	ret = copy_from_user(&arg, (void __user *)hdr->args_addr, hdr->args_len);
	if (ret != 0) {
		ubagg_log_err("copy_from_user fail.\n");
		return -EFAULT;
	}

	ret = ubagg_delete_dev(&arg.in.agg_eid);
	if (ret != 0) {
		ubagg_log_err("ubagg_delete_dev failed: %d\n", ret);
		return ret;
	}

	return 0;
}

static int ubagg_get_dev_name(struct ubagg_get_dev_name_arg *arg)
{
	struct ubcore_device *dev = NULL;

	if (is_eid_empty(arg->in.eid.raw)) {
		ubagg_log_err("Invalid get_dev_name param\n");
		return -EINVAL;
	}

	dev = ubcore_get_device_by_eid(&arg->in.eid, UBCORE_TRANSPORT_UB);
	if (dev == NULL) {
		ubagg_log_info("no ubcore dev for bonding eid: " EID_FMT "\n",
					  EID_RAW_ARGS(arg->in.eid.raw));
		return -ENODEV;
	}

	(void)strscpy(arg->out.dev_name, dev->dev_name, UBAGG_MAX_DEV_NAME_LEN);

	ubcore_put_device(dev);
	return 0;
}

static int ubagg_cmd_get_dev_name(struct ubagg_cmd_hdr *hdr)
{
	struct ubagg_get_dev_name_arg arg;
	int ret;

	if (hdr->args_len != sizeof(struct ubagg_get_dev_name_arg)) {
		ubagg_log_err("get dev name, args_len invalid: %u\n",
				  hdr->args_len);
		return -EINVAL;
	}

	ret = copy_from_user(&arg, (void __user *)hdr->args_addr, hdr->args_len);
	if (ret != 0) {
		ubagg_log_err("copy_from_user fail.\n");
		return -EFAULT;
	}

	ret = ubagg_get_dev_name(&arg);
	if (ret != 0) {
		ubagg_log_info("ubagg_get_dev_name failed: %d\n", ret);
		return ret;
	}

	ret = copy_to_user((void __user *)hdr->args_addr, &arg, hdr->args_len);
	if (ret != 0) {
		ubagg_log_err("copy_to_user fail.\n");
		return ret;
	}

	return 0;
}

long ubagg_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct ubagg_cmd_hdr hdr;
	int ret = 0;

	if (cmd != UBAGG_CMD || !capable(CAP_NET_ADMIN)) {
		ubagg_log_err("bad ubagg ioctl cmd!");
		return -ENOIOCTLCMD;
	}

	ret = copy_from_user(&hdr, (void *)arg, sizeof(struct ubagg_cmd_hdr));
	if (ret != 0) {
		ubagg_log_err("copy from user fail, ret:%d", ret);
		return -EFAULT;
	}
	switch (hdr.command) {
	case UBAGG_CMD_SET_TOPO_INFO:
		return ubagg_cmd_set_topo_info(&hdr);
	case UBAGG_CMD_GET_TOPO_INFO:
		return ubagg_cmd_get_topo_info(&hdr);
	case UBAGG_CMD_CREATE_DEV:
		return ubagg_cmd_create_dev(&hdr);
	case UBAGG_CMD_DELETE_DEV:
		return ubagg_cmd_delete_dev(&hdr);
	case UBAGG_CMD_GET_DEV_NAME:
		return ubagg_cmd_get_dev_name(&hdr);
	default:
		ubagg_log_err("Wrong command type:%u", hdr.command);
		return -EINVAL;
	}
}

void ubagg_clear_dev_list(void)
{
	struct ubagg_device *dev = NULL;

	while ((dev = ubagg_pop_device_from_list()) != NULL) {
		ubagg_unregister_device(dev);
		ubagg_put_device(dev);
	}
}
