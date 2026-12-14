// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ubagg kernel module
 * Author: Weicheng Zhang
 * Create: 2025-8-6
 * Note:
 * History: 2025-8-6: Create file
 */

#include <linux/slab.h>
#include "ubagg_log.h"
#include "ubagg_topo_info.h"
#include "ubagg_connect.h"
#include "ubagg_seg.h"

struct ubagg_import_seg_udata {
	/*
	 * Hacky: The seg has different sizes in user mode and kernel mode
	 * so the offset can only be resolved using a fixed length.
	 */
	char peer_p_seg[960];
	bool connected[UBAGG_DEV_MAX_NUM][UBAGG_DEV_MAX_NUM];
};

static int parse_ue_idx_from_udata(struct ubcore_udata *udata, uint32_t *ue_idx)
{
	unsigned long byte;

	if (!udata->udrv_data->in_addr ||
	    udata->udrv_data->in_len < sizeof(*ue_idx)) {
		ubagg_log_err("invalid udata in_addr or in_len:%u.\n",
			      udata->udrv_data->in_len);
		return -EINVAL;
	}

	byte = copy_from_user(
		ue_idx, (void __user *)(uintptr_t)udata->udrv_data->in_addr,
		sizeof(*ue_idx));
	if (byte != 0) {
		ubagg_log_err("failed to copy ue_idx from user, byte:%lu.\n",
			      byte);
		return -EFAULT;
	}

	if (*ue_idx >= IODIE_NUM) {
		ubagg_log_err("invalid ue_idx:%u.\n", *ue_idx);
		return -EINVAL;
	}

	return 0;
}

static int write_seg_udata(struct ubcore_target_seg_cfg *cfg,
			   struct ubcore_udata *udata,
			   const struct ubagg_seg_exchange_info *seg_ex_info)
{
	struct ubagg_import_seg_udata *udata_typed;
	bool connected[UBAGG_DEV_MAX_NUM][UBAGG_DEV_MAX_NUM] = { 0 };
	int ret;

	ret = find_linked_port(&cfg->seg.ubva.eid, connected);
	if (ret != 0) {
		ubagg_log_err("Failed to find linked port\n");
		return ret;
	}
	udata_typed =
		(struct ubagg_import_seg_udata *)udata->udrv_data->out_addr;
	if (udata->udrv_data->out_len < sizeof(struct ubagg_import_seg_udata)) {
		ubagg_log_err("Invalid udrv_data out_len: %u.\n",
			      udata->udrv_data->out_len);
		return -EINVAL;
	}

	ret = copy_to_user((void __user *)udata_typed->peer_p_seg,
			   seg_ex_info->slaves, sizeof(seg_ex_info->slaves));
	if (ret != 0) {
		ubagg_log_err("Failed to copy seg info to user, ret:%d", ret);
		return -EFAULT;
	}

	ret = copy_to_user((void __user *)udata_typed->connected,
			   (void *)connected, sizeof(udata_typed->connected));
	if (ret != 0) {
		ubagg_log_err("Failed to copy to user, ret:%d", ret);
		return -EFAULT;
	}
	return 0;
}

int ubagg_unregister_seg(struct ubcore_target_seg *seg)
{
	struct ubagg_seg *seg_node;
	struct ubagg_device *ubagg_dev = NULL;

	if (!seg || !seg->ub_dev) {
		ubagg_log_err("Invalid param.\n");
		return -EINVAL;
	}

	ubagg_dev = to_ubagg_dev(seg->ub_dev);
	seg_node = container_of(seg, struct ubagg_seg, base);
	xa_erase(&ubagg_dev->seg_xa, seg->seg.token_id);
	kfree(seg_node);
	return 0;
}

struct ubcore_target_seg *ubagg_register_seg(struct ubcore_device *dev,
					     struct ubcore_seg_cfg *cfg,
					     struct ubcore_udata *udata)
{
	struct ubagg_device *ubagg_dev;
	struct ubagg_seg *seg_node;
	int ret;

	if (!dev || !cfg || !udata || !udata->udrv_data) {
		ubagg_log_err("Invalid param.\n");
		return ERR_PTR(-EINVAL);
	}

	ubagg_dev = to_ubagg_dev(dev);
	seg_node = kzalloc(sizeof(*seg_node), GFP_KERNEL);
	if (!seg_node)
		return ERR_PTR(-ENOMEM);

	seg_node->token_value = cfg->token_value;
	seg_node->token_value_valid = cfg->flag.bs.token_policy != UBCORE_TOKEN_NONE;
	seg_node->base.ub_dev = dev;
	seg_node->base.uctx = udata->uctx;
	if (udata->udrv_data->in_len > sizeof(seg_node->ex_info) ||
	    (udata->udrv_data->in_addr == 0 && udata->udrv_data->in_len != 0)) {
		ubagg_log_err("invalid udrv_data in_addr or in_len.\n");
		ret = -EINVAL;
		goto free_seg;
	}
	ret = copy_from_user(&seg_node->ex_info,
			     (void __user *)udata->udrv_data->in_addr,
			     udata->udrv_data->in_len);
	if (ret != 0) {
		ubagg_log_err("Fail to copy data from user space, ret:%d.\n",
			      ret);
		ret = -EFAULT;
		goto free_seg;
	}

	ret = xa_alloc(&ubagg_dev->seg_xa, &seg_node->base.seg.token_id,
		       seg_node, xa_limit_16b, GFP_KERNEL);
	if (ret)
		goto free_seg;
	return &seg_node->base;

free_seg:
	kfree(seg_node);
	return ERR_PTR(ret);
}

struct ubcore_target_seg *ubagg_import_seg(struct ubcore_device *dev,
					   struct ubcore_target_seg_cfg *cfg,
					   struct ubcore_udata *udata)
{
	struct ubagg_device *ubagg_dev = to_ubagg_dev(dev);
	struct ubagg_seg_exchange_info seg_ex_info = { 0 };
	struct ubcore_target_seg *tseg;
	uint32_t ue_idx;
	int ret;

	if (ubagg_dev == NULL || cfg == NULL || udata == NULL ||
	    udata->uctx == NULL || udata->udrv_data == NULL) {
		ubagg_log_err("Invalid param");
		return NULL;
	}

	ret = parse_ue_idx_from_udata(udata, &ue_idx);
	if (ret != 0) {
		ubagg_log_err("Failed to parse udata, ret:%d\n", ret);
		return ERR_PTR(ret);
	}

	ret = ubagg_connect_xchg_seg(cfg, ue_idx, dev, &seg_ex_info);
	if (ret) {
		ubagg_log_err_rl("Failed to exchange udata on seg import: %d\n", ret);
		return ERR_PTR(ret);
	}

	ret = write_seg_udata(cfg, udata, &seg_ex_info);
	if (ret != 0) {
		ubagg_log_err("Failed to fill udata, ret:%d\n", ret);
		return ERR_PTR(ret);
	}

	tseg = kzalloc(sizeof(struct ubcore_target_seg), GFP_KERNEL);
	if (tseg == NULL)
		return NULL;

	return tseg;
}

int ubagg_unimport_seg(struct ubcore_target_seg *tseg)
{
	if (tseg == NULL || tseg->ub_dev == NULL || tseg->uctx == NULL) {
		ubagg_log_err("Invalid param");
		return -EINVAL;
	}

	kfree(tseg);
	return 0;
}
