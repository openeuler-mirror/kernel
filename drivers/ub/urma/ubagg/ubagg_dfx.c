// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 *
 * Description: ubagg dfx support
 */

#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "ubagg_dfx.h"
#include "ubagg_log.h"
#include "ubagg_types.h"

static struct xarray *ubagg_get_res_xa(struct ubagg_device *ubagg_dev,
				       enum ubagg_show_res_type res_type)
{
	switch (res_type) {
	case UBAGG_SHOW_RES_JETTY:
		return &ubagg_dev->jetty_xa;
	case UBAGG_SHOW_RES_JFR:
		return &ubagg_dev->jfr_xa;
	case UBAGG_SHOW_RES_JFS:
		return &ubagg_dev->jfs_xa;
	case UBAGG_SHOW_RES_JFC:
		return &ubagg_dev->jfc_xa;
	case UBAGG_SHOW_RES_SEG:
		return &ubagg_dev->seg_xa;
	default:
		return NULL;
	}
}

static int ubagg_get_show_res_size(enum ubagg_show_res_type res_type,
				   size_t *out_size)
{
	switch (res_type) {
	case UBAGG_SHOW_RES_JETTY:
	case UBAGG_SHOW_RES_JFR:
		*out_size = sizeof(struct ubagg_jetty_exchange_info);
		return 0;
	case UBAGG_SHOW_RES_JFS:
	case UBAGG_SHOW_RES_JFC:
		*out_size = sizeof(struct ubagg_jetty_id) * UBAGG_DEV_MAX_NUM;
		return 0;
	case UBAGG_SHOW_RES_SEG:
		*out_size = sizeof(struct ubagg_seg_exchange_info);
		return 0;
	default:
		return -EINVAL;
	}
}

static int ubagg_list_v2p_res(struct ubagg_device *ubagg_dev,
			      const struct ubagg_show_res *req,
			      struct ubagg_cmd_v2p_res *arg)
{
	struct xarray *xa;
	unsigned long index;
	void *entry;
	uint32_t *id_buf;
	uint32_t count = 0;
	uint32_t cap;

	xa = ubagg_get_res_xa(ubagg_dev, req->res_type);
	if (!xa) {
		ubagg_log_err("unsupported res_type: %u\n", req->res_type);
		return -EINVAL;
	}

	xa_lock(xa);
	xa_for_each(xa, index, entry)
		count++;
	xa_unlock(xa);

	if (count == 0) {
		arg->out.len = 0;
		return 0;
	}

	cap = count;
	id_buf = kvmalloc_array(cap, sizeof(*id_buf), GFP_KERNEL);
	if (id_buf == NULL)
		return -ENOMEM;

	count = 0;
	xa_lock(xa);
	xa_for_each(xa, index, entry) {
		if (count == cap) {
			xa_unlock(xa);
			kvfree(id_buf);
			return -EAGAIN;
		}
		id_buf[count++] = index;
	}
	xa_unlock(xa);

	if (arg->out.addr != 0 &&
	    copy_to_user((void __user *)(uintptr_t)arg->out.addr, id_buf,
			 count * sizeof(*id_buf)) != 0) {
		kvfree(id_buf);
		return -EFAULT;
	}

	arg->out.len = count * sizeof(*id_buf);
	kvfree(id_buf);
	return 0;
}

static void ubagg_hide_v2p_res_va(enum ubagg_show_res_type res_type, void *data_buf)
{
	struct ubagg_seg_exchange_info *seg_info;
	struct ubagg_jetty_exchange_info *jetty_info;
	uint32_t i;

	switch (res_type) {
	case UBAGG_SHOW_RES_SEG:
		seg_info = data_buf;
		break;
	case UBAGG_SHOW_RES_JETTY:
	case UBAGG_SHOW_RES_JFR:
		jetty_info = data_buf;
		seg_info = &jetty_info->health_check_seg;
		break;
	default:
		return;
	}

	for (i = 0; i < UBAGG_DEV_MAX_NUM; i++)
		seg_info->slaves[i].ubva.va = 0;
}

static int ubagg_show_v2p_res(struct ubagg_device *ubagg_dev,
			      const struct ubagg_show_res *res,
			      struct ubagg_cmd_v2p_res *arg)
{
	struct xarray *xa;
	void *entry;
	void *data_buf;
	uint32_t id = res->jetty_id.id;
	size_t out_size = 0;
	int ret;

	xa = ubagg_get_res_xa(ubagg_dev, res->res_type);
	ret = ubagg_get_show_res_size(res->res_type, &out_size);
	if (!xa || ret != 0) {
		ubagg_log_err("unsupported res_type: %u\n", res->res_type);
		return -EINVAL;
	}

	data_buf = kvzalloc(out_size, GFP_KERNEL);
	if (data_buf == NULL)
		return -ENOMEM;

	xa_lock(xa);
	entry = xa_load(xa, id);
	if (!entry) {
		xa_unlock(xa);
		kvfree(data_buf);
		return -ENOENT;
	}
	switch (res->res_type) {
	case UBAGG_SHOW_RES_JETTY:
		memcpy(data_buf, &((struct ubagg_jetty *)entry)->ex_info, out_size);
		break;
	case UBAGG_SHOW_RES_JFR:
		memcpy(data_buf, &((struct ubagg_jfr *)entry)->ex_info, out_size);
		break;
	case UBAGG_SHOW_RES_JFS:
		memcpy(data_buf, ((struct ubagg_jfs *)entry)->slaves, out_size);
		break;
	case UBAGG_SHOW_RES_JFC:
		memcpy(data_buf, ((struct ubagg_jfc *)entry)->slaves, out_size);
		break;
	case UBAGG_SHOW_RES_SEG:
		memcpy(data_buf, &((struct ubagg_seg *)entry)->ex_info, out_size);
		break;
	default:
		xa_unlock(xa);
		kvfree(data_buf);
		return -EINVAL;
	}
	xa_unlock(xa);

	/* Match ordinary device DFX: hide addresses only in the output snapshot. */
	ubagg_hide_v2p_res_va(res->res_type, data_buf);

	if (arg->out.addr != 0 &&
	    copy_to_user((void __user *)(uintptr_t)arg->out.addr, data_buf,
			 out_size) != 0) {
		kvfree(data_buf);
		return -EFAULT;
	}

	arg->out.len = (uint32_t)out_size;
	kvfree(data_buf);
	return 0;
}

int ubagg_query_v2p_res(struct ubagg_device *ubagg_dev,
			struct ubagg_cmd_v2p_res *arg)
{
	struct ubagg_show_res res = { 0 };

	if (ubagg_dev == NULL || arg == NULL)
		return -EINVAL;

	if (arg->in.type >= UBAGG_SHOW_RES_MAX) {
		ubagg_log_err("unsupported query_v2p_res type: %u\n",
			      arg->in.type);
		return -EINVAL;
	}

	res.res_type = (enum ubagg_show_res_type)arg->in.type;
	res.jetty_id.id = arg->in.key;
	if (arg->in.key_cnt == 0)
		return ubagg_list_v2p_res(ubagg_dev, &res, arg);

	return ubagg_show_v2p_res(ubagg_dev, &res, arg);
}
