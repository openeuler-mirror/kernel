// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D lifecycle management
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Implement context registry and client callbacks
 * History: 2026-11-06: Inline the comm init / uninit opt registration
 * History: 2026-11-06: Host ubcore_h2d_errno_to_status beside its inverse
 * History: 2026-11-06: Remove ubcore_h2d_bind_context (no callers)
 * History: 2026-11-06: Add the per-npu route table
 */

#include <linux/errno.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <ub/urma/ubcore_uapi.h>

#include "ubcore_log.h"
#include "ubcore_priv.h"
#include "ubcore_main_ue_eid.h"
#include "ubcore_h2d.h"
#include "ubcore_h2d_types.h"

#define UBCORE_H2D_MODULE_NAME "ubcore_h2d"

#ifdef MIRROR_ENABLE
#define UBCORE_H2D_MAX_EID_PAIR_CNT 1
#else
#define UBCORE_H2D_MAX_EID_PAIR_CNT 8
#endif

#define UDMA_USER_CTL_GET_DEV_RES_RATIO 6

static LIST_HEAD(g_ubcore_h2d_ctx_list);
static DEFINE_SPINLOCK(g_ubcore_h2d_ctx_lock);

/* per-npu routes, g_ubcore_h2d_route_table[npu_id] */
static DEFINE_SPINLOCK(g_ubcore_h2d_route_lock);
static struct ubcore_h2d_route g_ubcore_h2d_route_table[UBCORE_H2D_MAX_NPU_CNT];

/* last user of the ctx gone: unregister the agent and free */
static void ubcore_h2d_release_context(struct kref *kref)
{
	struct ubcore_h2d_context *ctx =
		container_of(kref, struct ubcore_h2d_context, kref);

	/* Unregister the agent only here, never in the device remove callback:
	 * in-flight users still hold a kref and must reach a registered agent. */
	ubcore_h2d_agent_release(ctx);
	ubcore_put_device(ctx->ub_dev);
	kfree(ctx);
}

void ubcore_h2d_put_context(struct ubcore_h2d_context *ctx)
{
	if (IS_ERR_OR_NULL(ctx))
		return;

	kref_put(&ctx->kref, ubcore_h2d_release_context);
}

static struct ubcore_h2d_context *ubcore_h2d_find_context_locked(
	struct ubcore_device *dev)
{
	struct ubcore_h2d_context *ctx;

	list_for_each_entry(ctx, &g_ubcore_h2d_ctx_list, node) {
		if (ctx->ub_dev == dev)
			return ctx;
	}
	return NULL;
}

/* internal: get a kref'd ctx by device, used by the ubmad recv path */
struct ubcore_h2d_context *ubcore_h2d_lookup_context_by_dev(struct ubcore_device *dev)
{
	struct ubcore_h2d_context *ctx;

	if (IS_ERR_OR_NULL(dev)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return NULL;
	}

	spin_lock(&g_ubcore_h2d_ctx_lock);
	ctx = ubcore_h2d_find_context_locked(dev);
	if (ctx != NULL)
		kref_get(&ctx->kref);
	spin_unlock(&g_ubcore_h2d_ctx_lock);
	return ctx;
}

static int ubcore_h2d_add_device(struct ubcore_device *dev);
static void ubcore_h2d_remove_device(struct ubcore_device *dev, void *client_ctx);

static struct ubcore_client g_ubcore_h2d_client = {
	.list_node = LIST_HEAD_INIT(g_ubcore_h2d_client.list_node),
	.client_name = UBCORE_H2D_MODULE_NAME,
	.add = ubcore_h2d_add_device,
	.remove = ubcore_h2d_remove_device,
};

static int ubcore_h2d_add_device(struct ubcore_device *dev)
{
	struct ubcore_h2d_context *ctx;
	int ret;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (ctx == NULL)
		return -ENOMEM;

	kref_init(&ctx->kref);
	INIT_LIST_HEAD(&ctx->node);
	atomic_set(&ctx->write_gate.held, 0);
	ubcore_get_device(dev);
	ctx->ub_dev = dev;

	ret = ubcore_h2d_agent_init(ctx);
	if (ret != 0)
		goto put_dev;

	spin_lock(&g_ubcore_h2d_ctx_lock);
	list_add_tail(&ctx->node, &g_ubcore_h2d_ctx_list);
	spin_unlock(&g_ubcore_h2d_ctx_lock);

	ubcore_set_client_ctx_data(dev, &g_ubcore_h2d_client, ctx);

	ubcore_log_info_rl("h2d ctx created for dev.\n");
	return 0;

put_dev:
	ubcore_put_device(dev);
	kfree(ctx);
	return ret;
}

static void ubcore_h2d_remove_device(struct ubcore_device *dev, void *client_ctx)
{
	struct ubcore_h2d_context *ctx = client_ctx;

	if (ctx == NULL || ctx->ub_dev != dev) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return;
	}

	/* Detach from the registry first; in-flight users keep their kref and
	 * the agent goes away with the last one (ubcore_h2d_release_context). */
	spin_lock(&g_ubcore_h2d_ctx_lock);
	list_del(&ctx->node);
	spin_unlock(&g_ubcore_h2d_ctx_lock);

	ubcore_h2d_put_context(ctx);
}

int ubcore_h2d_init(void)
{
	int ret;

	/* opts must be registered before any agent can receive requests */
	ret = ubcore_h2d_set_log_level_register_opt();
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register set_log_level opt, ret: %d.\n", ret);
		return ret;
	}

	/* registers the client and creates a ctx + agent for every device */
	ret = ubcore_register_client(&g_ubcore_h2d_client);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register h2d client, ret: %d.\n", ret);
		ubcore_h2d_set_log_level_unregister_opt();
		return ret;
	}

	ubcore_log_info_rl("ubcore h2d init success.\n");
	return 0;
}

static void ubcore_h2d_flush_route_table(void)
{
	uint32_t i;

	spin_lock(&g_ubcore_h2d_route_lock);
	for (i = 0; i < UBCORE_H2D_MAX_NPU_CNT; i++) {
		struct ubcore_h2d_route *route = &g_ubcore_h2d_route_table[i];

		if (!route->valid)
			continue;
		if (route->ub_dev != NULL)
			ubcore_put_device(route->ub_dev);
		route->ub_dev = NULL;
		route->local_eid = (union ubcore_eid){0};
		route->remote_eid = (union ubcore_eid){0};
		route->valid = false;
	}
	spin_unlock(&g_ubcore_h2d_route_lock);
}

void ubcore_h2d_uninit(void)
{
	/* Unregisters the client and drops every ctx; the agents are
	 * unregistered with the last ctx user, before ubmad_uninit() runs. */
	ubcore_unregister_client(&g_ubcore_h2d_client);
	ubcore_h2d_flush_route_table();
	ubcore_h2d_set_log_level_unregister_opt();
	ubcore_log_info_rl("ubcore h2d exits.\n");
}

uint32_t ubcore_h2d_errno_to_status(int err)
{
	switch (err) {
	case 0:
		return UBCORE_H2D_STATUS_OK;
	case -EINVAL:
		return UBCORE_H2D_STATUS_EINVAL;
	case -ENODEV:
		return UBCORE_H2D_STATUS_ENODEV;
	case -ENOMEM:
	case -ENOSPC:
		return UBCORE_H2D_STATUS_ENOSPC;
	case -EMSGSIZE:
		return UBCORE_H2D_STATUS_EMSGSIZE;
	case -EOPNOTSUPP:
		return UBCORE_H2D_STATUS_ENOTSUP;
	default:
		return UBCORE_H2D_STATUS_EIO;
	}
}

int ubcore_h2d_status_to_errno(uint32_t status)
{
	switch (status) {
	case UBCORE_H2D_STATUS_OK:
		return 0;
	case UBCORE_H2D_STATUS_EINVAL:
		return -EINVAL;
	case UBCORE_H2D_STATUS_ENODEV:
		return -ENODEV;
	case UBCORE_H2D_STATUS_EBUSY:
		return -EBUSY;
	case UBCORE_H2D_STATUS_EAGAIN:
		return -EAGAIN;
	case UBCORE_H2D_STATUS_EMSGSIZE:
		return -EMSGSIZE;
	case UBCORE_H2D_STATUS_ETIMEDOUT:
		return -ETIMEDOUT;
	case UBCORE_H2D_STATUS_ENOSPC:
		return -ENOSPC;
	case UBCORE_H2D_STATUS_EPROTO:
		return -EPROTO;
	case UBCORE_H2D_STATUS_ENOTSUP:
		return -EOPNOTSUPP;
	case UBCORE_H2D_STATUS_EIO:
		return -EIO;
	default:
		return -EPROTO;
	}
}

/* ---------- route info ---------- */

#define EID_DWORD_NUM 4
#define EID_PAIR_MAX_NUM 8
#define UBCORE_H2D_BYTE2BITS 8

struct ubcore_h2d_eid_pair {
	union ubcore_eid local_eid;
	union ubcore_eid remote_eid;
	int dev_id;
};

struct mami_res_ration_resp {
	uint32_t bus_inst_eid[EID_DWORD_NUM];
	uint32_t phy_devid;
	uint32_t phy_slotid;
	uint32_t pair_num;
	uint32_t d2d_eid[EID_DWORD_NUM];

	struct {
		uint32_t local_eid[EID_DWORD_NUM];
		uint32_t remote_eid[EID_DWORD_NUM];
		uint32_t flag : 16;
		uint32_t hop : 4;
		uint32_t resv;
	} eid_pairs[EID_PAIR_MAX_NUM];
};

static void ubcore_h2d_uint32_to_bytes(uint32_t value, uint8_t *bytes)
{
	for (int i = 0; i < EID_DWORD_NUM; i++)
		bytes[0] = (uint8_t)(value >> ((EID_DWORD_NUM - i - 1) * UBCORE_H2D_BYTE2BITS));
}

static int ubcore_h2d_query_eid_pair(struct ubcore_device *dev,
					int npu_id, struct ubcore_h2d_eid_pair *eid_pair)
{
	int index = npu_id;
	struct mami_res_ration_resp *res_resp = NULL;
	struct ubcore_user_ctl uctl_data = {0};
	uint32_t i;
	int ret;

	if (dev == NULL || dev->ops == NULL || dev->ops->user_ctl == NULL) {
		ubcore_log_err_rl("invalid parameter with dev nullptr.\n");
		return -1;
	}

	res_resp = kzalloc(sizeof(*res_resp), GFP_KERNEL);
	if (res_resp == NULL)
		return -ENOMEM;

	uctl_data.uctx = NULL;
	uctl_data.in.addr = (uint64_t)&index;
	uctl_data.in.len = sizeof(index);
	uctl_data.in.opcode = (uint32_t)UDMA_USER_CTL_GET_DEV_RES_RATIO;
	uctl_data.out.addr = (uint64_t)res_resp;
	uctl_data.out.len = sizeof(*res_resp);

	ret = dev->ops->user_ctl(dev, &uctl_data);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to query eid pair.\n");
		kfree(res_resp);
		return ret;
	}

	if (res_resp->pair_num > EID_PAIR_MAX_NUM || res_resp->pair_num == 0) {
		ubcore_log_err_rl("Get mami res ration failed, eid pair num: %u, max: %u\n",
			res_resp->pair_num, EID_PAIR_MAX_NUM);
		kfree(res_resp);
		return -EFAULT;
	}

	for (i = 0; i < EID_DWORD_NUM; i++) {
		ubcore_h2d_uint32_to_bytes(
			res_resp->eid_pairs[0].local_eid[EID_DWORD_NUM - i - 1],
			&eid_pair->local_eid.raw[i * EID_DWORD_NUM]);
		ubcore_h2d_uint32_to_bytes(
			res_resp->eid_pairs[0].remote_eid[EID_DWORD_NUM - i - 1],
			&eid_pair->remote_eid.raw[i * EID_DWORD_NUM]);
	}
	eid_pair->dev_id = npu_id;
	kfree(res_resp);
	return 0;
}

void ubcore_h2d_eid_ops(struct ubcore_device *dev)
{
	struct ubcore_h2d_eid_pair eid_pair = {0};
	struct ubcore_device *local_dev;
	struct ubcore_h2d_route *route;
	int i;

	if (IS_ERR_OR_NULL(dev)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return;
	}

	for (i = 0; i < UBCORE_H2D_MAX_EID_PAIR_CNT; i++) {
		if (ubcore_h2d_query_eid_pair(dev, i, &eid_pair) != 0)
			continue;

		/* query dev of local eid from eid_pair */
		local_dev = ubcore_find_device(&eid_pair.local_eid,
					       dev->transport_type);
		if (local_dev == NULL) {
			ubcore_log_err_rl("Failed to find dev of h2d local eid, idx: %d.\n", i);
			continue;
		}

		if (eid_pair.dev_id < 0 ||
		    eid_pair.dev_id >= (int)UBCORE_H2D_MAX_NPU_CNT) {
			ubcore_log_err_rl("Invalid h2d npu id: %d, idx: %d.\n",
					  eid_pair.dev_id, i);
			ubcore_put_device(local_dev);
			continue;
		}

		/* add eid_pair to route list with lock */
		spin_lock(&g_ubcore_h2d_route_lock);
		route = &g_ubcore_h2d_route_table[eid_pair.dev_id];
		if (route->valid && route->ub_dev != NULL)
			ubcore_put_device(route->ub_dev);
		ubcore_get_device(local_dev);
		route->ub_dev = local_dev;
		route->local_eid = eid_pair.local_eid;
		route->remote_eid = eid_pair.remote_eid;
		route->valid = true;
		spin_unlock(&g_ubcore_h2d_route_lock);

		/* add both local and remote eid from eid_pair to main_ue_eid,
		 * each eid serving as its own main_ue_eid */
		if (ubcore_insert_main_ue_eid(&eid_pair.local_eid,
					      &eid_pair.local_eid) != 0)
			ubcore_log_err_rl("Failed to insert h2d local eid, idx: %d.\n", i);
		if (ubcore_insert_main_ue_eid(&eid_pair.remote_eid,
					      &eid_pair.remote_eid) != 0)
			ubcore_log_err_rl("Failed to insert h2d remote eid, idx: %d.\n", i);

		ubcore_put_device(local_dev);
	}
}
