// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D lifecycle management
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 */

#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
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
#define UBCORE_H2D_MAX_EID_PAIR_CNT 16
#endif

#define UDMA_USER_CTL_GET_DEV_RES_RATIO 6

/* period of the eid pair re-query of every h2d device */
#define UBCORE_H2D_EID_OPS_INTERVAL_MS 10000

static LIST_HEAD(g_ubcore_h2d_ctx_list);
static DEFINE_SPINLOCK(g_ubcore_h2d_ctx_lock);

/* periodic eid pair query, see ubcore_h2d_eid_ops_all() */
static struct workqueue_struct *g_ubcore_h2d_wq;
static struct delayed_work g_ubcore_h2d_eid_ops_work;

/* per-npu routes, g_ubcore_h2d_route_table[npu_id] */
static DEFINE_SPINLOCK(g_ubcore_h2d_route_lock);
static struct ubcore_h2d_route g_ubcore_h2d_route_table[UBCORE_H2D_MAX_NPU_CNT];

/* last user of the ctx gone: detach from the registry, unregister the agent */
static void ubcore_h2d_release_context(struct kref *kref)
{
	struct ubcore_h2d_context *ctx =
		container_of(kref, struct ubcore_h2d_context, kref);

	/* last h2d release context */
	spin_lock(&g_ubcore_h2d_ctx_lock);
	list_del(&ctx->node);
	spin_unlock(&g_ubcore_h2d_ctx_lock);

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
	struct ubcore_device *dev, bool agent_live)
{
	struct ubcore_h2d_context *ctx;

	list_for_each_entry(ctx, &g_ubcore_h2d_ctx_list, node) {
		if (ctx->ub_dev == dev && (!agent_live || ctx->agent != NULL))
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
	ctx = ubcore_h2d_find_context_locked(dev, true);
	if (ctx != NULL && !kref_get_unless_zero(&ctx->kref))
		ctx = NULL;
	spin_unlock(&g_ubcore_h2d_ctx_lock);
	return ctx;
}

struct ubcore_h2d_context *ubcore_h2d_lookup_context_by_dev_any(
	struct ubcore_device *dev)
{
	struct ubcore_h2d_context *ctx;

	if (IS_ERR_OR_NULL(dev)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return NULL;
	}

	spin_lock(&g_ubcore_h2d_ctx_lock);
	ctx = ubcore_h2d_find_context_locked(dev, false);
	if (ctx != NULL && !kref_get_unless_zero(&ctx->kref))
		ctx = NULL;
	spin_unlock(&g_ubcore_h2d_ctx_lock);
	return ctx;
}

static void ubcore_h2d_eid_ops_for_all_devices(int eid_pair_idx);

/*
 * Peer admission of the h2d recv path: a GEN_DATA request (and a GEN_RESP
 * response) is only accepted when the source eid is the remote eid of an
 * h2d link served by ctx->ub_dev, i.e. the paired host of this device.
 * Requests / responses of any other fabric node are dropped.
 */
bool ubcore_h2d_remote_eid_of_dev(struct ubcore_device *ub_dev,
				  const union ubcore_eid *eid)
{
	struct ubcore_h2d_route *route;
	uint32_t i;
	bool found = false;

	if (IS_ERR_OR_NULL(ub_dev) || eid == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return false;
	}

	spin_lock(&g_ubcore_h2d_route_lock);
	for (i = 0; i < UBCORE_H2D_MAX_NPU_CNT; i++) {
		route = &g_ubcore_h2d_route_table[i];
		if (!route->valid || route->ub_dev != ub_dev)
			continue;
		if (memcmp(&route->remote_eid, eid, sizeof(*eid)) == 0) {
			found = true;
			break;
		}
	}
	spin_unlock(&g_ubcore_h2d_route_lock);
	return found;
}

struct ubcore_h2d_context *ubcore_h2d_get_context_by_npu(uint32_t npu_id,
							 union ubcore_eid *remote_eid)
{
	struct ubcore_h2d_context *ctx;
	struct ubcore_device *dev;
	struct ubcore_h2d_route *route;

	if (remote_eid == NULL || npu_id >= UBCORE_H2D_MAX_NPU_CNT) {
		ubcore_log_err_rl("Invalid h2d npu id: %u.\n", npu_id);
		return NULL;
	}

	spin_lock(&g_ubcore_h2d_route_lock);
	route = &g_ubcore_h2d_route_table[npu_id];
	if (!route->valid || route->ub_dev == NULL) {
		spin_unlock(&g_ubcore_h2d_route_lock);

		/* route not ready, refresh it once before failing */
		ubcore_h2d_eid_ops_for_all_devices((int)npu_id);

		spin_lock(&g_ubcore_h2d_route_lock);
		route = &g_ubcore_h2d_route_table[npu_id];
		if (!route->valid || route->ub_dev == NULL) {
			spin_unlock(&g_ubcore_h2d_route_lock);
			ubcore_log_err_rl("No h2d route of npu: %u.\n", npu_id);
			return NULL;
		}
	}
	/* atomic_inc, safe under the lock; keeps dev alive past the unlock */
	ubcore_get_device(route->ub_dev);
	dev = route->ub_dev;
	*remote_eid = route->remote_eid;
	spin_unlock(&g_ubcore_h2d_route_lock);

	ctx = ubcore_h2d_lookup_context_by_dev(dev);
	ubcore_put_device(dev);
	return ctx;
}


static int ubcore_h2d_add_device(struct ubcore_device *dev);
static void ubcore_h2d_stop_device(struct ubcore_device *dev, void *client_ctx);
static void ubcore_h2d_remove_device(struct ubcore_device *dev, void *client_ctx);
static void ubcore_h2d_eid_ops_all(struct work_struct *work);
static void ubcore_h2d_flush_routes_of_rmv_dev(struct ubcore_device *dev);

static struct ubcore_client g_ubcore_h2d_client = {
	.list_node = LIST_HEAD_INIT(g_ubcore_h2d_client.list_node),
	.client_name = UBCORE_H2D_MODULE_NAME,
	.add = ubcore_h2d_add_device,
	.stop = ubcore_h2d_stop_device,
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
	spin_lock_init(&ctx->write_gate.lock);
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

static void ubcore_h2d_flush_routes_of_rmv_dev(struct ubcore_device *dev)
{
	uint32_t i;

	spin_lock(&g_ubcore_h2d_route_lock);
	for (i = 0; i < UBCORE_H2D_MAX_NPU_CNT; i++) {
		struct ubcore_h2d_route *route = &g_ubcore_h2d_route_table[i];
		/* only flush the route of the removed dev */
		if (!route->valid || route->ub_dev != dev)
			continue;
		ubcore_put_device(route->ub_dev);
		route->ub_dev = NULL;
		route->local_eid = (union ubcore_eid){0};
		route->remote_eid = (union ubcore_eid){0};
		route->valid = false;
	}
	spin_unlock(&g_ubcore_h2d_route_lock);
}

static void ubcore_h2d_stop_device(struct ubcore_device *dev, void *client_ctx)
{
	struct ubcore_h2d_context *ctx = client_ctx;

	if (ctx == NULL || ctx->ub_dev != dev) {
		ubcore_log_err_rl("Invalid parameter in h2d stop.\n");
		return;
	}

	ubcore_h2d_flush_routes_of_rmv_dev(dev);
	ubcore_h2d_agent_release(ctx);
}

static void ubcore_h2d_remove_device(struct ubcore_device *dev, void *client_ctx)
{
	struct ubcore_h2d_context *ctx = client_ctx;

	if (ctx == NULL || ctx->ub_dev != dev) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return;
	}

	ubcore_h2d_flush_routes_of_rmv_dev(dev);

	ubcore_h2d_put_context(ctx);
}

/* ---------- feature opts ---------- */
struct ubcore_h2d_feature {
	int (*register_opt)(void);
	void (*unregister_opt)(void);
};

static const struct ubcore_h2d_feature g_ubcore_h2d_features[] = {
	{ ubcore_h2d_set_log_level_register_opt,
	  ubcore_h2d_set_log_level_unregister_opt },
	{ ubcore_h2d_set_ratelimit_burst_register_opt,
	  ubcore_h2d_set_ratelimit_burst_unregister_opt },
	{ ubcore_h2d_query_res_register_opt,
	  ubcore_h2d_query_res_unregister_opt },
	{ ubcore_h2d_tpid_list_register_opt,
	  ubcore_h2d_tpid_list_unregister_opt },
	{ ubcore_h2d_tpid_state_register_opt,
	  ubcore_h2d_tpid_state_unregister_opt },
	{ ubcore_h2d_tpid_reuse_register_opt,
	  ubcore_h2d_tpid_reuse_unregister_opt },
};

/* register every feature opt, unwind in reverse on failure */
static int ubcore_h2d_register_all_opts(void)
{
	uint32_t idx;
	int ret;

	for (idx = 0; idx < ARRAY_SIZE(g_ubcore_h2d_features); idx++) {
		ret = g_ubcore_h2d_features[idx].register_opt();
		if (ret != 0) {
			ubcore_log_err_rl("Failed to register h2d feature opt %u, ret: %d.\n",
				idx, ret);
			while (idx > 0) {
				idx--;
				g_ubcore_h2d_features[idx].unregister_opt();
			}
			return ret;
		}
	}
	return 0;
}

/* unregister every feature opt in reverse registration order */
static void ubcore_h2d_unregister_all_opts(void)
{
	int32_t idx;

	for (idx = (int32_t)ARRAY_SIZE(g_ubcore_h2d_features) - 1; idx >= 0; idx--)
		g_ubcore_h2d_features[idx].unregister_opt();
}

int ubcore_h2d_init(void)
{
	int ret;

	/* opts must be registered before any agent can receive requests */
	ret = ubcore_h2d_register_all_opts();
	if (ret != 0)
		return ret;

	g_ubcore_h2d_wq = alloc_workqueue("%s",
		WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM, 0, "ubcore-h2d-wq");
	if (IS_ERR_OR_NULL(g_ubcore_h2d_wq)) {
		ubcore_log_err_rl("Failed to alloc h2d workqueue.\n");
		g_ubcore_h2d_wq = NULL;
		ubcore_h2d_unregister_all_opts();
		return -ENOMEM;
	}
	INIT_DELAYED_WORK(&g_ubcore_h2d_eid_ops_work, ubcore_h2d_eid_ops_all);

	/* registers the client and creates a ctx + agent for every device */
	ret = ubcore_register_client(&g_ubcore_h2d_client);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register h2d client, ret: %d.\n", ret);
		destroy_workqueue(g_ubcore_h2d_wq);
		g_ubcore_h2d_wq = NULL;
		ubcore_h2d_unregister_all_opts();
		return ret;
	}

#ifdef MIRROR_ENABLE
	/* the work re-arms itself, see ubcore_h2d_eid_ops_all() */
	if (!queue_delayed_work(g_ubcore_h2d_wq, &g_ubcore_h2d_eid_ops_work,
				msecs_to_jiffies(UBCORE_H2D_EID_OPS_INTERVAL_MS)))
		ubcore_log_warn_rl("Failed to queue h2d eid ops work.\n");
#endif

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
	/* stop the periodic eid pair query before tearing the ctxs down */
	cancel_delayed_work_sync(&g_ubcore_h2d_eid_ops_work);
	destroy_workqueue(g_ubcore_h2d_wq);
	g_ubcore_h2d_wq = NULL;

	/* Unregisters the client and drops every ctx; the agents are
	 * unregistered with the last ctx user, before ubmad_uninit() runs. */
	ubcore_unregister_client(&g_ubcore_h2d_client);
	ubcore_h2d_flush_route_table();
	ubcore_h2d_unregister_all_opts();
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
	case -EBUSY:
		return UBCORE_H2D_STATUS_EBUSY;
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

/* cached query result of one npu_id, replayed by later queries */
struct ubcore_h2d_eid_pair_cache {
	bool valid;
	struct ubcore_h2d_eid_pair pair;
};

static DEFINE_MUTEX(g_ubcore_h2d_eid_pair_lock);
static struct ubcore_h2d_eid_pair_cache
	g_ubcore_h2d_eid_pair_cache[UBCORE_H2D_MAX_NPU_CNT];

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
	uint32_t i;

	for (i = 0; i < EID_DWORD_NUM; i++)
		bytes[i] = (uint8_t)(value >> ((EID_DWORD_NUM - i - 1) * UBCORE_H2D_BYTE2BITS));
}

static int ubcore_h2d_query_eid_pair(struct ubcore_h2d_context *ctx,
				int npu_id, struct ubcore_h2d_eid_pair *eid_pair)
{
	struct ubcore_device *dev;
	struct ubcore_h2d_eid_pair_cache *cache;
	int index = npu_id;
	struct mami_res_ration_resp *res_resp = NULL;
	struct ubcore_user_ctl uctl_data = {0};
	uint32_t i;
	int ret;

	if (IS_ERR_OR_NULL(ctx) || IS_ERR_OR_NULL(ctx->ub_dev)) {
		ubcore_log_err_rl("invalid parameter with ctx nullptr.\n");
		return -1;
	}

	dev = ctx->ub_dev;
	if (dev->ops == NULL || dev->ops->user_ctl == NULL) {
		ubcore_log_err_rl("invalid parameter with dev nullptr.\n");
		return -1;
	}

	if (eid_pair == NULL || npu_id < 0 ||
	    npu_id >= (int)UBCORE_H2D_MAX_NPU_CNT) {
		ubcore_log_err_rl("invalid parameter, npu_id: %d.\n", npu_id);
		return -EINVAL;
	}

	mutex_lock(&g_ubcore_h2d_eid_pair_lock);
	cache = &g_ubcore_h2d_eid_pair_cache[npu_id];

	/* a npu_id is queried only once: replay the cached result */
	if (cache->valid) {
		*eid_pair = cache->pair;
		mutex_unlock(&g_ubcore_h2d_eid_pair_lock);
		return 0;
	}

	res_resp = kzalloc(sizeof(*res_resp), GFP_KERNEL);
	if (res_resp == NULL) {
		mutex_unlock(&g_ubcore_h2d_eid_pair_lock);
		return -ENOMEM;
	}

	uctl_data.uctx = NULL;
	uctl_data.in.addr = (uint64_t)&index;
	uctl_data.in.len = sizeof(index);
	uctl_data.in.opcode = (uint32_t)UDMA_USER_CTL_GET_DEV_RES_RATIO;
	uctl_data.out.addr = (uint64_t)res_resp;
	uctl_data.out.len = sizeof(*res_resp);

	ret = dev->ops->user_ctl(dev, &uctl_data);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to query eid pair.\n");
		goto err;
	}

	if (res_resp->pair_num > EID_PAIR_MAX_NUM || res_resp->pair_num == 0) {
		ubcore_log_err_rl("Get mami res ration failed, eid pair num: %u, max: %u\n",
			res_resp->pair_num, EID_PAIR_MAX_NUM);
		ret = -EFAULT;
		goto err;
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

	cache->pair = *eid_pair;
	cache->valid = true;
	kfree(res_resp);
	mutex_unlock(&g_ubcore_h2d_eid_pair_lock);
	return 0;

err:
	kfree(res_resp);
	ubcore_log_err_rl("eid pair query failed, npu_id: %d, dev: %s, ret: %d.\n",
			  npu_id, dev->dev_name, ret);
	mutex_unlock(&g_ubcore_h2d_eid_pair_lock);
	return ret;
}

static bool ubcore_h2d_eid_in_dev(struct ubcore_device *dev,
				  const union ubcore_eid *eid)
{
	bool found = false;
	uint32_t idx;

	if (IS_ERR_OR_NULL(dev) || eid == NULL ||
	    IS_ERR_OR_NULL(dev->eid_table.eid_entries))
		return false;

	spin_lock(&dev->eid_table.lock);
	for (idx = 0; idx < dev->attr.dev_cap.max_eid_cnt; idx++) {
		if (dev->eid_table.eid_entries[idx].valid != true)
			continue;
		if (memcmp(&dev->eid_table.eid_entries[idx].eid, eid,
			   sizeof(union ubcore_eid)) == 0) {
			found = true;
			break;
		}
	}
	spin_unlock(&dev->eid_table.lock);
	return found;
}

void ubcore_h2d_eid_ops(struct ubcore_device *dev, int eid_pair_idx)
{
	struct ubcore_h2d_eid_pair eid_pair = {0};
	struct ubcore_h2d_context *ctx;
	struct ubcore_h2d_route *route;
	int start = 0;
	int end = (int)UBCORE_H2D_MAX_EID_PAIR_CNT;
	int i;

	if (IS_ERR_OR_NULL(dev)) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return;
	}

	ctx = ubcore_h2d_lookup_context_by_dev(dev);
	if (ctx == NULL) {
		ubcore_log_err_rl("h2d ctx not found, dev_name: %s.\n",
				  dev->dev_name);
		return;
	}

	/* a valid eid_pair_idx restricts the query to that single index */
	if (eid_pair_idx >= 0 && eid_pair_idx < end) {
		start = eid_pair_idx;
		end = eid_pair_idx + 1;
	}

	for (i = start; i < end; i++) {
		if (ubcore_h2d_query_eid_pair(ctx, i, &eid_pair) != 0)
			continue;

		/*	query dev of local eid from eid_pair */
		if (!ubcore_h2d_eid_in_dev(dev, &eid_pair.local_eid)) {
			ubcore_log_debug_rl("h2d eid pair of idx %d not of this dev.\n", i);
			continue;
		}

		if (eid_pair.dev_id < 0 ||
		    eid_pair.dev_id >= (int)UBCORE_H2D_MAX_NPU_CNT) {
			ubcore_log_err_rl("Invalid h2d npu id: %d, idx: %d.\n",
					  eid_pair.dev_id, i);
			continue;
		}

		/* add eid_pair to route list with lock */
		spin_lock(&g_ubcore_h2d_route_lock);
		route = &g_ubcore_h2d_route_table[eid_pair.dev_id];
		if (route->valid && route->ub_dev != NULL)
			ubcore_put_device(route->ub_dev);
		ubcore_get_device(dev);
		route->ub_dev = dev;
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

	}
	ubcore_h2d_put_context(ctx);
}

static void ubcore_h2d_eid_ops_for_all_devices(int eid_pair_idx)
{
	struct ubcore_h2d_context *ctx;
	struct ubcore_device **dev_list;
	uint32_t dev_cnt = 0;
	uint32_t idx = 0;
	uint32_t i;

	spin_lock(&g_ubcore_h2d_ctx_lock);
	list_for_each_entry(ctx, &g_ubcore_h2d_ctx_list, node)
		dev_cnt++;
	spin_unlock(&g_ubcore_h2d_ctx_lock);

	if (dev_cnt == 0)
		return;

	dev_list = kcalloc(dev_cnt, sizeof(*dev_list), GFP_KERNEL);
	if (dev_list == NULL) {
		ubcore_log_err_rl("Failed to alloc h2d eid ops device list.\n");
		return;
	}

	/* pin the devices so they can be used after the ctx lock is dropped */
	spin_lock(&g_ubcore_h2d_ctx_lock);
	list_for_each_entry(ctx, &g_ubcore_h2d_ctx_list, node) {
		if (idx == dev_cnt)
			break;
		/* skip devices whose h2d agent has been torn down by .stop */
		if (ctx->agent == NULL)
			continue;
		ubcore_get_device(ctx->ub_dev);
		dev_list[idx++] = ctx->ub_dev;
	}
	spin_unlock(&g_ubcore_h2d_ctx_lock);

	for (i = 0; i < idx; i++) {
		ubcore_h2d_eid_ops(dev_list[i], eid_pair_idx);
		ubcore_put_device(dev_list[i]);
	}
	kfree(dev_list);
}

static void ubcore_h2d_eid_ops_all(struct work_struct *work)
{
	ubcore_h2d_eid_ops_for_all_devices(UBCORE_H2D_MAX_EID_PAIR_CNT);

	/* stop re-arming once the route of npu 0 has been resolved */
	spin_lock(&g_ubcore_h2d_route_lock);
	if (g_ubcore_h2d_route_table[0].valid) {
		spin_unlock(&g_ubcore_h2d_route_lock);
		return;
	}
	spin_unlock(&g_ubcore_h2d_route_lock);

	/* the delayed work re-arms itself to run periodically */
	queue_delayed_work(g_ubcore_h2d_wq, &g_ubcore_h2d_eid_ops_work,
			   msecs_to_jiffies(UBCORE_H2D_EID_OPS_INTERVAL_MS));
}
