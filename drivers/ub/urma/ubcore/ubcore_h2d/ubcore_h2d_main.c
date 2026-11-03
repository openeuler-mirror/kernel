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
 */

#include <linux/errno.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <ub/urma/ubcore_uapi.h>

#include "ubcore_log.h"
#include "ubcore_priv.h"
#include "ubcore_h2d_types.h"

#define UBCORE_H2D_MODULE_NAME "ubcore_h2d"

static LIST_HEAD(g_ubcore_h2d_ctx_list);
static DEFINE_SPINLOCK(g_ubcore_h2d_ctx_lock);

/* last user of the ctx gone: unregister the agent and free */
static void ubcore_h2d_release_context(struct kref *kref)
{
	struct ubcore_h2d_context *ctx =
		container_of(kref, struct ubcore_h2d_context, kref);

	/* Unregister the agent only here, never in the device remove callback:
	 * in-flight senders and queued recv works still hold a ctx kref and
	 * must be able to reach a registered agent until they are done. */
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

struct ubcore_h2d_context *ubcore_h2d_get_context_by_devid(uint32_t devid)
{
	struct ubcore_h2d_context *ctx;

	if (devid == UBCORE_H2D_DEVID_INVALID) {
		ubcore_log_err_rl("Invalid devid: %u.\n", devid);
		return NULL;
	}

	spin_lock(&g_ubcore_h2d_ctx_lock);
	list_for_each_entry(ctx, &g_ubcore_h2d_ctx_list, node) {
		if (ctx->peer_valid && ctx->devid == devid) {
			kref_get(&ctx->kref);
			spin_unlock(&g_ubcore_h2d_ctx_lock);
			return ctx;
		}
	}
	spin_unlock(&g_ubcore_h2d_ctx_lock);

	ubcore_log_err_rl("Failed to find h2d ctx of devid: %u.\n", devid);
	return NULL;
}

int ubcore_h2d_bind_context(struct ubcore_device *dev, uint32_t devid,
			    const union ubcore_eid *peer_eid)
{
	struct ubcore_h2d_context *ctx;

	if (IS_ERR_OR_NULL(dev) || IS_ERR_OR_NULL(peer_eid) ||
	    devid == UBCORE_H2D_DEVID_INVALID) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	spin_lock(&g_ubcore_h2d_ctx_lock);
	ctx = ubcore_h2d_find_context_locked(dev);
	if (ctx == NULL) {
		spin_unlock(&g_ubcore_h2d_ctx_lock);
		ubcore_log_err_rl("Failed to find h2d ctx of dev.\n");
		return -ENODEV;
	}
	ctx->devid = devid;
	ctx->peer_eid = *peer_eid;
	ctx->peer_valid = true;
	spin_unlock(&g_ubcore_h2d_ctx_lock);

	ubcore_log_info_rl("Bind h2d ctx to devid: %u.\n", devid);
	return 0;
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
	ctx->devid = UBCORE_H2D_DEVID_INVALID;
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

	/* Detach from the registry first so no new user can find the ctx.
	 * In-flight users keep their kref; the agent is unregistered when
	 * the last one is gone (ubcore_h2d_release_context). */
	spin_lock(&g_ubcore_h2d_ctx_lock);
	list_del(&ctx->node);
	spin_unlock(&g_ubcore_h2d_ctx_lock);

	ubcore_h2d_put_context(ctx);
}

int ubcore_h2d_init(void)
{
	int ret;

	/* comm layer first: the opts must be registered before any agent
	 * can receive requests */
	ret = ubcore_h2d_comm_init();
	if (ret != 0) {
		ubcore_log_err_rl("Failed to init h2d comm, ret: %d.\n", ret);
		return ret;
	}

	/* registers the client and creates a ctx + agent for every device */
	ret = ubcore_register_client(&g_ubcore_h2d_client);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to register h2d client, ret: %d.\n", ret);
		ubcore_h2d_comm_uninit();
		return ret;
	}

	ubcore_log_info_rl("ubcore h2d init success.\n");
	return 0;
}

void ubcore_h2d_uninit(void)
{
	/* Unregisters the client and drops every ctx: the agents are
	 * unregistered when the last ctx user is gone, strictly before
	 * ubmad_uninit() runs (ubcm_uninit) and waits for that. */
	ubcore_unregister_client(&g_ubcore_h2d_client);
	ubcore_h2d_comm_uninit();
	ubcore_log_info_rl("ubcore h2d exits.\n");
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
