// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.
 *
 * Description: ubcore jetty kernel module
 * Author: Ouyang Changchun
 * Create: 2021-11-25
 * Note:
 * History: 2021-11-25: create file
 * History: 2022-07-28: Yan Fangfang move jetty implementation here
 */

#include <linux/slab.h>
#include <linux/mm_types.h>
#include <linux/uaccess.h>
#include <linux/file.h>
#include <linux/poll.h>
#include <linux/random.h>
#include <linux/delay.h>
#include <ub/urma/ubcore_types.h>
#include <ub/urma/ubcore_uapi.h>
#include <ub/urma/ubcore_jetty.h>
#include "ub/urma/ubcore_perf.h"

#include "ubcore_connect_adapter.h"
#include "ubcore_log.h"
#include "ubcore_priv.h"
#include "ubcore_hash_table.h"
#include "ubcore_tp.h"
#include "ubcore_tp_table.h"
#include "ubcore_vtp.h"
#include "ubcore_device.h"
#include "ubcore_opt.h"

#define UBCORE_MAX_PRIORITY 15
#define UBCORE_MAX_RNR_RETRY 7
#define UBCORE_MAX_TIMEOUT_COUNT 31

const struct ubcore_opt_map g_ubcore_jfc_opt_table[] = {
	/* opt, mask, target, offset, size */
	/* ---- CFG ---- */
	{ UBCORE_JFC_DEPTH,         UBCORE_CFG_MASK,     TARGET_CFG,
		offsetof(struct ubcore_jfc_cfg, depth),        4 },

	{ UBCORE_JFC_CEQN,          UBCORE_CFG_MASK,      TARGET_CFG,
		offsetof(struct ubcore_jfc_cfg, ceqn),         4 },

	{ UBCORE_JFC_FLAG,          UBCORE_CFG_MASK,      TARGET_CFG,
		offsetof(struct ubcore_jfc_cfg, flag),         4 },

	{ UBCORE_JFC_BIND_JFCE,     UBCORE_CFG_MASK,      TARGET_CFG,
		offsetof(struct ubcore_jfc_cfg, jfc_context),   8 },

	{ UBCORE_JFC_USER_CTX,      UBCORE_CFG_MASK,      TARGET_NO_STORE, 0, 8},
	/* ---- OPT ---- */
	{ UBCORE_JFC_CQE_BASE_ADDR, UBCORE_JFC_CQE_BASE_ADDR_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfc_opt, urma_jfc_cqe_base_addr), 8 },

	{ UBCORE_JFC_ID,            UBCORE_JFC_ID_MASK,        TARGET_OPT,
		offsetof(struct ubcore_jfc_opt, urma_jfc_id),   4 },

	{ UBCORE_JFC_DB_ADDR,       UBCORE_JFC_DB_ADDR_MASK,   TARGET_OPT,
		offsetof(struct ubcore_jfc_opt, urma_jfc_db_addr), 8 },

	{ UBCORE_JFC_DB_STATUS,     UBCORE_JFC_DB_STATUS_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfc_opt, urma_jfc_db_status), 1 },

	{ UBCORE_JFC_PI,            UBCORE_JFC_PI_MASK,        TARGET_OPT,
		offsetof(struct ubcore_jfc_opt, urma_jfc_pi),   2 },

	{ UBCORE_JFC_PI_TYPE,       UBCORE_JFC_PI_TYPE_MASK,   TARGET_OPT,
		offsetof(struct ubcore_jfc_opt, urma_jfc_pi_type), 2 },

	{ UBCORE_JFC_CI,            UBCORE_JFC_CI_MASK,        TARGET_OPT,
		offsetof(struct ubcore_jfc_opt, urma_jfc_ci),   2 },
};

const size_t g_ubcore_jfc_opt_map_count = ARRAY_SIZE(g_ubcore_jfc_opt_table);

const struct ubcore_opt_map g_ubcore_jfr_opt_table[] = {
	/* opt, mask, target, offset, size */

	{ UBCORE_JFR_DEPTH,         UBCORE_CFG_MASK,     TARGET_CFG,
		offsetof(struct ubcore_jfr_cfg, depth),        4 },

	{ UBCORE_JFR_FLAG,          UBCORE_CFG_MASK,      TARGET_CFG,
		offsetof(struct ubcore_jfr_cfg, flag),         4 },

	{ UBCORE_JFR_TRANS_MODE,    UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jfr_cfg, trans_mode),         4 },

	{ UBCORE_JFR_MAX_SGE,       UBCORE_CFG_MASK,  TARGET_CFG,
		offsetof(struct ubcore_jfr_cfg, max_sge),     1 },

	{ UBCORE_JFR_MIN_RNR_TIMER, UBCORE_CFG_MASK,  TARGET_CFG,
		offsetof(struct ubcore_jfr_cfg, min_rnr_timer),     1 },

	{ UBCORE_JFR_BIND_JFC,      UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jfr_cfg, jfc), 8 },

	{ UBCORE_JFR_TOKEN_VALUE,   UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jfr_cfg, token_value), 4 },

	{ UBCORE_JFR_USER_CTX,      UBCORE_CFG_MASK, TARGET_NO_STORE, 0, 8},
	/* ---- OPT ---- */

	{ UBCORE_JFR_RQE_BASE_ADDR, UBCORE_JFR_RQE_BASE_ADDR_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfr_opt, urma_jfr_rqe_base_addr), 8 },

	{ UBCORE_JFR_ID,            UBCORE_JFR_ID_MASK,        TARGET_OPT,
		offsetof(struct ubcore_jfr_opt, urma_jfr_id),   4 },

	{ UBCORE_JFR_DB_ADDR,       UBCORE_JFR_DB_ADDR_MASK,   TARGET_OPT,
		offsetof(struct ubcore_jfr_opt, urma_jfr_db_addr), 8 },

	{ UBCORE_JFR_DB_STATUS,     UBCORE_JFR_DB_STATUS_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfr_opt, urma_jfr_db_status), 1 },

	{ UBCORE_JFR_PI,            UBCORE_JFR_PI_MASK,        TARGET_OPT,
		offsetof(struct ubcore_jfr_opt, urma_jfr_pi),   2 },

	{ UBCORE_JFR_PI_TYPE,       UBCORE_JFR_PI_TYPE_MASK,   TARGET_OPT,
		offsetof(struct ubcore_jfr_opt, urma_jfr_pi_type), 2 },

	{ UBCORE_JFR_CI,            UBCORE_JFR_CI_MASK,        TARGET_OPT,
		offsetof(struct ubcore_jfr_opt, urma_jfr_ci),   2 },
};
const size_t g_ubcore_jfr_opt_map_count = ARRAY_SIZE(g_ubcore_jfr_opt_table);

const struct ubcore_opt_map g_ubcore_jfs_opt_table[] = {
	/* opt, mask, target, offset, size */
	{ UBCORE_JFS_DEPTH,         UBCORE_CFG_MASK,     TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, depth),        4 },

	{ UBCORE_JFS_FLAG,          UBCORE_CFG_MASK,      TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, flag),         4 },

	{ UBCORE_JFS_TRANS_MODE,    UBCORE_CFG_MASK, TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, trans_mode),         4 },

	{ UBCORE_JFS_PRIORITY,    UBCORE_CFG_MASK, TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, priority),         1 },

	{ UBCORE_JFS_MAX_SGE,       UBCORE_CFG_MASK,  TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, max_sge),     1 },

	{ UBCORE_JFS_MAX_RSGE,       UBCORE_CFG_MASK,  TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, max_rsge),     1 },

	{ UBCORE_JFS_MAX_INLINE_DATA,       UBCORE_CFG_MASK,  TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, max_inline_data),     4 },

	{ UBCORE_JFS_RNR_RETRY,       UBCORE_CFG_MASK,  TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, rnr_retry),     1 },

	{ UBCORE_JFS_ERR_TIMEOUT,       UBCORE_CFG_MASK,  TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, err_timeout),     1 },

	{ UBCORE_JFS_BIND_JFC,      UBCORE_CFG_MASK, TARGET_CFG,
	  offsetof(struct ubcore_jfs_cfg, jfc), 8 },

	{ UBCORE_JFS_USER_CTX,      UBCORE_CFG_MASK, TARGET_NO_STORE, 0, 0},
	/* ---- OPT ---- */
	{ UBCORE_JFS_SQE_BASE_ADDR, UBCORE_JFS_SQE_BASE_ADDR_MASK, TARGET_OPT,
	  offsetof(struct ubcore_jfs_opt, urma_jfs_sqe_base_addr), 8 },

	{ UBCORE_JFS_ID,            UBCORE_JFS_ID_MASK,        TARGET_OPT,
	  offsetof(struct ubcore_jfs_opt, urma_jfs_id),   4 },

	{ UBCORE_JFS_DB_ADDR,       UBCORE_JFS_DB_ADDR_MASK,   TARGET_OPT,
	  offsetof(struct ubcore_jfs_opt, urma_jfs_db_addr), 8 },

	{ UBCORE_JFS_DB_STATUS,     UBCORE_JFS_DB_STATUS_MASK, TARGET_OPT,
	  offsetof(struct ubcore_jfs_opt, urma_jfs_db_status), 1 },

	{ UBCORE_JFS_PI,            UBCORE_JFS_PI_MASK,        TARGET_OPT,
	  offsetof(struct ubcore_jfs_opt, urma_jfs_pi),   2 },

	{ UBCORE_JFS_PI_TYPE,       UBCORE_JFS_PI_TYPE_MASK,   TARGET_OPT,
	  offsetof(struct ubcore_jfs_opt, urma_jfs_pi_type), 2 },

	{ UBCORE_JFS_CI,            UBCORE_JFS_CI_MASK,        TARGET_OPT,
	  offsetof(struct ubcore_jfs_opt, urma_jfs_ci),   2 },
};
const size_t g_ubcore_jfs_opt_map_count = ARRAY_SIZE(g_ubcore_jfs_opt_table);

const struct ubcore_opt_map g_ubcore_jetty_opt_table[] = {
	/* opt, mask, target, offset, size */
	{ UBCORE_JETTY_ID,       UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, id), 4 },
	{ UBCORE_JETTY_FLAG,     UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, flag), 4 },
	{ UBCORE_JETTY_BIND_RX_JFC, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, recv_jfc), 8 },
	{ UBCORE_JETTY_BIND_JFR, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, jfr), 8 },
	{ UBCORE_JETTY_BIND_JTG, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, jetty_grp), 8 },
	{ UBCORE_JFS_DEPTH,      UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, jfs_depth), 4 },
	{ UBCORE_JFS_TRANS_MODE, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, trans_mode), 4 },
	{ UBCORE_JFS_PRIORITY,   UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, priority), 1 },
	{ UBCORE_JFS_MAX_SGE,    UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, max_send_sge), 1 },
	{ UBCORE_JFS_MAX_RSGE,   UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, max_send_rsge), 1 },
	{ UBCORE_JFS_MAX_INLINE_DATA, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, max_inline_data), 4 },
	{ UBCORE_JFS_RNR_RETRY, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, rnr_retry), 1 },
	{ UBCORE_JFS_ERR_TIMEOUT, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, err_timeout), 1 },
	{ UBCORE_JFS_BIND_JFC, UBCORE_CFG_MASK, TARGET_CFG,
		offsetof(struct ubcore_jetty_cfg, send_jfc), 8 },
	{ UBCORE_JFS_USER_CTX, UBCORE_CFG_MASK, TARGET_NO_STORE, 0, 0},
	{ UBCORE_JFS_SQE_BASE_ADDR, UBCORE_JFS_SQE_BASE_ADDR_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfs_opt, urma_jfs_sqe_base_addr), 8 },
	{ UBCORE_JFS_DB_ADDR, UBCORE_JFS_DB_ADDR_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfs_opt, urma_jfs_db_addr), 8 },
	{ UBCORE_JFS_DB_STATUS, UBCORE_JFS_DB_STATUS_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfs_opt, urma_jfs_db_status), 1 },
	{ UBCORE_JFS_PI, UBCORE_JFS_PI_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfs_opt, urma_jfs_pi), 2 },
	{ UBCORE_JFS_PI_TYPE, UBCORE_JFS_PI_TYPE_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfs_opt, urma_jfs_pi_type), 2 },
	{ UBCORE_JFS_CI, UBCORE_JFS_CI_MASK, TARGET_OPT,
		offsetof(struct ubcore_jfs_opt, urma_jfs_ci), 2 },
};

const size_t g_ubcore_jetty_opt_map_count = ARRAY_SIZE(g_ubcore_jetty_opt_table);

static void ubcore_jfc_kref_release(struct kref *ref_cnt)
{
	struct ubcore_jfc *jfc =
		container_of(ref_cnt, struct ubcore_jfc, ref_cnt);

	complete(&jfc->comp);
}
void ubcore_jfc_get(void *obj)
{
	struct ubcore_jfc *jfc = obj;

	kref_get(&jfc->ref_cnt);
}

void ubcore_put_jfc(struct ubcore_jfc *jfc)
{
	if (jfc)
		(void)kref_put(&jfc->ref_cnt, ubcore_jfc_kref_release);
}

static void ubcore_jfs_kref_release(struct kref *ref_cnt)
{
	struct ubcore_jfs *jfs =
		container_of(ref_cnt, struct ubcore_jfs, ref_cnt);

	complete(&jfs->comp);
}

void ubcore_put_jfs(struct ubcore_jfs *jfs)
{
	if (jfs)
		(void)kref_put(&jfs->ref_cnt, ubcore_jfs_kref_release);
}

void ubcore_jfs_get(void *obj)
{
	struct ubcore_jfs *jfs = obj;

	kref_get(&jfs->ref_cnt);
}

static void ubcore_jfr_kref_release(struct kref *ref_cnt)
{
	struct ubcore_jfr *jfr =
		container_of(ref_cnt, struct ubcore_jfr, ref_cnt);

	complete(&jfr->comp);
}

void ubcore_put_jfr(struct ubcore_jfr *jfr)
{
	if (jfr)
		(void)kref_put(&jfr->ref_cnt, ubcore_jfr_kref_release);
}

void ubcore_jfr_get(void *obj)
{
	struct ubcore_jfr *jfr = obj;

	kref_get(&jfr->ref_cnt);
}

static void ubcore_jetty_kref_release(struct kref *ref_cnt)
{
	struct ubcore_jetty *jetty =
		container_of(ref_cnt, struct ubcore_jetty, ref_cnt);

	complete(&jetty->comp);
}

void ubcore_put_jetty(struct ubcore_jetty *jetty)
{
	if (jetty)
		(void)kref_put(&jetty->ref_cnt, ubcore_jetty_kref_release);
}

void ubcore_jetty_get(void *obj)
{
	struct ubcore_jetty *jetty = obj;

	kref_get(&jetty->ref_cnt);
}

struct ubcore_jfc *ubcore_find_jfc(struct ubcore_device *dev, uint32_t jfc_id)
{
	if (!dev) {
		ubcore_log_err_rl("dev is NULL\n");
		return NULL;
	}
	return ubcore_hash_table_lookup(&dev->ht[UBCORE_HT_JFC], jfc_id,
					&jfc_id);
}
EXPORT_SYMBOL(ubcore_find_jfc);

struct ubcore_jfs *ubcore_find_jfs(struct ubcore_device *dev, uint32_t jfs_id)
{
	if (!dev) {
		ubcore_log_err_rl("dev is NULL\n");
		return NULL;
	}
	return ubcore_hash_table_lookup(&dev->ht[UBCORE_HT_JFS], jfs_id,
					&jfs_id);
}
EXPORT_SYMBOL(ubcore_find_jfs);

struct ubcore_jfr *ubcore_find_jfr(struct ubcore_device *dev, uint32_t jfr_id)
{
	if (!dev) {
		ubcore_log_err_rl("dev is NULL\n");
		return NULL;
	}
	return ubcore_hash_table_lookup(&dev->ht[UBCORE_HT_JFR], jfr_id,
					&jfr_id);
}
EXPORT_SYMBOL(ubcore_find_jfr);

static int check_and_fill_jfc_attr(struct ubcore_jfc_cfg *cfg,
				   struct ubcore_jfc_cfg *user)
{
	if (cfg->depth < user->depth)
		return -EINVAL;

	/* store the immutable and skip the driver updated depth */
	cfg->flag = user->flag;
	cfg->jfc_context = user->jfc_context;
	return 0;
}

int ubcore_check_opt_valid(void *opt_mask_addr, const struct ubcore_opt_map *table,
	size_t table_cnt, uint64_t opt, uint32_t len)
{
	size_t i;

	for (i = 0; i < table_cnt; i++) {
		if (table[i].opt == opt) {
			if (table[i].size != len) {
				ubcore_log_err_rl("invalid opt len, opt is %llu", opt);
				return -EINVAL;
			}
			if (table[i].tgt == TARGET_OPT && opt_mask_addr != NULL) {
				uint64_t *mask_ptr = (uint64_t *)opt_mask_addr;
				*mask_ptr |= table[i].mask;
			}
			return 0;
		}
	}
	return 0;
}

int ubcore_set_options_common(const struct ubcore_opt_map *table,
	size_t table_cnt, uint64_t opt, void *buf, uint32_t len,
	void *cfg_base, void *opt_base)
{
	size_t i;
	void *target_base;
	void *field;

	for (i = 0; i < table_cnt; i++) {
		if (table[i].opt == opt) {
			if (table[i].tgt == TARGET_OPT)
				target_base = opt_base;
			else if (table[i].tgt == TARGET_CFG)
				target_base = cfg_base;
			else
				return 0;

			field = (char *)target_base + table[i].offset;
			memcpy(field, buf, len);
			return 0;
		}
	}
	return -EINVAL;
}

struct ubcore_jfc *ubcore_create_jfc(struct ubcore_device *dev,
				     struct ubcore_jfc_cfg *cfg,
				     ubcore_comp_callback_t jfce_handler,
				     ubcore_event_callback_t jfae_handler,
				     struct ubcore_udata *udata)
{
	struct ubcore_jfc *jfc;
	uint32_t perf_create_jfc_type;
	int ret;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_CREATE_JFC);

	if (!dev || !cfg || !dev->ops ||
		!dev->ops->create_jfc || !dev->ops->destroy_jfc) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFC);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_is_bonding_dev(dev))
		perf_create_jfc_type = PERF_AGG_CREATE_JFC;
	else
		perf_create_jfc_type = PERF_UB_CREATE_JFC;

	UBCORE_PERF_TRACE_BEGIN(perf_create_jfc_type);
	jfc = dev->ops->create_jfc(dev, cfg, udata);
	UBCORE_PERF_TRACE_END(perf_create_jfc_type);

	if (IS_ERR_OR_NULL(jfc)) {
		ubcore_log_err_rl("failed to create jfc, dev_name: %s.\n", dev->dev_name);
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFC);
		return UBCORE_CHECK_RETURN_ERR_PTR(jfc, UBCORE_DRV_ERRNO);
	}

	if (check_and_fill_jfc_attr(&jfc->jfc_cfg, cfg) != 0) {
		(void)dev->ops->destroy_jfc(jfc);
		ubcore_log_err_rl("jfc cfg is not qualified.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFC);
		return ERR_PTR(-EINVAL);
	}
	jfc->jfce_handler = jfce_handler;
	jfc->jfae_handler = jfae_handler;
	jfc->ub_dev = dev;
	jfc->uctx = ubcore_get_uctx(udata);
	atomic_set(&jfc->use_cnt, 0);
	kref_init(&jfc->ref_cnt);
	init_completion(&jfc->comp);

	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JFC], &jfc->hnode,
					 jfc->id);
	if (ret != 0) {
		(void)dev->ops->destroy_jfc(jfc);
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFC);
		return ERR_PTR(ret);
	}
	jfc->jfc_opt.is_actived = true;
	ubcore_log_info_rl("[JFC CREATE] Created JFC: id: %u, dev_name: %s.",
		jfc->id, dev->dev_name);
	UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFC);
	return jfc;
}
EXPORT_SYMBOL(ubcore_create_jfc);

int ubcore_modify_jfc(struct ubcore_jfc *jfc, struct ubcore_jfc_attr *attr,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfc_id;
	int ret;

	if (!jfc || !attr || !jfc->ub_dev ||
		!jfc->ub_dev->ops || !jfc->ub_dev->ops->modify_jfc)
		return -EINVAL;

	jfc_id = jfc->id;
	dev = jfc->ub_dev;

	ret = dev->ops->modify_jfc(jfc, attr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to modify jfc, jfc_id:%u, ret: %d.\n",
			       jfc_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_modify_jfc);

int ubcore_delete_jfc(struct ubcore_jfc *jfc)
{
	struct ubcore_device *dev;
	uint32_t jfc_id;
	int ret;
	uint32_t perf_delete_jfc_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_DELETE_JFC);

	if (!jfc || !jfc->ub_dev || !jfc->ub_dev->ops ||
	    !jfc->ub_dev->ops->destroy_jfc) {
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFC);
		return -EINVAL;
	}

	if (jfc->jfc_opt.is_actived == false) {
		ubcore_log_err_rl("Failed to delete jfc, because status is still activated.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFC);
		return -EINVAL;
	}

	if (atomic_read(&jfc->use_cnt)) {
		ubcore_log_err_rl("The jfc is still being used, use_cnt is %d",
				  atomic_read(&jfc->use_cnt));
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFC);
		return -EBUSY;
	}

	jfc_id = jfc->id;
	dev = jfc->ub_dev;

	if (ubcore_is_bonding_dev(dev))
		perf_delete_jfc_type = PERF_AGG_DESTROY_JFC;
	else
		perf_delete_jfc_type = PERF_UB_DESTROY_JFC;

	(void)ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JFC], &jfc->hnode);
	ubcore_put_jfc(jfc);
	wait_for_completion(&jfc->comp);

	UBCORE_PERF_TRACE_BEGIN(perf_delete_jfc_type);
	ret = dev->ops->destroy_jfc(jfc);
	UBCORE_PERF_TRACE_END(perf_delete_jfc_type);
	if (ret != 0) {
		ubcore_log_err_rl(
			"[DRV] failed to destroy jfc, dev_name: %s, jfc_id: %u, ret: %d\n",
			dev->dev_name, jfc_id, ret);
		kref_init(&jfc->ref_cnt);
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFC);
		return ret;
	}
	ubcore_log_info_rl("[JFC DELETE] Deleted JFC: id: %u, dev_name: %s.",
			jfc_id, dev->dev_name);
	UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFC);
	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jfc);

int ubcore_delete_jfc_batch(struct ubcore_jfc **jfc_arr, int jfc_num,
			    int *bad_jfc_index)
{
	struct ubcore_device *dev = NULL;
	struct ubcore_jfc *jfc = NULL;
	uint32_t jfc_id;
	uint32_t i;
	int ret;

	if (!jfc_arr || jfc_num <= 0 || !bad_jfc_index) {
		ubcore_log_err_rl("Invalid parameter.");
		return -EINVAL;
	}

	for (i = 0; i < jfc_num; ++i) {
		jfc = jfc_arr[i];
		if (!jfc || !jfc->ub_dev ||
		    !jfc->ub_dev->ops ||
		    !jfc->ub_dev->ops->destroy_jfc_batch) {
			*bad_jfc_index = 0;
			ubcore_log_err_rl("Invalid parameter, index is %d", i);
			return -EINVAL;
		}

		if (atomic_read(&jfc->use_cnt)) {
			ubcore_log_err_rl("The jfc is still being used, index is %u, use_cnt is %d\n",
				i, atomic_read(&jfc->use_cnt));
			*bad_jfc_index = 0;
			return -EBUSY;
		}
	}

	for (i = 0; i < jfc_num; ++i) {
		jfc = jfc_arr[i];
		jfc_id = jfc->id;
		dev = jfc->ub_dev;
		ubcore_hash_table_remove(&dev->ht[UBCORE_HT_JFC], &jfc->hnode);
	}

	ret = dev->ops->destroy_jfc_batch(jfc_arr, jfc_num, bad_jfc_index);
	if (ret != 0) {
		ubcore_log_err_rl(
			"driver failed to destroy jfc batch, index: %d, ret: %d.\n",
			*bad_jfc_index, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jfc_batch);

int ubcore_alloc_jfc(struct ubcore_device *dev, struct ubcore_jfc_cfg *cfg,
	ubcore_comp_callback_t jfce_handler, ubcore_event_callback_t jfae_handler,
	struct ubcore_jfc **jfc, struct ubcore_udata *udata)
{
	int ret;
	int free_ret = 0;

	if (dev == NULL || cfg == NULL || dev->ops == NULL || dev->ops->alloc_jfc == NULL ||
		dev->ops->free_jfc == NULL || jfc == NULL)
		return -EINVAL;

	ret = dev->ops->alloc_jfc(dev, cfg, jfc, udata);
	if (ret != 0) {
		ubcore_log_err_rl("failed to alloc jfc, ret is %d.\n", ret);
		return ret;
	}

	if (check_and_fill_jfc_attr(&(*jfc)->jfc_cfg, cfg) != 0) {
		free_ret = dev->ops->free_jfc(*jfc, udata);
		ubcore_log_err_rl("jfc cfg is not qualified,ret is %d.\n", free_ret);
		return -EINVAL;
	}
	(*jfc)->jfce_handler = jfce_handler;
	(*jfc)->jfae_handler = jfae_handler;
	(*jfc)->ub_dev = dev;
	(*jfc)->uctx = ubcore_get_uctx(udata);
	atomic_set(&(*jfc)->use_cnt, 0);
	kref_init(&(*jfc)->ref_cnt);
	init_completion(&(*jfc)->comp);

	(*jfc)->jfc_opt.is_actived = false;
	return ret;
}
EXPORT_SYMBOL(ubcore_alloc_jfc);


int ubcore_free_jfc(struct ubcore_jfc *jfc, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfc_id;
	int ret;

	if (jfc == NULL || jfc->ub_dev == NULL || jfc->ub_dev->ops == NULL ||
		jfc->ub_dev->ops->free_jfc == NULL)
		return -EINVAL;

	if (jfc->jfc_opt.is_actived == true) {
		ubcore_log_err_rl("The jfc is still activated, please deactivate first.");
		return -EINVAL;
	}

	if (atomic_read(&jfc->use_cnt)) {
		ubcore_log_err_rl("The jfc is still being used, use_cnt is %d",
			atomic_read(&jfc->use_cnt));
		return -EBUSY;
	}

	jfc_id = jfc->id;
	dev = jfc->ub_dev;
	ret = dev->ops->free_jfc(jfc, udata);
	if (ret != 0) {
		ubcore_log_err_rl("failed to free jfc, ret: %d, jfc_id:%u.\n",
		    ret, jfc_id);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_free_jfc);

int ubcore_set_jfc_opt(struct ubcore_jfc *jfc, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfc_id;
	int ret;

	if (jfc == NULL || opt == 0 || jfc->ub_dev == NULL || jfc->ub_dev->ops == NULL ||
		jfc->ub_dev->ops->set_jfc_opt == NULL || buf == NULL)
		return -EINVAL;
	if (jfc->jfc_opt.is_actived == true) {
		ubcore_log_err_rl("jfc is already activated, jfc_id:%u, set opt is not allowed when jfc is active, please deactivate first.\n",
			jfc->id);
		return -EPERM;
	}
	jfc_id = jfc->id;
	dev = jfc->ub_dev;
	ret = ubcore_check_opt_valid(&jfc->jfc_opt.jfc_opt_mask.value, g_ubcore_jfc_opt_table,
		g_ubcore_jfc_opt_map_count, opt, len);
	if (ret != 0) {
		ubcore_log_err_rl("invalid opt.\n");
		return ret;
	}
	ret = dev->ops->set_jfc_opt(jfc, opt, buf, len, udata); /*no need copy_from_user */
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to set_jfc_opt, jfc_id:%u, ret %d.\n",
			jfc_id, ret);
		return ret;
	}

	ret = ubcore_set_options_common(g_ubcore_jfc_opt_table,
		g_ubcore_jfc_opt_map_count, opt, buf, len,
		&jfc->jfc_cfg, &jfc->jfc_opt);
	if (ret != 0)
		ubcore_log_err_rl("failed to set opt, jfc_id:%u, ret is %d.\n", jfc_id, ret);
	return ret;
}
EXPORT_SYMBOL(ubcore_set_jfc_opt);

int ubcore_get_jfc_opt(struct ubcore_jfc *jfc, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfc_id;
	int ret;

	if (jfc == NULL || opt == 0 || jfc->ub_dev == NULL || jfc->ub_dev->ops == NULL ||
		jfc->ub_dev->ops->get_jfc_opt == NULL || buf == NULL)
		return -EINVAL;

	jfc_id = jfc->id;
	dev = jfc->ub_dev;
	ret = dev->ops->get_jfc_opt(jfc, opt, buf, len, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to get_jfc_opt, jfc_id:%u, ret: %d.\n",
			jfc_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_get_jfc_opt);

int ubcore_get_jfc_opt_by_id(struct ubcore_device *dev, uint32_t jfc_id, uint64_t opt,
	void *buf, uint32_t len)
{
	struct ubcore_jfc *jfc;
	int ret = 0;

	jfc = ubcore_find_get_jfc(dev, jfc_id);
	if (IS_ERR_OR_NULL(jfc)) {
		ubcore_log_err_rl("failed to find resource by id = %u.\n", jfc_id);
		return -EINVAL;
	}
	ret = ubcore_get_jfc_opt(jfc, opt, buf, len, NULL);
	if (ret != 0)
		ubcore_log_err_rl("failed to query jfc ctx, jfc_id:%u.\n", jfc_id);

	ubcore_put_jfc(jfc);
	return ret;
}
EXPORT_SYMBOL(ubcore_get_jfc_opt_by_id);

int ubcore_active_jfc(struct ubcore_jfc *jfc, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfc_id;
	int ret;

	if (jfc == NULL || jfc->ub_dev == NULL || jfc->ub_dev->ops == NULL ||
		jfc->ub_dev->ops->active_jfc == NULL)
		return -EINVAL;

	if (jfc->jfc_opt.is_actived) {
		ubcore_log_err_rl("jfc has activated.\n");
		return -EINVAL;
	}

	jfc_id = jfc->id;
	dev = jfc->ub_dev;

	ret = dev->ops->active_jfc(jfc, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to active jfc, jfc_id:%u, ret: %d.\n",
			jfc_id, ret);
		return ret;
	}
	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JFC], &jfc->hnode, jfc->id);
	if (ret != 0) {
		(void)dev->ops->deactive_jfc(jfc, udata);
		ubcore_log_err_rl("Failed to add jfc to hash_table, ret is %d.\n", ret);
		return ret;
	}
	jfc->jfc_opt.is_actived = true;
	return ret;
}
EXPORT_SYMBOL(ubcore_active_jfc);

int ubcore_deactive_jfc(struct ubcore_jfc *jfc, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfc_id;
	int ret;

	if (jfc == NULL || jfc->ub_dev == NULL || jfc->ub_dev->ops == NULL ||
		jfc->ub_dev->ops->deactive_jfc == NULL)
		return -EINVAL;

	if (!jfc->jfc_opt.is_actived) {
		ubcore_log_err_rl("jfc has deactived.\n");
		return -EINVAL;
	}

	if (atomic_read(&jfc->use_cnt)) {
		ubcore_log_err_rl("The jfc is still being used, use_cnt is %d",
			atomic_read(&jfc->use_cnt));
		return -EBUSY;
	}

	jfc_id = jfc->id;
	dev = jfc->ub_dev;
	ubcore_hash_table_remove(&dev->ht[UBCORE_HT_JFC], &jfc->hnode);
	ret = dev->ops->deactive_jfc(jfc, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to deactivate jfc, jfc_id:%u, ret: %d.\n",
			jfc_id, ret);
		return ret;
	}
	jfc->jfc_opt.is_actived = false;
	return ret;
}
EXPORT_SYMBOL(ubcore_deactive_jfc);

static int ubcore_convert_order_type(enum ubcore_transport_mode trans_mode,
				      uint8_t *order_type)
{
	/* If order_type is default, convert based on trans_mode */
	if (*order_type == UBCORE_DEF_ORDER) {
		switch (trans_mode) {
		case UBCORE_TP_RM:
			*order_type = UBCORE_OI;
			break;
		case UBCORE_TP_RC:
			*order_type = UBCORE_OL;
			break;
		case UBCORE_TP_UM:
			*order_type = UBCORE_NO;
			break;
		default:
			ubcore_log_err_rl("Invalid trans_mode: %d for order_type conversion\n",
				       trans_mode);
			return -EINVAL;
		}
		return 0;
	}

	/* Validate non-default order_type */
	if (*order_type < UBCORE_DEF_ORDER || *order_type > UBCORE_NO) {
		ubcore_log_err_rl("Invalid order_type: %u\n", *order_type);
		return -EINVAL;
	}

	return 0;
}

static int check_jfs_cfg(struct ubcore_device *dev, struct ubcore_jfs_cfg *cfg)
{
	uint8_t order_type;

	if (ubcore_check_trans_mode_valid(cfg->trans_mode) != true) {
		ubcore_log_err_rl("Invalid parameter, trans_mode: %d.\n",
			       (int)cfg->trans_mode);
		return -EINVAL;
	}

	if (cfg->depth == 0 || cfg->depth > dev->attr.dev_cap.max_jfs_depth) {
		ubcore_log_err_rl("Invalid parameter, depth:%u, max_depth:%u.\n",
			       cfg->depth, dev->attr.dev_cap.max_jfs_depth);
		return -EINVAL;
	}
	if (cfg->max_inline_data != 0 &&
	    cfg->max_inline_data > dev->attr.dev_cap.max_jfs_inline_size) {
		ubcore_log_err_rl(
			"Invalid parameter, inline_data:%u, max_inline_len:%u.\n",
			cfg->max_inline_data,
			dev->attr.dev_cap.max_jfs_inline_size);
		return -EINVAL;
	}
	if (cfg->max_sge > dev->attr.dev_cap.max_jfs_sge) {
		ubcore_log_err_rl("Invalid parameter, sge:%u, max_sge:%u.\n",
			       cfg->max_sge, dev->attr.dev_cap.max_jfs_sge);
		return -EINVAL;
	}
	if (cfg->max_rsge > dev->attr.dev_cap.max_jfs_rsge) {
		ubcore_log_err_rl("Invalid parameter, rsge:%u, max_rsge:%u.\n",
			       cfg->max_rsge, dev->attr.dev_cap.max_jfs_rsge);
		return -EINVAL;
	}

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0)
		return -EINVAL;
	cfg->flag.bs.order_type = order_type;

	if (cfg->priority > UBCORE_MAX_PRIORITY || cfg->rnr_retry > UBCORE_MAX_RNR_RETRY ||
		cfg->err_timeout > UBCORE_MAX_TIMEOUT_COUNT) {
		ubcore_log_err_rl("jfs cfg is out of range, depth = %d, priority = %d, rnr_retry = %d, err_timeout = %d.\n",
			cfg->depth, cfg->priority, cfg->rnr_retry, cfg->err_timeout);
		return -EINVAL;
	}
	return 0;
}

static int check_and_fill_jfs_attr(struct ubcore_jfs_cfg *cfg,
				   struct ubcore_jfs_cfg *user)
{
	if (cfg->depth < user->depth || cfg->max_sge < user->max_sge ||
	    cfg->max_rsge < user->max_rsge ||
	    cfg->max_inline_data < user->max_inline_data)
		return -EINVAL;

	/* store the immutable and skip the driver updated attributes including depth,
	 * max_sge and max_inline_data
	 */
	cfg->flag = user->flag;
	cfg->eid_index = user->eid_index;
	cfg->priority = user->priority;
	cfg->rnr_retry = user->rnr_retry;
	cfg->err_timeout = user->err_timeout;
	cfg->trans_mode = user->trans_mode;
	/* jfs is not published yet, no barrier needed */
	RCU_INIT_POINTER(cfg->jfs_context, user->jfs_context);
	cfg->jfc = user->jfc;
	return 0;
}

struct ubcore_jfs *ubcore_create_jfs(struct ubcore_device *dev,
				     struct ubcore_jfs_cfg *cfg,
				     ubcore_event_callback_t jfae_handler,
				     struct ubcore_udata *udata)
{
	struct ubcore_jfs *jfs;
	union ubcore_eid eid = { 0 };
	uint32_t perf_create_jfs_type;
	int ret;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_CREATE_JFS);

	if (!dev || !dev->ops || !dev->ops->create_jfs ||
	    !dev->ops->destroy_jfs || !cfg || !cfg->jfc) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, &eid) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
		return ERR_PTR(-EINVAL);
	}

	if (((uint16_t)cfg->trans_mode & dev->attr.dev_cap.trans_mode) == 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
		return ERR_PTR(-EINVAL);
	}

	if (check_jfs_cfg(dev, cfg) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_is_bonding_dev(dev))
		perf_create_jfs_type = PERF_AGG_CREATE_JFS;
	else
		perf_create_jfs_type = PERF_UB_CREATE_JFS;

	UBCORE_PERF_TRACE_BEGIN(perf_create_jfs_type);
	jfs = dev->ops->create_jfs(dev, cfg, udata);
	UBCORE_PERF_TRACE_END(perf_create_jfs_type);

	if (IS_ERR_OR_NULL(jfs)) {
		ubcore_log_err_rl("[Drv]failed to create jfs, device: %s.\n", dev->dev_name);
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
		return UBCORE_CHECK_RETURN_ERR_PTR(jfs, UBCORE_DRV_ERRNO);
	}

	/* Prevent ubcore private data from being modified */
	if (check_and_fill_jfs_attr(&jfs->jfs_cfg, cfg) != 0) {
		(void)dev->ops->destroy_jfs(jfs);
		ubcore_log_err_rl("jfs cfg is not qualified.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
		return ERR_PTR(-EINVAL);
	}
	jfs->ub_dev = dev;
	jfs->uctx = ubcore_get_uctx(udata);
	jfs->jfae_handler = jfae_handler;
	jfs->jfs_id.eid = eid;
	atomic_set(&jfs->use_cnt, 0);
	kref_init(&jfs->ref_cnt);
	init_completion(&jfs->comp);

	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JFS], &jfs->hnode,
					 jfs->jfs_id.id);
	if (ret != 0) {
		ubcore_destroy_tptable(&jfs->tptable);
		(void)dev->ops->destroy_jfs(jfs);
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
		return ERR_PTR(ret);
	}
	ubcore_log_info_rl("[JFS CREATE] Created JFS: id: %u, dev_name: %s, eid_idx: %u.\n",
		jfs->jfs_id.id, dev->dev_name, jfs->jfs_cfg.eid_index);
	jfs->jfs_opt.is_actived = true;
	atomic_inc(&cfg->jfc->use_cnt);
	UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFS);
	return jfs;
}
EXPORT_SYMBOL(ubcore_create_jfs);

int ubcore_modify_jfs(struct ubcore_jfs *jfs, struct ubcore_jfs_attr *attr,
		      struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfs_id;
	int ret;

	if (!jfs || !attr || !jfs->ub_dev ||
		!jfs->ub_dev->ops || !jfs->ub_dev->ops->modify_jfs)
		return -EINVAL;

	if (attr->state > UBCORE_JETTY_STATE_ERROR || attr->state < UBCORE_JETTY_STATE_RESET) {
		ubcore_log_err_rl("Failed to modify JFS: invalid state: %u\n",
			attr->state);
		return -EINVAL;
	}

	jfs_id = jfs->jfs_id.id;
	dev = jfs->ub_dev;
	ret = dev->ops->modify_jfs(jfs, attr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to modify jfs, jfs_id:%u, ret: %d.\n",
				   jfs_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_modify_jfs);

int ubcore_query_jfs(struct ubcore_jfs *jfs, struct ubcore_jfs_cfg *cfg,
		     struct ubcore_jfs_attr *attr)
{
	struct ubcore_device *dev;
	uint32_t jfs_id;
	int ret;

	if (!jfs || !cfg || !attr || !jfs->ub_dev ||
		!jfs->ub_dev->ops || !jfs->ub_dev->ops->query_jfs)
		return -EINVAL;

	jfs_id = jfs->jfs_id.id;
	dev = jfs->ub_dev;
	ret = dev->ops->query_jfs(jfs, cfg, attr);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to query jfs, jfs_id:%u, ret: %d.\n",
				   jfs_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_query_jfs);

int ubcore_delete_jfs(struct ubcore_jfs *jfs)
{
	struct ubcore_device *dev;
	struct ubcore_jfc *jfc;
	uint32_t eid_index;
	uint32_t jfs_id;
	int ret;
	uint32_t perf_delete_jfs_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_DELETE_JFS);

	if (!jfs || !jfs->ub_dev || !jfs->ub_dev->ops ||
	    !jfs->ub_dev->ops->destroy_jfs) {
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFS);
		return -EINVAL;
	}

	if (jfs->jfs_opt.is_actived == false) {
		ubcore_log_err_rl("Failed to delete jfs, because status is still activated");
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFS);
		return -EINVAL;
	}

	jfc = jfs->jfs_cfg.jfc;
	jfs_id = jfs->jfs_id.id;
	eid_index = jfs->jfs_cfg.eid_index;
	dev = jfs->ub_dev;

	if (ubcore_is_bonding_dev(dev))
		perf_delete_jfs_type = PERF_AGG_DESTROY_JFS;
	else
		perf_delete_jfs_type = PERF_UB_DESTROY_JFS;

	(void)ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JFS],
					     &jfs->hnode);
	ubcore_destroy_tptable(&jfs->tptable);

	ubcore_put_jfs(jfs);
	wait_for_completion(&jfs->comp);

	UBCORE_PERF_TRACE_BEGIN(perf_delete_jfs_type);
	ret = dev->ops->destroy_jfs(jfs);
	UBCORE_PERF_TRACE_END(perf_delete_jfs_type);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV] Failed to destroy jfs, dev_name: %s, eid_idx: %u, jfs_id: %u.\n",
			dev->dev_name, eid_index, jfs_id);
		kref_init(&jfs->ref_cnt);
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFS);
		return ret;
	}
	ubcore_log_info_rl("[JFS DELETE] Delete jfs: dev_name: %s, eid_idx: %u, jfs_id: %u.\n",
		dev->dev_name, eid_index, jfs_id);
	atomic_dec(&jfc->use_cnt);
	UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFS);
	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jfs);

int ubcore_delete_jfs_batch(struct ubcore_jfs **jfs_arr, int jfs_num,
			    int *bad_jfs_index)
{
	struct ubcore_device *dev = NULL;
	struct ubcore_jfc **jfc = NULL;
	struct ubcore_jfs *jfs = NULL;
	int bad_index = 0;
	uint32_t jfs_id;
	uint32_t i;
	int ret;

	if (!jfs_arr || jfs_num <= 0 || !bad_jfs_index) {
		ubcore_log_err_rl("Invalid parameter.");
		return -EINVAL;
	}

	for (i = 0; i < jfs_num; ++i) {
		jfs = jfs_arr[i];
		if (!jfs || !jfs->ub_dev ||
			!jfs->ub_dev->ops ||
			!jfs->ub_dev->ops->destroy_jfs_batch) {
			*bad_jfs_index = 0;
			ubcore_log_err_rl("Invalid parameter, index is %d", i);
			return -EINVAL;
		}
	}

	jfc = kcalloc(jfs_num, sizeof(struct ubcore_jfc *), GFP_KERNEL);
	if (!jfc) {
		*bad_jfs_index = 0;
		return -ENOMEM;
	}

	for (i = 0; i < jfs_num; ++i) {
		jfs = jfs_arr[i];
		jfc[i] = jfs->jfs_cfg.jfc;
		jfs_id = jfs->jfs_id.id;
		dev = jfs->ub_dev;
		(void)ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JFS],
						     &jfs->hnode);
		ubcore_destroy_tptable(&jfs->tptable);

		ubcore_put_jfs(jfs);
		wait_for_completion(&jfs->comp);
	}

	ret = dev->ops->destroy_jfs_batch(jfs_arr, jfs_num, bad_jfs_index);
	bad_index = jfs_num;
	if (ret != 0) {
		ubcore_log_err_rl(
			"driver failed to destroy jfs batch, index: %d.\n",
			*bad_jfs_index);
		if (ret == -EINVAL)
			bad_index = 0;
		else
			bad_index = *bad_jfs_index;
		if (bad_index >= jfs_num) {
			ubcore_log_err_rl(
				"driver return bad_jfs_index %d out of range, jfs_num is %d.\n",
				*bad_jfs_index, jfs_num);
			*bad_jfs_index = 0;
			bad_index = jfs_num;
			ret = -EFAULT;
		}
		for (i = bad_index; i < jfs_num; ++i)
			kref_init(&jfs_arr[i]->ref_cnt);
	}

	for (i = 0; i < bad_index; ++i) {
		atomic_dec(&jfc[i]->use_cnt);
		ubcore_log_info_rl("jfc->use_cnt is: %d.\n",
				atomic_read(&jfc[i]->use_cnt));
	}

	kfree(jfc);
	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jfs_batch);

int ubcore_flush_jfs(struct ubcore_jfs *jfs, int cr_cnt, struct ubcore_cr *cr)
{
	struct ubcore_ops *dev_ops;

	if (!jfs || !jfs->ub_dev || !jfs->ub_dev->ops ||
	    !jfs->ub_dev->ops->flush_jfs || !cr) {
		ubcore_log_err_rl("Invalid parameter");
		return -EINVAL;
	}

	dev_ops = jfs->ub_dev->ops;
	return dev_ops->flush_jfs(jfs, cr_cnt, cr);
}
EXPORT_SYMBOL(ubcore_flush_jfs);

static int check_and_fill_jfr_attr(struct ubcore_jfr_cfg *cfg,
				   struct ubcore_jfr_cfg *user)
{
	if (cfg->depth < user->depth || cfg->max_sge < user->max_sge)
		return -EINVAL;

	/* store the immutable and skip the driver updated attributes including depth, max_sge */
	cfg->eid_index = user->eid_index;
	cfg->flag = user->flag;
	cfg->min_rnr_timer = user->min_rnr_timer;
	cfg->trans_mode = user->trans_mode;
	cfg->token_value = user->token_value;
	/* jfr is not published yet, no barrier needed */
	RCU_INIT_POINTER(cfg->jfr_context, user->jfr_context);
	cfg->jfc = user->jfc;
	return 0;
}

int ubcore_alloc_jfs(struct ubcore_device *dev, struct ubcore_jfs_cfg *cfg,
	ubcore_event_callback_t jfae_handler, struct ubcore_jfs **jfs, struct ubcore_udata *udata)
{
	int ret;
	int free_ret = 0;
	union ubcore_eid eid = { 0 };
	uint8_t order_type;

	if (!dev || !cfg || !dev->ops || !dev->ops->alloc_jfs ||
	    !dev->ops->free_jfs || !jfs || !cfg->jfc)
		return -EINVAL;

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, &eid) != 0)
		return -EINVAL;

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0)
		return -EINVAL;
	cfg->flag.bs.order_type = order_type;

	ret = dev->ops->alloc_jfs(dev, cfg, jfs, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]failed to alloc jfs, ret is %d.\n", ret);
		return ret;
	}

	if (check_and_fill_jfs_attr(&(*jfs)->jfs_cfg, cfg) != 0) {
		free_ret = dev->ops->free_jfs(*jfs, udata);
		ubcore_log_err_rl("jfs cfg is not qualified, ret is %d.\n", free_ret);
		*jfs = NULL;
		return -EINVAL;
	}
	(*jfs)->ub_dev = dev;
	(*jfs)->uctx = ubcore_get_uctx(udata);
	(*jfs)->jfae_handler = jfae_handler;
	(*jfs)->jfs_id.eid = eid;

	atomic_set(&(*jfs)->use_cnt, 0);
	kref_init(&(*jfs)->ref_cnt);
	init_completion(&(*jfs)->comp);

	(*jfs)->jfs_opt.is_actived = false;
	atomic_inc(&cfg->jfc->use_cnt);
	return ret;
}
EXPORT_SYMBOL(ubcore_alloc_jfs);

int ubcore_free_jfs(struct ubcore_jfs *jfs, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	struct ubcore_jfc *jfc;
	uint32_t jfs_id;
	int ret;

	if (jfs == NULL || jfs->ub_dev == NULL || jfs->ub_dev->ops == NULL ||
		jfs->ub_dev->ops->free_jfs == NULL)
		return -EINVAL;

	if (jfs->jfs_opt.is_actived == true) {
		ubcore_log_err_rl("The jfs is still activated , please deactivate first.");
		return -EINVAL;
	}
	if (atomic_read(&jfs->use_cnt)) {
		ubcore_log_err_rl("The jfs is still being used, use_cnt is %d",
			atomic_read(&jfs->use_cnt));
		return -EBUSY;
	}

	dev = jfs->ub_dev;
	jfs_id = jfs->jfs_opt.urma_jfs_id;
	jfc = jfs->jfs_cfg.jfc;
	ret = dev->ops->free_jfs(jfs, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to free jfs, ret: %d, jfs_id: %u.\n",
			ret, jfs_id);
		return ret;
	}

	atomic_dec(&jfc->use_cnt);
	return ret;
}
EXPORT_SYMBOL(ubcore_free_jfs);

int ubcore_set_jfs_opt(struct ubcore_jfs *jfs, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	struct ubcore_jfc *old_jfc;
	struct ubcore_jfc *new_jfc;
	int ret;

	if (jfs == NULL || opt == 0 || jfs->ub_dev == NULL || jfs->ub_dev->ops == NULL ||
		jfs->ub_dev->ops->set_jfs_opt == NULL || buf == NULL)
		return -EINVAL;
	if (jfs->jfs_opt.is_actived == true) {
		ubcore_log_err_rl("jfs is already activated, jfs_id:%u, set opt is not allowed when jfs is active, please deactivate first.\n",
			jfs->jfs_opt.urma_jfs_id);
		return -EPERM;
	}

	ret = ubcore_check_opt_valid(&jfs->jfs_opt.jfs_opt_mask.value, g_ubcore_jfs_opt_table,
		g_ubcore_jfs_opt_map_count, opt, len);
	if (ret != 0) {
		ubcore_log_err_rl("invalid opt.\n");
		return ret;
	}

	dev = jfs->ub_dev;
	ret = dev->ops->set_jfs_opt(jfs, opt, buf, len, udata); /* need copy_from_user */
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to set_jfs_opt, jfs_id:%u, ret %d.\n",
			jfs->jfs_opt.urma_jfs_id, ret);
		return ret;
	}
	if (opt == UBCORE_JFS_BIND_JFC) {
		old_jfc = jfs->jfs_cfg.jfc;
		if (old_jfc)
			atomic_dec(&old_jfc->use_cnt);
	}

	ret = ubcore_set_options_common(g_ubcore_jfs_opt_table, g_ubcore_jfs_opt_map_count,
		opt, buf, len, &jfs->jfs_cfg, &jfs->jfs_opt);
	if (ret != 0) {
		if (opt == UBCORE_JFS_BIND_JFC && old_jfc)
			atomic_inc(&old_jfc->use_cnt);

		ubcore_log_err_rl("failed to set opt of ubcore_jfs, jfs_id:%u, ret is %d.\n",
			jfs->jfs_opt.urma_jfs_id, ret);
		return ret;
	}

	if (opt == UBCORE_JFS_BIND_JFC) {
		new_jfc = jfs->jfs_cfg.jfc;
		if (new_jfc)
			atomic_inc(&new_jfc->use_cnt);
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_set_jfs_opt);

int ubcore_get_jfs_opt(struct ubcore_jfs *jfs, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jfs == NULL || opt == 0 || jfs->ub_dev == NULL || jfs->ub_dev->ops == NULL ||
		jfs->ub_dev->ops->get_jfs_opt == NULL || buf == NULL)
		return -EINVAL;

	dev = jfs->ub_dev;
	ret = dev->ops->get_jfs_opt(jfs, opt, buf, len, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to get_jfs_opt, jfs_id:%u, ret: %d.\n",
			jfs->jfs_opt.urma_jfs_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_get_jfs_opt);

int ubcore_get_jfs_opt_by_id(struct ubcore_device *dev, uint32_t jfs_id, uint64_t opt,
	void *buf, uint32_t len)
{
	struct ubcore_jfs *jfs;
	int ret = 0;

	jfs = ubcore_find_get_jfs(dev, jfs_id);
	if (IS_ERR_OR_NULL(jfs)) {
		ubcore_log_err_rl("failed to find resource by id = %u.\n", jfs_id);
		return -EINVAL;
	}
	ret = ubcore_get_jfs_opt(jfs, opt, buf, len, NULL);
	if (ret != 0)
		ubcore_log_err_rl("failed to query jfs ctx, jfs_id:%u.\n", jfs_id);

	ubcore_put_jfs(jfs);
	return ret;
}
EXPORT_SYMBOL(ubcore_get_jfs_opt_by_id);

int ubcore_active_jfs(struct ubcore_jfs *jfs, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jfs == NULL || jfs->ub_dev == NULL || jfs->ub_dev->ops == NULL ||
		jfs->ub_dev->ops->active_jfs == NULL || jfs->jfs_cfg.jfc == NULL)
		return -EINVAL;

	dev = jfs->ub_dev;
	if (ubcore_eid_valid(dev, jfs->jfs_cfg.eid_index, udata, NULL) != 0) {
		ubcore_log_err_rl("Failed to check eid, jfs_id: %u, eid_idx: %u.\n",
				  jfs->jfs_id.id, jfs->jfs_cfg.eid_index);
		return -EINVAL;
	}

	if (((uint16_t)jfs->jfs_cfg.trans_mode & dev->attr.dev_cap.trans_mode) == 0) {
		ubcore_log_err_rl("jfs cfg is not supported.\n");
		return -EINVAL;
	}

	if (check_jfs_cfg(dev, &jfs->jfs_cfg) != 0)
		return -EINVAL;

	if (jfs->jfs_opt.is_actived) {
		ubcore_log_err_rl("jfs has activated.\n");
		return -EINVAL;
	}

	if (jfs->jfs_cfg.jfc->jfc_opt.is_actived == false) {
		ubcore_log_err_rl("jfc in jfs has not activated.\n");
		return -EINVAL;
	}

	ret = dev->ops->active_jfs(jfs, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to active jfs, ret: %d, jfs_id: %u.\n",
			ret, jfs->jfs_opt.urma_jfs_id);
		return ret;
	}
	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JFS], &jfs->hnode, jfs->jfs_id.id);
	if (ret != 0) {
		(void)dev->ops->deactive_jfs(jfs, udata);
		ubcore_log_err_rl("Failed to add jfs, ret: %d.\n", ret);
		return ret;
	}
	jfs->jfs_opt.is_actived = true;

	return ret;
}
EXPORT_SYMBOL(ubcore_active_jfs);

int ubcore_deactive_jfs(struct ubcore_jfs *jfs, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jfs == NULL || jfs->ub_dev == NULL || jfs->ub_dev->ops == NULL ||
		jfs->ub_dev->ops->deactive_jfs == NULL)
		return -EINVAL;

	if (!jfs->jfs_opt.is_actived) {
		ubcore_log_err_rl("jfs has deactived.\n");
		return -EINVAL;
	}

	dev = jfs->ub_dev;
	ubcore_hash_table_remove(&dev->ht[UBCORE_HT_JFS], &jfs->hnode);
	ret = dev->ops->deactive_jfs(jfs, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to deactivate jfs, jfs_id:%u, ret: %d.\n",
			jfs->jfs_opt.urma_jfs_id, ret);
		return ret;
	}
	jfs->jfs_opt.is_actived = false;
	return ret;
}
EXPORT_SYMBOL(ubcore_deactive_jfs);

static int ubcore_check_jfr_cfg(struct ubcore_jfr_cfg *cfg)
{
	uint8_t order_type;

	if (ubcore_check_trans_mode_valid(cfg->trans_mode) != true) {
		ubcore_log_err_rl("Invalid parameter, trans_mode: %d.\n",
					   (int)cfg->trans_mode);
		return -EINVAL;
	}

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0)
		return -EINVAL;
	cfg->flag.bs.order_type = order_type;

	if (cfg->min_rnr_timer > UBCORE_MAX_TIMEOUT_COUNT ||
		cfg->flag.bs.token_policy > UBCORE_TOKEN_RESERVED) {
		ubcore_log_err_rl("Invalid min_rnr_timer: %d or token_policy: %d.",
			cfg->min_rnr_timer, cfg->flag.bs.token_policy);
		return -EINVAL;
	}

	return 0;
}

struct ubcore_jfr *ubcore_create_jfr(struct ubcore_device *dev,
					 struct ubcore_jfr_cfg *cfg,
					 ubcore_event_callback_t jfae_handler,
					 struct ubcore_udata *udata)
{
	struct ubcore_jfr *jfr;
	union ubcore_eid eid = { 0 };
	uint32_t perf_create_jfr_type;
	int ret;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_CREATE_JFR);

	if (!dev || !dev->ops || !dev->ops->create_jfr ||
	    !dev->ops->destroy_jfr || !cfg || !cfg->jfc) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFR);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, &eid) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFR);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_check_jfr_cfg(cfg) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFR);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_is_bonding_dev(dev))
		perf_create_jfr_type = PERF_AGG_CREATE_JFR;
	else
		perf_create_jfr_type = PERF_UB_CREATE_JFR;

	UBCORE_PERF_TRACE_BEGIN(perf_create_jfr_type);
	jfr = dev->ops->create_jfr(dev, cfg, udata);
	UBCORE_PERF_TRACE_END(perf_create_jfr_type);

	if (IS_ERR_OR_NULL(jfr)) {
		ubcore_log_err_rl("[DRV]failed to create jfr,device: %s.\n", dev->dev_name);
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFR);
		return UBCORE_CHECK_RETURN_ERR_PTR(jfr, UBCORE_DRV_ERRNO);
	}

	if (check_and_fill_jfr_attr(&jfr->jfr_cfg, cfg) != 0) {
		ubcore_log_err_rl("jfr cfg is not qualified.\n");
		(void)dev->ops->destroy_jfr(jfr);
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFR);
		return ERR_PTR(-EINVAL);
	}
	/* Sync jfr_cfg.id to the driver-assigned jfr_id.id */
	jfr->jfr_cfg.id = jfr->jfr_id.id;
	jfr->ub_dev = dev;
	jfr->uctx = ubcore_get_uctx(udata);
	jfr->jfae_handler = jfae_handler;
	jfr->jfr_id.eid = eid;
	atomic_set(&jfr->use_cnt, 0);
	kref_init(&jfr->ref_cnt);
	init_completion(&jfr->comp);

	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JFR], &jfr->hnode,
					 jfr->jfr_id.id);
	if (ret != 0) {
		ubcore_destroy_tptable(&jfr->tptable);
		(void)dev->ops->destroy_jfr(jfr);
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFR);
		return ERR_PTR(ret);
	}
	ubcore_log_info_rl("[JFR CREATE] Created JFR: id: %u,device: %s,eid_idx: %u.\n",
		jfr->jfr_id.id, dev->dev_name, jfr->jfr_cfg.eid_index);
	jfr->jfr_opt.is_actived = true;
	atomic_inc(&cfg->jfc->use_cnt);
	UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JFR);
	return jfr;
}
EXPORT_SYMBOL(ubcore_create_jfr);

int ubcore_modify_jfr(struct ubcore_jfr *jfr, struct ubcore_jfr_attr *attr,
		      struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	uint32_t jfr_id;
	int ret;

	if (!jfr || !attr || !jfr->ub_dev ||
		!jfr->ub_dev->ops || !jfr->ub_dev->ops->modify_jfr)
		return -EINVAL;

	if (attr->state < UBCORE_JFR_STATE_RESET || attr->state > UBCORE_JFR_STATE_ERROR) {
		ubcore_log_err_rl("Failed to modify JFR: invalid state: %u\n",
			attr->state);
		return -EINVAL;
	}

	jfr_id = jfr->jfr_id.id;
	dev = jfr->ub_dev;
	ret = dev->ops->modify_jfr(jfr, attr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to modify jfr, jfr_id:%u.\n",
				   jfr_id);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_modify_jfr);

int ubcore_query_jfr(struct ubcore_jfr *jfr, struct ubcore_jfr_cfg *cfg,
			 struct ubcore_jfr_attr *attr)
{
	struct ubcore_device *dev;
	uint32_t jfr_id;
	int ret;

	if (!jfr || !cfg || !attr || !jfr->ub_dev ||
	    !jfr->ub_dev->ops || !jfr->ub_dev->ops->query_jfr)
		return -EINVAL;

	jfr_id = jfr->jfr_id.id;
	dev = jfr->ub_dev;
	ret = dev->ops->query_jfr(jfr, cfg, attr);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to query jfr, jfr_id: %u, ret: %d.\n",
			       jfr_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_query_jfr);

int ubcore_delete_jfr(struct ubcore_jfr *jfr)
{
	struct ubcore_device *dev;
	struct ubcore_jfc *jfc;
	uint32_t jfr_id;
	int ret;
	uint32_t perf_delete_jfr_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_DELETE_JFR);

	if (!jfr || !jfr->ub_dev || !jfr->ub_dev->ops ||
		!jfr->ub_dev->ops->destroy_jfr) {
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFR);
		return -EINVAL;
	}

	if (jfr->jfr_opt.is_actived == false) {
		ubcore_log_err_rl("Failed to delete jfr, because status is still activated");
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFR);
		return -EINVAL;
	}

	if (atomic_read(&jfr->use_cnt)) {
		ubcore_log_err_rl("The jfr is still being used");
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFR);
		return -EBUSY;
	}

	jfc = jfr->jfr_cfg.jfc;
	jfr_id = jfr->jfr_id.id;
	dev = jfr->ub_dev;

	if (ubcore_is_bonding_dev(dev))
		perf_delete_jfr_type = PERF_AGG_DESTROY_JFR;
	else
		perf_delete_jfr_type = PERF_UB_DESTROY_JFR;

	(void)ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JFR],
					     &jfr->hnode);
	ubcore_destroy_tptable(&jfr->tptable);

	ubcore_put_jfr(jfr);
	wait_for_completion(&jfr->comp);

	UBCORE_PERF_TRACE_BEGIN(perf_delete_jfr_type);
	ret = dev->ops->destroy_jfr(jfr);
	UBCORE_PERF_TRACE_END(perf_delete_jfr_type);
	if (ret != 0) {
		ubcore_log_err_rl(
			"[DRV] failed to destroy jfr, dev_name: %s, eid_idx: %u, jfr_id: %u, ret:%u\n",
			dev->dev_name, jfr->jfr_cfg.eid_index, jfr_id, ret);
		kref_init(&jfr->ref_cnt);
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFR);
		return ret;
	}

	atomic_dec(&jfc->use_cnt);
	UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JFR);
	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jfr);

int ubcore_delete_jfr_batch(struct ubcore_jfr **jfr_arr, int jfr_num,
			    int *bad_jfr_index)
{
	struct ubcore_device *dev = NULL;
	struct ubcore_jfc **jfc = NULL;
	struct ubcore_jfr *jfr = NULL;
	int bad_index = 0;
	uint32_t jfr_id;
	uint32_t i;
	int ret;

	if (!jfr_arr || jfr_num <= 0 || !bad_jfr_index) {
		ubcore_log_err_rl("Invalid parameter.");
		return -EINVAL;
	}

	for (i = 0; i < jfr_num; ++i) {
		jfr = jfr_arr[i];
		if (!jfr || !jfr->ub_dev ||
			!jfr->ub_dev->ops ||
			!jfr->ub_dev->ops->destroy_jfr_batch) {
			*bad_jfr_index = 0;
			ubcore_log_err_rl("Invalid parameter, index is %d", i);
			return -EINVAL;
		}

		if (atomic_read(&jfr->use_cnt)) {
			ubcore_log_err_rl("The jfr is still being used, index is %u, use_cnt is %d\n",
				i, atomic_read(&jfr->use_cnt));
			*bad_jfr_index = 0;
			return -EBUSY;
		}
	}

	jfc = kcalloc(jfr_num, sizeof(struct ubcore_jfc *), GFP_KERNEL);
	if (!jfc) {
		*bad_jfr_index = 0;
		return -ENOMEM;
	}

	/* Only set jfc after checking jfr is NULL */
	for (i = 0; i < jfr_num; ++i) {
		jfr = jfr_arr[i];
		jfc[i] = jfr->jfr_cfg.jfc;
		jfr_id = jfr->jfr_id.id;
		dev = jfr->ub_dev;
		(void)ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JFR],
						     &jfr->hnode);
		ubcore_destroy_tptable(&jfr->tptable);

		ubcore_put_jfr(jfr);
		wait_for_completion(&jfr->comp);
	}

	ret = dev->ops->destroy_jfr_batch(jfr_arr, jfr_num, bad_jfr_index);
	bad_index = jfr_num;
	if (ret != 0) {
		ubcore_log_err_rl(
			"driver failed to destroy jfr batch, index: %d.\n",
			*bad_jfr_index);
		if (ret == -EINVAL)
			bad_index = 0;
		else
			bad_index = *bad_jfr_index;
		if (bad_index >= jfr_num) {
			ubcore_log_err_rl(
				"driver return bad_jfr_index %d out of range, jfr_num is %d.\n",
				*bad_jfr_index, jfr_num);
			*bad_jfr_index = 0;
			bad_index = jfr_num;
		}
		for (i = bad_index; i < jfr_num; ++i)
			kref_init(&jfr_arr[i]->ref_cnt);
	}

	for (i = 0; i < bad_index; ++i) {
		atomic_dec(&jfc[i]->use_cnt);
		ubcore_log_info_rl("jfc->use_cnt is: %d.\n",
				atomic_read(&jfc[i]->use_cnt));
	}

	kfree(jfc);
	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jfr_batch);

static bool ubcore_validate_order_type_for_um_ctp(
	enum ubcore_transport_mode trans_mode,
	enum ubcore_tp_type tp_type,
	uint32_t order_type)
{
	/* Only validate for UM + CTP combination */
	if (trans_mode == UBCORE_TP_UM && tp_type == UBCORE_CTP) {
		/* order_type can only be 0(DEF) or 3(OL) or 4(NO) */
		if (order_type != UBCORE_DEF_ORDER && order_type != UBCORE_OL &&
			order_type != UBCORE_NO) {
			ubcore_log_err_rl("Invalid order_type %u for UM+CTP, only 0(DEF)/3(OL)/4(NO) allowed.\n",
				       order_type);
			return false;
		}
	}
	return true;
}
static int ubcore_check_tjetty_order_type(struct ubcore_tjetty_cfg *cfg)
{
	uint8_t order_type;

	if (!ubcore_validate_order_type_for_um_ctp(cfg->trans_mode,
						   cfg->tp_type,
						   cfg->flag.bs.order_type))
		return -EINVAL;

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0) {
		ubcore_log_err_rl(
			"convert order_type failed, order_type: %u, trans_mode: %d.\n",
			order_type, cfg->trans_mode);
		return -EINVAL;
	}
	cfg->flag.bs.order_type = order_type;

	return 0;
}

/*	Roll back the vtpn created by get_tp_list/create_tpid for a failed
	import/bind:
	- import path (is_bind == false): UB + RM/UM/shared-RC;
	- bind path (is_bind == true): UB + RC non-shared.
	if is compat path failed vtpn will not find in hash table, safe.
*/
static void ubcore_rollback_vtpn_active_fail(struct ubcore_device *dev,
					       enum ubcore_transport_mode trans_mode,
					       union ubcore_import_jetty_flag flag,
					       struct ubcore_active_tp_cfg *active_tp_cfg,
					       bool is_bind)
{
	bool shared_rc = is_create_rc_shared_tp(trans_mode,
						flag.bs.order_type,
						flag.bs.share_tp);

	if (dev == NULL || active_tp_cfg == NULL ||
	    dev->transport_type != UBCORE_TRANSPORT_UB)
		return;

	if (is_bind) {
		if (trans_mode == UBCORE_TP_RC && shared_rc == false)
			ubcore_import_rollback_to_free_vtpn(dev,
				active_tp_cfg->tp_handle.value);
		return;
	}

	if (trans_mode == UBCORE_TP_RM ||
	    trans_mode == UBCORE_TP_UM || shared_rc)
		ubcore_import_rollback_to_free_vtpn(dev,
			active_tp_cfg->tp_handle.value);
}

static struct ubcore_tjetty *ubcore_import_jfr_compat_retry(
	struct ubcore_device *dev,
	struct ubcore_tjetty_cfg *cfg,
	struct ubcore_udata *udata)
{
	struct ubcore_tjetty *tjfr;
	int retry;

	for (retry = 0; retry < UBCORE_CONN_RETRY_MAX; retry++) {
		tjfr = ubcore_import_jfr_compat(dev, cfg, udata);
		if (tjfr != ERR_PTR(-EAGAIN))
			return tjfr;
		usleep_range(UBCORE_TPID_REUSE_WAIT_MIN_US,
				UBCORE_TPID_REUSE_WAIT_MAX_US);
	}
	return tjfr;
}

struct ubcore_tjetty *ubcore_import_jfr(struct ubcore_device *dev,
					struct ubcore_tjetty_cfg *cfg,
					struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_vtpn *vtpn = NULL;
	struct ubcore_tjetty *tjfr;
	struct ubcore_tjetty *result;
	uint8_t order_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_IMPORT_JFR);

	if (!ubcore_have_ops(dev) || !dev->ops->unimport_jfr ||
	    !cfg || dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, NULL) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		return ERR_PTR(-EINVAL);
	}

	if (!ubcore_validate_order_type_for_um_ctp(cfg->trans_mode,
						   cfg->tp_type,
						   cfg->flag.bs.order_type)) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		return ERR_PTR(-EINVAL);
	}

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		return ERR_PTR(-EINVAL);
	}
	cfg->flag.bs.order_type = order_type;

	if (ubcore_check_ctrlplane_compat(dev->ops->import_jfr)) {
		UBCORE_PERF_TRACE_BEGIN(PERF_UB_IMPORT_JFR);
		result = ubcore_import_jfr_compat_retry(dev, cfg, udata);
		UBCORE_PERF_TRACE_END(PERF_UB_IMPORT_JFR);
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		return result;
	}

	UBCORE_PERF_TRACE_BEGIN(PERF_AGG_IMPORT_JFR);
	tjfr = dev->ops->import_jfr(dev, cfg, udata);
	UBCORE_PERF_TRACE_END(PERF_AGG_IMPORT_JFR);

	if (IS_ERR_OR_NULL(tjfr)) {
		if (ubcore_is_bonding_dev(dev))
			ubcore_log_err_rl("Failed to import jfr, dev_name is %s,jfr_id:%u.\n",
				dev->dev_name, cfg->id.id);
		else
			ubcore_log_err_rl("[DRV]Failed to import jfr, dev_name is %s,jfr_id:%u.\n",
				dev->dev_name, cfg->id.id);
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjfr, UBCORE_DRV_ERRNO);
	}
	memcpy(&tjfr->cfg, cfg, sizeof(tjfr->cfg));
	tjfr->ub_dev = dev;
	tjfr->uctx = ubcore_get_uctx(udata);
	atomic_set(&tjfr->use_cnt, 0);
	mutex_init(&tjfr->lock);

	/* create rm tp if the remote eid is not connected */
	if (!ubcore_is_bonding_dev(dev) &&
	    dev->transport_type == UBCORE_TRANSPORT_UB &&
	    (cfg->trans_mode == UBCORE_TP_RM ||
	     cfg->trans_mode == UBCORE_TP_UM)) {
		if (ubcore_set_vtp_param(dev, NULL, cfg, &vtp_param) != 0) {
			mutex_destroy(&tjfr->lock);
			(void)dev->ops->unimport_jfr(tjfr);
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
			return ERR_PTR(-EINVAL);
		}
		mutex_lock(&tjfr->lock);
		vtpn = ubcore_connect_vtp(dev, &vtp_param);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjfr->lock);
			mutex_destroy(&tjfr->lock);
			(void)dev->ops->unimport_jfr(tjfr);
			ubcore_log_err_rl("Failed to setup tp connection.\n");
			if (!vtpn) {
				UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
				return ERR_PTR(-ECONNREFUSED);
			}
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
			return (void *)vtpn;
		}
		tjfr->vtpn = vtpn;
		mutex_unlock(&tjfr->lock);
	} else {
		tjfr->vtpn = NULL;
	}
	tjfr->tp = NULL;
	ubcore_log_info_rl("[JFR IMPORT] Import TJFR: id: %u,device: %s,eid_idx: %u.\n",
		cfg->id.id, dev->dev_name, tjfr->cfg.eid_index);
	UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
	return tjfr;
}
EXPORT_SYMBOL(ubcore_import_jfr);

struct ubcore_tjetty *
ubcore_import_jfr_ex_old(struct ubcore_device *dev, struct ubcore_tjetty_cfg *cfg,
		     struct ubcore_active_tp_cfg *active_tp_cfg,
		     struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_vtpn *vtpn = NULL;
	struct ubcore_tjetty *tjfr;
	uint32_t perf_import_jfr_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_IMPORT_JFR);

	if (!dev || !dev->ops ||
	    !dev->ops->import_jfr_ex || !dev->ops->unimport_jfr ||
	    !cfg || !active_tp_cfg ||
	    dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_check_tjetty_order_type(cfg) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		ubcore_log_err_rl(
			"[DRV] check tjetty order_type failed, dev_name: %s, eid_idx: %u, jfr_id:%u.\n",
			dev->dev_name, cfg->eid_index, cfg->id.id);
		ubcore_rollback_vtpn_active_fail(dev, cfg->trans_mode, cfg->flag,
						 active_tp_cfg, false);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_is_bonding_dev(dev))
		perf_import_jfr_type = PERF_AGG_IMPORT_JFR;
	else
		perf_import_jfr_type = PERF_UB_IMPORT_JFR;

	UBCORE_PERF_TRACE_BEGIN(perf_import_jfr_type);
	tjfr = dev->ops->import_jfr_ex(dev, cfg, active_tp_cfg, udata);
	UBCORE_PERF_TRACE_END(perf_import_jfr_type);

	if (IS_ERR_OR_NULL(tjfr)) {
		ubcore_log_err_rl("[DRV] failed to import jfr ex, dev_name: %s, jfr_id:%u.\n",
			dev->dev_name, cfg->id.id);
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
		ubcore_rollback_vtpn_active_fail(dev, cfg->trans_mode, cfg->flag,
						 active_tp_cfg, false);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjfr, UBCORE_DRV_ERRNO);
	}
	memcpy(&tjfr->cfg, cfg, sizeof(tjfr->cfg));
	tjfr->ub_dev = dev;
	tjfr->uctx = ubcore_get_uctx(udata);
	atomic_set(&tjfr->use_cnt, 0);
	mutex_init(&tjfr->lock);

	/* create rm tp if the remote eid is not connected */
	if (dev->transport_type == UBCORE_TRANSPORT_UB &&
	    (cfg->trans_mode == UBCORE_TP_RM ||
	     cfg->trans_mode == UBCORE_TP_UM)) {
		if (ubcore_set_vtp_param(dev, NULL, cfg, &vtp_param) != 0) {
			mutex_destroy(&tjfr->lock);
			(void)dev->ops->unimport_jfr(tjfr);
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
			return ERR_PTR(-EINVAL);
		}
		mutex_lock(&tjfr->lock);
		vtpn = ubcore_connect_vtp_ctrlplane(dev, &vtp_param, active_tp_cfg, udata);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjfr->lock);
			mutex_destroy(&tjfr->lock);
			(void)dev->ops->unimport_jfr(tjfr);
			ubcore_log_err_rl("Failed to setup tp connection.\n");
			if (vtpn != ERR_PTR(-EAGAIN))
				ubcore_rollback_vtpn_active_fail(dev, cfg->trans_mode, cfg->flag,
							active_tp_cfg, false);
			if (!vtpn) {
				UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
				return ERR_PTR(-ECONNREFUSED);
			}
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
			return (void *)vtpn;
		}
		tjfr->vtpn = vtpn;
		mutex_unlock(&tjfr->lock);
	} else {
		tjfr->vtpn = NULL;
	}
	tjfr->tp = NULL;
	ubcore_log_info_rl("[JFR IMPORT EX] Import TJFR EX: id: %u,device: %s,eid_idx: %u.\n",
		cfg->id.id, dev->dev_name, tjfr->cfg.eid_index);
	UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JFR);
	return tjfr;
}

struct ubcore_tjetty *
ubcore_get_tjfr(struct ubcore_device *dev, struct ubcore_tjetty_cfg *cfg,
			struct ubcore_active_tp_cfg *active_tp_cfg,
			struct ubcore_udata *udata)
{
	struct ubcore_tjetty *tjfr;

	if (!dev || !dev->ops ||
		!dev->ops->import_jfr_ex ||
		!dev->ops->unimport_jfr || !cfg ||
		!active_tp_cfg || dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index)
		return ERR_PTR(-EINVAL);

	tjfr = dev->ops->import_jfr_ex(dev, cfg, active_tp_cfg, udata);
	if (IS_ERR_OR_NULL(tjfr)) {
		ubcore_log_err_rl("[DRV] failed to import jfr, dev_name: %s, eid_idx: %u, jetty_id:%u.\n",
			dev->dev_name, cfg->eid_index, cfg->id.id);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjfr, UBCORE_DRV_ERRNO);
	}
	memcpy(&tjfr->cfg, cfg, sizeof(tjfr->cfg));
	tjfr->ub_dev = dev;
	tjfr->uctx = ubcore_get_uctx(udata);
	tjfr->tp = NULL;
	tjfr->vtpn = NULL;
	atomic_set(&tjfr->use_cnt, 0);
	mutex_init(&tjfr->lock);

	return tjfr;
}

struct ubcore_tjetty *
ubcore_import_jfr_ex(struct ubcore_device *dev, struct ubcore_tjetty_cfg *cfg,
			struct ubcore_active_tp_cfg *active_tp_cfg,
			struct ubcore_udata *udata)
{
	struct ubcore_tjetty *tjfr = NULL;
	enum ubcore_tpid_reuse_state reuse_state;
	struct ubcore_vtp_param vtp_param = { 0 };
	union ubcore_modify_tpid_cfg modify_tpid_cfg = {
		.active_cfg = active_tp_cfg,
	};
	struct ubcore_vtpn *vtpn = NULL;
	struct ubcore_tpid_reuse *tpid_reuse;
	int ret;

	ubcore_log_info_rl("Enter import jfr ex.\n");

	if (!dev || !dev->ops || !dev->ops->import_jfr_ex ||
		!dev->ops->unimport_jfr || !cfg || !active_tp_cfg ||
		dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index)
		return ERR_PTR(-EINVAL);

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, NULL) != 0)
		return ERR_PTR(-EINVAL);

	tpid_reuse = (struct ubcore_tpid_reuse *)active_tp_cfg->tpid_reuse;

	if (!active_tp_cfg->tpid_reuse) {
		ubcore_log_info_rl(
			"active_tp_cfg tpid_reuse is false, do import_jfr_ex_old.\n");
		return ubcore_import_jfr_ex_old(dev, cfg, active_tp_cfg, udata);
	}

	if (ubcore_check_tjetty_order_type(cfg) != 0) {
		ubcore_log_err_rl(
			"[DRV] check tjetty order_type failed, dev_name: %s, eid_idx: %u, jfr_id:%u.\n",
			dev->dev_name, cfg->eid_index, cfg->id.id);
		return ERR_PTR(-EINVAL);
	}

	if (dev->transport_type == UBCORE_TRANSPORT_UB &&
		(cfg->trans_mode == UBCORE_TP_RM ||
		 cfg->trans_mode == UBCORE_TP_UM)) {
		mutex_lock(&tpid_reuse->lock);
		reuse_state = tpid_reuse->reuse_state;
		if (reuse_state == UBCORE_TPID_REUSE_RESET) {
			ret = ubcore_modify_tpid(dev, UBCORE_TPID_STATE_RTS, &modify_tpid_cfg);
			ubcore_log_info_rl("tpid %u active.\n",
					modify_tpid_cfg.active_cfg->tp_handle.bs.tpid);
			if (ret != 0) {
				mutex_unlock(&tpid_reuse->lock);
				ubcore_log_err_rl("Failed to modify tpid:%u to RTS, ret:%d.\n",
						(uint32_t)active_tp_cfg->tp_handle.bs.tpid, ret);
				return ERR_PTR(ret);
			}
		}
		mutex_unlock(&tpid_reuse->lock);

		tjfr = ubcore_get_tjfr(dev, cfg, active_tp_cfg, udata);
		if (IS_ERR_OR_NULL(tjfr)) {
			(void)ubcore_modify_tpid(dev, UBCORE_TPID_STATE_ERR, &modify_tpid_cfg);
			ubcore_log_err_rl("Failed to get tjfr after modifying tpid:%u.\n",
						(uint32_t)active_tp_cfg->tp_handle.bs.tpid);
			return UBCORE_CHECK_RETURN_ERR_PTR(tjfr, UBCORE_DRV_ERRNO);
		}

		if (ubcore_set_vtp_param(dev, NULL, cfg, &vtp_param) != 0) {
			mutex_destroy(&tjfr->lock);
			(void)dev->ops->unimport_jfr(tjfr);
			(void)ubcore_modify_tpid(dev, UBCORE_TPID_STATE_ERR, &modify_tpid_cfg);
			return ERR_PTR(-EINVAL);
		}
		mutex_lock(&tjfr->lock);
		vtpn = ubcore_get_vtpn(dev, &vtp_param, active_tp_cfg, udata);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjfr->lock);
			mutex_destroy(&tjfr->lock);
			(void)dev->ops->unimport_jfr(tjfr);
			(void)ubcore_modify_tpid(dev, UBCORE_TPID_STATE_ERR, &modify_tpid_cfg);
			ubcore_log_err_rl("Failed to get vtpn for tjfr.\n");
			return vtpn ? (void *)vtpn : ERR_PTR(-ECONNREFUSED);
		}
		tjfr->vtpn = vtpn;
		mutex_unlock(&tjfr->lock);
	}
	ubcore_log_info_rl("[JFR IMPORT EX] Import JFR Ex: id: %u, dev_name: %s, eid_idx: %u.\n",
				cfg->id.id, dev->dev_name, cfg->eid_index);
	return tjfr;
}
EXPORT_SYMBOL(ubcore_import_jfr_ex);

static int ubcore_free_vtpn_after_tpid_reuse(struct ubcore_vtpn *vtpn)
{
	if (atomic_read(&vtpn->use_cnt) > 0) {
		ubcore_log_info_rl("vtpn in use, vtpn id = %u, vtpn use_cnt = %d",
				vtpn->vtpn, atomic_read(&vtpn->use_cnt));
		return 0;
	}
	ubcore_vtpn_kref_put(vtpn);
	wait_for_completion(&vtpn->comp);
	mutex_destroy(&vtpn->state_lock);
	kfree(vtpn);
	return 0;
}

int ubcore_unimport_jfr(struct ubcore_tjetty *tjfr)
{
	uint32_t tjfr_id = tjfr->cfg.id.id;
	uint32_t eid_index = tjfr->cfg.eid_index;
	struct ubcore_device *dev;
	int ret;
	bool is_tp_aware;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_UNIMPORT_JFR);

	if (!tjfr || !tjfr->ub_dev || !tjfr->ub_dev->ops ||
	    !tjfr->ub_dev->ops->unimport_jfr ||
	    !ubcore_have_ops(tjfr->ub_dev)) {
		UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JFR);
		return -EINVAL;
	}

	dev = tjfr->ub_dev;
	if (!ubcore_is_bonding_dev(dev) &&
		dev->transport_type == UBCORE_TRANSPORT_UB &&
		(tjfr->cfg.trans_mode == UBCORE_TP_RM ||
		 tjfr->cfg.trans_mode == UBCORE_TP_UM) &&
		 tjfr->vtpn != NULL) {
		mutex_lock(&tjfr->lock);
		is_tp_aware = tjfr->vtpn->tpid_reuse ? false : true;

		if (is_tp_aware == false) {
			ret = ubcore_disconnect_tpid_with_tpid_reuse(
				(struct ubcore_tpid_reuse *)tjfr->vtpn->tpid_reuse);
		} else {
			ret = ubcore_disconnect_vtp(tjfr->vtpn);
		}
		if (ret != 0 && (ret != -ENOENT || is_tp_aware == false)) {
			mutex_unlock(&tjfr->lock);
			ubcore_log_err_rl("Failed to disconnect vtp.\n");
			UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JFR);
			return ret;
		}
		if (is_tp_aware == false)
			(void)ubcore_free_vtpn_after_tpid_reuse(tjfr->vtpn);
		tjfr->vtpn = NULL;
		mutex_unlock(&tjfr->lock);
	}

	mutex_destroy(&tjfr->lock);

	UBCORE_PERF_TRACE_BEGIN(PERF_UB_UNIMPORT_JFR);
	ret = dev->ops->unimport_jfr(tjfr);
	UBCORE_PERF_TRACE_END(PERF_UB_UNIMPORT_JFR);
	if (ret != 0) {
		mutex_init(&tjfr->lock);
		ubcore_log_err_rl("[DRV] Failed to unimport jfr, dev_name: %s, eid_idx: %u, tjfr_id: %u.\n",
			dev->dev_name, eid_index, tjfr_id);
		UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JFR);
		return ret;
	}
	ubcore_log_info_rl("[JFR UNIMPORT] Unimport TJFR EX: id: %u, dev_name: %s, eid_idx: %u.\n",
		tjfr_id, dev->dev_name, eid_index);
	UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JFR);
	return ret;
}
EXPORT_SYMBOL(ubcore_unimport_jfr);

static int check_and_fill_jetty_attr(struct ubcore_jetty_cfg *cfg,
				     struct ubcore_jetty_cfg *user)
{
	if (cfg->jfs_depth < user->jfs_depth ||
	    cfg->max_send_sge < user->max_send_sge ||
	    cfg->max_send_rsge < user->max_send_rsge ||
	    cfg->max_inline_data < user->max_inline_data) {
		ubcore_log_err_rl("send attributes are not qualified.\n");
		return -EINVAL;
	}
	if (cfg->jfr_depth < user->jfr_depth ||
	    cfg->max_recv_sge < user->max_recv_sge) {
		ubcore_log_err_rl("recv attributes are not qualified.\n");
		return -EINVAL;
	}
	/* store the immutable and skip the driver updated send and recv attributes */
	cfg->eid_index = user->eid_index;
	cfg->flag = user->flag;
	cfg->send_jfc = user->send_jfc;
	cfg->recv_jfc = user->recv_jfc;
	cfg->jfr = user->jfr;
	cfg->priority = user->priority;
	cfg->rnr_retry = user->rnr_retry;
	cfg->err_timeout = user->err_timeout;
	cfg->min_rnr_timer = user->min_rnr_timer;
	cfg->trans_mode = user->trans_mode;
	/* jetty is not published yet, no barrier needed */
	RCU_INIT_POINTER(cfg->jetty_context, user->jetty_context);
	cfg->token_value = user->token_value;
	return 0;
}

static int check_jetty_cfg(struct ubcore_device *dev,
			   struct ubcore_jetty_cfg *cfg)
{
	uint8_t order_type;

	if (ubcore_check_trans_mode_valid(cfg->trans_mode) != true) {
		ubcore_log_err_rl("Invalid parameter, trans_mode: %d.\n",
			       (int)cfg->trans_mode);
		return -EINVAL;
	}

	if (!cfg->send_jfc || !cfg->recv_jfc) {
		ubcore_log_err_rl("jfc is null.\n");
		return -EINVAL;
	}

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0)
		return -EINVAL;
	cfg->flag.bs.order_type = order_type;

	if (cfg->flag.bs.share_jfr == 0 &&
	    dev->transport_type == UBCORE_TRANSPORT_UB) {
		ubcore_log_err_rl("UB dev should use share jfr");
		return -EINVAL;
	}
	if (cfg->flag.bs.share_jfr != 0 &&
	    (cfg->jfr == NULL ||
	     cfg->jfr->jfr_cfg.trans_mode != cfg->trans_mode ||
	     cfg->jfr->jfr_cfg.flag.bs.order_type != cfg->flag.bs.order_type)) {
		ubcore_log_err_rl(
			"jfr is null or trans_mode invalid with shared jfr flag.\n");
		return -EINVAL;
	}
	return 0;
}

static int ubcore_jetty_check_status(struct ubcore_jetty *jetty)
{
	if (jetty->jetty_opt.is_actived) {
		ubcore_log_err_rl("jetty has activated.\n");
		return -EINVAL;
	}

	if (jetty->jetty_cfg.jfr->jfr_opt.is_actived == false ||
		jetty->jetty_cfg.recv_jfc->jfc_opt.is_actived == false) {
		ubcore_log_err_rl("jetty's jfr or jfc is not activated.\n");
		return -EINVAL;
	}

	return 0;
}

int ubcore_alloc_jfr(struct ubcore_device *dev, struct ubcore_jfr_cfg *cfg,
	ubcore_event_callback_t jfae_handler, struct ubcore_jfr **jfr, struct ubcore_udata *udata)
{
	int ret;
	int free_ret = 0;
	union ubcore_eid eid = { 0 };
	uint8_t order_type;

	if (!dev || !cfg || !dev->ops || !dev->ops->alloc_jfr ||
	    !dev->ops->free_jfr || !jfr || !cfg->jfc)
		return -EINVAL;

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, &eid) != 0)
		return -EINVAL;

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0)
		return -EINVAL;
	cfg->flag.bs.order_type = order_type;

	ret = dev->ops->alloc_jfr(dev, cfg, jfr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to alloc jfr, ret is %d.\n", ret);
		return ret;
	}

	if (check_and_fill_jfr_attr(&(*jfr)->jfr_cfg, cfg) != 0) {
		free_ret = dev->ops->free_jfr(*jfr, udata);
		ubcore_log_err_rl("jfr cfg is not qualified,ret is %d.\n", free_ret);
		*jfr = NULL;
		return -EINVAL;
	}
	(*jfr)->ub_dev = dev;
	(*jfr)->uctx = ubcore_get_uctx(udata);
	(*jfr)->jfae_handler = jfae_handler;
	(*jfr)->jfr_id.eid = eid;

	atomic_set(&(*jfr)->use_cnt, 0);
	kref_init(&(*jfr)->ref_cnt);
	init_completion(&(*jfr)->comp);

	(*jfr)->jfr_opt.is_actived = false;
	atomic_inc(&cfg->jfc->use_cnt);
	return ret;
}
EXPORT_SYMBOL(ubcore_alloc_jfr);

int ubcore_free_jfr(struct ubcore_jfr *jfr, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	struct ubcore_jfc *jfc;
	uint32_t jfr_id;
	int ret;

	if (jfr == NULL || jfr->ub_dev == NULL || jfr->ub_dev->ops == NULL ||
		jfr->ub_dev->ops->free_jfr == NULL)
		return -EINVAL;

	if (jfr->jfr_opt.is_actived == true) {
		ubcore_log_err_rl("The jfc is still activated.");
		return -EINVAL;
	}

	if (atomic_read(&jfr->use_cnt)) {
		ubcore_log_err_rl("The jfr is still being used, use_cnt is %d",
			atomic_read(&jfr->use_cnt));
		return -EBUSY;
	}

	dev = jfr->ub_dev;
	jfr_id = jfr->jfr_opt.urma_jfr_id;
	jfc = jfr->jfr_cfg.jfc;
	ret = dev->ops->free_jfr(jfr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to free jfr, ret: %d.\n", ret);
		return ret;
	}

	atomic_dec(&jfc->use_cnt);
	return ret;
}
EXPORT_SYMBOL(ubcore_free_jfr);

int ubcore_set_jfr_opt(struct ubcore_jfr *jfr, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	struct ubcore_jfc *old_jfc;
	struct ubcore_jfc *new_jfc;
	int ret;

	if (jfr == NULL || opt == 0 || jfr->ub_dev == NULL || jfr->ub_dev->ops == NULL ||
		jfr->ub_dev->ops->set_jfr_opt == NULL || buf == NULL)
		return -EINVAL;
	if (jfr->jfr_opt.is_actived == true) {
		ubcore_log_err_rl("jfr is already activated, jfr_id:%u, set opt is not allowed when jfr is active, please deactivate first.\n",
			jfr->jfr_opt.urma_jfr_id);
		return -EPERM;
	}
	ret = ubcore_check_opt_valid(&jfr->jfr_opt.jfr_opt_mask.value,
		g_ubcore_jfr_opt_table,
		g_ubcore_jfr_opt_map_count, opt, len);
	if (ret != 0) {
		ubcore_log_err_rl("invalid opt.\n");
		return ret;
	}
	dev = jfr->ub_dev;
	ret = dev->ops->set_jfr_opt(jfr, opt, buf, len, udata); /*no need copy_from_user */
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to set_jfr_opt, jfr_id:%u, ret %d.\n",
			jfr->jfr_opt.urma_jfr_id, ret);
		return ret;
	}

	if (opt == UBCORE_JFR_BIND_JFC) {
		old_jfc = jfr->jfr_cfg.jfc;
		if (old_jfc)
			atomic_dec(&old_jfc->use_cnt);
	}
	ret = ubcore_set_options_common(g_ubcore_jfr_opt_table,
		g_ubcore_jfr_opt_map_count, opt, buf, len, &jfr->jfr_cfg,
		&jfr->jfr_opt);
	if (ret != 0) {
		if (opt == UBCORE_JFR_BIND_JFC && old_jfc)
			atomic_inc(&old_jfc->use_cnt);

		ubcore_log_err_rl("failed to set opt of ubcore_jfr, jfr_id:%u, ret is %d.\n",
			jfr->jfr_opt.urma_jfr_id, ret);
		return ret;
	}

	if (opt == UBCORE_JFR_BIND_JFC) {
		new_jfc = jfr->jfr_cfg.jfc;
		if (new_jfc)
			atomic_inc(&new_jfc->use_cnt);
	}
	return ret;
}
EXPORT_SYMBOL(ubcore_set_jfr_opt);

int ubcore_get_jfr_opt(struct ubcore_jfr *jfr, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jfr == NULL || opt == 0 || jfr->ub_dev == NULL || jfr->ub_dev->ops == NULL ||
		jfr->ub_dev->ops->get_jfr_opt == NULL || buf == NULL)
		return -EINVAL;

	dev = jfr->ub_dev;
	ret = dev->ops->get_jfr_opt(jfr, opt, buf, len, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to get_jfr_opt, jfr_id:%u, ret %d.\n",
			jfr->jfr_opt.urma_jfr_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_get_jfr_opt);

int ubcore_get_jfr_opt_by_id(struct ubcore_device *dev, uint32_t jfr_id, uint64_t opt,
	void *buf, uint32_t len)
{
	struct ubcore_jfr *jfr;
	int ret = 0;

	jfr = ubcore_find_get_jfr(dev, jfr_id);
	if (IS_ERR_OR_NULL(jfr)) {
		ubcore_log_err_rl("failed to find resource by id = %u.\n", jfr_id);
		return -EINVAL;
	}
	ret = ubcore_get_jfr_opt(jfr, opt, buf, len, NULL);
	if (ret != 0)
		ubcore_log_err_rl("failed to query jfr ctx, jfr_id:%u.\n", jfr_id);

	ubcore_put_jfr(jfr);
	return ret;
}
EXPORT_SYMBOL(ubcore_get_jfr_opt_by_id);

int ubcore_active_jfr(struct ubcore_jfr *jfr, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jfr == NULL || jfr->ub_dev == NULL || jfr->ub_dev->ops == NULL ||
		jfr->ub_dev->ops->active_jfr == NULL || jfr->jfr_cfg.jfc == NULL)
		return -EINVAL;

	dev = jfr->ub_dev;
	if (ubcore_eid_valid(dev, jfr->jfr_cfg.eid_index, udata, NULL) != 0) {
		ubcore_log_err_rl("Failed to check eid, jfr_id: %u, eid_idx: %u.\n",
				  jfr->jfr_id.id, jfr->jfr_cfg.eid_index);
		return -EINVAL;
	}

	if (ubcore_check_jfr_cfg(&jfr->jfr_cfg) != 0)
		return -EINVAL;

	if (jfr->jfr_opt.is_actived) {
		ubcore_log_err_rl("jfr has activated.\n");
		return -EINVAL;
	}

	if (jfr->jfr_cfg.jfc->jfc_opt.is_actived == false) {
		ubcore_log_err_rl("jfc in jfr has not activated.\n");
		return -EINVAL;
	}

	ret = dev->ops->active_jfr(jfr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to active jfr, jfr_id:%u, ret: %d.\n",
			jfr->jfr_opt.urma_jfr_id, ret);
		return ret;
	}
	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JFR], &jfr->hnode, jfr->jfr_id.id);
	if (ret != 0) {
		(void)dev->ops->deactive_jfr(jfr, udata);
		ubcore_log_err_rl("Failed to add jfr, ret: %d.\n", ret);
		return ret;
	}
	jfr->jfr_opt.is_actived = true;
	return ret;
}
EXPORT_SYMBOL(ubcore_active_jfr);

int ubcore_deactive_jfr(struct ubcore_jfr *jfr, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jfr == NULL || jfr->ub_dev == NULL || jfr->ub_dev->ops == NULL ||
		jfr->ub_dev->ops->deactive_jfr == NULL)
		return -EINVAL;

	if (!jfr->jfr_opt.is_actived) {
		ubcore_log_err_rl("jfr has deactivated.\n");
		return -EINVAL;
	}

	if (atomic_read(&jfr->use_cnt) > 0) {
		ubcore_log_err_rl("jfr is in use by jetty, use_cnt: %d.\n",
				  atomic_read(&jfr->use_cnt));
		return -EBUSY;
	}

	dev = jfr->ub_dev;
	ubcore_hash_table_remove(&dev->ht[UBCORE_HT_JFR], &jfr->hnode);
	ret = dev->ops->deactive_jfr(jfr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to deactivate jfr, jfr_id:%u, ret: %d.\n",
			jfr->jfr_opt.urma_jfr_id, ret);
		return ret;
	}
	jfr->jfr_opt.is_actived = false;
	return ret;
}
EXPORT_SYMBOL(ubcore_deactive_jfr);

static int check_jetty_cfg_with_jetty_grp(struct ubcore_jetty_cfg *cfg)
{
	if (!cfg->jetty_grp)
		return 0;

	if (cfg->trans_mode != UBCORE_TP_RM)
		return -EINVAL;
	if (cfg->token_value.token !=
	    cfg->jetty_grp->jetty_grp_cfg.token_value.token)
		return -EINVAL;

	if (cfg->flag.bs.share_jfr == 1 &&
	    (cfg->jfr == NULL ||
	     cfg->token_value.token != cfg->jfr->jfr_cfg.token_value.token ||
	     cfg->jetty_grp->jetty_grp_cfg.flag.bs.token_policy !=
		     cfg->jfr->jfr_cfg.flag.bs.token_policy ||
	     cfg->jfr->jfr_cfg.trans_mode != UBCORE_TP_RM))
		return -EINVAL;

	return 0;
}

static int check_jetty_check_dev_cap(struct ubcore_device *dev,
				     struct ubcore_jetty_cfg *cfg)
{
	struct ubcore_device_cap *cap = &dev->attr.dev_cap;

	if (cfg->jetty_grp) {
		mutex_lock(&cfg->jetty_grp->lock);
		if (cfg->jetty_grp->jetty_cnt > cap->max_jetty_in_jetty_grp) {
			mutex_unlock(&cfg->jetty_grp->lock);
			ubcore_log_err_rl(
				"jetty_grp jetty cnt:%u, max_jetty in grp:%u.\n",
				cfg->jetty_grp->jetty_cnt,
				cap->max_jetty_in_jetty_grp);
			return -EINVAL;
		}
		mutex_unlock(&cfg->jetty_grp->lock);
	}

	if (cfg->jfs_depth == 0 || cfg->jfs_depth > cap->max_jfs_depth) {
		ubcore_log_err_rl(
			"Invalid parameter, jfs_depth:%u, max_jfs_depth: %u.\n",
			cfg->jfs_depth, cap->max_jfs_depth);
		return -EINVAL;
	}
	if (cfg->max_inline_data != 0 &&
	    cfg->max_inline_data > cap->max_jfs_inline_size) {
		ubcore_log_err_rl(
			"Invalid parameter, inline_data:%u, max_jfs_inline_len: %u.\n",
			cfg->max_inline_data, cap->max_jfs_inline_size);
		return -EINVAL;
	}
	if (cfg->max_send_sge > cap->max_jfs_sge) {
		ubcore_log_err_rl(
			"Invalid parameter, jfs_sge:%u, max_jfs_sge:%u.\n",
			cfg->max_send_sge, cap->max_jfs_sge);
		return -EINVAL;
	}
	if (cfg->max_send_rsge > cap->max_jfs_rsge) {
		ubcore_log_err_rl(
			"Invalid parameter, jfs_rsge:%u, max_jfs_rsge:%u.\n",
			cfg->max_send_rsge, cap->max_jfs_rsge);
		return -EINVAL;
	}

	if (cfg->flag.bs.share_jfr == 0) {
		if (cfg->jfr_depth == 0 ||
		    cfg->jfr_depth > cap->max_jfr_depth) {
			ubcore_log_err_rl(
				"Invalid parameter, jfr_depth:%u, max_jfr_depth: %u.\n",
				cfg->jfr_depth, cap->max_jfr_depth);
			return -EINVAL;
		}
		if (cfg->max_recv_sge > cap->max_jfr_sge) {
			ubcore_log_err_rl(
				"Invalid parameter, jfr_sge:%u, max_jfr_sge:%u.\n",
				cfg->max_recv_sge, cap->max_jfr_sge);
			return -EINVAL;
		}
	}

	if (cfg->priority > UBCORE_MAX_PRIORITY || cfg->rnr_retry > UBCORE_MAX_RNR_RETRY ||
		cfg->err_timeout > UBCORE_MAX_TIMEOUT_COUNT) {
		ubcore_log_err_rl("jetty cfg is out of range, priority = %d, rnr_retry = %d, err_timeout = %d.\n",
			cfg->priority, cfg->rnr_retry, cfg->err_timeout);
		return -EINVAL;
	}

	if (cfg->jfr->jfr_cfg.min_rnr_timer > UBCORE_MAX_TIMEOUT_COUNT ||
		cfg->jfr->jfr_cfg.flag.bs.token_policy > UBCORE_TOKEN_RESERVED) {
		ubcore_log_err_rl("Invalid min_rnr_timer: %d or token_policy: %d.",
			cfg->jfr->jfr_cfg.min_rnr_timer, cfg->jfr->jfr_cfg.flag.bs.token_policy);
		return -EINVAL;
	}

	return 0;
}

static int ubcore_add_jetty_to_jetty_grp(struct ubcore_jetty *jetty,
					 struct ubcore_jetty_group *jetty_grp)
{
	uint32_t max_jetty_in_grp;
	uint32_t free_idx;
	uint32_t i;

	max_jetty_in_grp = jetty->ub_dev->attr.dev_cap.max_jetty_in_jetty_grp;
	mutex_lock(&jetty_grp->lock);
	/* A jetty that is already in the group (e.g. re-activated after deactivation)
	 * keeps its single slot and is not counted again. The first free slot is only
	 * recorded here, because the jetty may already occupy a later slot.
	 */
	free_idx = max_jetty_in_grp;
	for (i = 0; i < max_jetty_in_grp; i++) {
		if (jetty_grp->jetty[i] == jetty) {
			mutex_unlock(&jetty_grp->lock);
			return 0;
		}
		if (!jetty_grp->jetty[i] && free_idx == max_jetty_in_grp)
			free_idx = i;
	}
	if (free_idx == max_jetty_in_grp) {
		mutex_unlock(&jetty_grp->lock);
		ubcore_log_err_rl("failed to add jetty to jetty_grp.\n");
		return -EINVAL;
	}

	jetty_grp->jetty[free_idx] = jetty;
	jetty_grp->jetty_cnt++;
	mutex_unlock(&jetty_grp->lock);

	return 0;
}

static int
ubcore_remove_jetty_from_jetty_grp(struct ubcore_jetty *jetty,
				   struct ubcore_jetty_group *jetty_grp)
{
	uint32_t max_jetty_in_grp;
	uint32_t i;

	if (!jetty || !jetty_grp)
		return 0;

	max_jetty_in_grp = jetty->ub_dev->attr.dev_cap.max_jetty_in_jetty_grp;
	mutex_lock(&jetty_grp->lock);
	if (jetty_grp->jetty == NULL) {
		mutex_unlock(&jetty_grp->lock);
		ubcore_log_err_rl("jetty_grp->jetty is NULL.\n");
		return -EINVAL;
	}
	for (i = 0; i < max_jetty_in_grp; i++) {
		if (jetty_grp->jetty[i] == jetty) {
			jetty_grp->jetty[i] = NULL;
			jetty_grp->jetty_cnt--;
			mutex_unlock(&jetty_grp->lock);
			return 0;
		}
	}
	mutex_unlock(&jetty_grp->lock);
	ubcore_log_err_rl("failed to delete jetty to jetty_grp.\n");
	return -EINVAL;
}

static int ubcore_jetty_pre_check(struct ubcore_device *dev,
				  struct ubcore_jetty_cfg *cfg)
{
	do {
		if (check_jetty_cfg(dev, cfg) != 0) {
			ubcore_log_err_rl("failed to check jetty cfg.\n");
			break;
		}

		if (check_jetty_cfg_with_jetty_grp(cfg) != 0) {
			ubcore_log_err_rl("failed to check jetty cfg.\n");
			break;
		}

		if (check_jetty_check_dev_cap(dev, cfg) != 0) {
			ubcore_log_err_rl("failed to check jetty cfg.\n");
			break;
		}
		return 0;
	} while (0);
	return -EINVAL;
}

struct ubcore_jetty *ubcore_create_jetty(struct ubcore_device *dev,
					 struct ubcore_jetty_cfg *cfg,
					 ubcore_event_callback_t jfae_handler,
					 struct ubcore_udata *udata)
{
	struct ubcore_jetty *jetty;
	union ubcore_eid eid = { 0 };
	int ret;
	uint32_t perf_create_jetty_record_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_CREATE_JETTY);

	if (!dev || !cfg || !dev->ops ||
	    !dev->ops->create_jetty || !dev->ops->destroy_jetty) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JETTY);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, &eid) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JETTY);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_jetty_pre_check(dev, cfg) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JETTY);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_is_bonding_dev(dev))
		perf_create_jetty_record_type = PERF_AGG_CREATE_JETTY;
	else
		perf_create_jetty_record_type = PERF_UB_CREATE_JETTY;

	UBCORE_PERF_TRACE_BEGIN(perf_create_jetty_record_type);
	jetty = dev->ops->create_jetty(dev, cfg, udata);
	UBCORE_PERF_TRACE_END(perf_create_jetty_record_type);
	if (IS_ERR_OR_NULL(jetty)) {
		UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JETTY);
		ubcore_log_err_rl("[DRV]failed to create jetty.\n");
		return UBCORE_CHECK_RETURN_ERR_PTR(jetty, UBCORE_DRV_ERRNO);
	}

	jetty->ub_dev = dev;
	if (cfg->jetty_grp &&
	    ubcore_add_jetty_to_jetty_grp(
		    jetty, (struct ubcore_jetty_group *)cfg->jetty_grp) != 0) {
		ret = -EPERM;
		goto destroy_jetty;
	}

	if (check_and_fill_jetty_attr(&jetty->jetty_cfg, cfg) != 0) {
		ret = -EINVAL;
		goto delete_jetty_to_grp;
	}

	/* Sync jetty_cfg.id to the driver-assigned jetty_id.id */
	jetty->jetty_cfg.id = jetty->jetty_id.id;
	jetty->uctx = ubcore_get_uctx(udata);
	jetty->jfae_handler = jfae_handler;
	jetty->jetty_id.eid = eid;
	if (jetty->jetty_cfg.trans_mode == UBCORE_TP_RC) {
		jetty->tptable = ubcore_create_tptable();
		if (!jetty->tptable) {
			ubcore_log_err_rl(
				"Failed to create tp table in the jetty.\n");
			ret = -ENOMEM;
			goto delete_jetty_to_grp;
		}
	} else {
		jetty->tptable =
			NULL; /* To prevent kernel-mode drivers, malloc is not empty */
	}
	atomic_set(&jetty->use_cnt, 0);
	kref_init(&jetty->ref_cnt);
	init_completion(&jetty->comp);

	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JETTY],
		&jetty->hnode, jetty->jetty_id.id);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to add jetty.\n");
		goto destroy_tptable;
	}

	atomic_inc(&cfg->send_jfc->use_cnt);
	atomic_inc(&cfg->recv_jfc->use_cnt);

	if (cfg->jfr)
		atomic_inc(&cfg->jfr->use_cnt);

	ubcore_log_info_rl("[JETTY CREATE] Created JETTY: id: %u, dev_name: %s, eid_idx: %u.\n",
		jetty->jetty_cfg.id, dev->dev_name, jetty->jetty_cfg.eid_index);
	jetty->jetty_opt.is_actived = true;
	UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JETTY);
	return jetty;
destroy_tptable:
	ubcore_destroy_tptable(&jetty->tptable);
delete_jetty_to_grp:
	(void)ubcore_remove_jetty_from_jetty_grp(
		jetty, (struct ubcore_jetty_group *)cfg->jetty_grp);
destroy_jetty:
	(void)dev->ops->destroy_jetty(jetty);
	UBCORE_PERF_TRACE_END(PERF_CORE_CREATE_JETTY);
	return ERR_PTR(ret);
}
EXPORT_SYMBOL(ubcore_create_jetty);

int ubcore_modify_jetty(struct ubcore_jetty *jetty,
			struct ubcore_jetty_attr *attr,
			struct ubcore_udata *udata)
{
	uint32_t jetty_id;
	int ret;

	if (!jetty || !attr || !jetty->ub_dev ||
	    !jetty->ub_dev->ops ||
	    !jetty->ub_dev->ops->modify_jetty)
		return -EINVAL;

	if (attr->state < UBCORE_JETTY_STATE_RESET || attr->state > UBCORE_JETTY_STATE_ERROR) {
		ubcore_log_err_rl("Failed to modify JETTY: invalid state: %u\n",
			attr->state);
		return -EINVAL;
	}

	jetty_id = jetty->jetty_id.id;

	ret = jetty->ub_dev->ops->modify_jetty(jetty, attr, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to modify jetty, id:%u, ret: %d.\n",
			       jetty_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_modify_jetty);

int ubcore_query_jetty(struct ubcore_jetty *jetty, struct ubcore_jetty_cfg *cfg,
		       struct ubcore_jetty_attr *attr)
{
	struct ubcore_device *dev;
	uint32_t jetty_id;
	int ret;

	if (!jetty || !cfg || !attr ||
	    !jetty->ub_dev || !jetty->ub_dev->ops ||
	    !jetty->ub_dev->ops->query_jetty)
		return -EINVAL;

	jetty_id = jetty->jetty_id.id;
	dev = jetty->ub_dev;
	ret = dev->ops->query_jetty(jetty, cfg, attr);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to query jetty, id:%u, ret: %d.\n",
			       jetty_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_query_jetty);

static int ubcore_check_jetty_attr(struct ubcore_jetty *jetty)
{
	if (!jetty || !jetty->ub_dev ||
	    !jetty->ub_dev->ops ||
	    !jetty->ub_dev->ops->destroy_jetty)
		return -EINVAL;

	if ((jetty->ub_dev->transport_type == UBCORE_TRANSPORT_UB &&
	     jetty->jetty_cfg.trans_mode == UBCORE_TP_RC &&
	     jetty->remote_jetty != NULL) ||
	    atomic_read(&jetty->use_cnt) > 0) {
		ubcore_log_err_rl(
			"Failed to delete jetty in RC mode because it has remote jetty");
		return -EINVAL;
	}

	return 0;
}

int ubcore_delete_jetty(struct ubcore_jetty *jetty)
{
	struct ubcore_jetty_group *jetty_grp;
	struct ubcore_jfc *send_jfc;
	struct ubcore_jfc *recv_jfc;
	struct ubcore_device *dev;
	struct ubcore_jfr *jfr;
	uint32_t eid_index;
	uint32_t jetty_id;
	int ret;
	uint32_t perf_delete_jetty_record_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_DELETE_JETTY);

	if (ubcore_check_jetty_attr(jetty) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JETTY);
		return -EINVAL;
	}

	if (jetty->jetty_opt.is_actived == false) {
		ubcore_log_err_rl("Failed to delete deactivated jetty.");
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JETTY);
		return -EINVAL;
	}

	jetty_grp = jetty->jetty_cfg.jetty_grp;
	send_jfc = jetty->jetty_cfg.send_jfc;
	recv_jfc = jetty->jetty_cfg.recv_jfc;
	jfr = jetty->jetty_cfg.jfr;
	jetty_id = jetty->jetty_id.id;
	eid_index = jetty->jetty_cfg.eid_index;
	dev = jetty->ub_dev;

	if (ubcore_is_bonding_dev(dev))
		perf_delete_jetty_record_type = PERF_AGG_DESTROY_JETTY;
	else
		perf_delete_jetty_record_type = PERF_UB_DESTROY_JETTY;

	(void)ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JETTY],
					     &jetty->hnode);
	ubcore_destroy_tptable(&jetty->tptable);

	if (jetty->ub_dev->transport_type == UBCORE_TRANSPORT_UB &&
	    jetty->remote_jetty != NULL) {
		mutex_lock(&jetty->remote_jetty->lock);
		(void)ubcore_disconnect_vtp(jetty->remote_jetty->vtpn);
		jetty->remote_jetty->vtpn = NULL;
		mutex_unlock(&jetty->remote_jetty->lock);
		atomic_dec(&jetty->remote_jetty->use_cnt);
		/* The tjetty object will release remote jetty resources */
		jetty->remote_jetty = NULL;
		ubcore_log_warn_rl(
			"jetty->remote_jetty != NULL and it has been handled");
	}

	ubcore_put_jetty(jetty);
	wait_for_completion(&jetty->comp);

	if (jetty_grp) {
		(void)ubcore_remove_jetty_from_jetty_grp(jetty, jetty_grp);
		jetty->jetty_cfg.jetty_grp = NULL;
	}
	UBCORE_PERF_TRACE_BEGIN(perf_delete_jetty_record_type);
	ret = dev->ops->destroy_jetty(jetty);
	UBCORE_PERF_TRACE_END(perf_delete_jetty_record_type);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV]failed to destroy jetty, id: %u, dev_name: %s, eid_idx: %u, ret: %d.\n",
			jetty_id, dev->dev_name, eid_index, ret);
		kref_init(&jetty->ref_cnt);
		UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JETTY);
		return ret;
	}

	if (send_jfc)
		atomic_dec(&send_jfc->use_cnt);
	if (recv_jfc)
		atomic_dec(&recv_jfc->use_cnt);
	if (jfr)
		atomic_dec(&jfr->use_cnt);

	ubcore_log_info_rl("[JETTY DELETE] Delete JETTY: id: %u, dev_name: %s, eid_idx: %u.\n",
		jetty_id, dev->dev_name, eid_index);

	UBCORE_PERF_TRACE_END(PERF_CORE_DELETE_JETTY);
	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jetty);

int ubcore_delete_jetty_batch(struct ubcore_jetty **jetty_arr, int jetty_num,
			      int *bad_jetty_index)
{
	struct ubcore_jetty_group *jetty_grp;
	struct ubcore_jfc **send_jfc = NULL;
	struct ubcore_jfc **recv_jfc = NULL;
	struct ubcore_jetty *jetty = NULL;
	struct ubcore_jfr **jfr = NULL;
	struct ubcore_device *dev;
	int bad_index = 0;
	uint32_t jetty_id;
	int ret;
	int i;

	if (!jetty_arr || jetty_num <= 0 || !bad_jetty_index) {
		ubcore_log_err_rl("Invalid parameter.");
		return -EINVAL;
	}

	for (i = 0; i < jetty_num; ++i) {
		jetty = jetty_arr[i];
		if (ubcore_check_jetty_attr(jetty) != 0 ||
		    !jetty->ub_dev->ops->destroy_jetty_batch) {
			*bad_jetty_index = 0;
			return -EINVAL;
		}
	}
	send_jfc = kcalloc(jetty_num, sizeof(struct ubcore_jfc *), GFP_KERNEL);
	if (!send_jfc) {
		*bad_jetty_index = 0;
		return -ENOMEM;
	}
	recv_jfc = kcalloc(jetty_num, sizeof(struct ubcore_jfc *), GFP_KERNEL);
	if (!recv_jfc) {
		kfree(send_jfc);
		*bad_jetty_index = 0;
		return -ENOMEM;
	}
	jfr = kcalloc(jetty_num, sizeof(struct ubcore_jfr *), GFP_KERNEL);
	if (!jfr) {
		kfree(recv_jfc);
		kfree(send_jfc);
		*bad_jetty_index = 0;
		return -ENOMEM;
	}

	for (i = 0; i < jetty_num; ++i) {
		jetty = jetty_arr[i];
		jetty_grp = jetty->jetty_cfg.jetty_grp;
		send_jfc[i] = jetty->jetty_cfg.send_jfc;
		recv_jfc[i] = jetty->jetty_cfg.recv_jfc;
		jfr[i] = jetty->jetty_cfg.jfr;
		jetty_id = jetty->jetty_id.id;
		dev = jetty->ub_dev;

		(void)ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JETTY],
						     &jetty->hnode);
		ubcore_destroy_tptable(&jetty->tptable);

		if (jetty->ub_dev->transport_type == UBCORE_TRANSPORT_UB &&
		    jetty->remote_jetty != NULL) {
			mutex_lock(&jetty->remote_jetty->lock);
			(void)ubcore_disconnect_vtp(jetty->remote_jetty->vtpn);
			jetty->remote_jetty->vtpn = NULL;
			mutex_unlock(&jetty->remote_jetty->lock);
			atomic_dec(&jetty->remote_jetty->use_cnt);
			/* The tjetty object will release remote jetty resources */
			jetty->remote_jetty = NULL;
			ubcore_log_warn_rl(
				"jetty->remote_jetty != NULL and it has been handled");
		}

		ubcore_put_jetty(jetty);
		wait_for_completion(&jetty->comp);

		if (jetty_grp) {
			(void)ubcore_remove_jetty_from_jetty_grp(jetty,
								 jetty_grp);
			jetty->jetty_cfg.jetty_grp = NULL;
		}
	}

	ret = dev->ops->destroy_jetty_batch(jetty_arr, jetty_num,
					    bad_jetty_index);
	bad_index = jetty_num;
	if (ret != 0) {
		ubcore_log_err_rl(
			"driver failed to destroy jetty batch, index: %d.\n",
			*bad_jetty_index);
		if (ret == -EINVAL)
			bad_index = 0;
		else
			bad_index = *bad_jetty_index;
		if (bad_index >= jetty_num) {
			ubcore_log_err_rl(
				"driver return bad_jetty_index %d out of range, jetty_num is %d.\n",
				*bad_jetty_index, jetty_num);
			*bad_jetty_index = 0;
			bad_index = jetty_num;
			ret = -EFAULT;
		}
		for (i = bad_index; i < jetty_num; ++i)
			kref_init(&jetty_arr[i]->ref_cnt);
	}

	/* Do not dereference jetty in jetty_arr, as it might be released */
	for (i = 0; i < bad_index; ++i) {
		if (send_jfc[i])
			atomic_dec(&send_jfc[i]->use_cnt);
		if (recv_jfc[i])
			atomic_dec(&recv_jfc[i]->use_cnt);
		if (jfr[i])
			atomic_dec(&jfr[i]->use_cnt);
	}

	kfree(jfr);
	kfree(recv_jfc);
	kfree(send_jfc);

	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jetty_batch);

int ubcore_flush_jetty(struct ubcore_jetty *jetty, int cr_cnt,
		       struct ubcore_cr *cr)
{
	if (!jetty || !jetty->ub_dev ||
	    !jetty->ub_dev->ops ||
	    !jetty->ub_dev->ops->flush_jetty || !cr) {
		ubcore_log_err_rl("Invalid parameter");
		return -EINVAL;
	}

	return jetty->ub_dev->ops->flush_jetty(jetty, cr_cnt, cr);
}
EXPORT_SYMBOL(ubcore_flush_jetty);

static struct ubcore_tjetty *ubcore_import_jetty_compat_retry(
	struct ubcore_device *dev,
	struct ubcore_tjetty_cfg *cfg,
	struct ubcore_udata *udata)
{
	struct ubcore_tjetty *tjetty;
	int retry;

	for (retry = 0; retry < UBCORE_CONN_RETRY_MAX; retry++) {
		tjetty = ubcore_import_jetty_compat(dev, cfg, udata);
		if (tjetty != ERR_PTR(-EAGAIN))
			return tjetty;
		usleep_range(UBCORE_TPID_REUSE_WAIT_MIN_US,
				UBCORE_TPID_REUSE_WAIT_MAX_US);
	}
	return tjetty;
}

struct ubcore_tjetty *ubcore_import_jetty(struct ubcore_device *dev,
					  struct ubcore_tjetty_cfg *cfg,
					  struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_vtpn *vtpn = NULL;
	struct ubcore_tjetty *tjetty;
	struct ubcore_tjetty *result;
	uint8_t order_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_IMPORT_JETTY);

	if (!ubcore_have_ops(dev) || !dev->ops->unimport_jetty ||
	    cfg == NULL || dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, NULL) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		return ERR_PTR(-EINVAL);
	}

	if (!ubcore_validate_order_type_for_um_ctp(cfg->trans_mode,
						   cfg->tp_type,
						   cfg->flag.bs.order_type)) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		return ERR_PTR(-EINVAL);
	}

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		return ERR_PTR(-EINVAL);
	}
	cfg->flag.bs.order_type = order_type;

	if (ubcore_check_ctrlplane_compat(dev->ops->import_jetty)) {
		ubcore_log_info_rl("Enter import jetty compat.\n");
		result = ubcore_import_jetty_compat_retry(dev, cfg, udata);
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		return result;
	}

	ubcore_log_info_rl("Quit import jetty compat.\n");

	UBCORE_PERF_TRACE_BEGIN(PERF_AGG_IMPORT_JETTY);
	tjetty = dev->ops->import_jetty(dev, cfg, udata);
	UBCORE_PERF_TRACE_END(PERF_AGG_IMPORT_JETTY);

	if (IS_ERR_OR_NULL(tjetty)) {
		if (ubcore_is_bonding_dev(dev))
			ubcore_log_err_rl("Failed to import jetty, dev: %s, eid_idx: %u, id: %u.\n",
				dev->dev_name, cfg->eid_index, cfg->id.id);
		else
			ubcore_log_err_rl("[DRV]Failed to import jetty, dev: %s, eid_idx: %u, id: %u.\n",
				dev->dev_name, cfg->eid_index, cfg->id.id);
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjetty, UBCORE_DRV_ERRNO);
	}
	memcpy(&tjetty->cfg, cfg, sizeof(tjetty->cfg));
	tjetty->ub_dev = dev;
	tjetty->uctx = ubcore_get_uctx(udata);

	atomic_set(&tjetty->use_cnt, 0);
	mutex_init(&tjetty->lock);

	/* create rm tp if the remote eid is not connected */
	if (!ubcore_is_bonding_dev(dev) &&
	    dev->transport_type == UBCORE_TRANSPORT_UB &&
	    (cfg->trans_mode == UBCORE_TP_RM ||
	     cfg->trans_mode == UBCORE_TP_UM ||
	     is_create_rc_shared_tp(cfg->trans_mode, cfg->flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp))) {
		if (ubcore_set_vtp_param(dev, NULL, cfg, &vtp_param) != 0) {
			mutex_destroy(&tjetty->lock);
			(void)dev->ops->unimport_jetty(tjetty);
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
			return ERR_PTR(-EINVAL);
		}
		mutex_lock(&tjetty->lock);
		vtpn = ubcore_connect_vtp(dev, &vtp_param);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjetty->lock);
			mutex_destroy(&tjetty->lock);
			(void)dev->ops->unimport_jetty(tjetty);
			ubcore_log_err_rl("Failed to setup tp connection.\n");
			if (!vtpn) {
				UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
				return ERR_PTR(-ECONNREFUSED);
			}
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
			return (void *)vtpn;
		}
		tjetty->vtpn = vtpn;
		mutex_unlock(&tjetty->lock);
	} else {
		tjetty->tp = NULL;
	}
	ubcore_log_info_rl("[JETTY IMPORT] Import JETTY: id: %u, dev_name: %s, eid_idx: %u.\n",
			cfg->id.id, dev->dev_name, cfg->eid_index);
	UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
	return tjetty;
}
EXPORT_SYMBOL(ubcore_import_jetty);

struct ubcore_tjetty *
ubcore_import_jetty_ex_old(struct ubcore_device *dev, struct ubcore_tjetty_cfg *cfg,
		       struct ubcore_active_tp_cfg *active_tp_cfg,
		       struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_vtpn *vtpn = NULL;
	struct ubcore_tjetty *tjetty;
	uint32_t perf_import_jetty_type;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_IMPORT_JETTY);

	if (!dev || !dev->ops ||
	    !dev->ops->import_jetty_ex ||
	    !dev->ops->unimport_jetty || !cfg ||
	    !active_tp_cfg || dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_check_tjetty_order_type(cfg) != 0) {
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		ubcore_log_err_rl(
			"[DRV] check tjetty order_type failed, dev_name: %s, eid_idx: %u, jetty_id:%u.\n",
			dev->dev_name, cfg->eid_index, cfg->id.id);
		ubcore_rollback_vtpn_active_fail(dev, cfg->trans_mode, cfg->flag,
						 active_tp_cfg, false);
		return ERR_PTR(-EINVAL);
	}

	if (ubcore_is_bonding_dev(dev))
		perf_import_jetty_type = PERF_AGG_IMPORT_JETTY;
	else
		perf_import_jetty_type = PERF_UB_IMPORT_JETTY_EX;

	UBCORE_PERF_TRACE_BEGIN(perf_import_jetty_type);
	tjetty = dev->ops->import_jetty_ex(dev, cfg, active_tp_cfg, udata);
	UBCORE_PERF_TRACE_END(perf_import_jetty_type);

	if (IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_err_rl("[DRV] failed to import jetty, dev_name: %s, eid_idx: %u, jetty_id:%u.\n",
			dev->dev_name, cfg->eid_index, cfg->id.id);
		UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
		ubcore_rollback_vtpn_active_fail(dev, cfg->trans_mode, cfg->flag,
						 active_tp_cfg, false);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjetty, UBCORE_DRV_ERRNO);
	}
	memcpy(&tjetty->cfg, cfg, sizeof(tjetty->cfg));
	tjetty->ub_dev = dev;
	tjetty->uctx = ubcore_get_uctx(udata);

	atomic_set(&tjetty->use_cnt, 0);
	mutex_init(&tjetty->lock);

	/* create rm tp if the remote eid is not connected */
	if (dev->transport_type == UBCORE_TRANSPORT_UB &&
	    (cfg->trans_mode == UBCORE_TP_RM ||
	     cfg->trans_mode == UBCORE_TP_UM ||
	     is_create_rc_shared_tp(cfg->trans_mode, cfg->flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp))) {
		if (ubcore_set_vtp_param(dev, NULL, cfg, &vtp_param) != 0) {
			mutex_destroy(&tjetty->lock);
			(void)dev->ops->unimport_jetty(tjetty);
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
			return ERR_PTR(-EINVAL);
		}
		mutex_lock(&tjetty->lock);
		vtpn = ubcore_connect_vtp_ctrlplane(dev, &vtp_param, active_tp_cfg, udata);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjetty->lock);
			mutex_destroy(&tjetty->lock);
			(void)dev->ops->unimport_jetty(tjetty);
			ubcore_log_err_rl("Failed to setup tp connection.\n");
			if (vtpn != ERR_PTR(-EAGAIN))
				ubcore_rollback_vtpn_active_fail(dev, cfg->trans_mode, cfg->flag,
							active_tp_cfg, false);
			if (!vtpn) {
				UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
				return ERR_PTR(-ECONNREFUSED);
			}
			UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
			return (void *)vtpn;
		}
		tjetty->vtpn = vtpn;
		mutex_unlock(&tjetty->lock);
	} else {
		tjetty->tp = NULL;
	}
	ubcore_log_info_rl("[JETTY IMPORT EX] Import JETTY Ex: id: %u, dev_name: %s, eid_idx: %u.\n",
				cfg->id.id, dev->dev_name, cfg->eid_index);
	UBCORE_PERF_TRACE_END(PERF_CORE_IMPORT_JETTY);
	return tjetty;
}

struct ubcore_tjetty *ubcore_get_tjetty(struct ubcore_device *dev, struct ubcore_tjetty_cfg *cfg,
			struct ubcore_active_tp_cfg *active_tp_cfg,
			struct ubcore_udata *udata)
{
	struct ubcore_tjetty *tjetty;
	uint32_t perf_import_jetty_type;

	if (!dev || !dev->ops ||
	    !dev->ops->import_jetty_ex ||
	    !dev->ops->unimport_jetty || !cfg ||
	    !active_tp_cfg || dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index)
		return ERR_PTR(-EINVAL);

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, NULL) != 0)
		return ERR_PTR(-EINVAL);

	if (ubcore_is_bonding_dev(dev))
		perf_import_jetty_type = PERF_AGG_IMPORT_JETTY;
	else
		perf_import_jetty_type = PERF_UB_IMPORT_JETTY_EX;

	UBCORE_PERF_TRACE_BEGIN(perf_import_jetty_type);
	tjetty = dev->ops->import_jetty_ex(dev, cfg, active_tp_cfg, udata);
	UBCORE_PERF_TRACE_END(perf_import_jetty_type);
	if (IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_err_rl("[DRV] failed to import jetty, dev_name: %s, eid_idx: %u, jetty_id:%u.\n",
			dev->dev_name, cfg->eid_index, cfg->id.id);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjetty, UBCORE_DRV_ERRNO);
	}
	memcpy(&tjetty->cfg, cfg, sizeof(tjetty->cfg));
	tjetty->ub_dev = dev;
	tjetty->uctx = ubcore_get_uctx(udata);
	tjetty->tp = NULL;
	tjetty->vtpn = NULL;
	atomic_set(&tjetty->use_cnt, 0);
	mutex_init(&tjetty->lock);

	return tjetty;
}

struct ubcore_tjetty *
ubcore_import_jetty_ex(struct ubcore_device *dev, struct ubcore_tjetty_cfg *cfg,
		       struct ubcore_active_tp_cfg *active_tp_cfg,
		       struct ubcore_udata *udata)
{
	struct ubcore_tjetty *tjetty = NULL;
	enum ubcore_tpid_reuse_state reuse_state;
	struct ubcore_vtp_param vtp_param = { 0 };
	union ubcore_modify_tpid_cfg modify_tpid_cfg = {
		.active_cfg = active_tp_cfg,
	};
	struct ubcore_vtpn *vtpn = NULL;
	struct ubcore_tpid_reuse *tpid_reuse;
	int ret;

	if (!dev || !dev->ops || !dev->ops->import_jetty_ex ||
	    !dev->ops->unimport_jetty || !cfg || !active_tp_cfg ||
	    dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index)
		return ERR_PTR(-EINVAL);

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, NULL) != 0)
		return ERR_PTR(-EINVAL);

	tpid_reuse = (struct ubcore_tpid_reuse *)active_tp_cfg->tpid_reuse;

	if (!active_tp_cfg->tpid_reuse) {
		ubcore_log_info_rl(
			"active_tp_cfg tpid_reuse is false, do import_jetty_ex_old.\n");
		return ubcore_import_jetty_ex_old(dev, cfg, active_tp_cfg, udata);
	}

	if (ubcore_check_tjetty_order_type(cfg) != 0)
		return ERR_PTR(-EINVAL);

	if (cfg->trans_mode == UBCORE_TP_RC)
		return ubcore_get_tjetty(dev, cfg, active_tp_cfg, udata);

	mutex_lock(&tpid_reuse->lock);
	reuse_state = tpid_reuse->reuse_state;
	if (reuse_state == UBCORE_TPID_REUSE_RESET) {
		ret = ubcore_modify_tpid(dev, UBCORE_TPID_STATE_RTS, &modify_tpid_cfg);
		ubcore_log_info_rl("tpid %u active.\n",
				modify_tpid_cfg.active_cfg->tp_handle.bs.tpid);
		if (ret != 0) {
			mutex_unlock(&tpid_reuse->lock);
			ubcore_log_err_rl("Failed to modify tpid:%u to RTS, ret:%d.\n",
					(uint32_t)active_tp_cfg->tp_handle.bs.tpid, ret);
			return ERR_PTR(ret);
		}
	}
	mutex_unlock(&tpid_reuse->lock);

	tjetty = ubcore_get_tjetty(dev, cfg, active_tp_cfg, udata);
	if (IS_ERR_OR_NULL(tjetty)) {
		(void)ubcore_modify_tpid(dev, UBCORE_TPID_STATE_ERR, &modify_tpid_cfg);
		ubcore_log_err_rl("Failed to get tjetty after modifying tpid:%u.\n",
			       (uint32_t)active_tp_cfg->tp_handle.bs.tpid);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjetty, UBCORE_DRV_ERRNO);
	}

	if (ubcore_set_vtp_param(dev, NULL, cfg, &vtp_param) != 0) {
		mutex_destroy(&tjetty->lock);
		(void)dev->ops->unimport_jetty(tjetty);
		(void)ubcore_modify_tpid(dev, UBCORE_TPID_STATE_ERR, &modify_tpid_cfg);
		return ERR_PTR(-EINVAL);
	}
	mutex_lock(&tjetty->lock);
	vtpn = ubcore_get_vtpn(dev, &vtp_param, active_tp_cfg, udata);
	if (IS_ERR_OR_NULL(vtpn)) {
		mutex_unlock(&tjetty->lock);
		mutex_destroy(&tjetty->lock);
		(void)dev->ops->unimport_jetty(tjetty);
		(void)ubcore_modify_tpid(dev, UBCORE_TPID_STATE_ERR, &modify_tpid_cfg);
		ubcore_log_err_rl("Failed to get vtpn for tjetty.\n");
		return vtpn ? (void *)vtpn : ERR_PTR(-ECONNREFUSED);
	}
	tjetty->vtpn = vtpn;
	mutex_unlock(&tjetty->lock);

	ubcore_log_info_rl("Import JETTY Ex: id: %u, dev_name: %s, eid_idx: %u.\n",
				cfg->id.id, dev->dev_name, cfg->eid_index);
	return tjetty;
}
EXPORT_SYMBOL(ubcore_import_jetty_ex);

int ubcore_unimport_jetty(struct ubcore_tjetty *tjetty)
{
	struct ubcore_device *dev;
	uint32_t jetty_id = tjetty->cfg.id.id;
	uint32_t eid_idx = tjetty->cfg.eid_index;
	int ret;
	bool is_tp_aware;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_UNIMPORT_JETTY);

	if (!tjetty || !tjetty->ub_dev || !tjetty->ub_dev->ops ||
	    !tjetty->ub_dev->ops->unimport_jetty ||
	    !ubcore_have_ops(tjetty->ub_dev)) {
		UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JETTY);
		return -EINVAL;
	}

	dev = tjetty->ub_dev;

	if (!ubcore_is_bonding_dev(dev) &&
	    dev->transport_type == UBCORE_TRANSPORT_UB &&
	    (tjetty->cfg.trans_mode == UBCORE_TP_RM ||
	     tjetty->cfg.trans_mode == UBCORE_TP_UM ||
	     is_create_rc_shared_tp(tjetty->cfg.trans_mode,
				    tjetty->cfg.flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp)) &&
	    tjetty->vtpn != NULL) {
		mutex_lock(&tjetty->lock);
		/* ubcore_disconnect_vtp() may free vtpn, cache tpid_reuse first. */
		is_tp_aware = tjetty->vtpn->tpid_reuse ? false : true;

		if (is_tp_aware == false) {
			ret = ubcore_disconnect_tpid_with_tpid_reuse(
				(struct ubcore_tpid_reuse *)tjetty->vtpn->tpid_reuse);
		} else {
			ret = ubcore_disconnect_vtp(tjetty->vtpn);
		}
		if (ret != 0 && (ret != -ENOENT || is_tp_aware == false)) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Failed to disconnect vtp.\n");
			UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JETTY);
			return ret;
		}
		/*if tpid_reuse, vtpn is not inc use_cnt in import_jetty
		  just need kfree vtpn in last.*/
		if (is_tp_aware == false)
			(void)ubcore_free_vtpn_after_tpid_reuse(tjetty->vtpn);
		tjetty->vtpn = NULL;
		mutex_unlock(&tjetty->lock);
	}

	if (tjetty->cfg.trans_mode == UBCORE_TP_RC &&
	    atomic_read(&tjetty->use_cnt)) {
		UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JETTY);
		return -EBUSY;
	}

	mutex_destroy(&tjetty->lock);

	UBCORE_PERF_TRACE_BEGIN(PERF_UB_UNIMPORT_JETTY);
	ret = dev->ops->unimport_jetty(tjetty);
	UBCORE_PERF_TRACE_END(PERF_UB_UNIMPORT_JETTY);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV] Failed to unimport_jetty, dev_name:%s, eid_idx:%u, id:%u, ret: %d.",
			dev->dev_name, eid_idx, jetty_id, ret);
		mutex_init(&tjetty->lock);
		UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JETTY);
		return ret;
	}
	ubcore_log_info_rl("[JETTY UNIMPORT] Unimport JETTY Ex: id: %u, dev_name: %s, eid_idx: %u.\n",
			jetty_id, dev->dev_name, eid_idx);
	UBCORE_PERF_TRACE_END(PERF_CORE_UNIMPORT_JETTY);
	return ret;
}
EXPORT_SYMBOL(ubcore_unimport_jetty);

static int ubcore_bind_jetty_reuse_compat_retry(
	struct ubcore_jetty *jetty,
	struct ubcore_tjetty *tjetty,
	struct ubcore_udata *udata)
{
	int retry;
	int ret;

	for (retry = 0; retry < UBCORE_CONN_RETRY_MAX; retry++) {
		ret = ubcore_bind_jetty_reuse_compat(jetty, tjetty, udata);
		if (ret != -EAGAIN)
			return ret;
		usleep_range(UBCORE_TPID_REUSE_WAIT_MIN_US,
				UBCORE_TPID_REUSE_WAIT_MAX_US);
	}

	return ret;
}

static int ubcore_inner_bind_ub_jetty(struct ubcore_jetty *jetty,
				      struct ubcore_tjetty *tjetty,
				      struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_tjetty_cfg cfg = { 0 };
	struct ubcore_device *dev;
	struct ubcore_vtpn *vtpn;
	int ret;

	dev = jetty->ub_dev;

	if (!dev->ops || !dev->ops->unbind_jetty) {
		ubcore_log_err_rl("Failed to bind jetty, no ops->bind_jetty\n");
		return -EINVAL;
	}

	if (ubcore_check_ctrlplane_compat(dev->ops->bind_jetty))
		return ubcore_bind_jetty_reuse_compat_retry(jetty, tjetty, udata);

	ret = dev->ops->bind_jetty(jetty, tjetty, udata);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to bind jetty");
		return ret;
	}
	atomic_inc(&jetty->use_cnt);

	if (!is_create_rc_shared_tp(jetty->jetty_cfg.trans_mode,
				    jetty->jetty_cfg.flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp)) {
		memcpy(&cfg, &tjetty->cfg, sizeof(tjetty->cfg));
		if (ubcore_set_vtp_param(dev, jetty, &cfg, &vtp_param) != 0) {
			ubcore_log_err_rl("Failed to set vtp param.\n");
			ret = -EINVAL;
			goto unbind;
		}
		mutex_lock(&tjetty->lock);

		if (tjetty->vtpn) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Duplicate bind\n");
			ret = -EEXIST;
			goto unbind;
		}
		vtpn = ubcore_connect_vtp(dev, &vtp_param);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Failed to setup vtp connection.\n");
			ret = -1;
			if (vtpn)
				ret = PTR_ERR(vtpn);
			goto unbind;
		}
		tjetty->vtpn = vtpn;
		mutex_unlock(&tjetty->lock);
	}
	return 0;

unbind:
	if (dev->ops->bind_jetty && dev->ops->unbind_jetty) {
		(void)dev->ops->unbind_jetty(jetty);
		atomic_dec(&jetty->use_cnt);
	}
	return ret;
}

static int ubcore_inner_bind_jetty(struct ubcore_jetty *jetty,
				   struct ubcore_tjetty *tjetty,
				   struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	dev = jetty->ub_dev;
	if (!dev) {
		ubcore_log_err_rl("Invalid parameter with dev null_ptr.\n");
		return -EINVAL;
	}

	if (dev->attr.dev_cap.max_eid_cnt <= tjetty->cfg.eid_index) {
		ubcore_log_err_rl("eid_index:%u is beyond the max_eid_cnt:%u.\n",
			       tjetty->cfg.eid_index,
			       dev->attr.dev_cap.max_eid_cnt);
		return -EINVAL;
	}

	if (dev->transport_type == UBCORE_TRANSPORT_UB) {
		ret = ubcore_inner_bind_ub_jetty(jetty, tjetty, udata);
		if (ret != 0)
			return ret;
	} else {
		atomic_inc(&jetty->use_cnt);
	}
	ubcore_log_info_rl("jetty: %u bind tjetty: %u\n", jetty->jetty_id.id,
			   tjetty->cfg.id.id);
	jetty->remote_jetty = tjetty;
	atomic_inc(&tjetty->use_cnt);
	return 0;
}

int ubcore_bind_jetty(struct ubcore_jetty *jetty, struct ubcore_tjetty *tjetty,
		      struct ubcore_udata *udata)
{
	int ret = 0;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_BIND_JETTY);

	if (!jetty || !tjetty ||
	    !ubcore_have_ops(jetty->ub_dev)) {
		ubcore_log_err_rl("invalid parameter.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
		return -EINVAL;
	}
	if ((jetty->jetty_cfg.trans_mode != UBCORE_TP_RC) ||
	    (tjetty->cfg.trans_mode != UBCORE_TP_RC)) {
		ubcore_log_err_rl("trans mode is not rc type.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
		return -EINVAL;
	}
	if (jetty->remote_jetty == tjetty) {
		ubcore_log_info_rl("bind reentry, jetty: %u bind tjetty: %u\n",
				jetty->jetty_id.id, tjetty->cfg.id.id);
		UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
		return 0;
	}
	if (jetty->remote_jetty) {
		ubcore_log_err_rl(
			"The same jetty, different tjetty, prevent duplicate bind.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
		return -EINVAL;
	}

	if (tjetty->vtpn &&
	    (!is_create_rc_shared_tp(tjetty->cfg.trans_mode,
				     tjetty->cfg.flag.bs.order_type,
				     tjetty->cfg.flag.bs.share_tp))) {
		ubcore_log_err_rl(
			"The tjetty, has already connect vtpn, prevent duplicate bind.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
		return -EINVAL;
	}

	ret = ubcore_inner_bind_jetty(jetty, tjetty, udata);
	UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);

	return ret;
}
EXPORT_SYMBOL(ubcore_bind_jetty);

static int ubcore_inner_bind_ub_jetty_ctrlplane(
	struct ubcore_jetty *jetty, struct ubcore_tjetty *tjetty,
	struct ubcore_active_tp_cfg *active_tp_cfg, struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_tjetty_cfg cfg = { 0 };
	struct ubcore_device *dev;
	struct ubcore_vtpn *vtpn;
	int ret;

	dev = jetty->ub_dev;
	if (!dev->ops || !dev->ops->bind_jetty_ex ||
	    !dev->ops->unbind_jetty) {
		ubcore_log_err_rl(
			"Failed to bind jetty, no ops->bind_jetty_ex.\n");
		return -EINVAL;
	}

	UBCORE_PERF_TRACE_BEGIN(PERF_UB_BIND_JETTY);
	ret = dev->ops->bind_jetty_ex(jetty, tjetty, active_tp_cfg, udata);
	UBCORE_PERF_TRACE_END(PERF_UB_BIND_JETTY);

	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to bind jetty, ret: %d.\n", ret);
		return ret;
	}
	atomic_inc(&jetty->use_cnt);

	if (!is_create_rc_shared_tp(jetty->jetty_cfg.trans_mode,
				    jetty->jetty_cfg.flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp)) {
		memcpy(&cfg, &tjetty->cfg, sizeof(tjetty->cfg));
		if (ubcore_set_vtp_param(dev, jetty, &cfg, &vtp_param) != 0) {
			ubcore_log_err_rl("Failed to set vtp param.\n");
			ret = -EINVAL;
			goto unbind;
		}
		mutex_lock(&tjetty->lock);

		if (tjetty->vtpn) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Duplicate bind\n");
			ret = -EEXIST;
			goto unbind;
		}
		vtpn = ubcore_connect_rc_tpid(dev, &vtp_param,
							active_tp_cfg, udata);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Failed to setup vtp connection.\n");
			ret = vtpn == NULL ?
				-UBCORE_DRV_ERRNO : PTR_ERR(vtpn);
			goto unbind;
		}
		tjetty->vtpn = vtpn;
		mutex_unlock(&tjetty->lock);
	}
	return 0;

unbind:
	if (dev->ops->bind_jetty_ex && dev->ops->unbind_jetty) {
		(void)dev->ops->unbind_jetty(jetty);
		atomic_dec(&jetty->use_cnt);
	}
	return ret;
}

static int ubcore_inner_bind_jetty_ctrlplane(
	struct ubcore_jetty *jetty, struct ubcore_tjetty *tjetty,
	struct ubcore_active_tp_cfg *active_tp_cfg, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	dev = jetty->ub_dev;
	if (dev->attr.dev_cap.max_eid_cnt <= tjetty->cfg.eid_index) {
		ubcore_log_err_rl("eid_index:%u is beyond the max_eid_cnt:%u.\n",
			       tjetty->cfg.eid_index,
			       dev->attr.dev_cap.max_eid_cnt);
		return -EINVAL;
	}

	if (dev->transport_type != UBCORE_TRANSPORT_UB) {
		ubcore_log_err_rl("Invalid transport_type: %d.\n",
			       dev->transport_type);
		return -EINVAL;
	}

	ret = ubcore_inner_bind_ub_jetty_ctrlplane(jetty, tjetty, active_tp_cfg,
						   udata);
	if (ret != 0)
		return ret;

	ubcore_log_info_rl("jetty: %u bind tjetty: %u\n", jetty->jetty_id.id,
			   tjetty->cfg.id.id);
	jetty->remote_jetty = tjetty;
	atomic_inc(&tjetty->use_cnt);
	return 0;
}

int ubcore_bind_jetty_ex(struct ubcore_jetty *jetty,
			 struct ubcore_tjetty *tjetty,
			 struct ubcore_active_tp_cfg *active_tp_cfg,
			 struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret = -EINVAL;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_BIND_JETTY);

	if (!jetty || !tjetty || !jetty->ub_dev ||
	    !jetty->ub_dev->ops || !active_tp_cfg) {
		ubcore_log_err_rl("Invalid parameter.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
		return -EINVAL;
	}
	dev = jetty->ub_dev;

	if ((jetty->jetty_cfg.trans_mode != UBCORE_TP_RC) ||
		(tjetty->cfg.trans_mode != UBCORE_TP_RC)) {
		ubcore_log_err_rl(
			"jetty trans mode is not rc type, jetty mode: %d, tjetty mode: %d.\n",
			jetty->jetty_cfg.trans_mode, tjetty->cfg.trans_mode);
		goto err_rollback;
	}
	// check if tp_handle is not rc type or rtp.
	// ctp or utp, peer_tp_handle not need to check.
	if ((active_tp_cfg->tp_handle.bs.trans_mode != UBCORE_TP_RC) ||
		((active_tp_cfg->tp_handle.bs.rtp == 1) &&
		(active_tp_cfg->tpid_reuse == NULL) &&
		(active_tp_cfg->peer_tp_handle.bs.trans_mode != UBCORE_TP_RC))) {
		ubcore_log_err_rl(
			"tphdl trans mode is not rc type, tp_hdl mode: %d, peer_tphdl mode: %d.\n",
			active_tp_cfg->tp_handle.bs.trans_mode,
			active_tp_cfg->peer_tp_handle.bs.trans_mode);
		goto err_rollback;
	}
	if (jetty->remote_jetty == tjetty) {
		ubcore_log_info_rl("bind reentry, jetty: %u bind tjetty: %u.\n",
				jetty->jetty_id.id, tjetty->cfg.id.id);
		UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
		return 0;
	}
	if (jetty->remote_jetty) {
		ubcore_log_err_rl(
			"The same jetty, different tjetty, prevent duplicate bind.\n");
		goto err_rollback;
	}

	if (tjetty->vtpn &&
	    (!is_create_rc_shared_tp(tjetty->cfg.trans_mode,
				     tjetty->cfg.flag.bs.order_type,
				     tjetty->cfg.flag.bs.share_tp))) {
		ubcore_log_err_rl(
			"The tjetty, has already connect vtpn, prevent duplicate bind.\n");
		goto err_rollback;
	}

	ret = ubcore_inner_bind_jetty_ctrlplane(jetty, tjetty, active_tp_cfg,
						 udata);
	if (ret != 0)
		goto err_rollback;

	UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
	return ret;

err_rollback:
	if (ret != -EAGAIN)
		ubcore_rollback_vtpn_active_fail(dev, tjetty->cfg.trans_mode, tjetty->cfg.flag,
					 active_tp_cfg, true);
	UBCORE_PERF_TRACE_END(PERF_CORE_BIND_JETTY);
	return ret;
}
EXPORT_SYMBOL(ubcore_bind_jetty_ex);

static int ubcore_inner_unbind_ub_jetty(struct ubcore_jetty *jetty,
					struct ubcore_tjetty *tjetty)
{
	int ret;
	bool is_tp_aware;

	if (tjetty->vtpn) {
		if (!is_create_rc_shared_tp(jetty->jetty_cfg.trans_mode,
					    jetty->jetty_cfg.flag.bs.order_type,
					    tjetty->cfg.flag.bs.share_tp)) {
			mutex_lock(&tjetty->lock);
			is_tp_aware = tjetty->vtpn->tpid_reuse ? false : true;

			if (is_tp_aware == false) {
				ret = ubcore_disconnect_tpid_with_tpid_reuse(
					(struct ubcore_tpid_reuse *)tjetty->vtpn->tpid_reuse);
			} else {
				ret = ubcore_disconnect_vtp(tjetty->vtpn);
			}
			if (ret != 0 && (ret != -ENOENT || is_tp_aware == false)) {
				mutex_unlock(&tjetty->lock);
				ubcore_log_err_rl("Failed to disconnect vtp.\n");
				return ret;
			}
			if (is_tp_aware == false)
				(void)ubcore_free_vtpn_after_tpid_reuse(tjetty->vtpn);
			tjetty->vtpn = NULL;
			mutex_unlock(&tjetty->lock);
		}
	}
	return 0;
}

int ubcore_unbind_jetty(struct ubcore_jetty *jetty)
{
	struct ubcore_tjetty *tjetty;
	struct ubcore_device *dev;
	int ret;

	UBCORE_PERF_TRACE_BEGIN(PERF_CORE_UNBIND_JETTY);

	if (!jetty || !jetty->ub_dev) {
		ubcore_log_err_rl("invalid parameter.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_UNBIND_JETTY);
		return -EINVAL;
	}
	tjetty = jetty->remote_jetty;
	if ((jetty->jetty_cfg.trans_mode != UBCORE_TP_RC) || !tjetty ||
	    (tjetty->cfg.trans_mode != UBCORE_TP_RC)) {
		ubcore_log_err_rl("trans mode is not rc type.\n");
		UBCORE_PERF_TRACE_END(PERF_CORE_UNBIND_JETTY);
		return -EINVAL;
	}

	dev = jetty->ub_dev;

	if (dev->transport_type == UBCORE_TRANSPORT_UB) {
		ret = ubcore_inner_unbind_ub_jetty(jetty, tjetty);
		if (ret != 0) {
			UBCORE_PERF_TRACE_END(PERF_CORE_UNBIND_JETTY);
			return ret;
		}
	}

	ubcore_log_info_rl("jetty: %u unbind tjetty: %u\n", jetty->jetty_id.id,
			   tjetty->cfg.id.id);

	if (dev->transport_type == UBCORE_TRANSPORT_UB) {
		if (!dev->ops || !dev->ops->unbind_jetty) {
			ubcore_log_err_rl(
				"Failed to unbind jetty, no ops->unbind_jetty\n");
			UBCORE_PERF_TRACE_END(PERF_CORE_UNBIND_JETTY);
			return -EINVAL;
		}
		UBCORE_PERF_TRACE_BEGIN(PERF_UB_UNBIND_JETTY);
		ret = dev->ops->unbind_jetty(jetty);
		UBCORE_PERF_TRACE_END(PERF_UB_UNBIND_JETTY);
		if (ret != 0) {
			ubcore_log_err_rl("[DRV_ERROR]Failed to unbind jetty, ret: %d.\n", ret);
			UBCORE_PERF_TRACE_END(PERF_CORE_UNBIND_JETTY);
			return ret;
		}
	}

	jetty->remote_jetty = NULL;
	atomic_dec(&tjetty->use_cnt);
	atomic_dec(&jetty->use_cnt);
	UBCORE_PERF_TRACE_END(PERF_CORE_UNBIND_JETTY);
	return 0;
}
EXPORT_SYMBOL(ubcore_unbind_jetty);

struct ubcore_jetty *ubcore_find_jetty(struct ubcore_device *dev,
				       uint32_t jetty_id)
{
	if (!dev) {
		ubcore_log_err_rl("invalid parameter.\n");
		return NULL;
	}

	return ubcore_hash_table_lookup(&dev->ht[UBCORE_HT_JETTY], jetty_id,
					&jetty_id);
}
EXPORT_SYMBOL(ubcore_find_jetty);

struct ubcore_jetty_group *ubcore_create_jetty_grp(
	struct ubcore_device *dev, struct ubcore_jetty_grp_cfg *cfg,
	ubcore_event_callback_t jfae_handler, struct ubcore_udata *udata)
{
	struct ubcore_jetty_group *jetty_grp;
	union ubcore_eid eid = { 0 };
	uint32_t max_jetty_in_jetty_grp;
	uint32_t i;

	if (!dev || !cfg || !dev->ops ||
	    !dev->ops->create_jetty_grp ||
	    !dev->ops->delete_jetty_grp)
		return ERR_PTR(-EINVAL);

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, &eid) != 0)
		return ERR_PTR(-EINVAL);

	max_jetty_in_jetty_grp = dev->attr.dev_cap.max_jetty_in_jetty_grp;
	if (max_jetty_in_jetty_grp == 0 ||
	    max_jetty_in_jetty_grp > UBCORE_MAX_JETTY_IN_JETTY_GRP) {
		ubcore_log_err_rl(
			"max_jetty_in_jetty_grp %u is err, range is 1 to %u.\n",
			max_jetty_in_jetty_grp, UBCORE_MAX_JETTY_IN_JETTY_GRP);
		return ERR_PTR(-EINVAL);
	}

	jetty_grp = dev->ops->create_jetty_grp(
		dev, (struct ubcore_jetty_grp_cfg *)cfg, udata);
	if (IS_ERR_OR_NULL(jetty_grp)) {
		ubcore_log_err_rl("failed to create jetty_grp.\n");
		return UBCORE_CHECK_RETURN_ERR_PTR(jetty_grp, UBCORE_DRV_ERRNO);
	}

	jetty_grp->jetty =
		kzalloc(sizeof(struct ubcore_jetty *) * max_jetty_in_jetty_grp,
			GFP_KERNEL);
	if (!jetty_grp->jetty) {
		(void)dev->ops->delete_jetty_grp(jetty_grp);
		ubcore_log_err_rl("Failed to alloc jetty array.\n");
		return ERR_PTR(-ENOMEM);
	}

	jetty_grp->ub_dev = dev;
	jetty_grp->jetty_grp_cfg = *cfg;
	jetty_grp->jfae_handler = jfae_handler;
	jetty_grp->uctx = ubcore_get_uctx(udata);
	jetty_grp->jetty_grp_id.eid = eid;
	mutex_init(&jetty_grp->lock);
	jetty_grp->jetty_cnt = 0;
	for (i = 0; i < max_jetty_in_jetty_grp; i++)
		jetty_grp->jetty[i] = NULL;

	return jetty_grp;
}
EXPORT_SYMBOL(ubcore_create_jetty_grp);

int ubcore_delete_jetty_grp(struct ubcore_jetty_group *jetty_grp)
{
	struct ubcore_device *dev;
	uint32_t jetty_grp_id;
	int ret;

	if (!jetty_grp || !jetty_grp->ub_dev ||
	    !jetty_grp->ub_dev->ops ||
	    !jetty_grp->ub_dev->ops->delete_jetty_grp)
		return -EINVAL;

	jetty_grp_id = jetty_grp->jetty_grp_id.id;
	dev = jetty_grp->ub_dev;

	mutex_lock(&jetty_grp->lock);
	if (jetty_grp->jetty_cnt > 0) {
		mutex_unlock(&jetty_grp->lock);
		ubcore_log_err_rl("jetty_grp->jetty_cnt: %u.\n",
			       jetty_grp->jetty_cnt);
		return -EBUSY;
	}
	kfree(jetty_grp->jetty);
	jetty_grp->jetty = NULL;
	mutex_unlock(&jetty_grp->lock);
	mutex_destroy(&jetty_grp->lock);

	ret = dev->ops->delete_jetty_grp(jetty_grp);
	if (ret != 0) {
		ubcore_log_err_rl(
			"[DRV_ERROR]Failed to destroy jetty_grp, id:%ul, ret: %d.\n",
			jetty_grp_id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_delete_jetty_grp);

struct ubcore_tjetty *ubcore_import_jetty_async(struct ubcore_device *dev,
						struct ubcore_tjetty_cfg *cfg,
						int timeout,
						struct ubcore_import_cb *cb,
						struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_vtpn *vtpn = NULL;
	struct ubcore_tjetty *tjetty;
	struct ubcore_vtpn_cb_para para = { 0 };

	if (!ubcore_have_ops(dev) || !dev->ops->import_jetty ||
	    !dev->ops->unimport_jetty || !cfg ||
	    dev->attr.dev_cap.max_eid_cnt <= cfg->eid_index || !cb)
		return ERR_PTR(-EINVAL);

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, NULL) != 0)
		return ERR_PTR(-EINVAL);

	tjetty = dev->ops->import_jetty(dev, cfg, udata);
	if (IS_ERR_OR_NULL(tjetty)) {
		ubcore_log_err_rl(
			"UBEP failed to import jetty async, jetty_id:%u.\n",
			cfg->id.id);
		return UBCORE_CHECK_RETURN_ERR_PTR(tjetty, UBCORE_DRV_ERRNO);
	}
	memcpy(&tjetty->cfg, cfg, sizeof(tjetty->cfg));
	tjetty->ub_dev = dev;
	tjetty->uctx = ubcore_get_uctx(udata);

	atomic_set(&tjetty->use_cnt, 0);
	mutex_init(&tjetty->lock);

	para.type = UBCORE_IMPORT_JETTY_VTPN;
	para.tjetty = tjetty;
	para.import_cb = cb;

	/* create rm tp if the remote eid is not connected */
	if (dev->transport_type == UBCORE_TRANSPORT_UB &&
	    (cfg->trans_mode == UBCORE_TP_RM ||
	     cfg->trans_mode == UBCORE_TP_UM ||
	     is_create_rc_shared_tp(cfg->trans_mode, cfg->flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp))) {
		if (ubcore_set_vtp_param(dev, NULL, cfg, &vtp_param) != 0) {
			mutex_destroy(&tjetty->lock);
			(void)dev->ops->unimport_jetty(tjetty);
			return ERR_PTR(-EINVAL);
		}
		mutex_lock(&tjetty->lock);
		vtpn = ubcore_connect_vtp_async(dev, &vtp_param, timeout,
						&para);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjetty->lock);
			mutex_destroy(&tjetty->lock);
			(void)dev->ops->unimport_jetty(tjetty);
			ubcore_log_err_rl(
				"Failed to setup asynchronous tp connection.\n");
			if (!vtpn)
				return ERR_PTR(-ECONNREFUSED);
			return (void *)vtpn;
		}
		tjetty->vtpn = vtpn;
		mutex_unlock(&tjetty->lock);
	} else {
		tjetty->tp = NULL;
		cb->callback(tjetty, 0, cb->user_arg);
		kfree(cb);
	}

	return tjetty;
}
EXPORT_SYMBOL(ubcore_import_jetty_async);

int ubcore_unimport_jetty_async(struct ubcore_tjetty *tjetty, int timeout,
				struct ubcore_unimport_cb *cb)
{
	struct ubcore_device *dev;
	struct ubcore_vtpn_cb_para para = { 0 };
	int ret;

	if (!tjetty || !tjetty->ub_dev ||
	    !tjetty->ub_dev->ops ||
	    !tjetty->ub_dev->ops->unimport_jetty ||
	    !ubcore_have_ops(tjetty->ub_dev))
		return -EINVAL;

	dev = tjetty->ub_dev;
	para.type = UBCORE_UNIMPORT_JETTY_VTPN;
	para.unimport_cb = cb;

	if (dev->transport_type == UBCORE_TRANSPORT_UB &&
	    (tjetty->cfg.trans_mode == UBCORE_TP_RM ||
	     tjetty->cfg.trans_mode == UBCORE_TP_UM ||
	     is_create_rc_shared_tp(tjetty->cfg.trans_mode,
				    tjetty->cfg.flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp)) &&
	    tjetty->vtpn != NULL) {
		mutex_lock(&tjetty->lock);
		ret = ubcore_disconnect_vtp_async(tjetty->vtpn, timeout, &para);
		if (ret != 0) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Failed to disconnect vtp.\n");
			return ret;
		}

		tjetty->vtpn = NULL;
		mutex_unlock(&tjetty->lock);
	}

	if (tjetty->cfg.trans_mode == UBCORE_TP_RC &&
	    atomic_read(&tjetty->use_cnt))
		return -EBUSY;

	mutex_destroy(&tjetty->lock);

	ret = dev->ops->unimport_jetty(tjetty);
	if (ret != 0) {
		mutex_init(&tjetty->lock);
		ubcore_log_err_rl("[DRV] Failed to unimport_jetty, dev_name:%s, ret: %d.",
			dev->dev_name, ret);
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_unimport_jetty_async);

static int ubcore_inner_bind_ub_jetty_async(struct ubcore_jetty *jetty,
					    struct ubcore_tjetty *tjetty,
					    int timeout,
					    struct ubcore_bind_cb *cb,
					    struct ubcore_udata *udata)
{
	struct ubcore_vtp_param vtp_param = { 0 };
	struct ubcore_tjetty_cfg cfg = { 0 };
	struct ubcore_device *dev;
	struct ubcore_vtpn *vtpn;
	struct ubcore_vtpn_cb_para para = { 0 };
	int ret;

	dev = jetty->ub_dev;

	if (!dev->ops || !dev->ops->bind_jetty ||
	    !dev->ops->unbind_jetty) {
		ubcore_log_err_rl(
			"Failed to bind jetty async, no bind/unbind ops\n");
		return -EINVAL;
	}

	ret = dev->ops->bind_jetty(jetty, tjetty, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to bind jetty async, ret: %d.\n",
			ret);
		return ret;
	}
	atomic_inc(&jetty->use_cnt);

	para.type = UBCORE_BIND_JETTY_VTPN;
	para.tjetty = tjetty;
	para.jetty = jetty;
	para.bind_cb = cb;

	if (!is_create_rc_shared_tp(jetty->jetty_cfg.trans_mode,
				    jetty->jetty_cfg.flag.bs.order_type,
				    tjetty->cfg.flag.bs.share_tp)) {
		memcpy(&cfg, &tjetty->cfg, sizeof(tjetty->cfg));
		if (ubcore_set_vtp_param(dev, jetty, &cfg, &vtp_param) != 0) {
			ubcore_log_err_rl("Failed to set vtp param.\n");
			ret = -EINVAL;
			goto unbind;
		}
		mutex_lock(&tjetty->lock);

		if (tjetty->vtpn) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Duplicate bind\n");
			ret = -EEXIST;
			goto unbind;
		}
		vtpn = ubcore_connect_vtp_async(dev, &vtp_param, timeout,
						&para);
		if (IS_ERR_OR_NULL(vtpn)) {
			mutex_unlock(&tjetty->lock);
			ubcore_log_err_rl("Failed to setup vtp connection.\n");
			ret = -1;
			if (vtpn)
				ret = PTR_ERR(vtpn);
			goto unbind;
		}
		tjetty->vtpn = vtpn;
		mutex_unlock(&tjetty->lock);
	} else {
		if (cb) {
			cb->callback(jetty, tjetty, 0, cb->user_arg);
			kfree(cb);
		}
	}
	return 0;

unbind:
	if (dev->ops->bind_jetty && dev->ops->unbind_jetty) {
		(void)dev->ops->unbind_jetty(jetty);
		atomic_dec(&jetty->use_cnt);
	}
	return ret;
}

static int ubcore_inner_bind_jetty_async(struct ubcore_jetty *jetty,
					 struct ubcore_tjetty *tjetty,
					 int timeout, struct ubcore_bind_cb *cb,
					 struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	dev = jetty->ub_dev;
	if (!dev) {
		ubcore_log_err_rl("Invalid parameter with dev null_ptr.\n");
		return -EINVAL;
	}

	if (dev->attr.dev_cap.max_eid_cnt <= tjetty->cfg.eid_index) {
		ubcore_log_err_rl("eid_index:%u is beyond the max_eid_cnt:%u.\n",
			       tjetty->cfg.eid_index,
			       dev->attr.dev_cap.max_eid_cnt);
		return -EINVAL;
	}

	if (dev->transport_type == UBCORE_TRANSPORT_UB) {
		ret = ubcore_inner_bind_ub_jetty_async(jetty, tjetty, timeout,
						       cb, udata);
		if (ret != 0)
			return ret;
	}
	ubcore_log_info_rl("jetty: %u bind tjetty async: %u\n",
			   jetty->jetty_id.id, tjetty->cfg.id.id);
	jetty->remote_jetty = tjetty;
	atomic_inc(&tjetty->use_cnt);
	return 0;
}

int ubcore_bind_jetty_async(struct ubcore_jetty *jetty,
			    struct ubcore_tjetty *tjetty, int timeout,
			    struct ubcore_bind_cb *cb,
			    struct ubcore_udata *udata)
{
	if (!jetty || !tjetty || !cb ||
	    !ubcore_have_ops(jetty->ub_dev)) {
		ubcore_log_err_rl("invalid parameter.\n");
		return -EINVAL;
	}
	if ((jetty->jetty_cfg.trans_mode != UBCORE_TP_RC) ||
	    (tjetty->cfg.trans_mode != UBCORE_TP_RC)) {
		ubcore_log_err_rl("trans mode is not rc type.\n");
		return -EINVAL;
	}
	if (jetty->remote_jetty == tjetty) {
		ubcore_log_info_rl("bind reentry, jetty: %u bind tjetty: %u\n",
				jetty->jetty_id.id, tjetty->cfg.id.id);
		if (cb) {
			cb->callback(jetty, tjetty, 0, cb->user_arg);
			kfree(cb);
		}
		return 0;
	}
	if (jetty->remote_jetty) {
		ubcore_log_err_rl(
			"The same jetty, different tjetty, prevent duplicate bind.\n");
		return -EINVAL;
	}
	if (tjetty->vtpn &&
	    (!is_create_rc_shared_tp(tjetty->cfg.trans_mode,
				     tjetty->cfg.flag.bs.order_type,
				     tjetty->cfg.flag.bs.share_tp))) {
		ubcore_log_err_rl(
			"The tjetty, has already connect vtpn, prevent duplicate bind.\n");
		return -EINVAL;
	}

	return ubcore_inner_bind_jetty_async(jetty, tjetty, timeout, cb, udata);
}
EXPORT_SYMBOL(ubcore_bind_jetty_async);

static int ubcore_inner_unbind_ub_jetty_async(struct ubcore_jetty *jetty,
					      struct ubcore_tjetty *tjetty,
					      int timeout,
					      struct ubcore_unbind_cb *cb)
{
	struct ubcore_vtpn_cb_para para = { 0 };
	int ret;

	para.type = UBCORE_UNBIND_JETTY_VTPN;
	para.unbind_cb = cb;
	if (tjetty->vtpn) {
		if (!is_create_rc_shared_tp(jetty->jetty_cfg.trans_mode,
					    jetty->jetty_cfg.flag.bs.order_type,
					    tjetty->cfg.flag.bs.share_tp)) {
			mutex_lock(&tjetty->lock);
			ret = ubcore_disconnect_vtp_async(tjetty->vtpn, timeout,
							  &para);
			if (ret != 0) {
				mutex_unlock(&tjetty->lock);
				ubcore_log_err_rl("Failed to disconnect vtp.\n");
				return ret;
			}
			tjetty->vtpn = NULL;
			mutex_unlock(&tjetty->lock);
		}
	}
	return 0;
}

int ubcore_unbind_jetty_async(struct ubcore_jetty *jetty, int timeout,
			      struct ubcore_unbind_cb *cb)
{
	struct ubcore_tjetty *tjetty;
	struct ubcore_device *dev;
	int ret;

	if (!jetty || !jetty->ub_dev) {
		ubcore_log_err_rl("invalid parameter.\n");
		return -EINVAL;
	}
	tjetty = jetty->remote_jetty;
	if ((jetty->jetty_cfg.trans_mode != UBCORE_TP_RC) || !tjetty ||
	    (tjetty->cfg.trans_mode != UBCORE_TP_RC)) {
		ubcore_log_err_rl("trans mode is not rc type.\n");
		return -EINVAL;
	}

	dev = jetty->ub_dev;

	if (dev->transport_type == UBCORE_TRANSPORT_UB) {
		ret = ubcore_inner_unbind_ub_jetty_async(jetty, tjetty, timeout,
							 cb);
		if (ret != 0)
			return ret;
	}

	ubcore_log_info_rl("jetty: %u unbind tjetty async: %u\n",
			   jetty->jetty_id.id, tjetty->cfg.id.id);

	if (dev->transport_type == UBCORE_TRANSPORT_UB) {
		if (!dev->ops || !dev->ops->bind_jetty ||
		    !dev->ops->unbind_jetty) {
			ubcore_log_err_rl(
				"Failed to unbind jetty, no ops->unbind_jetty\n");
			return -EINVAL;
		}
		ret = dev->ops->unbind_jetty(jetty);
		if (ret != 0) {
			ubcore_log_err_rl("[DRV_ERROR]Failed to unbind jetty, ret: %d.\n",
				ret);
			return ret;
		}
	}

	jetty->remote_jetty = NULL;
	atomic_dec(&tjetty->use_cnt);
	atomic_dec(&jetty->use_cnt);
	return 0;
}
EXPORT_SYMBOL(ubcore_unbind_jetty_async);

int ubcore_alloc_jetty(struct ubcore_device *dev, struct ubcore_jetty_cfg *cfg,
	ubcore_event_callback_t jfae_handler,
	struct ubcore_jetty **jetty, struct ubcore_udata *udata)
{
	union ubcore_eid eid = { 0 };
	uint8_t order_type;
	int ret;

	if (!dev || !cfg || !dev->ops || !dev->ops->alloc_jetty ||
	    !dev->ops->free_jetty)
		return -EINVAL;

	if (ubcore_eid_valid(dev, cfg->eid_index, udata, &eid) != 0)
		return -EINVAL;

	/* Convert order_type based on trans_mode if it's default */
	order_type = (uint8_t)cfg->flag.bs.order_type;
	if (ubcore_convert_order_type(cfg->trans_mode, &order_type) != 0)
		return -EINVAL;
	cfg->flag.bs.order_type = order_type;

	ret = dev->ops->alloc_jetty(dev, cfg, jetty, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to alloc jetty, ret %d.\n", ret);
		return ret;
	}

	if (jetty == NULL || *jetty == NULL) {
		ubcore_log_err_rl("alloc_jetty returns success but jetty is NULL.\n");
		return -EFAULT;
	}

	(*jetty)->ub_dev = dev;

	if (check_and_fill_jetty_attr(&(*jetty)->jetty_cfg, cfg) != 0) {
		ubcore_log_err_rl("jetty cfg is not qualified.\n");
		ret = -EINVAL;
		goto destroy_jetty;
	}

	(*jetty)->uctx = ubcore_get_uctx(udata);
	(*jetty)->jfae_handler = jfae_handler;
	(*jetty)->jetty_id.eid = eid;
	if ((*jetty)->jetty_cfg.trans_mode == UBCORE_TP_RC) {
		(*jetty)->tptable = ubcore_create_tptable();
		if ((*jetty)->tptable == NULL) {
			ubcore_log_err_rl("Failed to create tp table in the jetty.\n");
			ret = -ENOMEM;
			goto destroy_jetty;
		}
	} else {
		(*jetty)->tptable = NULL; /* To prevent kernel-mode drivers, malloc is not empty */
	}
	atomic_set(&(*jetty)->use_cnt, 0);
	kref_init(&(*jetty)->ref_cnt);
	init_completion(&(*jetty)->comp);

	atomic_inc(&cfg->send_jfc->use_cnt);
	atomic_inc(&cfg->recv_jfc->use_cnt);

	if (cfg->jfr)
		atomic_inc(&cfg->jfr->use_cnt);

	(*jetty)->jetty_opt.is_actived = false;
	return ret;

destroy_jetty:
	(void)dev->ops->free_jetty(*jetty, udata);
	return ret;
}
EXPORT_SYMBOL(ubcore_alloc_jetty);

int ubcore_free_jetty(struct ubcore_jetty *jetty, struct ubcore_udata *udata)
{
	struct ubcore_jetty_group *jetty_grp;
	struct ubcore_jfc *send_jfc;
	struct ubcore_jfc *recv_jfc;
	struct ubcore_device *dev;
	struct ubcore_jfr *jfr;
	uint32_t jetty_id;
	int ret;

	if (ubcore_check_jetty_attr(jetty) != 0)
		return -EINVAL;

	if (jetty->jetty_opt.is_actived == true) {
		ubcore_log_err_rl("The jetty is still activated, please deactivate first.");
		return -EINVAL;
	}

	jetty_grp = jetty->jetty_cfg.jetty_grp;
	send_jfc = jetty->jetty_cfg.send_jfc;
	recv_jfc = jetty->jetty_cfg.recv_jfc;
	jfr = jetty->jetty_cfg.jfr;
	jetty_id = jetty->jetty_id.id;
	dev = jetty->ub_dev;

	ubcore_destroy_tptable(&jetty->tptable);

	if (jetty->ub_dev->transport_type == UBCORE_TRANSPORT_UB && jetty->remote_jetty != NULL) {
		mutex_lock(&jetty->remote_jetty->lock);
		(void)ubcore_disconnect_vtp(jetty->remote_jetty->vtpn);
		jetty->remote_jetty->vtpn = NULL;
		mutex_unlock(&jetty->remote_jetty->lock);
		atomic_dec(&jetty->remote_jetty->use_cnt);
		/* The tjetty object will release remote jetty resources */
		jetty->remote_jetty = NULL;
		ubcore_log_warn_rl("jetty->remote_jetty != NULL and it has been handled");
	}

	ubcore_put_jetty(jetty);
	wait_for_completion(&jetty->comp);

	if (jetty_grp != NULL) {
		(void)ubcore_remove_jetty_from_jetty_grp(jetty, jetty_grp);
		jetty->jetty_cfg.jetty_grp = NULL;
	}
	ret = dev->ops->free_jetty(jetty, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to destroy jetty, ret: %d, jetty_id:%u.\n",
			ret, jetty_id);
		kref_init(&jetty->ref_cnt);
		return ret;
	}

	if (send_jfc)
		atomic_dec(&send_jfc->use_cnt);
	if (recv_jfc)
		atomic_dec(&recv_jfc->use_cnt);
	if (jfr)
		atomic_dec(&jfr->use_cnt);

	return ret;
}
EXPORT_SYMBOL(ubcore_free_jetty);

static void ubcore_jetty_opt_put_old(struct ubcore_jetty *jetty, uint64_t opt)
{
	switch (opt) {
	case UBCORE_JETTY_BIND_RX_JFC: {
		struct ubcore_jfc *recv_jfc = jetty->jetty_cfg.recv_jfc;

		if (recv_jfc)
			atomic_dec(&recv_jfc->use_cnt);
		break;
	}
	case UBCORE_JETTY_BIND_JFR: {
		struct ubcore_jfr *jfr = jetty->jetty_cfg.jfr;

		if (jfr)
			atomic_dec(&jfr->use_cnt);
		break;
	}
	case UBCORE_JFS_BIND_JFC: {
		struct ubcore_jfc *send_jfc = jetty->jetty_cfg.send_jfc;

		if (send_jfc)
			atomic_dec(&send_jfc->use_cnt);
		break;
	}
	case UBCORE_JETTY_BIND_JTG: {
		struct ubcore_jetty_group *jetty_grp = jetty->jetty_cfg.jetty_grp;

		if (jetty_grp)
			(void)ubcore_remove_jetty_from_jetty_grp(jetty, jetty_grp);
		break;
	}
	default:
		break;
	}
}

static void ubcore_jetty_opt_rollback_old(struct ubcore_jetty *jetty, uint64_t opt)
{
	switch (opt) {
	case UBCORE_JETTY_BIND_RX_JFC: {
		struct ubcore_jfc *recv_jfc = jetty->jetty_cfg.recv_jfc;

		if (recv_jfc)
			atomic_inc(&recv_jfc->use_cnt);
		break;
	}
	case UBCORE_JETTY_BIND_JFR: {
		struct ubcore_jfr *jfr = jetty->jetty_cfg.jfr;

		if (jfr)
			atomic_inc(&jfr->use_cnt);
		break;
	}
	case UBCORE_JFS_BIND_JFC: {
		struct ubcore_jfc *send_jfc = jetty->jetty_cfg.send_jfc;

		if (send_jfc)
			atomic_inc(&send_jfc->use_cnt);
		break;
	}
	case UBCORE_JETTY_BIND_JTG: {
		struct ubcore_jetty_group *jetty_grp = jetty->jetty_cfg.jetty_grp;

		if (jetty_grp)
			(void)ubcore_add_jetty_to_jetty_grp(jetty, jetty_grp);
		break;
	}
	default:
		break;
	}
}

static void ubcore_jetty_opt_get_new(struct ubcore_jetty *jetty, uint64_t opt)
{
	switch (opt) {
	case UBCORE_JETTY_BIND_RX_JFC: {
		struct ubcore_jfc *recv_jfc = jetty->jetty_cfg.recv_jfc;

		if (recv_jfc)
			atomic_inc(&recv_jfc->use_cnt);
		break;
	}
	case UBCORE_JETTY_BIND_JFR: {
		struct ubcore_jfr *jfr = jetty->jetty_cfg.jfr;

		if (jfr)
			atomic_inc(&jfr->use_cnt);
		break;
	}
	case UBCORE_JFS_BIND_JFC: {
		struct ubcore_jfc *send_jfc = jetty->jetty_cfg.send_jfc;

		if (send_jfc)
			atomic_inc(&send_jfc->use_cnt);
		break;
	}
	case UBCORE_JETTY_BIND_JTG: {
		struct ubcore_jetty_group *jetty_grp = jetty->jetty_cfg.jetty_grp;

		if (jetty_grp)
			(void)ubcore_add_jetty_to_jetty_grp(jetty, jetty_grp);
		break;
	}
	default:
		break;
	}
}

int ubcore_set_jetty_opt(struct ubcore_jetty *jetty, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jetty == NULL || opt == 0 || jetty->ub_dev == NULL || jetty->ub_dev->ops == NULL ||
		jetty->ub_dev->ops->set_jetty_opt == NULL || buf == NULL)
		return -EINVAL;
	if (jetty->jetty_opt.is_actived == true) {
		ubcore_log_err_rl("jetty is already activated, jetty_id:%u, set opt is not allowed when jetty is active, please deactivate first.\n",
			jetty->jetty_id.id);
		return -EPERM;
	}

	ret = ubcore_check_opt_valid(&jetty->jetty_opt.jfs_opt.jfs_opt_mask.value,
		g_ubcore_jetty_opt_table, g_ubcore_jetty_opt_map_count, opt, len);
	if (ret != 0) {
		ubcore_log_err_rl("invalid opt.\n");
		return ret;
	}

	ubcore_jetty_opt_put_old(jetty, opt);
	dev = jetty->ub_dev;
	ret = dev->ops->set_jetty_opt(jetty, opt, buf, len, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to set_jetty_opt, id:%u, ret %d, opt %llu.\n",
			jetty->jetty_id.id, ret, opt);
		ubcore_jetty_opt_rollback_old(jetty, opt);
		return ret;
	}
	ret = ubcore_set_options_common(g_ubcore_jetty_opt_table,
		g_ubcore_jetty_opt_map_count, opt, buf, len,
		&jetty->jetty_cfg, &jetty->jetty_opt.jfs_opt);
	if (ret != 0) {
		ubcore_log_err_rl("ubcore_set_options_common failed, jetty_id:%u, ret %d, opt %llu.\n",
			jetty->jetty_id.id, ret, opt);
		ubcore_jetty_opt_rollback_old(jetty, opt);
		return ret;
	}
	ubcore_jetty_opt_get_new(jetty, opt);
	return ret;
}
EXPORT_SYMBOL(ubcore_set_jetty_opt);

int ubcore_get_jetty_opt(struct ubcore_jetty *jetty, uint64_t opt, void *buf, uint32_t len,
	struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jetty == NULL || opt == 0 || jetty->ub_dev == NULL || jetty->ub_dev->ops == NULL ||
		jetty->ub_dev->ops->get_jetty_opt == NULL || buf == NULL)
		return -EINVAL;

	dev = jetty->ub_dev;
	ret = dev->ops->get_jetty_opt(jetty, opt, buf, len, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to get_jetty_opt, id:%u, ret is %d.\n",
			jetty->jetty_id.id, ret);
		return ret;
	}

	return ret;
}
EXPORT_SYMBOL(ubcore_get_jetty_opt);

int ubcore_get_jetty_opt_by_id(struct ubcore_device *dev, uint32_t jetty_id, uint64_t opt,
	void *buf, uint32_t len)
{
	struct ubcore_jetty *jetty;
	int ret = 0;

	jetty = ubcore_find_get_jetty(dev, jetty_id);
	if (IS_ERR_OR_NULL(jetty)) {
		ubcore_log_err_rl("failed to find resource by id = %u.\n", jetty_id);
		return -EINVAL;
	}
	ret = ubcore_get_jetty_opt(jetty, opt, buf, len, NULL);
	if (ret != 0)
		ubcore_log_err_rl("failed to query jetty ctx, jetty_id:%u.\n", jetty_id);

	ubcore_put_jetty(jetty);
	return ret;
}
EXPORT_SYMBOL(ubcore_get_jetty_opt_by_id);

int ubcore_active_jetty(struct ubcore_jetty *jetty, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	struct ubcore_jetty_cfg *cfg = &jetty->jetty_cfg;
	int ret;

	if (jetty == NULL || jetty->ub_dev == NULL || jetty->ub_dev->ops == NULL ||
		jetty->ub_dev->ops->active_jetty == NULL ||
		jetty->ub_dev->ops->deactive_jetty == NULL)
		return -EINVAL;

	dev = jetty->ub_dev;
	if (ubcore_eid_valid(dev, cfg->eid_index, udata, NULL) != 0) {
		ubcore_log_err_rl("Failed to check eid, jetty_id: %u, eid_idx: %u.\n",
				  jetty->jetty_id.id, cfg->eid_index);
		return -EINVAL;
	}

	if (ubcore_jetty_pre_check(dev, cfg) != 0)
		return -EINVAL;

	if (ubcore_jetty_check_status(jetty) != 0)
		return -EINVAL;

	ret = dev->ops->active_jetty(jetty, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to activate jetty, id:%u, ret: %d.\n",
			jetty->jetty_id.id, ret);
		return ret;
	}
	if (cfg->jetty_grp != NULL && ubcore_add_jetty_to_jetty_grp(jetty,
			(struct ubcore_jetty_group *)cfg->jetty_grp) != 0) {
		ubcore_log_err_rl("jetty cfg is not qualified.\n");
		ret = -EPERM;
		goto destroy_jetty;
	}

	ret = ubcore_hash_table_find_add(&dev->ht[UBCORE_HT_JETTY],
		&jetty->hnode, jetty->jetty_id.id);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to add jetty, ret: %d.\n", ret);
		goto delete_jetty_to_grp;
	}
	jetty->jetty_opt.is_actived = true;

	return ret;

delete_jetty_to_grp:
	(void)ubcore_remove_jetty_from_jetty_grp(
		jetty, (struct ubcore_jetty_group *)cfg->jetty_grp);
destroy_jetty:
	(void)dev->ops->deactive_jetty(jetty, udata);
	return ret;
}
EXPORT_SYMBOL(ubcore_active_jetty);

int ubcore_deactive_jetty(struct ubcore_jetty *jetty, struct ubcore_udata *udata)
{
	struct ubcore_device *dev;
	int ret;

	if (jetty == NULL || jetty->ub_dev == NULL || jetty->ub_dev->ops == NULL ||
		jetty->ub_dev->ops->deactive_jetty == NULL)
		return -EINVAL;

	if (!jetty->jetty_opt.is_actived) {
		ubcore_log_err_rl("jetty has deactived.\n");
		return -EINVAL;
	}

	if ((jetty->ub_dev->transport_type == UBCORE_TRANSPORT_UB &&
	     jetty->jetty_cfg.trans_mode == UBCORE_TP_RC &&
	     jetty->remote_jetty != NULL) ||
	    atomic_read(&jetty->use_cnt) > 0) {
		ubcore_log_err_rl("jetty is still bound, use_cnt: %d.\n",
				  atomic_read(&jetty->use_cnt));
		return -EBUSY;
	}

	dev = jetty->ub_dev;
	ret = ubcore_hash_table_check_remove(&dev->ht[UBCORE_HT_JETTY], &jetty->hnode);
	ubcore_log_info_rl("remove jetty from hashtable, ret: %d.", ret);
	ret = dev->ops->deactive_jetty(jetty, udata);
	if (ret != 0) {
		ubcore_log_err_rl("[DRV_ERROR]Failed to deactivate jetty, id:%u, ret: %d.\n",
			jetty->jetty_id.id, ret);
		return ret;
	}
	jetty->jetty_opt.is_actived = false;
	return ret;
}
EXPORT_SYMBOL(ubcore_deactive_jetty);

struct ubcore_jfc *ubcore_find_get_jfc(struct ubcore_device *dev, uint32_t jfc_id)
{
	if (dev == NULL) {
		ubcore_log_err_rl("dev is NULL\n");
		return NULL;
	}
	return ubcore_hash_table_lookup_get(&dev->ht[UBCORE_HT_JFC], jfc_id, &jfc_id);
}

struct ubcore_jfs *ubcore_find_get_jfs(struct ubcore_device *dev, uint32_t jfs_id)
{
	if (dev == NULL) {
		ubcore_log_err_rl("dev is NULL\n");
		return NULL;
	}
	return ubcore_hash_table_lookup_get(&dev->ht[UBCORE_HT_JFS], jfs_id, &jfs_id);
}
EXPORT_SYMBOL(ubcore_find_get_jfs);

struct ubcore_jfr *ubcore_find_get_jfr(struct ubcore_device *dev, uint32_t jfr_id)
{
	if (dev == NULL) {
		ubcore_log_err_rl("dev is NULL\n");
		return NULL;
	}
	return ubcore_hash_table_lookup_get(&dev->ht[UBCORE_HT_JFR], jfr_id, &jfr_id);
}

struct ubcore_jetty *ubcore_find_get_jetty(struct ubcore_device *dev, uint32_t jetty_id)
{
	if (dev == NULL) {
		ubcore_log_err_rl("dev is NULL\n");
		return NULL;
	}
	return ubcore_hash_table_lookup_get(&dev->ht[UBCORE_HT_JETTY], jetty_id, &jetty_id);
}
