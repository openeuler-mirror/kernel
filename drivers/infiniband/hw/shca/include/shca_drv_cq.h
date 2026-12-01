/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_drv_cq.h
 * @author   刘金湘
 * @date     2023年5月18日
 * @brief    cq资源管理接口头文件
 * @note     创建文件
 */

#ifndef __SHCA_DRV_CQ_H__
#define __SHCA_DRV_CQ_H__

#include "shca_types.h"
#include "shca_driver.h"
#include "shca_ifc.h"
#include <linux/refcount.h>

#define SHCA_CQ_ARM_SN_MASK				(3)
#define CQ_SN_RECORD_NUM	(8)
#define CQ_SN_RECORD_NOTIFY_BASE	(10)
#define CQ_EXCEPTION_SWRST_LIMIT (10)

struct shca_drv_core_cq {
	U32 cqn;
	S32 cqe_sz;
	U64 pbl_count;
	U64 pbl_index;
	S32 *set_ci_db;
	S32 *arm_db;
	struct shca_uar_page *uar;
	refcount_t refcount;
	struct completion free;
	U32 irqn;
	void (*comp)(struct shca_drv_core_cq *cq, struct shca_drv_core_eqe *eqe);
	void (*event)(struct shca_drv_core_cq *cq, enum drv_core_events_type type);
	U32 cons_index;
	U32 arm_sn;
	S32 pid;
	struct {
		struct list_head list;
		void (*comp)(struct shca_drv_core_cq *cq,
					 struct shca_drv_core_eqe *eqe);
		void *priv;
	} tasklet_ctx;
	S32 reset_notify_added;
	struct list_head reset_notify;
	struct drv_core_eq_comp *eq;
	struct drv_core_soft_cqc scqc;
	struct shca_rsc_debug *dbg;
	U32 prev_ci;
	U8 dbg_sn_index;
	U8 dbg_sn[CQ_SN_RECORD_NUM];
};

static inline void shca_cq_set_ci(struct shca_drv_core_cq *cq)
{
	*cq->set_ci_db = cq->cons_index & 0xffffff;
}

enum {
	SHCA_CQ_DB_REQ_NOT_SOL = 1 << 24,
	SHCA_CQ_DB_REQ_NOT	   = 0 << 24,
};

static inline void drv_core_cq_get(struct shca_drv_core_cq *cq)
{
	refcount_inc(&cq->refcount);
}

static inline void drv_core_cq_put(struct shca_drv_core_cq *cq)
{
	if (refcount_dec_and_test(&cq->refcount))
		complete(&cq->free);
}

S32 shca_drv_core_create_cq(struct shca_core_dev *dev,
							struct shca_drv_core_cq *cq,
							struct drv_core_create_cq *in);

S32 shca_drv_core_destroy_cq(struct shca_core_dev *dev,
							 struct shca_drv_core_cq *cq);

S32 shca_drv_core_modify_cq_moderation(struct shca_core_dev *dev,
									   struct shca_drv_core_cq *cq,
									   U16 cq_period, U16 cq_max_count);

S32 drv_core_debug_cq_add(struct shca_core_dev *dev,
						  struct shca_drv_core_cq *cq);

void drv_core_debug_cq_remove(struct shca_core_dev *dev,
							  struct shca_drv_core_cq *cq);

void drv_core_cq_debugfs_init(struct shca_core_dev *dev);

void drv_core_cq_debugfs_cleanup(struct shca_core_dev *dev);

static inline void drv_core_debug_cq_record_sn(struct shca_drv_core_cq *cq, U8 notify_flag)
{
	U32 index = cq->dbg_sn_index % CQ_SN_RECORD_NUM;

	if (notify_flag)
		cq->dbg_sn[index] = (cq->arm_sn & SHCA_CQ_ARM_SN_MASK) + CQ_SN_RECORD_NOTIFY_BASE;
	else
		cq->dbg_sn[index] = cq->arm_sn & SHCA_CQ_ARM_SN_MASK;
	cq->dbg_sn_index++;
}

#endif
