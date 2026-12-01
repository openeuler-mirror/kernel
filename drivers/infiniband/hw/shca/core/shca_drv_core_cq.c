// SPDX-License-Identifier: GPL-2.0-only

#include <linux/kernel.h>
#include <linux/jiffies.h>
#include "shca_driver.h"
#include "shca_define.h"
#include <rdma/ib_verbs.h>
#include "shca_drv_log.h"
#include "shca_drv_cq.h"
#include "shca_drv_core_traceid.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_icm.h"
#include "shca_drv_inject.h"

#define TASKLET_MAX_TIME 2
#define TASKLET_MAX_TIME_JIFFIES msecs_to_jiffies(TASKLET_MAX_TIME)
#define PBL_H2L_ADDR_SHIFT		 32

#if defined(SHCA_HAVE_TASKLET_SETUP)
void drv_core_cq_tasklet_cb(struct tasklet_struct *t)
{
	struct drv_core_eq_tasklet *ctx = from_tasklet(ctx, t, task);
#else
void drv_core_cq_tasklet_cb(ULong data)
{
	struct drv_core_eq_tasklet *ctx = (struct drv_core_eq_tasklet *)data;
#endif
	struct shca_drv_core_cq *cq;
	struct shca_drv_core_cq *temp;
	ULong flags;
	ULong end = jiffies + TASKLET_MAX_TIME_JIFFIES;

	spin_lock_irqsave(&ctx->lock, flags);
	list_splice_tail_init(&ctx->list, &ctx->process_list);
	spin_unlock_irqrestore(&ctx->lock, flags);

	list_for_each_entry_safe(cq, temp, &ctx->process_list, tasklet_ctx.list) {
		list_del_init(&cq->tasklet_ctx.list);
		if (cq->tasklet_ctx.comp)
			cq->tasklet_ctx.comp(cq, NULL);

		drv_core_cq_put(cq);
		if (time_after(jiffies, end))
			break;
	}

	if (!list_empty(&ctx->process_list))
		tasklet_schedule(&ctx->task);
}

STATIC void drv_core_add_cq_to_tasklet(struct shca_drv_core_cq *cq,
									   struct shca_drv_core_eqe *eqe)
{
	ULong flags;
	struct drv_core_eq_tasklet *tasklet_ctx = cq->tasklet_ctx.priv;

	(void)eqe;
	spin_lock_irqsave(&tasklet_ctx->lock, flags);

	if (list_empty_careful(&cq->tasklet_ctx.list)) {
		drv_core_cq_get(cq);
		list_add_tail(&cq->tasklet_ctx.list, &tasklet_ctx->list);
	}
	spin_unlock_irqrestore(&tasklet_ctx->lock, flags);
}

STATIC S32 drv_core_cmd_create_cq(struct shca_core_dev *dev,
								  struct shca_drv_core_cq *cq,
								  struct drv_core_create_cq *in)
{
	S32 ret;
	S32 getnum_ret;
	U8 pbl_mode	   = 0;
	U32 num		   = 0;
	U32 i		   = 0;
	U64 pbl_index  = 0;
	U64 pbl_addr   = 0;
	U8 prefered_pa = SHCA_CAP_GEN(dev, prefered_pa);
	U32 pre_num		= 0;
	U32 db_fifo_retry_cnt = 0;
	U32 cq_exception_cnt = 0;

	if (prefered_pa && (in->pbl_count == SHCA_NUM_OF_PAGES_FOR_PA_MODE)) {
		pbl_mode			   = SHCA_PBL_MODE_TYPE_PA;
		in->ctx.scqc.pbl_index = in->pbl[0];
		goto fill_ctx;
	}

	ret =
		shca_icm_pbl_alloc(dev, SHCA_CONTEXT_TYPE_CQ, in->pbl_count, &pbl_mode, &pbl_index);
	if (ret || pbl_index == INVALID_U64) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"cq icm pbl alloc failed, pbl_index:%#llx, errno:%d(%pe)\n", pbl_index, ret, ERR_PTR(ret));
		goto end;
	}

	for (i = 0; i < in->pbl_count; ++i)
		shca_icm_pbl_set(dev, pbl_index + i, in->pbl[i]);

	if (pbl_mode == SHCA_PBL_MODE_TYPE_PBL1) {
		shca_icm_pbl_index2paddr(dev, pbl_index, &pbl_addr);
	} else {
		pbl_addr = pbl_index << SHCA_PBL_INDEX2ADDR_SHIFT;
	}

	in->ctx.scqc.pbl_index = pbl_addr;

fill_ctx:
	in->ctx.scqc.pbl_mode	 = pbl_mode;
	in->ctx.scqc.sw_owner_id = 0;

	INJECT_START(dev, "core_cqc_pbl_index", &in->ctx.scqc)
	INJECT_END
	INJECT_START(dev, "core_cqc_pbl_mode", &in->ctx.scqc)
	INJECT_END
	INJECT_START(dev, "core_cqc_status", &in->ctx.scqc)
	INJECT_END
	ret = shca_icm_context_num_get(dev, SHCA_CONTEXT_TYPE_CQ, &num);
	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(dev), "cqn get failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto ctx_clear;
	}

	do {
		INJECT_START(dev, "core_cq_icm_ctx_create", &ret)
		ret = shca_icm_context_create(dev, SHCA_CONTEXT_TYPE_CQ, num, &in->ctx);
		INJECT_END;
		if (ret == SHCA_CMD_STAT_CQ_IS_FLUSHING) {
			db_fifo_retry_cnt++;
		} else if (ret == SHCA_CMD_STAT_CQ_INVALID) {
			if (pre_num == num) {
				cq_exception_cnt = atomic_add_return(1, &dev->priv.cq_exception_cnt);
				CMR_LOG_ERROR(DEV_BDF(dev), "Creation failed due to CQ exception,cqn:%#x cq_exception_cnt = %d\n",
				num, cq_exception_cnt);

				if (unlikely(cq_exception_cnt >= CQ_EXCEPTION_SWRST_LIMIT)) {
					CMR_LOG_ERROR(DEV_BDF(dev),
						"cq exception count(%d) reached limit, will trigger swreset\n",
						cq_exception_cnt);
					shca_drv_core_fw_reset_push_eqe(dev, SHCA_SYNC_RST_TYPE_SWRESET);
					ret = -EBUSY;
					goto ctx_clear;
				} else {
					getnum_ret = shca_icm_context_num_get(dev, SHCA_CONTEXT_TYPE_CQ, &num);
					if (getnum_ret < 0) {
						ret = getnum_ret;
						CMR_LOG_ERROR(DEV_BDF(dev), "cqn get failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
						goto ctx_clear;
					}
				}
			} else {
				pre_num = num;
			}
		} else if (ret < 0) {
			CMR_LOG_ERROR(DEV_BDF(dev), "cq icm ctx create failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
			goto num_clear;
		} else
			break;
	} while (ret != 0);

	LOG_DEBUG_DATA_DUMP(&(in->ctx), sizeof(in->ctx), "cqc hex data");
	memcpy(&(cq->scqc), &(in->ctx.scqc), sizeof(in->ctx.scqc));
	cq->cqn		  = num;
	cq->pbl_index = pbl_index;
	cq->pbl_count = in->pbl_count;

	CMR_LOG_DEBUG(DEV_BDF(dev),
		"cq create success, cqn:%#x, pbl_index %#llx, pbl_count %#llx, db_fifo_retry_cnt:%u, cq_exception_cnt:%u, "
		"cqc : ceqn %#x, dbrsz %u, cqsz %u,brkmod %u, oi %u, sw_owner_id %u, status %s,"
		"pblmode %u, pbl_index %#llx dbr_addr %#llx, modcnt %u,modperiod %u, empty_ignore %u, pf_id %u, pgsz %u,"
		"page_offset %u, TPH_en %u, TPH_value %#x\n",
		num, cq->pbl_index, cq->pbl_count,
		db_fifo_retry_cnt, cq_exception_cnt,
		in->ctx.scqc.c_eqn, in->ctx.scqc.log_dbr_size,
		in->ctx.scqc.log_cq_size, in->ctx.scqc.scqe_break_moderation_en,
		in->ctx.scqc.oi, in->ctx.scqc.sw_owner_id,
		(in->ctx.scqc.status == DRV_CQ_STATUS_OK ? "ok" : "invalid"),
		in->ctx.scqc.pbl_mode, in->ctx.scqc.pbl_index, in->ctx.scqc.dbr_addr,
		in->ctx.scqc.cq_max_count, in->ctx.scqc.cq_period,
		in->ctx.scqc.empty_ignore, in->ctx.scqc.pf_id,
		in->ctx.scqc.log_page_size, in->ctx.scqc.page_offset,
		in->ctx.scqc.TPH_en, in->ctx.scqc.TPH_Value);
	goto end;

num_clear:
	shca_icm_context_num_put(dev, SHCA_CONTEXT_TYPE_CQ, num);

ctx_clear:
	if (!prefered_pa || (in->pbl_count != SHCA_NUM_OF_PAGES_FOR_PA_MODE))
		shca_icm_pbl_free(dev, pbl_index, in->pbl_count);

end:
	return ret;
}

S32 shca_drv_core_create_cq(struct shca_core_dev *dev,
							struct shca_drv_core_cq *cq,
							struct drv_core_create_cq *in)
{
	S32 ret;
	S32 err_ret;

	U8 eqn = (U8)in->ctx.scqc.c_eqn;
	struct drv_core_eq_comp *eq;

	eq = drv_core_eqn2comp_eq(dev, eqn);
	if (IS_ERR(eq)) {
		ret = PTR_ERR(eq);
		CMR_LOG_ERROR(DEV_BDF(dev),
			"ceqn to ceq failed, pf_id:%u, eqn:%#x, cqn:%#x, errno:%d(%pe)\n",
			in->ctx.scqc.pf_id, eqn, cq->cqn, ret, ERR_PTR(ret));
		goto end;
	}

	ret = drv_core_cmd_create_cq(dev, cq, in);
	if (unlikely(ret < 0))
		goto end;

	cq->cons_index = 0;
	cq->arm_sn	   = 0;
	cq->eq		   = eq;
	refcount_set(&cq->refcount, 1);
	init_completion(&cq->free);
	if (!cq->comp)
		cq->comp = drv_core_add_cq_to_tasklet;

	cq->tasklet_ctx.priv = &eq->tasklet_ctx;
	INIT_LIST_HEAD(&cq->tasklet_ctx.list);

	ret = drv_core_eq_add_cq(&eq->core, cq);
	if (unlikely(ret)) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"cq add to ceq cq_table failed, cqn:%#x, errno:%d(%pe)\n", cq->cqn, ret, ERR_PTR(ret));
		goto err_cmd;
	}

	INJECT_START(dev, "core_aeq_add_cq", &ret);
	ret = drv_core_eq_add_cq(drv_core_get_async_io_eq(dev), cq);
	INJECT_END;
	if (unlikely(ret)) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"cq add to aeq cq_table failed, cqn:%#x, errno:%d(%pe)\n", cq->cqn, ret, ERR_PTR(ret));
		goto err_cq_add;
	}

	cq->pid = current->pid;

	(void)drv_core_debug_cq_add(dev, cq);
	cq->uar	 = dev->priv.uar;
	cq->irqn = eq->core.irqn;

	goto end;

err_cq_add:
	drv_core_eq_del_cq(&eq->core, cq);
err_cmd:
	err_ret = shca_icm_context_destroy(dev, SHCA_CONTEXT_TYPE_CQ, cq->cqn);
	if (err_ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"create cq icm context destroy failed, cqn:%#x, errno:%d(%pe)\n",
			cq->cqn, err_ret, ERR_PTR(err_ret));
	}
	shca_icm_pbl_free(dev, cq->pbl_index, cq->pbl_count);
	shca_icm_context_num_put(dev, SHCA_CONTEXT_TYPE_CQ, cq->cqn);
end:
	return ret;
}
EXPORT_SYMBOL(shca_drv_core_create_cq);

S32 shca_drv_core_destroy_cq(struct shca_core_dev *dev,
							 struct shca_drv_core_cq *cq)
{
	S32 ret;
	U32 cmd_count = 0;
	U8 prefered_pa = SHCA_CAP_GEN(dev, prefered_pa);

	drv_core_debug_cq_remove(dev, cq);
	drv_core_eq_del_cq(drv_core_get_async_io_eq(dev), cq);
	drv_core_eq_del_cq(&cq->eq->core, cq);

	do {
		cmd_count++;
		INJECT_START(dev, "core_cq_icm_ctx_destroy", &ret)
		ret = shca_icm_context_destroy(dev, SHCA_CONTEXT_TYPE_CQ, cq->cqn);
		CMR_LOG_DEBUG(DEV_BDF(dev), "cmd_count = %u cqn:%#x ret = %d\n",
						cmd_count, cq->cqn, ret);
		INJECT_END
	} while (ret == SHCA_CMD_STAT_CQ_IS_FLUSHING);

	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"cq icm ctx destroy failed, cqn:%#x, errno:%d(%pe)\n",
			cq->cqn, ret, ERR_PTR(ret));
		goto end;
	}

	if (!prefered_pa || (cq->pbl_count != SHCA_NUM_OF_PAGES_FOR_PA_MODE))
		shca_icm_pbl_free(dev, cq->pbl_index, cq->pbl_count);

	shca_icm_context_num_put(dev, SHCA_CONTEXT_TYPE_CQ, cq->cqn);

	synchronize_irq(cq->irqn);
	drv_core_cq_put(cq);
	wait_for_completion(&cq->free);

end:
	return ret;
}
EXPORT_SYMBOL(shca_drv_core_destroy_cq);

STATIC S32 drv_core_modify_cq(struct shca_core_dev *dev,
							  struct shca_drv_core_cq *cq, U16 cq_period,
							  U16 cq_max_count)
{
	S32 ret;
	struct drv_core_cqc ctx;

	memset(&ctx, 0, sizeof(ctx));
	drv_core_trace_id_build();

	memcpy(&ctx.scqc, &cq->scqc, sizeof(ctx.scqc));
	ctx.scqc.cq_max_count = cq_max_count;
	ctx.scqc.cq_period	  = cq_period;

	ret = shca_icm_context_modify(dev, SHCA_CONTEXT_TYPE_CQ, cq->cqn, &ctx);
	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(dev), "cq icm ctx modify failed, cqn:%#x, errno:%d(%pe)\n",
			cq->cqn, ret, ERR_PTR(ret));
		goto end;
	}
	memcpy(&(cq->scqc), &(ctx.scqc), sizeof(cq->scqc));

	CMR_LOG_DEBUG(DEV_BDF(dev),
		"cq modify success, cqn:%#x, cqc : ceqn %#x, dbrsz %u, cqsz %u,"
		"brkmod %u, oi %u, sw_owner_id %u, status %s,pblmode %u, pbl_index %#llx dbr_addr %#llx, modcnt %u,"
		"modperiod %u, empty_ignore %u, pf_id %u, pgsz %u,page_offset %u, TPH_en %u, TPH_value %#x\n",
		cq->cqn, ctx.scqc.c_eqn, ctx.scqc.log_dbr_size, ctx.scqc.log_cq_size,
		ctx.scqc.scqe_break_moderation_en, ctx.scqc.oi, ctx.scqc.sw_owner_id,
		(ctx.scqc.status == DRV_CQ_STATUS_OK ? "ok" : "invalid"),
		ctx.scqc.pbl_mode, ctx.scqc.pbl_index,
		ctx.scqc.dbr_addr, ctx.scqc.cq_max_count, ctx.scqc.cq_period,
		ctx.scqc.empty_ignore, ctx.scqc.pf_id, ctx.scqc.log_page_size,
		ctx.scqc.page_offset, ctx.scqc.TPH_en, ctx.scqc.TPH_Value);
end:
	return ret;
}

S32 shca_drv_core_modify_cq_moderation(struct shca_core_dev *dev,
									   struct shca_drv_core_cq *cq,
									   U16 cq_period, U16 cq_max_count)
{
	S32 ret;

	ret = drv_core_modify_cq(dev, cq, cq_period, cq_max_count);
	return ret;
}
EXPORT_SYMBOL(shca_drv_core_modify_cq_moderation);
