// SPDX-License-Identifier: GPL-2.0-only

#include <linux/interrupt.h>
#include <linux/rcupdate.h>
#include <linux/timer.h>
#include <linux/module.h>
#include <linux/jiffies.h>
#include <linux/radix-tree.h>
#include <linux/kernel.h>
#include <linux/io.h>
#include "shca_drv_core_eq.h"
#include "shca_driver.h"
#include "shca_drv_core_irq.h"
#include "shca_drv_log.h"
#include "shca_types.h"
#include "shca_drv_core_icm.h"
#include "shca_drv_core_traceid.h"
#include "shca_drv_traceid.h"
#include "shca_define.h"
#include "shca_ifc.h"
#include "shca_drv_inject.h"
#include "shca_endian.h"
#include "shca_drv_core_register.h"

#ifdef SHCA_SUPPORT_POLLING_EQE
S32 g_poll_eqe_time = 50;
module_param_named(poll_eqe_mode, g_poll_eqe_time, int, 0400);
MODULE_PARM_DESC(poll_eqe_mode, "poll eqe mode work around");
#endif

S32 g_eq_oi = 1;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(eq_oi, g_eq_oi, int, 0400);
MODULE_PARM_DESC(eq_oi, "0: not ignore overrun, 1: ignore overrun");
#endif

S32 g_eq_overFlow;

VOID shca_drv_core_eq_overflow_type_set(S32 type)
{
	g_eq_overFlow = type;
}

S32 shca_drv_core_eq_notifier_register(struct shca_core_dev *dev,
									   struct drv_core_nb *nb)
{
	struct drv_core_eq_table *eqt = dev->priv.eq_table;

	return atomic_notifier_chain_register(&eqt->nh[nb->event_type], &nb->nb);
}
EXPORT_SYMBOL(shca_drv_core_eq_notifier_register);

S32 shca_drv_core_eq_notifier_unregister(struct shca_core_dev *dev,
										 struct drv_core_nb *nb)
{
	struct drv_core_eq_table *eqt = dev->priv.eq_table;

	return atomic_notifier_chain_unregister(&eqt->nh[nb->event_type], &nb->nb);
}
EXPORT_SYMBOL(shca_drv_core_eq_notifier_unregister);

struct drv_core_eq_comp *drv_core_eqn2comp_eq(struct shca_core_dev *dev, U8 eqn)
{
	struct drv_core_eq_table *table = dev->priv.eq_table;
	struct drv_core_eq_comp *eq		= NULL;
	struct drv_core_eq_comp *tmp	= NULL;

	list_for_each_entry_safe(eq, tmp, &table->comp_eqs_list, list) {
		if (eq->core.eqn == eqn)
			goto out;
	}
	eq = ERR_PTR(-ENOENT);

out:
	return eq;
}

STATIC S32 drv_core_cmd_destroy_eq(struct shca_core_dev *dev,
								   struct drv_core_eq *eq,
								   enum shca_eq_type type)
{
	S32 ret							= 0;
	enum shca_context_type ctx_type = SHCA_CONTEXT_TYPE_CEQ;
	U8 prefered_pa					= SHCA_CAP_GEN(dev, prefered_pa);

	if (type != SHCA_EQ_TYPE_COMP)
		ctx_type = SHCA_CONTEXT_TYPE_AEQ;

	ret = shca_icm_context_destroy(dev, ctx_type, eq->eqn);
	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(eq->dev),
			"eq icm context destroy failed, eqn:%#x, errno:%d(%pe)\n", eq->eqn, ret, ERR_PTR(ret));
		goto end;
	}

	if (!prefered_pa ||
		(eq->frag_buf.npages != SHCA_NUM_OF_PAGES_FOR_PA_MODE)) {
		shca_icm_pbl_free(dev, eq->pbl_index, eq->pbl_count);
	}

	shca_icm_context_num_put(dev, ctx_type, eq->eqn);
	CMR_LOG_DEBUG(DEV_BDF(eq->dev), "eq destroy success, eqn:%#x\n", eq->eqn);

end:
	return ret;
}

STATIC struct shca_drv_core_cq *drv_core_eq_cq_get(struct drv_core_eq *eq,
												   U32 cqn)
{
	struct drv_core_cq_table *table = &eq->cq_table;
	struct shca_drv_core_cq *cq;

	rcu_read_lock();
	cq = radix_tree_lookup(&table->tree, cqn);
	if (likely(cq))
		drv_core_cq_get(cq);
	rcu_read_unlock();

	return cq;
}

STATIC S32 drv_core_eq_comp_intr(struct notifier_block *nb, ULong action,
								 void *data)
{
	U32 num_eqes = 0;
	U32 cqn		 = SHCA_INVALID_CQN;
	struct shca_drv_core_eqe *eqe;
	struct drv_core_eq_comp *eq_comp =
		container_of(nb, struct drv_core_eq_comp, irq_nb);
	struct drv_core_eq *eq = &eq_comp->core;
	(void)action;
	(void)data;

#ifdef SHCA_SUPPORT_DEBUG
	if (g_eq_overFlow == EQ_OVERFLOW_TYPE_CEQ && (eq->eqn != 0)) {
		CMR_LOG_ERROR(DEV_BDF(eq->dev), "overFlow is %u, Not Process eqe\n", g_eq_overFlow);
		goto out;
	}
#endif

	do {
		struct shca_drv_core_cq *cq;

		eqe = drv_core_next_eqe_sw(eq);
		if (!eqe)
			goto out;

		++num_eqes;
		dma_rmb();

		cqn = eqe->data.comp.cqn & SHCA_CQN_MASK;

		cq = drv_core_eq_cq_get(eq, cqn);
		if (likely(cq)) {
			++cq->arm_sn;
			cq->comp(cq, eqe);
			drv_core_cq_put(cq);
#ifdef SHCA_SUPPORT_DEBUG
			drv_core_debug_cq_record_sn(cq, 0);
#endif
		} else
			CMR_LOG_ERROR(DEV_BDF(eq->dev), "comp event for bug cqn:%#x\n", cqn);

		++eq->cons_index;
#ifdef SHCA_SUPPORT_DEBUG
		++eq->get_eqe_cnt;
#endif

	} while (num_eqes < SHCA_EQ_POLLING_BUDGET);

out:
	drv_core_eq_update_ci(eq, 0);

	if (cqn != SHCA_INVALID_CQN)
		tasklet_schedule(&eq_comp->tasklet_ctx.task);

	return NOTIFY_DONE;
}

U32 drv_core_eq_poll_irq_disabled(struct drv_core_eq_comp *eq)
{
	U32 count_eqe;

	disable_irq(eq->core.irqn);
	count_eqe = eq->core.cons_index;
	drv_core_eq_comp_intr(&eq->irq_nb, 0, NULL);

	if (eq->core.cons_index < count_eqe) {
		count_eqe = UINT_MAX - count_eqe + eq->core.cons_index;
	} else
		count_eqe = eq->core.cons_index - count_eqe;

	enable_irq(eq->core.irqn);

	return count_eqe;
}

STATIC void drv_core_eq_async_int_lock(struct drv_core_eq_async *eq,
									   BOOL recovery, ULong *flags)
	__acquires(&eq->lock)
{
	if (!recovery)
		spin_lock(&eq->lock);
	else
		spin_lock_irqsave(&eq->lock, *flags);
}

STATIC void drv_core_eq_async_int_unlock(struct drv_core_eq_async *eq,
										 BOOL recovery, ULong *flags)
	__releases(&eq->lock)
{
	if (!recovery)
		spin_unlock(&eq->lock);
	else
		spin_unlock_irqrestore(&eq->lock, *flags);
}

STATIC S32 drv_core_process_aeq(struct notifier_block *nb, ULong action,
								  void *data)
{
	ULong flags;
	BOOL recovery;
	U32 num_eqes = 0;
	struct drv_core_eq_async *eq_async =
		container_of(nb, struct drv_core_eq_async, irq_nb);
	struct drv_core_eq *eq = &eq_async->core;
	struct drv_core_eq_table *eqt;
	struct shca_core_dev *dev;
	struct shca_drv_core_eqe *eqe;
	(void)data;
	recovery = (action == ASYNC_EQ_RECOVER);
	drv_core_eq_async_int_lock(eq_async, recovery, &flags);

	dev = eq->dev;
	eqt = dev->priv.eq_table;

#ifdef SHCA_SUPPORT_DEBUG
	if (g_eq_overFlow == EQ_OVERFLOW_TYPE_AEQ) {
		CMR_LOG_ERROR(DEV_BDF(dev), "overFlow is %u, Not Process eqe\n", g_eq_overFlow);
		goto out;
	}
#endif

	do {
		eqe = drv_core_next_eqe_sw(eq);
		if (!eqe)
			goto out;

		++num_eqes;

		dma_rmb();

		atomic_notifier_call_chain(&eqt->nh[eqe->type], eqe->type, eqe);
		atomic_notifier_call_chain(&eqt->nh[SHCA_EVENT_TYPE_ANY], eqe->type,
								   eqe);

		++eq->cons_index;
#ifdef SHCA_SUPPORT_DEBUG
		++eq->get_eqe_cnt;
#endif
	} while (num_eqes < SHCA_EQ_POLLING_BUDGET);

out:
	drv_core_eq_update_ci(eq, 0);
	drv_core_eq_async_int_unlock(eq_async, recovery, &flags);
	return num_eqes;
}

void drv_core_cmd_eq_recycle(struct shca_core_dev *dev)
{
	U32 eqes;
	struct drv_core_eq_async *eq =
		&dev->priv.eq_table->aeq[SHCA_EQ_TYPE_CMD];

	eqes = drv_core_process_aeq(&eq->irq_nb, ASYNC_EQ_RECOVER, NULL);
	if (eqes)
		CMR_LOG_DEBUG(DEV_BDF(dev), "Recovered %u EQEs on cmd_eq\n", eqes);
}

STATIC void drv_core_init_eq_buf(struct drv_core_eq *eq)
{
	U32 i;
	struct shca_drv_core_eqe *eqe;
	U32 eqe_size = drv_core_eq_get_size(eq);

	for (i = 0; i < eqe_size; i++) {
		eqe = drv_core_get_eqe(eq, i);
		eqe->owner = SHCA_EQE_OWNER_INIT_VAL;
	}
}

S32 drv_core_gen_eqe_cmd(struct shca_core_dev *dev, S32 type)
{
	S32 ret = 0;
	struct shca_cmd_out_header *cmd_ret;
	struct shca_drv_core_eqe_gen create_in;

	cmd_ret = kvzalloc(sizeof(*cmd_ret), GFP_KERNEL);
	if (cmd_ret == NULL) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "cmd ret buffer alloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

	memset(&create_in, 0, sizeof(create_in));

	create_in.head.opcode = SHCA_CMD_OP_GEN_EQE;
	create_in.data.type	  = type;

	ret = shca_drv_core_cmd_exec(dev, &create_in, sizeof(create_in), cmd_ret,
								 sizeof(*cmd_ret));
	if (ret != 0) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"gen eqe cmd failed, errno:%d(%pe), cmd_status:%d\n", ret, ERR_PTR(ret), cmd_ret->status);
		goto in_free;
	}

	CMR_LOG_DEBUG(DEV_BDF(dev), "gen eqe success, ret:%d\n", ret);

in_free:
	kfree(cmd_ret);

end:
	return ret;
}

STATIC S32 drv_core_cmd_create_eq(struct shca_core_dev *dev,
								  struct drv_core_eq *eq,
								  enum shca_eq_type type, U32 pf_id)
{
	S32 ret;
	U32 num;
	S32 i = 0;
	U8 pbl_mode;
	U64 pbl_addr					= 0;
	U64 pbl_index					= 0;
	enum shca_context_type ctx_type = SHCA_CONTEXT_TYPE_CEQ;
	U8 prefered_pa					= SHCA_CAP_GEN(dev, prefered_pa);
	struct drv_core_eqc ctx;
	struct shca_core_priv *priv = &dev->priv;
	S32 cpu_id = 0;
	U32 st_mode = 0;

	if (type != SHCA_EQ_TYPE_COMP)
		ctx_type = SHCA_CONTEXT_TYPE_AEQ;

	ret = shca_icm_context_num_get(dev, ctx_type, &num);
	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(dev), "eqn get failed, type:%s, errno:%d(%pe)\n",
			drv_core_eq_type_str(type), ret, ERR_PTR(ret));
		goto end;
	}

	memset(&ctx, 0, sizeof(ctx));

	if (prefered_pa && (eq->frag_buf.npages == SHCA_NUM_OF_PAGES_FOR_PA_MODE)) {
		pbl_mode = SHCA_PBL_MODE_TYPE_PA;
		ctx.seqc.pbl_index = eq->frag_buf.frags[0].map;
		goto fill_ctx;
	}

	ret =
		shca_icm_pbl_alloc(dev, ctx_type, eq->frag_buf.npages, &pbl_mode, &pbl_index);
	if (ret || pbl_index == INVALID_U64) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"eq icm pbl alloc failed, eqn:%#x, pbl_index:%#llx, errno:%d(%pe)\n",
			num, pbl_index, ret, ERR_PTR(ret));
		goto ctx_put;
	}

	for (i = 0; i < eq->frag_buf.npages; ++i)
		shca_icm_pbl_set(dev, pbl_index + i, eq->frag_buf.frags[i].map);

	if (pbl_mode == SHCA_PBL_MODE_TYPE_PBL1) {
		shca_icm_pbl_index2paddr(dev, pbl_index, &pbl_addr);
	} else {
		pbl_addr = pbl_index << SHCA_PBL_INDEX2ADDR_SHIFT;
	}

	ctx.seqc.pbl_index = pbl_addr;

fill_ctx:
	ctx.seqc.intr		   = drv_core_irq_get_index(eq->irq);
	ctx.seqc.log_eq_size   = eq->fbc.log_sz;
	ctx.seqc.log_page_size = eq->frag_buf.page_shift;
	ctx.seqc.pbl_mode	   = pbl_mode;
	if (!pf_id)
		ctx.seqc.pf_id = eq->irq->pf_id;
	else
		ctx.seqc.pf_id = pf_id;
	ctx.seqc.sw_owner_bit = 1;

	if (g_eq_oi)
		ctx.seqc.oi = 1;

	ctx.seqc.sw_status	= DRV_EQ_STATUS_OK;

	ctx.seqc.TPH_en = shca_drv_core_is_tph_enable(dev, SHCA_KERNEL_TPH_EN_DEFAULT, &st_mode);
	if (ctx.seqc.TPH_en) {
		if (st_mode != MODE_NO_ST)
			cpu_id	= TPH_GET_CPU();
		ctx.seqc.TPH_value = (cpu_id & INVALID_U8) | (PH_DWHR << 8);
	}

	INJECT_START(dev, "core_eqc_pbl_index", &ctx.seqc)
	INJECT_END
	INJECT_START(dev, "core_eqc_pbl_mode", &ctx.seqc)
	INJECT_END
	INJECT_START(dev, "core_eqc_state", &ctx.seqc)
	INJECT_END

	ret = shca_icm_context_create(dev, ctx_type, num, &ctx);
	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(dev), "eq icm ctx write failed, eqn:%#x, errno:%d(%pe)\n",
			num, ret, ERR_PTR(ret));
		goto ctx_clear;
	}

	LOG_DEBUG_DATA_DUMP(&ctx, sizeof(ctx), "eqc hex data");
	memcpy(&(eq->seqc), &(ctx.seqc), sizeof(eq->seqc));
	eq->eqn		  = num;
	eq->pbl_index = pbl_index;
	eq->pbl_count = eq->frag_buf.npages;
	eq->doorbell  = priv->uar->map + SHCA_EQ_DOORBEL_OFFSET;
	eq->type = type;
	CMR_LOG_DEBUG(DEV_BDF(dev),
				"eq create success, eqn:%#x type:%s, pbl_count %#llx pbl_index %#llx,eqc : eqsz %u oi %u ownerbit %u status %s"
				"pf_id %u pbl_mode %u pbl_idx %#llxintr %u pgsz %u tph_en %u tph_value %#x\n",
				num, drv_core_eq_type_str(type), eq->pbl_count, eq->pbl_index,
				ctx.seqc.log_eq_size, ctx.seqc.oi, ctx.seqc.sw_owner_bit,
				(ctx.seqc.sw_status == DRV_EQ_STATUS_OK ? "ok" : "invalid"),
				ctx.seqc.pf_id, ctx.seqc.pbl_mode, ctx.seqc.pbl_index,
				ctx.seqc.intr, ctx.seqc.log_page_size,
				ctx.seqc.TPH_en, ctx.seqc.TPH_value);

	goto end;

ctx_clear:
	if (!prefered_pa ||
		(eq->frag_buf.npages != SHCA_NUM_OF_PAGES_FOR_PA_MODE)) {
		shca_icm_pbl_free(dev, pbl_index, eq->frag_buf.npages);
	}
ctx_put:
	shca_icm_context_num_put(dev, ctx_type, num);
end:
	return ret;
}

STATIC S32 drv_core_create_eq(struct shca_core_dev *dev, struct drv_core_eq *eq,
							  struct drv_core_eq_param *param)
{
	S32 ret							   = 0;
	U8 log_eq_size					   = order_base_2(param->nent);
	struct drv_core_cq_table *cq_table = &eq->cq_table;
	U8 log_eq_stride				   = ilog2(SHCA_EQE_SIZE);

	memset(cq_table, 0, sizeof(*cq_table));
	spin_lock_init(&cq_table->lock);
	INIT_RADIX_TREE(&cq_table->tree, GFP_ATOMIC);

	eq->cons_index = 0;

	ret = shca_drv_core_frag_buf_alloc_node(
		dev, (((U32)1 << log_eq_size) << log_eq_stride), &eq->frag_buf,
		dev->priv.numa_node);
	if (unlikely(ret)) {
		CMR_LOG_ERROR(DEV_BDF(dev), "eq buf alloc failed, type:%s, errno:%d(%pe)\n",
			drv_core_eq_type_str(param->type), ret, ERR_PTR(ret));
		goto end;
	}

	shca_drv_core_init_fbc(eq->frag_buf.frags, log_eq_stride, log_eq_size,
						   &eq->fbc);
	drv_core_init_eq_buf(eq);

	eq->irq = param->irq;

	ret = drv_core_cmd_create_eq(dev, eq, param->type, param->pf_id);
	if (unlikely(ret < 0))
		goto err_buf;

	eq->vecidx = drv_core_irq_get_index(eq->irq);
	eq->irqn   = pci_irq_vector(dev->pdev, eq->vecidx);
	eq->dev	   = dev;

	CMR_LOG_DEBUG(DEV_BDF(dev), "eqn:%#x irqn:%u vecidx:%u\n",
					eq->eqn, eq->irqn, eq->vecidx);

	(void)drv_core_debug_eq_add(dev, eq);
	drv_core_cmr_rsc_cnt_info_set(dev, CMR_RSC_CNT_TYPE_EQ,
								  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*eq),
								  eq->frag_buf.size, eq->pbl_count);
	goto end;

err_buf:
	shca_drv_core_frag_buf_free(dev, &eq->frag_buf);

end:
	return ret;
}

#ifdef SHCA_SUPPORT_POLLING_EQE
#if defined(SHCA_HAVE_TIMER_SETUP)
STATIC void drv_ib_poll_eq_timer(struct timer_list *t)
{
	struct drv_core_eq_poll_info *base = NULL;
	struct drv_core_eq *eq = from_timer(eq, t, timer);

	base = container_of(eq, struct drv_core_eq_poll_info, core);

#else
STATIC void drv_ib_poll_eq_timer(ULong ctx)
{
	struct drv_core_eq_poll_info *base = NULL;
	struct notifier_block *nb = (struct notifier_block *)ctx;

	base = container_of(nb, struct drv_core_eq_poll_info, irq_nb);
#endif

	if (base) {
		if (base->irq_nb.notifier_call)
			base->irq_nb.notifier_call(&base->irq_nb, 0, NULL);

		if (!timer_pending(&base->core.timer))
			mod_timer(&base->core.timer, jiffies + g_poll_eqe_time);
	}
}
#endif

STATIC S32 drv_core_eq_enable(struct drv_core_eq *eq, struct notifier_block *nb)
{
	S32 ret = 0;

#ifdef SHCA_SUPPORT_POLLING_EQE
	#if defined(SHCA_HAVE_TIMER_SETUP)
	timer_setup(&eq->timer, drv_ib_poll_eq_timer, 0);
	#else
	setup_timer(&eq->timer, drv_ib_poll_eq_timer, (ULong)nb);
	#endif
	add_timer(&eq->timer);
	drv_core_eq_update_ci(eq, 0);

	return ret;
#endif

	ret = drv_core_irq_attach_nb(eq->irq, nb);
	if (likely(!ret))
		drv_core_eq_update_ci(eq, 0);

	return ret;
}

STATIC void drv_core_eq_disable(struct drv_core_eq *eq,
								struct notifier_block *nb)
{
#ifdef SHCA_SUPPORT_POLLING_EQE
	(void)del_timer_sync(&eq->timer);
	return;
#endif
	drv_core_irq_datach_nb(eq->irq, nb);
}

static inline S32 drv_core_destroy_unmap_eq(struct shca_core_dev *dev,
											struct drv_core_eq *eq,
											enum shca_eq_type type)
{
	S32 ret = 0;

	drv_core_debug_eq_remove(dev, eq);
	ret = drv_core_cmd_destroy_eq(dev, eq, type);
	drv_core_cmr_rsc_cnt_info_set(dev, CMR_RSC_CNT_TYPE_EQ,
								  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*eq),
								  eq->frag_buf.size, eq->pbl_count);
	shca_drv_core_frag_buf_free(dev, &eq->frag_buf);
	return ret;
}

S32 drv_core_eq_add_cq(struct drv_core_eq *eq, struct shca_drv_core_cq *cq)
{
	S32 ret;
	struct drv_core_cq_table *table = &eq->cq_table;

	spin_lock(&table->lock);
	ret = radix_tree_insert(&table->tree, cq->cqn, cq);
	if (ret == 0)
		eq->bind_cq_cnt++;
	spin_unlock(&table->lock);

	return ret;
}

void drv_core_eq_del_cq(struct drv_core_eq *eq, struct shca_drv_core_cq *cq)
{
	struct shca_drv_core_cq *tmp;
	struct drv_core_cq_table *table = &eq->cq_table;

	spin_lock(&table->lock);
	tmp = radix_tree_delete(&table->tree, cq->cqn);
	if (tmp)
		eq->bind_cq_cnt--;
	spin_unlock(&table->lock);

	if (!tmp) {
		CMR_LOG_DEBUG(DEV_BDF(eq->dev),
			"CQ was not found on the EQ's CQ table, cqn:%#x, eqn:%#x\n", cq->cqn, eq->eqn);
		goto end;
	}

	if (tmp != cq) {
		CMR_LOG_ERROR(DEV_BDF(eq->dev),
			"CQ on the EQ's CQ table is invalid, cqn:%#x, eqn:%#x\n", cq->cqn, eq->eqn);
	}

end:
	return;
}

STATIC S32 drv_core_create_async_eq(struct shca_core_dev *dev,
									struct drv_core_eq *eq,
									struct drv_core_eq_param *param)
{
	S32 ret;
	struct drv_core_eq_table *eq_table = dev->priv.eq_table;

	mutex_lock(&eq_table->lock);
	ret = drv_core_create_eq(dev, eq, param);
	mutex_unlock(&eq_table->lock);
	return ret;
}

STATIC S32 drv_core_destroy_async_eq(struct shca_core_dev *dev,
									 struct drv_core_eq *eq,
									 enum shca_eq_type type)
{
	S32 ret;
	struct drv_core_eq_table *eq_table = dev->priv.eq_table;

	mutex_lock(&eq_table->lock);
	ret = drv_core_destroy_unmap_eq(dev, eq, type);
	mutex_unlock(&eq_table->lock);
	return ret;
}

STATIC S32 drv_core_cq_err_event_notifier(struct notifier_block *nb, ULong type,
										  void *data)
{
	U32 cqn;
	struct drv_core_eq *eq;
	struct drv_core_eq_table *eqt;
	struct shca_drv_core_cq *cq;

	eqt = shca_nb_cof(nb, struct drv_core_eq_table, cq_err_nb);
	eq	= &eqt->aeq[SHCA_EQ_TYPE_IO].core;

	cqn = ((struct shca_drv_core_eqe *)data)->data.cq_err.cqn & SHCA_CQN_MASK;

	cq = drv_core_eq_cq_get(eq, cqn);
	if (unlikely(!cq)) {
		CMR_LOG_ERROR(DEV_BDF(eq->dev), "cq error event for bogus cqn:%#x\n", cqn);
		goto end;
	} else if (cq->event)
		cq->event(cq, type);

	drv_core_cq_put(cq);

end:
	return NOTIFY_OK;
}

STATIC void drv_core_cleanup_async_eq(struct shca_core_dev *dev,
									  struct drv_core_eq_async *eq,
									  const S8 *name, enum shca_eq_type type)
{
	(void)name;
	drv_core_trace_id_build();
	if (eq->core.type != SHCA_EQ_TYPE_CMD) {
#if defined(SHCA_HAVE_IRQ_POLL_H)
#if IS_ENABLED(CONFIG_IRQ_POLL)
		irq_poll_disable(&eq->core.iop);
#endif
#else
		blk_iopoll_disable(&eq->core.iop);
#endif
	}
	drv_core_eq_disable(&eq->core, &eq->irq_nb);
	drv_core_destroy_async_eq(dev, &eq->core, type);
	drv_trace_id_clear();
}

#if defined(SHCA_HAVE_IRQ_POLL_H)
#if IS_ENABLED(CONFIG_IRQ_POLL)
STATIC S32 drv_core_eq_poll_handler(struct irq_poll *iop, S32 budget)
{
	struct drv_core_eq *eq = container_of(iop, struct drv_core_eq, iop);
	struct drv_core_eq_async *eq_async =
		container_of(eq, struct drv_core_eq_async, core);
	S32 completed;

	completed = drv_core_process_aeq(&eq_async->irq_nb, ASYNC_EQ_IRQ_HANDLER, NULL);
	if (completed < budget)
		irq_poll_complete(&eq->iop);

	return completed;
}
#endif
#else
STATIC S32 drv_core_eq_poll_handler(struct blk_iopoll *iop, S32 budget)
{
	struct drv_core_eq *eq = container_of(iop, struct drv_core_eq, iop);
	struct drv_core_eq_async *eq_async =
		container_of(eq, struct drv_core_eq_async, core);
	S32 completed;

	completed = drv_core_process_aeq(&eq_async->irq_nb, ASYNC_EQ_IRQ_HANDLER, NULL);
	if (completed < budget)
		blk_iopoll_complete(&eq->iop);

	return completed;
}
#endif

STATIC S32 drv_core_eq_async_intr(struct notifier_block *nb, ULong action,
			void *data)
{
	struct drv_core_eq_async *eq_async =
		container_of(nb, struct drv_core_eq_async, irq_nb);
	struct drv_core_eq *eq = &eq_async->core;
	S32 ret = NOTIFY_DONE;
	(void)data;
	(void)action;

	if (eq->type != SHCA_EQ_TYPE_CMD) {
#if defined(SHCA_HAVE_IRQ_POLL_H)
#if IS_ENABLED(CONFIG_IRQ_POLL)
		irq_poll_sched(&eq->iop);
#else
		ret = drv_core_process_aeq(&eq_async->irq_nb, ASYNC_EQ_IRQ_HANDLER, NULL);
#endif
#else
		if (!blk_iopoll_sched_prep(&eq->iop))
			blk_iopoll_sched(&eq->iop);
#endif
	} else {
		ret = drv_core_process_aeq(&eq_async->irq_nb, ASYNC_EQ_IRQ_HANDLER, NULL);
	}

	return ret;
}

STATIC S32 drv_core_setup_async_eq(struct shca_core_dev *dev,
								   struct drv_core_eq_async *eq,
								   struct drv_core_eq_param *param,
								   const S8 *name)
{
	S32 ret;
	(void)name;

	eq->irq_nb.notifier_call = drv_core_eq_async_intr;
	spin_lock_init(&eq->lock);
	if (param->type != SHCA_EQ_TYPE_CMD) {
#if defined(SHCA_HAVE_IRQ_POLL_H)
#if IS_ENABLED(CONFIG_IRQ_POLL)
		irq_poll_init(&eq->core.iop, SHCA_EQ_POLLING_BUDGET, drv_core_eq_poll_handler);
#else
		CMR_LOG_WARN(DEV_BDF(dev), "EQ overflow possible when CONFIG_IRQ_POLL is disabled");
#endif
#else
		blk_iopoll_init(&eq->core.iop, SHCA_EQ_POLLING_BUDGET, drv_core_eq_poll_handler);
		blk_iopoll_enable(&eq->core.iop);
#endif
	}

	drv_core_trace_id_build();

	ret = drv_core_create_async_eq(dev, &eq->core, param);
	if (unlikely(ret))
		goto end;

	ret = drv_core_eq_enable(&eq->core, &eq->irq_nb);
	if (unlikely(ret))
		drv_core_destroy_async_eq(dev, &eq->core, param->type);

end:
	return ret;
}

STATIC U32 drv_core_async_eq_depth_get(struct shca_core_dev *dev)
{
	U32 eq_depth = 1 << SHCA_CAP_GEN(dev, log_max_aeq_sz);

	CMR_LOG_DEBUG(DEV_BDF(dev), "aeq_depth = %u\n", eq_depth);
	return eq_depth;
}

U64 drv_core_async_io_events_mask_get(struct shca_core_dev *dev)
{
	(void)dev;
	return SHCA_ASYNC_IO_EVENT_MASK;
}

U64 drv_core_async_io_pf1_events_mask_get(struct shca_core_dev *dev)
{
	(void)dev;
	return SHCA_ASYNC_IO_PF1_EVENT_MASK;
}

S32 drv_core_eq_read_io_eqn(struct shca_core_dev *dev, enum drv_core_events_type type, U32 *eqn)
{
	S32 ret = 0;

	if (type >= SHCA_EVENT_TYPE_IO_MAX) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev), "event type invalid, type:%#x, type max:%#x, errno:%d(%pe)\n",
			type, SHCA_EVENT_TYPE_IO_MAX, ret, ERR_PTR(ret));
		goto leave;
	}

	*eqn = drv_core_read_io_eqn(dev, type);

leave:
	return ret;
}

STATIC S32 drv_core_eq_write_io_eqn(struct shca_core_dev *dev, enum drv_core_events_type type, U32 eqn)
{
	S32 ret = 0;

	if (type >= SHCA_EVENT_TYPE_IO_MAX) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev), "event type invalid, type:%#x, type max:%#x, errno:%d(%pe)\n",
			type, SHCA_EVENT_TYPE_IO_MAX, ret, ERR_PTR(ret));
		goto leave;
	}

	drv_core_write_io_eqn(dev, type, eqn);
leave:
	return ret;
}

VOID drv_core_eq_read_cmd_eqn(struct shca_core_dev *dev, U32 *eqn)
{
	*eqn = drv_core_read_io_eqn(dev, SHCA_EVENT_TYPE_CMD);
}

STATIC VOID drv_core_eq_write_cmd_eqn(struct shca_core_dev *dev, U32 eqn)
{
	drv_core_write_io_eqn(dev, SHCA_EVENT_TYPE_CMD, eqn);
}

STATIC S32 drv_core_create_async_eqs(struct shca_core_dev *dev)
{
	S32 i;
	S32 ret;
	U32 eqn;
	U32 aeq_reg;
	U32 after_reg;
	U32 aeq_mgt_reg;
	U32 num_of_aeqs;
	U64 io_event_mask;
	U64 io_pf1_event_mask;
	U32 io_event;
	struct drv_core_eq_table *table = dev->priv.eq_table;

	struct drv_core_eq_param param[SHCA_EQ_TYPE_COMP] = {
		{SHCA_EQ_TYPE_CMD, NULL, SHCA_MAX_COMMANDS_EQE, {0}, SHCA_FUNC_ID_0},
		{SHCA_EQ_TYPE_IO, NULL, drv_core_async_eq_depth_get(dev), {0}, SHCA_FUNC_ID_0},
		{SHCA_EQ_TYPE_IO_PF1, NULL, drv_core_async_eq_depth_get(dev), {0}, SHCA_FUNC_ID_1},
		{SHCA_EQ_TYPE_MGT, NULL, drv_core_async_eq_depth_get(dev), {0}, SHCA_FUNC_ID_0},
	};

	num_of_aeqs = drv_core_get_aeq_irq_num(dev);
	if ((num_of_aeqs == 0) || (num_of_aeqs > SHCA_MAX_AEQ_NUMBER)) {
		ret = -ENOENT;
		CMR_LOG_ERROR(DEV_BDF(dev),
			"get aeq number err, num_of_aeqs:%u, num_of_aeqs range is 1 ~ %d, errno:%d(%pe)\n",
			num_of_aeqs, SHCA_MAX_AEQ_NUMBER, ret, ERR_PTR(ret));
		goto end;
	}

	table->ctrl_irq =
		kcalloc(num_of_aeqs, sizeof(*table->ctrl_irq), GFP_KERNEL);
	if (unlikely(!table->ctrl_irq)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev),
			"async eq irq resource alloc err, num_of_aeqs:%u, sz:%lu, errno:%d(%pe)\n",
			num_of_aeqs, sizeof(*table->ctrl_irq), ret, ERR_PTR(ret));
		goto end;
	}

	ret = drv_core_ctrl_irq_request(dev, table->ctrl_irq);
	if (unlikely(ret <= 0)) {
		CMR_LOG_ERROR(DEV_BDF(dev), "aeq irq res get err, num_of_aeqs:%u, errno:%d(%pe)\n",
			num_of_aeqs, ret, ERR_PTR(ret));
		goto free_irqs;
	}

	if (ret < (S32)num_of_aeqs)
		num_of_aeqs = ret;

	SHCA_NB_INIT(&table->cq_err_nb, drv_core_cq_err_event_notifier, CQ_ERR);
	shca_drv_core_eq_notifier_register(dev, &table->cq_err_nb);

	for (i = 0; i < SHCA_EQ_TYPE_COMP; i++) {
		param[i].irq = table->ctrl_irq[i % num_of_aeqs];
		ret			 = drv_core_setup_async_eq(dev, &table->aeq[i], &param[i],
									   drv_core_eq_type_str(i));
		if (unlikely(ret))
			goto err_setup;

		eqn = table->aeq[i].core.eqn;
		if (i == SHCA_EQ_TYPE_IO) {
			io_event_mask = drv_core_async_io_events_mask_get(dev);
			CMR_LOG_DEBUG(DEV_BDF(dev), "io eq event_mask:%#llx, eqn:%#x\n", io_event_mask, eqn);
			for (io_event = 0; io_event < SHCA_EVENT_TYPE_IO_MAX; io_event++) {
				if (io_event_mask & (1ull << io_event)) {
					ret = drv_core_eq_write_io_eqn(dev, io_event, eqn);
					if (unlikely(ret))
						goto err_eqn_setup;
				}
			}
		} else if (i == SHCA_EQ_TYPE_IO_PF1) {
			io_pf1_event_mask = drv_core_async_io_pf1_events_mask_get(dev);
			CMR_LOG_DEBUG(DEV_BDF(dev), "io pf1 eq event_mask:%#llx, eqn:%#x\n", io_pf1_event_mask, eqn);
			for (io_event = 0; io_event < SHCA_EVENT_TYPE_IO_MAX; io_event++) {
				if (io_pf1_event_mask & (1ull << io_event))
					drv_core_write_io_pf1_eqn(dev, io_event, eqn);
			}
		} else if (i == SHCA_EQ_TYPE_MGT) {
			aeq_reg		= drv_core_read_mgt_eqn(dev);
			aeq_mgt_reg = SHCA_EQN_SHIFT * (SHCA_EQ_TYPE_MGT - i);
			drv_core_write_mgt_eqn(dev, (aeq_reg & ~(SHCA_EQN_MASK << aeq_mgt_reg))
				| (eqn << aeq_mgt_reg));
			after_reg = drv_core_read_mgt_eqn(dev);
			CMR_LOG_DEBUG(DEV_BDF(dev), "mgt eq reg:%#x, after_reg:%#x\n", aeq_reg, after_reg);
		} else {
			CMR_LOG_DEBUG(DEV_BDF(dev), "eq_type = %s\n", drv_core_eq_type_str(i));
		}
	}

	table->num_async_eqs = num_of_aeqs;

	drv_core_cmd_use_events(dev);
	drv_core_eq_write_cmd_eqn(dev, table->aeq[SHCA_EQ_TYPE_CMD].core.eqn);
	CMR_LOG_DEBUG(DEV_BDF(dev), "cmd eq eqn:%#x,\n", table->aeq[SHCA_EQ_TYPE_CMD].core.eqn);
	goto end;

err_eqn_setup:
	drv_core_cleanup_async_eq(dev, &table->aeq[i], drv_core_eq_type_str(i), i);

err_setup:
	if (i != SHCA_EQ_TYPE_CMD) {
		for (i -= 1; i >= SHCA_EQ_TYPE_CMD; --i) {
			drv_core_cleanup_async_eq(dev, &table->aeq[i],
									  drv_core_eq_type_str(i), i);
		}
	}
	shca_drv_core_eq_notifier_unregister(dev, &table->cq_err_nb);
	drv_core_ctrl_irq_release(table->ctrl_irq, num_of_aeqs);

free_irqs:
	kfree(table->ctrl_irq);
	table->ctrl_irq = NULL;
	drv_trace_id_clear();
end:
	return ret;
}

STATIC S32 drv_core_destroy_async_eqs(struct shca_core_dev *dev)
{
	S32 i;
	S32 ret = 0;
	U64 io_event_mask;
	U32 io_event;
	struct drv_core_eq_table *table = dev->priv.eq_table;
	U64 io_pf1_event_mask;

	drv_core_cmd_use_polling(dev);

	for (i = SHCA_EQ_TYPE_MGT; i >= SHCA_EQ_TYPE_CMD; --i) {
		if (i == SHCA_EQ_TYPE_CMD) {
			drv_core_eq_write_cmd_eqn(dev, SHCA_EQN_RESET);
		} else if (i == SHCA_EQ_TYPE_IO) {
			io_event_mask = drv_core_async_io_events_mask_get(dev);
			for (io_event = 0; io_event < SHCA_EVENT_TYPE_IO_MAX; io_event++) {
				if (io_event_mask & (1ull << io_event)) {
					ret = drv_core_eq_write_io_eqn(dev, io_event, SHCA_EQN_RESET);
				}
			}
		} else if (i == SHCA_EQ_TYPE_IO_PF1) {
			io_pf1_event_mask = drv_core_async_io_pf1_events_mask_get(dev);
			for (io_event = 0; io_event < SHCA_EVENT_TYPE_IO_MAX; io_event++) {
				if (io_pf1_event_mask & (1ull << io_event))
					drv_core_write_io_pf1_eqn(dev, io_event, SHCA_EQN_RESET);
			}
		} else {
			drv_core_write_mgt_eqn(dev, SHCA_MGT_EQN_RESET);
		}
		drv_core_cleanup_async_eq(dev, &table->aeq[i], drv_core_eq_type_str(i),
								  i);
	}

	shca_drv_core_eq_notifier_unregister(dev, &table->cq_err_nb);
	drv_core_ctrl_irq_release(table->ctrl_irq, table->num_async_eqs);
	kfree(table->ctrl_irq);
	table->ctrl_irq = NULL;

	return ret;
}

struct drv_core_eq *drv_core_get_async_io_eq(struct shca_core_dev *dev)
{
	return &dev->priv.eq_table->aeq[SHCA_EQ_TYPE_IO].core;
}

void drv_core_eq_synchronize_async_irq(struct shca_core_dev *dev)
{
	synchronize_irq(dev->priv.eq_table->aeq[SHCA_EQ_TYPE_IO].core.irqn);
	synchronize_irq(dev->priv.eq_table->aeq[SHCA_EQ_TYPE_IO_PF1].core.irqn);
}

void drv_core_eq_synchronize_cmd_irq(struct shca_core_dev *dev)
{
	if (likely(dev->priv.eq_table)) {
		synchronize_irq(
			dev->priv.eq_table->aeq[SHCA_EQ_TYPE_CMD].core.irqn);
	}
}

STATIC void drv_core_comp_irqs_release(struct shca_core_dev *dev)
{
	struct drv_core_eq_table *table = dev->priv.eq_table;

	drv_core_irq_vectors_release(table->comp_irqs, table->num_comp_eqs);
	kfree(table->comp_irqs);
	table->comp_irqs = NULL;
}

STATIC S32 drv_core_comp_irqs_request(struct shca_core_dev *dev)
{
	U32 i;
	S32 ret;
	U16 *cpus;
	U32 ncomp_eqs;
	struct drv_core_eq_table *table = dev->priv.eq_table;

	ncomp_eqs = drv_core_get_ceq_irq_num(dev);
	if ((ncomp_eqs == 0) || (ncomp_eqs > SHCA_MAX_CEQ_NUMBER)) {
		ret = -ENOENT;
		CMR_LOG_ERROR(DEV_BDF(dev), "invalid number of ceq, ncomp_eqs:%u, errno:%d(%pe)\n",
			ncomp_eqs, ret, ERR_PTR(ret));
		goto end;
	}

	table->comp_irqs =
		kcalloc(ncomp_eqs, sizeof(*table->comp_irqs), GFP_KERNEL);
	if (unlikely(!table->comp_irqs)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "irq have no memory, sz %lu, errno:%d(%pe)\n",
			sizeof(*table->comp_irqs), ret, ERR_PTR(ret));
		goto end;
	}

	cpus = kcalloc(ncomp_eqs, sizeof(*cpus), GFP_KERNEL);
	if (unlikely(!cpus)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "cpuid have no memory, sz %lu, errno:%d(%pe)\n",
			sizeof(*cpus), ret, ERR_PTR(ret));
		goto free_irqs;
	}

	for (i = 0; i < ncomp_eqs; i++)
		cpus[i] = cpumask_local_spread(i, dev->priv.numa_node);

	ret = drv_core_irqs_vectors_request(dev, cpus, ncomp_eqs, table->comp_irqs);
	kfree(cpus);
	cpus = NULL;
	if (unlikely(ret < 0)) {
		CMR_LOG_ERROR(DEV_BDF(dev),
			"get eq irq resource failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto free_irqs;
	}

	goto end;

free_irqs:
	kfree(table->comp_irqs);
	table->comp_irqs = NULL;

end:
	return ret;
}

STATIC void drv_core_destroy_comp_eqs(struct shca_core_dev *dev)
{
	struct drv_core_eq_table *table = dev->priv.eq_table;
	struct drv_core_eq_comp *eq;
	struct drv_core_eq_comp *n;

	list_for_each_entry_safe(eq, n, &table->comp_eqs_list, list) {
		drv_core_eq_disable(&eq->core, &eq->irq_nb);
		drv_core_trace_id_build();
		drv_core_destroy_unmap_eq(dev, &eq->core, SHCA_EQ_TYPE_COMP);
		list_del(&eq->list);
		tasklet_disable(&eq->tasklet_ctx.task);
		kfree(eq);
		eq = NULL;
	}
	drv_core_comp_irqs_release(dev);
	drv_trace_id_clear();
}

STATIC U32 drv_core_comp_eq_depth_get(struct shca_core_dev *dev)
{
	U32 eq_depth = 1 << SHCA_CAP_GEN(dev, log_max_ceq_sz);

	CMR_LOG_DEBUG(DEV_BDF(dev), "ceq_depth = %u\n", eq_depth);
	return eq_depth;
}

STATIC S32 drv_core_create_comp_eqs(struct shca_core_dev *dev)
{
	S32 i;
	U32 nent = drv_core_comp_eq_depth_get(dev);
	S32 ncomp_eqs;
	S32 ret = 0;
	struct drv_core_eq_comp *eq;
	struct drv_core_eq_table *table = dev->priv.eq_table;
	struct drv_core_eq_param param;

	ncomp_eqs = drv_core_comp_irqs_request(dev);
	if (unlikely(ncomp_eqs < 0)) {
		ret = ncomp_eqs;
		goto end;
	}

	INIT_LIST_HEAD(&table->comp_eqs_list);

	for (i = 0; i < ncomp_eqs; i++) {
		drv_core_trace_id_build();

		eq = kzalloc_node(sizeof(*eq), GFP_KERNEL, dev->priv.numa_node);
		if (unlikely(!eq)) {
			ret = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(dev),
				"eq res alloc err, sz:%lu, errno:%d(%pe)\n", sizeof(*eq), ret, ERR_PTR(ret));
			goto clean;
		}

		INIT_LIST_HEAD(&eq->tasklet_ctx.list);
		INIT_LIST_HEAD(&eq->tasklet_ctx.process_list);
		spin_lock_init(&eq->tasklet_ctx.lock);

#if defined(SHCA_HAVE_TASKLET_SETUP)
		tasklet_setup(&eq->tasklet_ctx.task, drv_core_cq_tasklet_cb);
#else
		tasklet_init(&eq->tasklet_ctx.task, drv_core_cq_tasklet_cb,
					 (ULong)&eq->tasklet_ctx);
#endif

		eq->irq_nb.notifier_call = drv_core_eq_comp_intr;

		memset(&param, 0, sizeof(param));
		param.irq  = table->comp_irqs[i];
		param.type = SHCA_EQ_TYPE_COMP;
		param.nent = nent;

		ret = drv_core_create_eq(dev, &eq->core, &param);
		if (unlikely(ret))
			goto clean_eq;

		ret = drv_core_eq_enable(&eq->core, &eq->irq_nb);
		if (unlikely(ret)) {
			drv_core_destroy_unmap_eq(dev, &eq->core, SHCA_EQ_TYPE_COMP);
			goto clean_eq;
		}

		list_add_tail(&eq->list, &table->comp_eqs_list);
	}

	table->num_comp_eqs = ncomp_eqs;

	goto end;

clean_eq:
	kfree(eq);
	eq = NULL;

clean:
	drv_core_destroy_comp_eqs(dev);

end:
	drv_trace_id_clear();
	return ret;
}

S32 shca_drv_core_vector2eqn(struct shca_core_dev *dev, S32 vector, S32 *eqn,
							 U8 pf_id)
{
	struct drv_core_eq_table *table = dev->priv.eq_table;
	struct drv_core_eq_comp *eq;
	struct drv_core_eq_comp *n;
	U32 adjust_vector = 0;
	U32 irqn		  = 0;
	S32 ret			  = -ENOENT;

	adjust_vector = vector;

	if (pf_id) {
		if (dev->ido_enable) {
			adjust_vector = vector + (table->num_comp_eqs >> 1);
		} else {
			ret = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(dev),
				"device IDO needs to be enabled when PF1 is used, pf_id=%u, dev->ido_enable=%u, errno:%d(%pe)\n",
				pf_id, dev->ido_enable, ret, ERR_PTR(ret));
			goto end;
		}
	}

	irqn = table->comp_irqs[adjust_vector]->irqn;

	list_for_each_entry_safe(eq, n, &table->comp_eqs_list, list) {
		if (eq->core.irqn == irqn) {
			*eqn = eq->core.eqn;
			ret = 0;
			break;
		}
	}

	CMR_LOG_DEBUG(DEV_BDF(dev), "pf_id=%u vector=%d adjust_vector = %u irqn %u, eqn:%#x\n",
				pf_id, vector, adjust_vector, irqn, *eqn);
end:
	return ret;
}
EXPORT_SYMBOL(shca_drv_core_vector2eqn);

U32 shca_drv_core_comp_vectors_count(struct shca_core_dev *dev)
{
	return dev->priv.eq_table->num_comp_eqs;
}
EXPORT_SYMBOL(shca_drv_core_comp_vectors_count);

void drv_core_eq_free_irqs(struct shca_core_dev *dev)
{
	struct drv_core_eq_table *table = dev->priv.eq_table;

	mutex_lock(&table->lock);
	drv_core_irqs_init_destory(dev);
	mutex_unlock(&table->lock);
}

S32 drv_core_eq_table_create(struct shca_core_dev *dev)
{
	S32 ret;

	ret = drv_core_create_async_eqs(dev);
	if (ret != 0)
		goto end;

	ret = drv_core_create_comp_eqs(dev);
	if (ret != 0)
		goto err_comp_eqs;

	goto end;

err_comp_eqs:
	drv_core_destroy_async_eqs(dev);

end:
	return ret;
}

void drv_core_eq_table_destroy(struct shca_core_dev *dev)
{
	drv_core_destroy_comp_eqs(dev);
	drv_core_destroy_async_eqs(dev);
}

S32 drv_core_eq_table_init(struct shca_core_dev *dev)
{
	S32 i;
	S32 ret = 0;
	struct drv_core_eq_table *eq_table;

	eq_table =
		kvzalloc_node(sizeof(*eq_table), GFP_KERNEL, dev->priv.numa_node);
	if (unlikely(!eq_table)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "eq table alloc failed, sz:%lu, errno:%d(%pe)\n",
			sizeof(*eq_table), ret, ERR_PTR(ret));
		goto end;
	}

	dev->priv.eq_table = eq_table;
	drv_core_eq_debugfs_init(dev);
	mutex_init(&eq_table->lock);
	for (i = 0; i < SHCA_EVENT_TYPE_MAX; i++)
		ATOMIC_INIT_NOTIFIER_HEAD(&eq_table->nh[i]);

end:
	return ret;
}

void drv_core_eq_table_cleanup(struct shca_core_dev *dev)
{
	drv_core_eq_debugfs_cleanup(dev);
	mutex_destroy(&dev->priv.eq_table->lock);
	kvfree(dev->priv.eq_table);
	dev->priv.eq_table = NULL;
}
