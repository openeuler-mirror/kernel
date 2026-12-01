// SPDX-License-Identifier: GPL-2.0-only

#include <rdma/ib_umem.h>
#include <rdma/ib_user_verbs.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/bug.h>
#include <linux/stddef.h>
#include <rdma/uverbs_ioctl.h>
#include <linux/atomic.h>
#include "cmr/shca_ib_abi.h"
#include "shca_drv_ib_qp.h"
#include "shca_drv_ib.h"
#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_driver.h"
#include "shca_drv_ib_gsi.h"
#include "shca_drv_core_icm.h"
#include "shca_define.h"
#include "shca_ifc_hw.h"
#include "shca_traceid.h"
#include "shca_drv_inject.h"
#include <linux/delay.h>

int g_shca_ib_qpc_force_PA_enable = SHCA_FALSE;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(qpc_force_PA_enable, g_shca_ib_qpc_force_PA_enable, int, 0400);
MODULE_PARM_DESC(qpc_force_PA_enable, "qpc_force_PA_enable.  1 - qpc buffer PA mode force enable,"
				"0 - qpc buffer PA mode and PBL mode selective. default 1");
#endif

STATIC int g_shca_ib_sig_enable;
module_param_named(check_wqe_enable, g_shca_ib_sig_enable, int, 0400);
MODULE_PARM_DESC(check_wqe_enable, "turn on/off check wqe. 0 - turn off check wqe, 1 - turn on check wqe. default 0");

#ifndef IB_QP_ATTR_STANDARD_BITS
#define IB_QP_ATTR_STANDARD_BITS (GENMASK(20, 0))
#endif

CONST S8 *drv_ib_qp_type2str(enum ib_qp_type qp_type)
{
	CONST S8 *type_str;

	switch (qp_type) {
	case IB_QPT_SMI:
		type_str = "IB_QPT_SMI";
		break;
	case SHCA_IB_QPT_HW_GSI:
	case IB_QPT_GSI:
		type_str = "IB_QPT_GSI";
		break;
	case IB_QPT_RC:
		type_str = "IB_QPT_RC";
		break;
	case IB_QPT_UD:
		type_str = "IB_QPT_UD";
		break;
	default:
		type_str = "IB_QPT_NOSUPP";
	}

	return type_str;
}

STATIC CONST S8 *shca_qp_type2str(enum shca_qp_type type)
{
	CONST S8 *type_str;

	switch (type) {
	case SHCA_QP_ST_RC:
		type_str = "SHCA_QP_ST_RC";
		break;
	case SHCA_QP_ST_UD:
		type_str = "SHCA_QP_ST_UD";
		break;
	case SHCA_QP_ST_QP0:
		type_str = "SHCA_QP_ST_QP0(SMI)";
		break;
	case SHCA_QP_ST_QP1:
		type_str = "SHCA_QP_ST_QP1(GSI)";
		break;
	default:
		type_str = "SHCA_QP_ST_NOSUPP";
	}

	return type_str;
}

CONST S8 *drv_ib_qp_state2str(enum ib_qp_state state)
{
	CONST S8 *type_str;

	switch (state) {
	case IB_QPS_RESET:
		type_str = "IB_QPS_RESET";
		break;
	case IB_QPS_INIT:
		type_str = "IB_QPS_INIT";
		break;
	case IB_QPS_RTR:
		type_str = "IB_QPS_RTR";
		break;
	case IB_QPS_RTS:
		type_str = "IB_QPS_RTS";
		break;
	case IB_QPS_SQE:
		type_str = "IB_QPS_SQE";
		break;
	case IB_QPS_ERR:
		type_str = "IB_QPS_ERR";
		break;
	case IB_QPS_SQD:
		fallthrough;
	default:
		type_str = "IB_QPS_NOSUPP";
	}

	return type_str;
}

STATIC CONST S8 *shca_qp_state2str(enum shca_qp_state state)
{
	CONST S8 *type_str;

	switch (state) {
	case SHCA_QP_STATE_RST:
		type_str = "SHCA_QP_STATE_RST";
		break;
	case SHCA_QP_STATE_INIT:
		type_str = "SHCA_QP_STATE_INIT";
		break;
	case SHCA_QP_STATE_RTR:
		type_str = "SHCA_QP_STATE_RTR";
		break;
	case SHCA_QP_STATE_RTS:
		type_str = "SHCA_QP_STATE_RTS";
		break;
	case SHCA_QP_STATE_SQE:
		type_str = "SHCA_QP_STATE_SQE";
		break;
	case SHCA_QP_STATE_ERR:
		type_str = "SHCA_QP_STATE_ERR";
		break;
	default:
		type_str = "SHCA_QP_STATE_NOSUPP";
	}

	return type_str;
}

#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
STATIC VOID drv_ib_destroy_qp(struct shca_ib_dev *dev, struct shca_ib_qp *qp, struct ib_udata *udata)
#else
STATIC VOID drv_ib_destroy_qp(struct shca_ib_dev *dev, struct shca_ib_qp *qp, struct ib_pd *pd)
#endif
{
#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
	struct shca_ib_ucontext *context = rdma_udata_to_drv_context(udata, struct shca_ib_ucontext, ibucontext);

	if (udata) {
		shca_drv_ib_db_unmap_user(context, &qp->db);
		if (qp->trans_qp.base.ubuffer.umem)
			ib_umem_release(qp->trans_qp.base.ubuffer.umem);
		goto out;
	}
#else
	struct shca_ib_ucontext *context = NULL;

	if (pd->uobject) {
		context = to_sucontext(pd->uobject->context);

		if (context) {
			shca_drv_ib_db_unmap_user(context, &qp->db);
			if (qp->trans_qp.base.ubuffer.umem)
				ib_umem_release(qp->trans_qp.base.ubuffer.umem);
			goto out;
		}
	}
#endif

	DRV_IB_KVFREE(qp->sq.wqe_head);
	DRV_IB_KVFREE(qp->sq.w_list);
	DRV_IB_KVFREE(qp->sq.wrid);
	DRV_IB_KVFREE(qp->sq.wr_data);
	DRV_IB_KVFREE(qp->rq.wrid);
	if (qp->db.db)
		shca_drv_ib_db_free(dev->core_dev, &qp->db);

	if (qp->buf.frags)
		shca_drv_core_frag_buf_free(dev->core_dev, &qp->buf);
out:
	return;
}

STATIC VOID drv_ib_get_cqs(enum ib_qp_type qp_type, struct ib_cq *ib_send_cq, struct ib_cq *ib_recv_cq,
						   struct shca_ib_cq **send_cq, struct shca_ib_cq **recv_cq)
{
	switch (qp_type) {
	case IB_QPT_SMI:
	case SHCA_IB_QPT_HW_GSI:
	case IB_QPT_RC:
	case IB_QPT_UD:
		*send_cq = ib_send_cq ? to_sib_cq(ib_send_cq) : NULL;
		*recv_cq = ib_recv_cq ? to_sib_cq(ib_recv_cq) : NULL;
		break;
	default:
		*send_cq = NULL;
		*recv_cq = NULL;
		break;
	}
}

STATIC VOID shca_ib_lock_cqs(struct shca_ib_cq *send_cq, struct shca_ib_cq *recv_cq) __acquires(&send_cq->lock)
	__acquires(&recv_cq->lock)
{
	if (send_cq) {
		if (recv_cq) {
			if (send_cq->scq.cqn < recv_cq->scq.cqn) {
				spin_lock(&send_cq->lock);
				spin_lock_nested(&recv_cq->lock, SINGLE_DEPTH_NESTING);
			} else if (send_cq->scq.cqn == recv_cq->scq.cqn) {
				spin_lock(&send_cq->lock);
				__acquire(&recv_cq->lock);
			} else {
				spin_lock(&recv_cq->lock);
				spin_lock_nested(&send_cq->lock, SINGLE_DEPTH_NESTING);
			}
		} else {
			spin_lock(&send_cq->lock);
			__acquire(&recv_cq->lock);
		}
	} else if (recv_cq) {
		spin_lock(&recv_cq->lock);
		__acquire(&send_cq->lock);
	} else {
		__acquire(&send_cq->lock);
		__acquire(&recv_cq->lock);
	}
}

STATIC VOID shca_ib_unlock_cqs(struct shca_ib_cq *send_cq, struct shca_ib_cq *recv_cq) __releases(&send_cq->lock)
	__releases(&recv_cq->lock)
{
	if (send_cq) {
		if (recv_cq) {
			if (send_cq->scq.cqn < recv_cq->scq.cqn) {
				spin_unlock(&recv_cq->lock);
				spin_unlock(&send_cq->lock);
			} else if (send_cq->scq.cqn == recv_cq->scq.cqn) {
				__release(&recv_cq->lock);
				spin_unlock(&send_cq->lock);
			} else {
				spin_unlock(&send_cq->lock);
				spin_unlock(&recv_cq->lock);
			}
		} else {
			__release(&recv_cq->lock);
			spin_unlock(&send_cq->lock);
		}
	} else if (recv_cq) {
		__release(&send_cq->lock);
		spin_unlock(&recv_cq->lock);
	} else {
		__release(&recv_cq->lock);
		__release(&send_cq->lock);
	}
}

STATIC VOID drv_ib_debug_print_qpc(struct shca_core_dev *core_dev, U32 qpn, struct shca_ifc_qpc *qpc)
{
	CMR_LOG_DEBUG(
		DEV_BDF(core_dev),
		"(qpn:%#x) icm_context write.\n QPC:\n \"pf_id\":%u\n \"qp_type\":%u(%s)\n \"qp_state\":%u(%s)\n"
		" \"pd\":%#x\n \"ack_mode\":%u\n \"block_lb_mc\":%u\n \"log_sq_size\":%u\n"
		" \"log_rq_stride\":%u\n \"log_rq_size\":%u\n \"log_msg_max\":%u\n \"PMTU\":%u\n"
		" \"rq_lwm\":%u\n \"tph_st\":%u\n \"payload_wr_th\":%u\n"
		" \"payload_wr_ph\":%u\n \"payload_rd_th\":%u\n \"payload_rd_ph\":%u\n"
		" \"wqe_rd_th\":%u\n \"wqe_rd_ph\":%u\n \"rqe_rd_th\":%u\n \"rqe_rd_ph\":%u\n \"wq_signature\":%u\n"
		" \"remote_qpn\":%#x\n"
		" \"log_page_size\":%u\n \"pkey_index\":%#x\n \"fl\":%u\n \"DLID\":%#x\n \"mlid\":%u\n"
		" \"stat_rate\":%u\n \"log_rtm\":%u\n \"src_addr_index\":%u\n \"ack_timeout\":%u\n \"local_qpn\":%u\n"
		" \"cur_retry_count\":%u\n \"cur_rnr_retry\":%u\n \"rnr_retry_num\":%u\n \"tmo_retry_num\":%u\n"
		" \"log_sra_max\":%u\n \"log_ack_req_freq\":%u\n \"lport_num\":%u\n \"sl\":%u\n \"vl\":%u\n"
		" \"page_offset\":%u\n \"log_rra_max\":%u\n \"send_start_psn\":%#x\n"
		" \"min_rnr_nak\":%u\n \"cqn_rcv\":%#x\n \"dbr_addr\":%#llx\n \"q_key\":%#x\n"
		" \"srqn\":%#x\n \"rq_type\":%u\n \"cqn_snd\":%#x\n \"comm_set\":%u\n \"mirror_qp\":%u\n"
		" \"rcv_start_psn\":%#x\n \"pbl_pointer\":%#llx\n \"wq_access_mode\":%u\n",
		qpn, qpc->pf_id, qpc->qp_type, shca_qp_type2str(qpc->qp_type), qpc->qp_state,
		shca_qp_state2str(qpc->qp_state), qpc->pd, qpc->ack_mode, qpc->block_lb_mc, qpc->log_sq_size,
		qpc->log_rq_stride, qpc->log_rq_size, qpc->log_msg_max, qpc->PMTU, qpc->rq_lwm, qpc->tph_st,
		qpc->payload_wr_th, qpc->payload_wr_ph, qpc->payload_rd_th, qpc->payload_rd_ph, qpc->wqe_rd_th,
		qpc->wqe_rd_ph, qpc->rqe_rd_th, qpc->rqe_rd_ph, qpc->wq_signature, qpc->remote_qpn, qpc->log_page_size,
		qpc->pkey_index, qpc->fl, qpc->DLID, qpc->mlid, qpc->stat_rate, qpc->log_rtm, qpc->src_addr_index,
		qpc->ack_timeout, qpc->local_qpn, qpc->cur_retry_count, qpc->cur_rnr_retry, qpc->rnr_retry_num,
		qpc->tmo_retry_num, qpc->log_sra_max, qpc->log_ack_req_freq, qpc->lport_num, qpc->sl, qpc->vl,
		qpc->page_offset, qpc->log_rra_max, qpc->send_start_psn, qpc->min_rnr_nak, qpc->cqn_rcv, qpc->dbr_addr,
		qpc->q_key, qpc->srqn, qpc->rq_type, qpc->cqn_snd, qpc->comm_set, qpc->mirror_qp, qpc->rcv_start_psn,
		qpc->pbl_pointer, qpc->wq_access_mode);
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x) raw date\n", qpn);
	LOG_DEBUG_DATA_DUMP(qpc, sizeof(*qpc), "qpc hex data");
}

STATIC VOID drv_ib_qp_fill_db_cfg(U8 opcode, struct shca_ifc_qp_write_ctx *write_ctx)
{
	struct shca_ifc_db_cfg *db_cfg = &write_ctx->db_cfg;
	struct shca_ifc_qpc *qpc	   = &write_ctx->qpc;

	db_cfg->qp_state = qpc->qp_state;
	db_cfg->qp_type	 = qpc->qp_type;

	if (opcode == SHCA_CMD_OP_CREATE_QP || opcode == SHCA_CMD_OP_2RST_QP)
		db_cfg->qp_vld = 0;
	else
		db_cfg->qp_vld = 1;

	if (db_cfg->qp_type == SHCA_QP_ST_UD || db_cfg->qp_type == SHCA_QP_ST_QP1) {
		db_cfg->vl_vld = 0;
	} else {
		db_cfg->vl_vld	  = 1;
		db_cfg->pf_id	  = qpc->pf_id;
		db_cfg->sl		  = qpc->sl;
		db_cfg->port	  = qpc->lport_num;
		db_cfg->stat_rate = qpc->stat_rate;
	}
}

STATIC S32 drv_ib_modify_qp_to_err(struct shca_ib_dev *dev, struct shca_core_qp *core_qp)
{
	S32 err;
	U32 qpn = core_qp->qpn;
	struct shca_core_dev *core_dev = dev->core_dev;
	struct shca_ifc_rewrite_qpc_in *qpc_in;
	struct shca_ifc_rewrite_qpc_out *qpc_out;

	qpc_in = kmalloc(sizeof(*qpc_in), GFP_KERNEL);
	qpc_out = kmalloc(sizeof(*qpc_out), GFP_KERNEL);
	if (unlikely(!qpc_in || !qpc_out)) {
		err = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"qpc_in or qpc_out alloc failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto out;
	}

	memset(qpc_in, 0, sizeof(*qpc_in));
	memcpy(&qpc_in->write_ctx.qpc, &core_qp->qpc, sizeof(qpc_in->write_ctx.qpc));

	drv_ib_cmr_trace_id_gen();

	qpc_in->write_ctx.qpc.qp_state	= SHCA_QP_STATE_ERR;
	qpc_in->write_ctx.qp_state_trans = SHCA_QP_STATE_2ERR;
	drv_ib_qp_fill_db_cfg(SHCA_CMD_OP_2ERR_QP, &qpc_in->write_ctx);
	drv_ib_debug_print_qpc(core_dev, core_qp->qpn, &qpc_in->write_ctx.qpc);
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "[Start]context_rewrite to err. qpn:%#x\n", core_qp->qpn);
	err = shca_icm_context_rewrite(core_dev, SHCA_CONTEXT_TYPE_QP, qpn,
			(void *)&qpc_in->write_ctx, (void *)qpc_out);
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "[End]context_rewrite to err. qpn:%#x\n", core_qp->qpn);
	if (err < 0) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(qpn:%#x)modify qp to err failed, errno:%d(%pe)\n", qpn, err, ERR_PTR(err));
		goto out;
	}

	memcpy(&core_qp->qpc, &qpc_out->qpc, sizeof(core_qp->qpc));

out:
	kfree(qpc_in);
	qpc_in = NULL;

	kfree(qpc_out);
	qpc_out = NULL;
	return err;
}

STATIC VOID shca_core_put_rsc(struct shca_core_rsc_common *common)
{
	if (refcount_dec_and_test(&common->refcount))
		complete(&common->free);
}

STATIC VOID drv_ib_destroy_resource_common(struct shca_ib_dev *dev, struct shca_core_qp *qp)
{
	struct shca_ib_qp_table *table = &dev->qp_table;
	ULong flags					   = 0;

	spin_lock_irqsave(&table->lock, flags);
	radix_tree_delete(&table->tree, (qp->qpn | (qp->common.res_type << SHCA_SKIP_QPN_HIGH_BIT)));
	spin_unlock_irqrestore(&table->lock, flags);
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "qpn:%#x radix_tree_delete\n", qp->qpn);

	shca_core_put_rsc((struct shca_core_rsc_common *)qp);
	wait_for_completion(&qp->common.free);
}

STATIC BOOL drv_ib_is_qp0(enum ib_qp_type qp_type)
{
	return qp_type == IB_QPT_SMI;
}

STATIC BOOL drv_ib_is_sqp(enum ib_qp_type qp_type)
{
	return drv_ib_is_qp0(qp_type) || drv_ib_is_qp1(qp_type);
}

STATIC VOID drv_ib_qp_gsi_smi_inner_qpn(struct shca_ib_qp *qp)
{

	switch (qp->type) {
	case IB_QPT_SMI:
		qp->trans_qp.base.qp.qpn = SHCA_SMI_QP0;
		break;
	case IB_QPT_GSI:
	case SHCA_IB_QPT_HW_GSI:
		qp->trans_qp.base.qp.qpn = SHCA_GSI_QP1;
		break;
	default:
		break;
	}
}

STATIC U32 drv_ib_qp_gsi_smi_outer_qpn(U32 qp_type, U32 origin_qpn)
{
	U32 outer_qpn = SHCA_IB_QPN_INVAL;

	if (drv_ib_is_qp0(qp_type))
		outer_qpn = SHCA_IB_QPN_0;
	else if (drv_ib_is_qp1(qp_type))
		outer_qpn = SHCA_IB_QPN_1;
	else
		outer_qpn = origin_qpn;

	return outer_qpn;
}

STATIC S32 to_shca_qp_st(enum ib_qp_type type)
{
	switch (type) {
	case IB_QPT_RC:
		return SHCA_QP_ST_RC;
	case IB_QPT_UD:
		return SHCA_QP_ST_UD;
	case IB_QPT_SMI:
		return SHCA_QP_ST_QP0;
	case SHCA_IB_QPT_HW_GSI:
		return SHCA_QP_ST_QP1;
	default:
		return 0;
	}
}

STATIC S32 shca_core_destroy_qp(struct shca_ib_dev *dev, struct shca_ib_qp *qp)
{
	S32 ret							= 0;
	BOOL is_special_qp				= SHCA_FALSE;
	struct shca_core_qp *core_qp	= &qp->trans_qp.base.qp;
	struct shca_core_dev *core_dev	= dev->core_dev;

	drv_ib_destroy_resource_common(dev, core_qp);
	is_special_qp = drv_ib_is_sqp(qp->type);

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "is_special_qp:%u, %s, qpn:%#x\n", is_special_qp,
				  drv_ib_qp_type2str(qp->type), core_qp->qpn);

	INJECT_START(dev->core_dev, "destroy_qpc_fail", &ret)
	ret = shca_icm_context_destroy(core_dev, SHCA_CONTEXT_TYPE_QP, core_qp->qpn);
	INJECT_END;
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"qp icm context destroy failed. qpn:%#x, errno:%d(%pe)\n",
			core_qp->qpn, ret, ERR_PTR(ret));
	}

	if (core_qp->pbl_flag)
		shca_icm_pbl_free(core_dev, core_qp->pbl_index, core_qp->pbl_count);

	if (likely(!is_special_qp))
		shca_icm_context_num_put(core_dev, SHCA_CONTEXT_TYPE_QP, core_qp->qpn);

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x)release ctx and pbl end, ret:%d.\n",
				  core_qp->qpn, ret);
	return ret;
}

#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
STATIC VOID drv_ib_destroy_qp_common(struct shca_ib_dev *dev,
									struct shca_ib_qp *qp,
									struct ib_udata *udata)
#else
STATIC VOID drv_ib_destroy_qp_common(struct shca_ib_dev *dev,
									struct shca_ib_qp *qp,
									struct ib_pd *pd)
#endif
{
	struct shca_ib_cq *send_cq;
	struct shca_ib_cq *recv_cq;
	struct shca_ib_qp_base *base = &qp->trans_qp.base;
	ULong flags;
	S32 err						   = 0;
	U32 qpn						   = base->qp.qpn;
	struct shca_core_dev *core_dev = dev->core_dev;

	if (unlikely(qp->enable_sniffer)) {
		err = shca_drv_ib_ibdump_qp_disable(dev, qp->ibqp.port, qpn);
		if (err) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"ibdump qp disable failed, qpn:%#x, errno:%d(%pe)\n",
				qpn, err, ERR_PTR(err));
		}
	}

	drv_ib_get_cqs(qp->type, qp->ibqp.send_cq, qp->ibqp.recv_cq, &send_cq, &recv_cq);

	spin_lock_irqsave(&dev->reset_flow_resource_lock, flags);
	shca_ib_lock_cqs(send_cq, recv_cq);
	list_del(&qp->qps_list);
	if (send_cq)
		list_del(&qp->cq_send_list);
	if (recv_cq)
		list_del(&qp->cq_recv_list);

#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
		if (!udata) {
			drv_ib_cq_clean(recv_cq, qpn, qp->ibqp.srq ? to_srq(qp->ibqp.srq) : NULL);
			if (send_cq != recv_cq)
				drv_ib_cq_clean(send_cq, qpn, NULL);
		}
#else
	if (!pd->uobject) {
		drv_ib_cq_clean(recv_cq, qpn, qp->ibqp.srq ? to_srq(qp->ibqp.srq) : NULL);
		if (send_cq != recv_cq)
			drv_ib_cq_clean(send_cq, qpn, NULL);
	}

#endif

	shca_ib_unlock_cqs(send_cq, recv_cq);
	spin_unlock_irqrestore(&dev->reset_flow_resource_lock, flags);

	drv_ib_debug_qp_delete(dev->core_dev, &qp->trans_qp.base.qp);
#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
	if (udata) {
		if (base->ubuffer.umem) {
			drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
										  CMR_RSC_USER_SIZE_QP+sizeof(*qp), (U32)base->ubuffer.umem->length,
										  qp->trans_qp.base.qp.pbl_count);
		} else {
			drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
										  CMR_RSC_USER_SIZE_QP+sizeof(*qp), 0, 0);
		}
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP, CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*qp),
									  qp->buf.size, base->qp.pbl_count);
	}
#else
	if (pd->uobject) {
		if (base->ubuffer.umem) {
			drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
										  CMR_RSC_USER_SIZE_QP+sizeof(*qp), (U32)base->ubuffer.umem->length,
										  qp->trans_qp.base.qp.pbl_count);
		} else {
			drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
										  CMR_RSC_USER_SIZE_QP+sizeof(*qp), 0, 0);
		}
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP, CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*qp),
									  qp->buf.size, base->qp.pbl_count);
	}

#endif
	shca_core_destroy_qp(dev, qp);
#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
	drv_ib_destroy_qp(dev, qp, udata);
#else
	drv_ib_destroy_qp(dev, qp, pd);
#endif
}

STATIC struct shca_core_rsc_common *shca_core_get_rsc(struct shca_ib_qp_table *table, U32 rsn)
{
	struct shca_core_rsc_common *common;
	ULong flags;

	spin_lock_irqsave(&table->lock, flags);
	common = radix_tree_lookup(&table->tree, rsn);
	if (common)
		refcount_inc(&common->refcount);
	spin_unlock_irqrestore(&table->lock, flags);

	return common;
}

#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
S32 shca_ib_destroy_qp(struct ib_qp *qp, struct ib_udata *udata)
#else
S32 shca_ib_destroy_qp(struct ib_qp *qp)
#endif
{
	struct shca_ib_dev *dev		   = to_dev(qp->device);
	struct shca_ib_qp *sqp		   = to_qp(qp);
	S32 err						   = 0;
	struct shca_core_dev *core_dev = dev->core_dev;

	drv_ib_cmr_trace_id_gen();

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x), %s, %s\n", qp->qp_num, drv_ib_qp_type2str(qp->qp_type),
				  drv_ib_qp_state2str(sqp->state));

	if (sqp->type == IB_QPT_GSI) {
		err = shca_ib_destroy_gsi(sqp);
		goto out;
	}

	drv_ib_qp_gsi_smi_inner_qpn(sqp);

#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
	drv_ib_destroy_qp_common(dev, sqp, udata);
#else
	drv_ib_destroy_qp_common(dev, sqp, qp->pd);
#endif

	INJECT_START(dev->core_dev, "destroy_qp_fail", &err)
	INJECT_END;
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "qp destroy success, qpn:%#x ret:%d\n",
		sqp->trans_qp.base.qp.qpn, err);

#ifndef HAVE_CREATE_QP_HAS_PARAM_IBQP
	kfree(sqp);
#endif

out:

	return err;
}

STATIC enum shca_qp_state to_shca_state(enum ib_qp_state state)
{
	switch (state) {
	case IB_QPS_RESET:
		return SHCA_QP_STATE_RST;
	case IB_QPS_INIT:
		return SHCA_QP_STATE_INIT;
	case IB_QPS_RTR:
		return SHCA_QP_STATE_RTR;
	case IB_QPS_RTS:
		return SHCA_QP_STATE_RTS;
	case IB_QPS_SQE:
		return SHCA_QP_STATE_SQE;
	case IB_QPS_ERR:
		return SHCA_QP_STATE_ERR;
	default:
		return -1;
	}
}

STATIC BOOL drv_ib_qp_has_rq(struct ib_qp_init_attr *attr)
{
	BOOL has = SHCA_TRUE;

	if (attr->srq || !attr->cap.max_recv_wr)
		has = SHCA_FALSE;
	return has;
}

STATIC S32 drv_ib_set_rq_size(struct shca_ib_dev *dev, struct ib_qp_cap *cap, S32 has_rq, struct shca_ib_qp *qp,
							  struct shca_ib_create_qp *ucmd)
{
	S32 wqe_size				   = 0;
	S32 wq_size					   = 0;
	S32 ret						   = 0;
	struct shca_core_dev *core_dev = dev->core_dev;

	if (cap->max_recv_wr > (U32)(1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"max_recv_wr invalid, max_recv_wr:%d, max_qp_sz:%d, errno:%d(%pe)\n",
			cap->max_recv_wr, 1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz), ret, ERR_PTR(ret));
		goto out;
	}

	if (!has_rq) {
		qp->rq.max_gs	  = 0;
		qp->rq.wqe_cnt	  = 0;
		qp->rq.wqe_shift  = 0;
		cap->max_recv_wr  = 0;
		cap->max_recv_sge = 0;
	} else {
		if (ucmd) {
			qp->rq.wqe_cnt = ucmd->rq_wqe_count;
			if (check_shl_overflow(1, (S32)ucmd->rq_wqe_shift, &wqe_size) ||
				wqe_size < (S32)sizeof(struct shca_wqe_data_seg) ||
				wqe_size > SHCA_CAP_GEN(core_dev, max_wqe_sz_rq)) {
				ret = -EINVAL;
				CMR_LOG_ERROR(DEV_BDF(core_dev),
					"rq_wqe_shift invalid, rq_wqe_shift:%u, wqe_size:%d, valid:[%zu, %d], errno:%d(%pe)\n",
					ucmd->rq_wqe_shift, wqe_size, sizeof(struct shca_wqe_data_seg),
					SHCA_CAP_GEN(core_dev, max_wqe_sz_rq), ret, ERR_PTR(ret));
				goto out;
			}
			qp->rq.wqe_shift = ucmd->rq_wqe_shift;
		} else {
			wqe_size = cap->max_recv_sge * sizeof(struct shca_wqe_data_seg);
			wqe_size = roundup_pow_of_two(wqe_size);
			if (wqe_size > SHCA_CAP_GEN(core_dev, max_wqe_sz_rq)) {
				ret = -EINVAL;
				CMR_LOG_ERROR(DEV_BDF(core_dev),
					"kernel qp max_recv_sge invalid, wqe_size:%d, max:%d, errno:%d(%pe)\n",
					wqe_size, SHCA_CAP_GEN(core_dev, max_wqe_sz_rq), ret, ERR_PTR(ret));
				goto out;
			}
			wq_size			 = roundup_pow_of_two(cap->max_recv_wr) * wqe_size;
			wq_size			 = max_t(S32, wq_size, SHCA_RECV_WQE_BB);
			qp->rq.wqe_cnt	 = wq_size / wqe_size;
			qp->rq.wqe_shift = ilog2(wqe_size);
		}
		qp->rq.max_gs	= (1 << qp->rq.wqe_shift) / sizeof(struct shca_wqe_data_seg);
		qp->rq.max_post = qp->rq.wqe_cnt;

		CMR_LOG_DEBUG(DEV_BDF(core_dev), "rqe_size:%u, rq_size:%u, rqe_cnt:%u, max_gs:%u\n", wqe_size, wq_size,
					  qp->rq.wqe_cnt, qp->rq.max_gs);
	}
out:
	return ret;
}

STATIC S32 drv_ib_set_user_buf_size(struct shca_ib_dev *dev, struct shca_ib_qp *qp, struct shca_ib_create_qp *ucmd,
									struct shca_ib_qp_base *base)
{
	S32 desc_sz					   = 1 << qp->sq.wqe_shift;
	S32 ret						   = 0;
	S32 max_wqes				   = 0;
	S32 rq_buf_size				   = 0;
	S32 sq_buf_size				   = 0;
	struct shca_core_dev *core_dev = dev->core_dev;

	if (desc_sz > SHCA_CAP_GEN(core_dev, max_wqe_sz_sq)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"sq.wqe_shift invalid, desc_sz:%d, max_sq_desc_sz:%d, errno:%d(%pe)\n",
			desc_sz, SHCA_CAP_GEN(core_dev, max_wqe_sz_sq), ret, ERR_PTR(ret));
		goto out;
	}

	if (ucmd->sq_wqe_count && !is_power_of_2(ucmd->sq_wqe_count)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"sq_wqe_count invalid, sq_wqe_count is not a power of two, sq_wqe_count:%d, errno:%d(%pe)\n",
			ucmd->sq_wqe_count, ret, ERR_PTR(ret));
		goto out;
	}

	qp->sq.wqe_cnt = ucmd->sq_wqe_count;
	max_wqes	   = 1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz);

	if (check_shl_overflow(qp->rq.wqe_cnt, qp->rq.wqe_shift, &rq_buf_size) ||
		check_shl_overflow(qp->sq.wqe_cnt, qp->sq.wqe_shift, &sq_buf_size) ||
		check_add_overflow(rq_buf_size, sq_buf_size, &base->ubuffer.buf_size)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"QP buf_size overflow, rq_cnt:%d, rq_shift:%d, sq_cnt:%d, sq_shift:%d, errno:%d(%pe)\n",
			qp->rq.wqe_cnt, qp->rq.wqe_shift, qp->sq.wqe_cnt, qp->sq.wqe_shift, ret, ERR_PTR(ret));
		goto out;
	}
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "wqebb_cnt:%d, max_wqes:%d, QP buf_size:%d\n", qp->sq.wqe_cnt, max_wqes,
				  base->ubuffer.buf_size);
out:
	return ret;
}

STATIC U32 drv_ib_get_rx_type(struct ib_qp_init_attr *attr)
{
	S32 ret = SHCA_NON_ZERO_RQ;

	if (attr->srq) {
		ret = SHCA_SRQ_RQ;
		goto end;
	}

	if (!attr->cap.max_recv_wr) {
		ret = SHCA_ZERO_LEN_RQ;
		goto end;
	}

end:
	return ret;
}

STATIC VOID drv_ib_qp_event_proc_work(struct work_struct *work)
{
	struct shca_ib_qp_event_work *qp_event_work = container_of(work, struct shca_ib_qp_event_work, work);
	struct shca_core_qp *core_qp				= qp_event_work->core_qp;
	struct ib_qp *ibqp							= &to_sib_qp(core_qp)->ibqp;
	struct ib_event event						= {
		  .device	  = ibqp->device,
		  .element.qp = ibqp,
	  };

	if (qp_event_work->type == SHCA_EVENT_TYPE_WQ_CATAS_ERROR ||
		qp_event_work->type == SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR) {
		drv_ib_modify_qp_to_err(qp_event_work->dev, core_qp);
		event.event = IB_EVENT_QP_FATAL;
	}

	ibqp->event_handler(&event, ibqp->qp_context);

	shca_core_put_rsc(&core_qp->common);

	kfree(qp_event_work);
	qp_event_work = NULL;
}

STATIC VOID shca_ib_qp_event(struct shca_core_qp *qp, S32 event_info)
{
	U8 type			   = event_info & INVALID_U8;
	struct ib_qp *ibqp = &to_sib_qp(qp)->ibqp;
	struct shca_ib_dev *dev;
	struct ib_event event;
	struct shca_ib_qp_event_work *qp_event_work;

	if (ibqp->event_handler) {
		event.device	 = ibqp->device;
		event.element.qp = ibqp;

		dev = to_dev(event.device);
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "(qpn:%#x)will process event:%s\n", qp->qpn,
					 drv_core_eqe_type_str(type));
		switch (type) {
		case SHCA_EVENT_TYPE_LAST_WQE:
			event.event = IB_EVENT_QP_LAST_WQE_REACHED;
			break;
#ifdef SHCA_SUPPORT_DEBUG
		case SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR:
		event.event = IB_EVENT_QP_FATAL;
		break;
#else
		case SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR:
#endif
		case SHCA_EVENT_TYPE_WQ_CATAS_ERROR:
			qp_event_work = kmalloc(sizeof(*qp_event_work), GFP_ATOMIC);
			if (!qp_event_work) {
				CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "(qpn:%#x)event work kmalloc failed\n", qp->qpn);
				event.event = IB_EVENT_QP_FATAL;
				break;
			}

			qp_event_work->type	   = type;
			qp_event_work->core_qp = qp;
			qp_event_work->dev	   = dev;
			INIT_WORK(&qp_event_work->work, drv_ib_qp_event_proc_work);
			queue_work(dev->qp_event_proc_wq, &qp_event_work->work);
			goto end;
		case SHCA_EVENT_TYPE_LOAD_QPC_ERR:
		case SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR:
		case SHCA_EVENT_TYPE_DMA_WQE_READ_ERR:
		case SHCA_EVENT_TYPE_RESPCACHE_READ_ERR:
		case SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR:
		case SHCA_EVENT_TYPE_QPC_CFG_ERR:
			event.event = IB_EVENT_QP_FATAL;
			break;
		case SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR:
			event.event = IB_EVENT_QP_REQ_ERR;
			break;
		case SHCA_EVENT_TYPE_WQ_ACCESS_ERROR:
			event.event = IB_EVENT_QP_ACCESS_ERR;
			break;
		case SHCA_EVENT_TYPE_COMM_EST:
			event.event = IB_EVENT_COMM_EST;
			break;
		default:
			CMR_LOG_ERROR(DEV_BDF(to_dev(event.device)->core_dev),
				"(qpn:%#x)qp unexpected event type:%s\n", qp->qpn, drv_core_eqe_type_str(type));
			goto free_rsc;
		}

		ibqp->event_handler(&event, ibqp->qp_context);
	}

free_rsc:
	shca_core_put_rsc(&qp->common);

end:
	return;
}

STATIC U64 drv_ib_qp_allowed_event_types(VOID)
{
	U64 mask;

	mask = BIT_ULL(SHCA_EVENT_TYPE_LAST_WQE) | BIT_ULL(SHCA_EVENT_TYPE_WQ_CATAS_ERROR) |
		   BIT_ULL(SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR) | BIT_ULL(SHCA_EVENT_TYPE_WQ_ACCESS_ERROR) |
		   BIT_ULL(SHCA_EVENT_TYPE_LOAD_QPC_ERR) | BIT_ULL(SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR) |
		   BIT_ULL(SHCA_EVENT_TYPE_DMA_WQE_READ_ERR) | BIT_ULL(SHCA_EVENT_TYPE_RESPCACHE_READ_ERR) |
		   BIT_ULL(SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR) | BIT_ULL(SHCA_EVENT_TYPE_QPC_CFG_ERR) |
		   BIT_ULL(SHCA_EVENT_TYPE_COMM_EST) | BIT_ULL(SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR);

	return mask;
}

STATIC U64 drv_ib_rq_allowed_event_types(void)
{
	U64 mask;

	mask = BIT_ULL(SHCA_EVENT_TYPE_LAST_WQE) | BIT_ULL(SHCA_EVENT_TYPE_WQ_CATAS_ERROR);

	return mask;
}

STATIC U64 drv_ib_sq_allowed_event_types(void)
{
	return BIT_ULL(SHCA_EVENT_TYPE_WQ_CATAS_ERROR);
}

STATIC U64 drv_ib_is_event_type_allowed(struct shca_core_dev *core_dev, S32 rsc_type, S32 event_type)
{
	switch (rsc_type) {
	case SHCA_EVENT_QUEUE_TYPE_QP:
		return BIT_ULL(event_type) & drv_ib_qp_allowed_event_types();
	case SHCA_EVENT_QUEUE_TYPE_RQ:
		return BIT_ULL(event_type) & drv_ib_rq_allowed_event_types();
	case SHCA_EVENT_QUEUE_TYPE_SQ:
		return BIT_ULL(event_type) & drv_ib_sq_allowed_event_types();
	default:
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"Event arrived for unknown resource type, rsc_type:%u, event_type:%s\n",
			rsc_type, drv_core_eqe_type_str(event_type));
		return 0;
	}
}

STATIC S32 drv_ib_rsc_event_notifier(struct notifier_block *nb, ULong type, void *data)
{
	S32 ret								= 0;
	struct shca_core_rsc_common *common = NULL;
	struct shca_ib_qp_table *table		= container_of(nb, struct shca_ib_qp_table, nb);
	U8 event_type						= (U8)type;
	struct shca_core_qp *qp;
	struct shca_drv_core_eqe *eqe;
	U32 rsn;
	struct shca_core_dev *core_dev = container_of(table, struct shca_ib_dev, qp_table)->core_dev;

	switch (event_type) {
	case SHCA_EVENT_TYPE_COMM_EST:
		eqe = (struct shca_drv_core_eqe *)data;
		CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x)hw generate EQE, type:%u, exist event:%s\n",
			eqe->data.qp_srq.qp_srq_n, eqe->data.qp_srq.type, drv_core_eqe_type_str(event_type));
		rsn = eqe->data.qp_srq.qp_srq_n & SHCA_QPN_MASK;
		break;
	case SHCA_EVENT_TYPE_LAST_WQE:
		eqe = (struct shca_drv_core_eqe *)data;
		CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x)hw generate EQE, type:%u, exist event:%s\n",
			eqe->data.qp_srq.qp_srq_n, eqe->data.qp_srq.type, drv_core_eqe_type_str(event_type));
		rsn = eqe->data.qp_srq.qp_srq_n & SHCA_QPN_MASK;
		break;
	case SHCA_EVENT_TYPE_WQ_CATAS_ERROR:
	case SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR:
	case SHCA_EVENT_TYPE_WQ_ACCESS_ERROR:
	case SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR:
	case SHCA_EVENT_TYPE_LOAD_QPC_ERR:
	case SHCA_EVENT_TYPE_QPC_CFG_ERR:
	case SHCA_EVENT_TYPE_DMA_WQE_READ_ERR:
	case SHCA_EVENT_TYPE_RESPCACHE_READ_ERR:
	case SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR:
	case SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR:
		eqe = (struct shca_drv_core_eqe *)data;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "(qpn:%#x)hw generate EQE, type:%u, exist event:%s\n",
			eqe->data.qp_srq.qp_srq_n, eqe->data.qp_srq.type, drv_core_eqe_type_str(event_type));
		rsn = eqe->data.qp_srq.qp_srq_n & SHCA_QPN_MASK;
		break;
	default:
		ret = NOTIFY_DONE;
		goto out;
	}

	common = shca_core_get_rsc(table, rsn);
	if (!common) {
		ret = NOTIFY_OK;
		goto out;
	}

	if (!drv_ib_is_event_type_allowed(core_dev, (rsn >> SHCA_SKIP_QPN_HIGH_BIT), event_type)) {
		ret = NOTIFY_OK;
		goto put_rsc;
	}

	switch (common->res_type) {
	case SHCA_RES_QP:
	case SHCA_RES_RQ:
	case SHCA_RES_SQ:
		qp = (struct shca_core_qp *)common;
		qp->event(qp, event_type);
		goto out;
	default:
		CMR_LOG_ERROR(DEV_BDF(core_dev), "resource type invalid, res_type:%u\n", common->res_type);
		break;
	}

put_rsc:
	shca_core_put_rsc(common);
out:
	return ret;
}

STATIC S32 drv_ib_create_resource_common(struct shca_ib_dev *dev, struct shca_core_qp *qp, U32 rsc_type)
{
	struct shca_ib_qp_table *table = &dev->qp_table;
	S32 err						   = 0;

	qp->common.res_type = rsc_type;
	INJECT_START(dev->core_dev, "radix_tree_insert_fail", &err)
	spin_lock_irq(&table->lock);
	err = radix_tree_insert(&table->tree, qp->qpn | rsc_type << SHCA_SKIP_QPN_HIGH_BIT, qp);
	spin_unlock_irq(&table->lock);
	INJECT_END;
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"qp insert tree failed, rsc_type:%u, qpn:%#x, errno:%d(%pe)\n",
			rsc_type, qp->qpn, err, ERR_PTR(err));
		goto end;
	}
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "qpn:%#x radix_tree_insert\n", qp->qpn);

	refcount_set(&qp->common.refcount, 1);
	init_completion(&qp->common.free);
	qp->pid = current->pid;

end:
	return err;
}

STATIC S32 shca_qpc_create_qp(struct shca_ib_dev *dev, struct shca_ib_qp *qp, struct shca_ifc_create_qp_in *in)
{
	S32 ret;
	U8 pbl_mode;
	U32 qpn;
	U32 i;
	BOOL is_special_qp				= SHCA_FALSE;
	U64 pbl_index					= INVALID_U64;
	struct shca_core_dev *core_dev	= dev->core_dev;
	U8 prefered_pa					= SHCA_CAP_GEN(core_dev, prefered_pa);
	struct shca_ifc_qpc *qpc		= &in->write_ctx.qpc;
	struct shca_core_qp *core_qp	= &qp->trans_qp.base.qp;

	is_special_qp = drv_ib_is_sqp(qp->type);
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "get qpn start. %s\n", drv_ib_qp_type2str(qp->type));
	if (is_special_qp) {
		drv_ib_qp_gsi_smi_inner_qpn(qp);
	} else {
		INJECT_START(core_dev, "get_qpn_fail", &ret)
		ret = shca_icm_context_num_get(core_dev, SHCA_CONTEXT_TYPE_QP, &core_qp->qpn);
		INJECT_END;
		if (ret < 0) {
			CMR_LOG_ERROR(DEV_BDF(core_dev), "qpn get failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
			goto end;
		}
	}
	qpn = core_qp->qpn;
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "get qpn:%#x success. %s\n", qpn, drv_ib_qp_type2str(qp->type));
	qpc->local_qpn = qpn;

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x)prefered_pa:%u. in->pbl_entry_cnt:%llu\n",
		qpn, prefered_pa, in->pbl_entry_cnt);
	if (in->pbl_entry_cnt == 0) {
		qpc->pbl_pointer	= 0;
		qpc->wq_access_mode = SHCA_WQ_ACCESS_MODE_CONTINUOUS_ADDR;
		core_qp->pbl_flag	= SHCA_FALSE;
		core_qp->pbl_index	= pbl_index;
		core_qp->pbl_count	= in->pbl_entry_cnt;
	} else if ((prefered_pa && in->pbl_entry_cnt == SHCA_NUM_OF_PAGES_FOR_PA_MODE)) {
		qpc->pbl_pointer	= in->pbl[0];
		qpc->wq_access_mode = SHCA_WQ_ACCESS_MODE_CONTINUOUS_ADDR;
		core_qp->pbl_flag	= SHCA_FALSE;
	} else {
		INJECT_START(core_dev, "qpc_pbl_alloc_fail", &ret)
		ret = shca_icm_pbl_alloc(dev->core_dev, SHCA_CONTEXT_TYPE_QP, in->pbl_entry_cnt, &pbl_mode, &pbl_index);
		INJECT_END;
		if (ret || pbl_index == INVALID_U64) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"(qpn:%#x)qp icm pbl alloc failed, pbl_index:%#llx, errno:%d(%pe)\n",
				qpn, pbl_index, ret, ERR_PTR(ret));
			goto ctx_clear;
		}
		core_qp->pbl_index = pbl_index;
		core_qp->pbl_flag  = SHCA_TRUE;
		core_qp->pbl_count = in->pbl_entry_cnt;

		for (i = 0; i < in->pbl_entry_cnt; i++) {
			shca_icm_pbl_set(core_dev, pbl_index + i, in->pbl[i]);
		}
		shca_icm_pbl_index2paddr(core_dev, pbl_index, &qpc->pbl_pointer);
		qpc->wq_access_mode = SHCA_WQ_ACCESS_MODE_CONTINUOUS_PBL;
	}

	drv_ib_qp_fill_db_cfg(SHCA_CMD_OP_CREATE_QP, &in->write_ctx);
	drv_ib_debug_print_qpc(core_dev, qpn, qpc);
	INJECT_START(core_dev, "create_qpc", &ret)
	ret = shca_icm_context_create(core_dev, SHCA_CONTEXT_TYPE_QP, qpn, (void *)&in->write_ctx);
	INJECT_END;
	if (ret < 0) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "(qpn:%#x)qp icm context create failed, errno:%d(%pe)\n",
			qpn, ret, ERR_PTR(ret));
		goto ctx_clear;
	}
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x)icm_context_create success\n", qpn);

	ret = drv_ib_create_resource_common(dev, core_qp, SHCA_RES_QP);
	if (ret) {
		if (!is_special_qp)
			(void) shca_icm_context_destroy(core_dev, SHCA_CONTEXT_TYPE_QP, qpn);
		goto ctx_clear;
	}

	memcpy(&core_qp->qpc, &in->write_ctx.qpc, sizeof(core_qp->qpc));
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x)create success, pbl_entry_cnt:%llu, pbl_index:%#llx\n",
		qpn, in->pbl_entry_cnt, pbl_index);

	goto end;

ctx_clear:
	if (core_qp->pbl_flag)
		shca_icm_pbl_free(dev->core_dev, pbl_index, in->pbl_entry_cnt);

	if (!is_special_qp)
		shca_icm_context_num_put(dev->core_dev, SHCA_CONTEXT_TYPE_QP, qpn);
end:
	return ret;
}

STATIC S32 drv_ib_sq_overhead(struct ib_qp_init_attr *attr)
{
	S32 size = 0;

	switch (attr->qp_type) {
	case IB_QPT_RC:
		size += sizeof(struct shca_wqe_ctrl_seg) + sizeof(struct shca_wqe_atomic_seg) +
				sizeof(struct shca_wqe_raddr_seg);
		break;
	case IB_QPT_UD:
	case IB_QPT_SMI:
	case SHCA_IB_QPT_HW_GSI:
		size += sizeof(struct shca_wqe_ctrl_seg) + sizeof(struct shca_wqe_datagram_seg);
		break;
	default:
		break;
	}

	return size;
}

STATIC S32 drv_ib_calc_send_wqe(struct shca_core_dev *core_dev, struct ib_qp_init_attr *attr)
{
	S32 inl_size = 0;
	S32 size;
	S32 ret = 0;

	size = drv_ib_sq_overhead(attr);

	if (attr->cap.max_inline_data)
		inl_size = size + sizeof(struct shca_wqe_inline_seg) + attr->cap.max_inline_data;

	size += attr->cap.max_send_sge * sizeof(struct shca_wqe_data_seg);
	ret = ALIGN(max(inl_size, size), SHCA_SEND_WQE_BB);
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "send_sge:%u,inl_size:%d, no_inl_size:%d, sqe_size:%d\n",
		attr->cap.max_send_sge, inl_size, size, ret);
	return ret;
}

STATIC S32 drv_ib_get_send_sge(struct shca_core_dev *core_dev, struct ib_qp_init_attr *attr, S32 wqe_size)
{
	S32 max_sge;

	if (attr->qp_type == IB_QPT_RC) {
		max_sge = (min_t(S32, wqe_size, WQE_SIZE_MAX) - sizeof(struct shca_wqe_ctrl_seg) -
				   sizeof(struct shca_wqe_raddr_seg)) /
				  sizeof(struct shca_wqe_data_seg);
	} else
		max_sge = (wqe_size - drv_ib_sq_overhead(attr)) / sizeof(struct shca_wqe_data_seg);

	max_sge = min_t(S32, max_sge, wqe_size - drv_ib_sq_overhead(attr) / sizeof(struct shca_wqe_data_seg));

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "max_sge:%d\n", max_sge);
	return max_sge;
}

STATIC S32 drv_ib_calc_sq_size(struct shca_ib_dev *dev, struct ib_qp_init_attr *attr, struct shca_ib_qp *qp)
{
	S32 wqe_size;
	S32 wq_size;
	S32 ret = 0;
	S32 size;
	struct shca_core_dev *core_dev = dev->core_dev;

	if (!attr->cap.max_send_wr) {
		CMR_LOG_DEBUG(DEV_BDF(core_dev), "not exit wr. attr->cap.max_send_wr:%d\n", attr->cap.max_send_wr);
		goto end;
	}

	wqe_size = drv_ib_calc_send_wqe(core_dev, attr);

	size = SHCA_CAP_GEN(core_dev, max_wqe_sz_sq);
	if (wqe_size > size) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "wqe_size invalid, wqe_size:%d, max:%d, errno:%d(%pe)\n",
			wqe_size, size, ret, ERR_PTR(ret));
		goto end;
	}

	qp->max_inline_data		  = wqe_size - drv_ib_sq_overhead(attr) - sizeof(struct shca_wqe_inline_seg);
	attr->cap.max_inline_data = qp->max_inline_data;
	wq_size					  = roundup_pow_of_two(attr->cap.max_send_wr * wqe_size);
	qp->sq.wqe_cnt			  = wq_size / SHCA_SEND_WQE_BB;
	if (qp->sq.wqe_cnt > (1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "sq wqe_cnt invalid, sq wqe_cnt:%d, max:%d:, errno:%d(%pe)\n",
			qp->sq.wqe_cnt, 1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz), ret, ERR_PTR(ret));
		goto end;
	}
	qp->sq.wqe_shift = ilog2(SHCA_SEND_WQE_BB);
	qp->sq.max_gs	 = drv_ib_get_send_sge(core_dev, attr, wqe_size);
	if (attr->cap.max_send_sge > (U32)qp->sq.max_gs) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "max_send_sge invalid, max_send_sge:%u, max:%d, errno:%d(%pe)\n",
			attr->cap.max_send_sge, qp->sq.max_gs, ret, ERR_PTR(ret));
		goto end;
	}

	attr->cap.max_send_sge = qp->sq.max_gs;
	qp->sq.max_post		   = wq_size / wqe_size;
	attr->cap.max_send_wr  = qp->sq.max_post;
	ret					   = wq_size;
	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "sqe_size:%d, sq_size:%d, wqebb_cnt:%d, max_inl_data:%d, max_gs:%d, max_post:%d\n",
				 wqe_size, wq_size, qp->sq.wqe_cnt, qp->max_inline_data, qp->sq.max_gs, qp->sq.max_post);
end:
	return ret;
}

#ifdef HAVE_RDMA_UDATA_TO_DRV_CONTEXT
STATIC S32 drv_ib_alloc_map_page_for_user_qp(struct shca_ib_dev *dev, struct shca_ib_qp *qp,
											 struct ib_udata *udata, struct shca_ifc_create_qp_in *in,
											 struct shca_ib_qp_base *base, struct shca_ib_create_qp *ucmd)
#else
STATIC S32 drv_ib_alloc_map_page_for_user_qp(struct shca_ib_dev *dev, struct shca_ib_qp *qp,
											 struct ib_udata *udata, struct shca_ifc_create_qp_in *in,
											 struct shca_ib_qp_base *base, struct shca_ib_create_qp *ucmd,
											 struct ib_pd *pd)
#endif
{
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	S32 best_page_cnt;
	S32 best_page_shift;
#else
	ULong page_size	= 0;
#endif
	struct shca_ib_ucontext *context;
	struct shca_ib_ubuffer *ubuffer = &base->ubuffer;
	S32 ret;
	U32 inlen;
	struct shca_core_dev *core_dev = dev->core_dev;

#ifdef HAVE_RDMA_UDATA_TO_DRV_CONTEXT
	context = rdma_udata_to_drv_context(udata, struct shca_ib_ucontext, ibucontext);
#else
	context = to_sucontext(pd->uobject->context);
#endif

	qp->rq.offset	 = 0;
	qp->sq.wqe_shift = ilog2(SHCA_SEND_WQE_BB);
	qp->sq.offset	 = qp->rq.wqe_cnt << qp->rq.wqe_shift;

	ret = drv_ib_set_user_buf_size(dev, qp, ucmd, base);
	if (ret)
		goto out;

	if (ucmd->buf_addr && ubuffer->buf_size) {
		ubuffer->buf_addr = ucmd->buf_addr;
		INJECT_START(core_dev, "umem_get_peer fail", (U64 *)&ubuffer->umem)
		ubuffer->umem =
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE)
		ib_umem_get_peer(&dev->ib_dev, ubuffer->buf_addr, ubuffer->buf_size, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
		ib_umem_get_peer(udata, ubuffer->buf_addr, ubuffer->buf_size, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UCONTEXT)
		ib_umem_get(&context->ibucontext, ubuffer->buf_addr, ubuffer->buf_size, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA)
		ib_umem_get(udata, ubuffer->buf_addr, ubuffer->buf_size, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_DEVICE)
		ib_umem_get(&dev->ib_dev, ubuffer->buf_addr, ubuffer->buf_size, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
		ib_umem_get(udata, ubuffer->buf_addr, ubuffer->buf_size, 0, 0);
#else
#error NO IB_UMEM_GET MATCH
#endif

		INJECT_END;
		if (IS_ERR(ubuffer->umem)) {
			ret = PTR_ERR(ubuffer->umem);
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"qp ib_umem_get failed, bufaddr 0x%llx, size %d, errno:%d(%pe)\n",
				ubuffer->buf_addr, ubuffer->buf_size, ret, ERR_PTR(ret));
			goto out;
		}
#ifdef SHCA_SUPPORT_DEBUG
		drv_ib_umem_dump(core_dev, ubuffer->umem);
#endif

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
			&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
		drv_ib_cont_pages(ubuffer->umem, ubuffer->buf_addr,
							SHCA_CTX_BUF_PAGE_SHIFT_MAX,
							&best_page_shift, &best_page_cnt);
		in->pbl_entry_cnt = best_page_cnt;
#else
		INJECT_START(core_dev, "find_best_pgsz", &page_size)
		page_size = shca_umem_find_best_pgsz(ubuffer->umem,
			SHCA_ADAPTER_PAGE_SHIFT, SHCA_CTX_BUF_PAGE_SHIFT_MAX, 0);
		INJECT_END;
		if (!page_size || (page_size > SHCA_CTX_BUF_PAGE_SIZE_MAX)) {
			ret = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
				"qp get page size failed, bufaddr %#lx, page_size = %lu, errno:%d(%pe)\n",
				ubuffer->umem->address, page_size, ret, ERR_PTR(ret));
			goto err_umem;
		}

		in->pbl_entry_cnt = ib_umem_num_dma_blocks(ubuffer->umem, page_size);
#endif
	} else
		ubuffer->umem = NULL;

	inlen	= sizeof(U64) * in->pbl_entry_cnt;
	in->pbl = kvzalloc(inlen, GFP_KERNEL);
	if (!in->pbl) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "user qpc pbl alloc failed, errno:%d(%pe)\n",
			ret, ERR_PTR(ret));
		goto err_umem;
	}

	if (ubuffer->umem) {
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
			&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
		shca_ib_populate_pas(dev, ubuffer->umem, best_page_shift, in->pbl);
		in->write_ctx.qpc.log_page_size = best_page_shift;
#else
		drv_ib_calculate_pbl(ubuffer->umem, page_size, in->pbl);
		in->write_ctx.qpc.log_page_size = order_base_2(page_size);
#endif
		in->write_ctx.qpc.page_offset = 0;
	}

	INJECT_START(core_dev, "qp_db_map_user_fail", &ret)
	ret = shca_drv_ib_db_map_user(context,
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA) || defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA) || \
defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
								udata,
#endif
								  ucmd->db_addr, &qp->db);
	INJECT_END;
	if (ret)
		goto err_free;

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "map_page_for_user_qp end. pbl_entry_cnt:%llu\n",
		in->pbl_entry_cnt);
	goto out;

err_free:
	DRV_IB_KVFREE(in->pbl);

err_umem:
	if (ubuffer->umem)
		ib_umem_release(ubuffer->umem);
out:
	return ret;
}

STATIC VOID drv_ib_qpc_fill_tph(struct shca_core_dev *core_dev, BOOL tph_enable, struct shca_ifc_qpc *qpc)
{
	U32 st_mode = 0;

	if (shca_drv_core_is_tph_enable(core_dev, tph_enable, &st_mode)) {
		if (st_mode != MODE_NO_ST)
			qpc->tph_st		   = TPH_GET_CPU();

		qpc->payload_wr_th = DRV_IB_QPC_TH;
		qpc->payload_wr_ph = PH_DWHR;
		qpc->payload_rd_th = DRV_IB_QPC_TH;
		qpc->payload_rd_ph = PH_HWDR;
		qpc->wqe_rd_th	   = DRV_IB_QPC_TH;
		qpc->wqe_rd_ph	   = PH_HWDR;
		qpc->rqe_rd_th	   = DRV_IB_QPC_TH;
		qpc->rqe_rd_ph	   = PH_HWDR;
	}
}

STATIC S32 drv_ib_create_user_qp(struct shca_ib_dev *dev, struct ib_pd *pd, struct shca_ib_qp *qp,
								 struct shca_create_qp_params *params)
{
	struct ib_qp_init_attr *init_attr = params->attr;
	struct shca_ib_create_qp *ucmd	  = params->ucmd;
	struct ib_udata *udata			  = params->udata;
	struct shca_ifc_qpc *qpc		  = NULL;
	struct shca_ifc_create_qp_in in;
	struct shca_core_dev *core_dev = dev->core_dev;
	struct shca_ib_cq *send_cq;
	struct shca_ib_cq *recv_cq;
	ULong flags;
	struct shca_ib_qp_base *base;
	S32 ret = 0;

	spin_lock_init(&qp->sq.lock);
	spin_lock_init(&qp->rq.lock);
	memset(&in, 0, sizeof(in));

	if (init_attr->sq_sig_type == IB_SIGNAL_ALL_WR)
		qp->sq_signal_bits = SHCA_WQE_CTRL_CQ_UPDATE;

	qp->has_rq = drv_ib_qp_has_rq(init_attr);
	ret		   = drv_ib_set_rq_size(dev, &init_attr->cap, qp->has_rq, qp, ucmd);
	if (ret)
		goto end;

	if (ucmd->sq_wqe_count > (U32)(1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"sq_wqe_count invalid, sq_wqe_count:%u, max:%d, errno:%d(%pe)\n",
			ucmd->sq_wqe_count, 1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz), ret, ERR_PTR(ret));
		goto end;
	}

	base = &qp->trans_qp.base;
#ifdef HAVE_RDMA_UDATA_TO_DRV_CONTEXT
	ret	 = drv_ib_alloc_map_page_for_user_qp(dev, qp, udata, &in, base, ucmd);
#else
	ret	 = drv_ib_alloc_map_page_for_user_qp(dev, qp, udata, &in, base, ucmd, pd);
#endif
	if (ret)
		goto end;
	qpc = &in.write_ctx.qpc;

	qp->enable_sniffer = ucmd->enable_sniffer;
	if (ucmd->enable_sniffer)
		qpc->mirror_qp = 1;

	if (drv_ib_is_sqp(init_attr->qp_type))
		qp->port = init_attr->port_num;
	qpc->qp_type  = to_shca_qp_st(qp->type);
	qpc->qp_state = to_shca_state(IB_QPS_RESET);

	qpc->pd = to_spd(pd)->pdn;
	if (qp->flags & IB_QP_CREATE_BLOCK_MULTICAST_LOOPBACK)
		qpc->block_lb_mc = 1;
	if (qp->flags_en & SHCA_QP_FLAG_SIGNATURE)
		qpc->wq_signature = 1;
	if (qp->rq.wqe_cnt) {
		qpc->log_rq_stride = qp->rq.wqe_shift - RQ_LOG_STRIDE_SIZE_4;
		qpc->log_rq_size   = ilog2(qp->rq.wqe_cnt);
		qpc->rq_lwm = qp->rq.wqe_cnt > SHCA_IB_COMMON_RQ_LWM * 2 ? SHCA_IB_COMMON_RQ_LWM : qp->rq.wqe_cnt / 2;
	}

	qp->rq_type	 = drv_ib_get_rx_type(init_attr);
	qpc->rq_type = qp->rq_type;

	if (qp->sq.wqe_cnt)
		qpc->log_sq_size = ilog2(qp->sq.wqe_cnt);

	if (init_attr->srq)
		qpc->srqn = to_srq(init_attr->srq)->core_srq.srqn;
	else
		qpc->srqn = SHCA_IB_SRQN_INVAL;

	if (init_attr->send_cq)
		qpc->cqn_snd = to_sib_cq(init_attr->send_cq)->scq.cqn;

	if (init_attr->recv_cq)
		qpc->cqn_rcv = to_sib_cq(init_attr->recv_cq)->scq.cqn;

	qpc->dbr_addr = qp->db.dma;

	if (core_dev->ido_enable == SHCA_TRUE)
		qpc->pf_id = ucmd->pf_id;
	else
		qpc->pf_id = SHCA_FUNC_ID_0;
	drv_ib_qpc_fill_tph(core_dev, ucmd->enable_tph, qpc);

	ret = shca_qpc_create_qp(dev, qp, &in);
	DRV_IB_KVFREE(in.pbl);
	if (ret)
		goto err_create;

	base->container_ibqp = qp;
	base->qp.event		 = shca_ib_qp_event;

	drv_ib_get_cqs(qp->type, init_attr->send_cq, init_attr->recv_cq, &send_cq, &recv_cq);
	spin_lock_irqsave(&dev->reset_flow_resource_lock, flags);
	shca_ib_lock_cqs(send_cq, recv_cq);
	list_add_tail(&qp->qps_list, &dev->qp_list);
	if (send_cq)
		list_add_tail(&qp->cq_send_list, &send_cq->list_send_qp);
	if (recv_cq)
		list_add_tail(&qp->cq_recv_list, &recv_cq->list_recv_qp);
	shca_ib_unlock_cqs(send_cq, recv_cq);
	spin_unlock_irqrestore(&dev->reset_flow_resource_lock, flags);

	(void) drv_ib_debug_qp_add(SHCA_DBG_RSC_QP, dev->core_dev, (void *)&base->qp);
	if (base->ubuffer.umem) {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP_USER, CMR_RSC_CNT_OPT_TYPE_ADD,
									  CMR_RSC_USER_SIZE_QP+sizeof(*qp),
									  (U32)base->ubuffer.umem->length, base->qp.pbl_count);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP_USER, CMR_RSC_CNT_OPT_TYPE_ADD,
									  CMR_RSC_USER_SIZE_QP+sizeof(*qp), 0, 0);
	}

	goto end;

err_create:
#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
	drv_ib_destroy_qp(dev, qp, udata);
#else
	drv_ib_destroy_qp(dev, qp, pd);
#endif
end:
	return ret;
}

STATIC S32 drv_ib_alloc_buf_for_kernel_qp(struct shca_ib_dev *dev, struct ib_qp_init_attr *init_attr,
										  struct shca_ib_qp *qp, struct shca_ifc_create_qp_in *in,
										  struct shca_ib_qp_base *base)
{
	S32 ret = 0;
	S32 inlen;
	S32 sq_stride_offset;
	U32 i = 0;
	S32 pg_num;
	S32 pg_sz;
	struct shca_sq_fwb_reg *fwb_reg;
	struct shca_core_dev *core_dev = dev->core_dev;

	fwb_reg = &dev->fwb_reg;
	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				  "fwb--map:%p,wc:%u,index:%u,offset:%u,uar_page:%p\n"
				  "uar--map:%p,wc:%u,index:%u,fwb_reg_num:%u,reg_avail:%u\n",
				  fwb_reg->map, fwb_reg->wc, fwb_reg->index, fwb_reg->offset, fwb_reg->uar_page,
				  fwb_reg->uar_page->map, fwb_reg->uar_page->wc, fwb_reg->uar_page->index,
				  fwb_reg->uar_page->fwb_reg_num, fwb_reg->uar_page->reg_avail);
	qp->fwb.fwb_reg = fwb_reg;

	qp->fwb.buf_size = SHCA_FWB_REG_SIZE / 2;

	ret = drv_ib_calc_sq_size(dev, init_attr, qp);
	if (ret < 0)
		goto end;
	qp->rq.offset		   = 0;
	qp->sq.offset		   = qp->rq.wqe_cnt << qp->rq.wqe_shift;
	base->ubuffer.buf_size = ret + qp->sq.offset;
	if (base->ubuffer.buf_size > SHCA_QP_BUFFER_MAX) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "QP buffer size invalid, buf_size:%d, max:%u, errno:%d(%pe)\n",
			base->ubuffer.buf_size, SHCA_QP_BUFFER_MAX, ret, ERR_PTR(ret));
		goto end;
	}

	pg_num = DIV_ROUND_UP(base->ubuffer.buf_size, PAGE_SIZE);
	if (g_shca_ib_qpc_force_PA_enable) {
		ret = shca_drv_core_frag_buf_alloc_node_PA(dev->core_dev, base->ubuffer.buf_size, &qp->buf,
												   dev->core_dev->priv.numa_node);
	} else {
		ret = shca_drv_core_frag_buf_alloc_node(dev->core_dev, base->ubuffer.buf_size, &qp->buf,
												dev->core_dev->priv.numa_node);
	}
	if (ret)
		goto end;

	if (qp->rq.wqe_cnt) {
		if (g_shca_ib_qpc_force_PA_enable) {
			CMR_LOG_DEBUG(DEV_BDF(core_dev), "rq init,qp->buf.frags %p\n", qp->buf.frags);
			shca_drv_core_init_fbc_PA(qp->buf.frags, qp->rq.wqe_shift, ilog2(qp->rq.wqe_cnt), &qp->rq.fbc,
									  qp->buf.page_shift);
		} else
			shca_drv_core_init_fbc(qp->buf.frags, qp->rq.wqe_shift, ilog2(qp->rq.wqe_cnt), &qp->rq.fbc);
	}
	if (qp->sq.wqe_cnt) {
		if (g_shca_ib_qpc_force_PA_enable) {
			pg_sz			 = pg_num * PAGE_SIZE;
			sq_stride_offset = (qp->sq.offset & (pg_sz - 1)) / SHCA_SEND_WQE_BB;
			shca_drv_core_init_fbc_offset_PA(qp->buf.frags, ilog2(SHCA_SEND_WQE_BB), ilog2(qp->sq.wqe_cnt),
											 sq_stride_offset, &qp->sq.fbc, qp->buf.page_shift);
			qp->sq.fbc.sq_offset = qp->sq.offset;
			qp->sq.fbc.is_sq	 = 1;
		} else {
			pg_sz			 = PAGE_SIZE;
			sq_stride_offset = (qp->sq.offset & (pg_sz - 1)) / SHCA_SEND_WQE_BB;
			shca_drv_core_init_fbc_offset(qp->buf.frags + (qp->sq.offset / pg_sz), ilog2(SHCA_SEND_WQE_BB),
										  ilog2(qp->sq.wqe_cnt), sq_stride_offset, &qp->sq.fbc);
		}
		qp->sq.cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, 0);
	}

	in->pbl_entry_cnt = qp->buf.npages;
	inlen	= sizeof(U64) * in->pbl_entry_cnt;
	in->pbl = kvzalloc(inlen, GFP_KERNEL);
	if (!in->pbl) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "qpc pbl alloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_buf;
	}
	for (i = 0; i < in->pbl_entry_cnt; i++)
		in->pbl[i] = qp->buf.frags[i].map;

	in->write_ctx.qpc.log_page_size = qp->buf.page_shift;

	ret = shca_drv_ib_db_alloc(dev->core_dev, &qp->db);
	if (ret)
		goto err_free;

	if (qp->sq.wqe_cnt > 0) {
		qp->sq.wrid		= kvmalloc_array(qp->sq.wqe_cnt, sizeof(*qp->sq.wrid), GFP_KERNEL);
		qp->sq.wr_data	= kvmalloc_array(qp->sq.wqe_cnt, sizeof(*qp->sq.wr_data), GFP_KERNEL);
		qp->sq.w_list	= kvmalloc_array(qp->sq.wqe_cnt, sizeof(*qp->sq.w_list), GFP_KERNEL);
		qp->sq.wqe_head = kvmalloc_array(qp->sq.wqe_cnt, sizeof(*qp->sq.wqe_head), GFP_KERNEL);
		if (!qp->sq.wrid || !qp->sq.wr_data || !qp->sq.w_list || !qp->sq.wqe_head) {
			ret = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"qp kvmalloc array failed. qp->sq.wrid[%p] len(%zu);qp->sq.wr_data[%p] len(%zu);"
				"qp->sq.w_list[%p] len(%zu); qp->sq.wqe_head[%p] len(%zu); errno:%d(%pe)\n",
				qp->sq.wrid, sizeof(*qp->sq.wrid), qp->sq.wr_data, sizeof(*qp->sq.wr_data),
				qp->sq.w_list, sizeof(*qp->sq.w_list), qp->sq.wqe_head, sizeof(*qp->sq.wqe_head),
				ret, ERR_PTR(ret));
			goto err_wrid;
		}
	}

	if (qp->rq.wqe_cnt > 0) {
		qp->rq.wrid		= kvmalloc_array(qp->rq.wqe_cnt, sizeof(*qp->rq.wrid), GFP_KERNEL);
		if (!qp->rq.wrid) {
			ret = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"qp kvmalloc array failed. qp->rq.wrid[%p] len(%zu), errno:%d(%pe)\n",
				qp->rq.wrid, sizeof(*qp->rq.wrid), ret, ERR_PTR(ret));
			goto err_wrid;
		}
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "alloc_buf_for_kernel_qp end. pbl_entry_cnt:%llu\n",
		in->pbl_entry_cnt);
	goto end;

err_wrid:
	DRV_IB_KVFREE(qp->sq.wqe_head);
	DRV_IB_KVFREE(qp->sq.w_list);
	DRV_IB_KVFREE(qp->sq.wrid);
	DRV_IB_KVFREE(qp->sq.wr_data);
	DRV_IB_KVFREE(qp->rq.wrid);
	shca_drv_ib_db_free(dev->core_dev, &qp->db);

err_free:
	DRV_IB_KVFREE(in->pbl);

err_buf:
	shca_drv_core_frag_buf_free(dev->core_dev, &qp->buf);

end:
	return ret;
}

STATIC S32 drv_ib_create_kernel_qp(struct shca_ib_dev *dev, struct ib_pd *pd, struct shca_ib_qp *qp,
								   struct shca_create_qp_params *params)
{
	struct ib_qp_init_attr *attr   = params->attr;
	struct shca_ib_resources *devr = &dev->dev_rsc;
	struct shca_ifc_qpc *qpc	   = NULL;
	struct shca_ifc_create_qp_in in;
	struct shca_ib_cq *send_cq;
	struct shca_ib_cq *recv_cq;
	ULong flags = 0;
	struct shca_ib_qp_base *base;
	S32 ret = 0;
	struct ib_pd *pd_rsv;
	struct shca_core_dev *core_dev = dev->core_dev;

	spin_lock_init(&qp->sq.lock);
	spin_lock_init(&qp->rq.lock);
	memset(&in, 0, sizeof(in));

	if (attr->sq_sig_type == IB_SIGNAL_ALL_WR)
		qp->sq_signal_bits = SHCA_WQE_CTRL_CQ_UPDATE;

	qp->has_rq = drv_ib_qp_has_rq(attr);
	ret		   = drv_ib_set_rq_size(dev, &attr->cap, qp->has_rq, qp, NULL);
	if (ret)
		goto end;

	if (drv_ib_is_sqp(attr->qp_type)) {
		if (attr->port_num == 0 || attr->port_num > (U32)dev->num_ports) {
			ret = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"port_num invalid, the number of ports should be from 1 to %d, port_num:%u, errno:%d(%pe)\n",
				dev->num_ports, attr->port_num, ret, ERR_PTR(ret));
			goto end;
		}
		qp->port = attr->port_num;
	}

	base = &qp->trans_qp.base;
	ret	 = drv_ib_alloc_buf_for_kernel_qp(dev, attr, qp, &in, base);
	if (ret)
		goto end;
	qpc = &in.write_ctx.qpc;

	qpc->qp_type  = to_shca_qp_st(qp->type);
	if (qp->flags & SHCA_IB_CREATE_GSI_TX_QP) {
		qpc->qp_type = SHCA_QP_ST_QP1;
	}

	qpc->qp_state = to_shca_state(IB_QPS_RESET);
	pd_rsv	= pd ? pd : devr->pd;
	qpc->pd = to_spd(pd_rsv)->pdn;
	if (qp->flags & IB_QP_CREATE_BLOCK_MULTICAST_LOOPBACK)
		qpc->block_lb_mc = 1;
	if (qp->flags & SHCA_IB_QP_FLAG_SIGNATURE)
		qpc->wq_signature = 1;

	if (qp->rq.wqe_cnt) {
		qpc->log_rq_stride = qp->rq.wqe_shift - RQ_LOG_STRIDE_SIZE_4;
		qpc->log_rq_size   = ilog2(qp->rq.wqe_cnt);
		qpc->rq_lwm = qp->rq.wqe_cnt > SHCA_IB_COMMON_RQ_LWM * 2 ? SHCA_IB_COMMON_RQ_LWM : qp->rq.wqe_cnt / 2;
	}

	qp->rq_type	 = drv_ib_get_rx_type(attr);
	qpc->rq_type = qp->rq_type;

	if (qp->sq.wqe_cnt)
		qpc->log_sq_size = ilog2(qp->sq.wqe_cnt);

	if (attr->srq)
		qpc->srqn = to_srq(attr->srq)->core_srq.srqn;
	else
		qpc->srqn = SHCA_IB_SRQN_INVAL;

	if (attr->send_cq)
		qpc->cqn_snd = (to_sib_cq(attr->send_cq))->scq.cqn;
	if (attr->recv_cq)
		qpc->cqn_rcv = (to_sib_cq(attr->recv_cq))->scq.cqn;
	qpc->dbr_addr = qp->db.dma;
	qpc->pf_id	  = SHCA_FUNC_ID_0;
	drv_ib_qpc_fill_tph(core_dev, SHCA_TRUE, qpc);

	ret = shca_qpc_create_qp(dev, qp, &in);
	DRV_IB_KVFREE(in.pbl);
	if (ret)
		goto err_create;

	base->container_ibqp = qp;
	base->qp.event		 = shca_ib_qp_event;

	drv_ib_get_cqs(qp->type, attr->send_cq, attr->recv_cq, &send_cq, &recv_cq);
	spin_lock_irqsave(&dev->reset_flow_resource_lock, flags);
	shca_ib_lock_cqs(send_cq, recv_cq);
	list_add_tail(&qp->qps_list, &dev->qp_list);
	if (send_cq)
		list_add_tail(&qp->cq_send_list, &send_cq->list_send_qp);
	if (recv_cq)
		list_add_tail(&qp->cq_recv_list, &recv_cq->list_recv_qp);
	shca_ib_unlock_cqs(send_cq, recv_cq);
	spin_unlock_irqrestore(&dev->reset_flow_resource_lock, flags);

	(void) drv_ib_debug_qp_add(SHCA_DBG_RSC_QP, dev->core_dev, (void *)&base->qp);
	drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_QP,
								  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*qp),
								  qp->buf.size, base->qp.pbl_count);

	goto end;

err_create:
	drv_ib_destroy_qp(dev, qp, NULL);
end:
	return ret;
}

STATIC S32 drv_ib_check_qp_type(enum ib_qp_type qp_type)
{
	S32 ret = 0;

	switch (qp_type) {
	case IB_QPT_RC:
	case IB_QPT_SMI:
	case SHCA_IB_QPT_HW_GSI:
	case IB_QPT_GSI:
	case IB_QPT_UD:
		break;
	default:
		ret = -EOPNOTSUPP;
	}

	return ret;
}

STATIC S32 drv_ib_check_valid_flow(struct shca_core_dev *core_dev, struct ib_qp_init_attr *attr)
{
	S32 ret = 0;

	if (attr->rwq_ind_tbl) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"not support indirect table, qp_type:%s, errno:%d(%pe)\n",
			drv_ib_qp_type2str(attr->qp_type), ret, ERR_PTR(ret));
	}

	return ret;
}

STATIC VOID drv_ib_process_vendor_flag(S32 *pFlags, S32 flag, BOOL cond, struct shca_ib_qp *qp)
{
	if (!(*pFlags & flag))
		goto out;

	if (cond) {
		qp->flags_en |= flag;
		*pFlags &= ~flag;
		goto out;
	}

out:
	return;
}

STATIC S32 drv_ib_process_vendor_flags(struct shca_ib_dev *dev, struct shca_ib_qp *qp, VOID *ucmd)
{
	S32 flags;
	S32 err						   = 0;
	struct shca_core_dev *core_dev = dev->core_dev;

	flags = ((struct shca_ib_create_qp *)ucmd)->flags;

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "%s user create flags:%#x\n", drv_ib_qp_type2str(qp->type), flags);

	drv_ib_process_vendor_flag(&flags, SHCA_QP_FLAG_UAR_PAGE_INDEX, SHCA_TRUE, qp);
	drv_ib_process_vendor_flag(&flags, SHCA_QP_FLAG_SIGNATURE, SHCA_TRUE, qp);
	if (flags) {
		err = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "udata has unsupported flags:%#x, errno:%d(%pe)\n",
			flags, err, ERR_PTR(err));
	}

	return err;
}

STATIC VOID drv_ib_process_create_flag(S32 *pFlags, S32 flag, BOOL cond, struct shca_ib_qp *qp)
{
	if (!(*pFlags & flag))
		goto out;

	if (cond) {
		qp->flags |= flag;
		*pFlags &= ~flag;
		goto out;
	}

out:
	return;
}

STATIC S32 drv_ib_process_create_flags(struct shca_ib_dev *dev, struct shca_ib_qp *qp,
									   struct ib_qp_init_attr *attr)
{
	struct shca_core_dev *core_dev = dev->core_dev;
	S32 create_flags			   = attr->create_flags;
	S32 err						   = 0;

	drv_ib_process_create_flag(&create_flags, IB_QP_CREATE_BLOCK_MULTICAST_LOOPBACK,
							   SHCA_CAP_GEN(core_dev, block_lb_mc), qp);
	drv_ib_process_create_flag(&create_flags, SHCA_IB_CREATE_GSI_TX_QP, SHCA_TRUE, qp);
	if (create_flags) {
		err = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "Create QP has unsupported flags 0x%X, errno:%d(%pe)\n",
			create_flags, err, ERR_PTR(err));
		goto out;
	}

	if (g_shca_ib_sig_enable)
		qp->flags |= SHCA_IB_QP_FLAG_SIGNATURE;

out:
	return err;
}

STATIC S32 drv_ib_process_udata_size(struct shca_core_dev *core_dev, struct shca_create_qp_params *params)
{
	size_t ucmd_size	   = sizeof(struct shca_ib_create_qp);
	struct ib_udata *udata = params->udata;
	size_t outlen		   = udata->outlen;
	S32 ret				   = 0;

	params->outlen	  = min(outlen, sizeof(struct shca_ib_create_qp_resp));
	params->ucmd_size = ucmd_size;
	params->inlen	  = min(ucmd_size, udata->inlen);
	if (!(params->inlen)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "inval param. params->inlen:%zu, errno:%d(%pe)\n",
			params->inlen, ret, ERR_PTR(ret));
	}

	return ret;
}

STATIC S32 drv_ib_create_qp(struct shca_ib_dev *dev, struct ib_pd *pd, struct shca_ib_qp *qp,
							struct shca_create_qp_params *params)
{
	S32 err;
	struct shca_core_dev *core_dev = dev->core_dev;

	switch (qp->type) {
	case IB_QPT_GSI:
		err = shca_ib_create_gsi(pd, qp, params->attr);
		break;
	case SHCA_IB_QPT_HW_GSI:
		#if defined(HAVE_RDMA_RESTRACK_NO_TRACK)
		rdma_restrack_no_track(&qp->ibqp.res);
		#endif
		fallthrough;
	default:
		if (params->udata) {
			err = drv_ib_create_user_qp(dev, pd, qp, params);
		} else {
			err = drv_ib_create_kernel_qp(dev, pd, qp, params);
		}
	}

	if (err)
		goto out;

	qp->ibqp.qp_num = drv_ib_qp_gsi_smi_outer_qpn(qp->type, qp->trans_qp.base.qp.qpn);

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "qp create success, type:%s, ib_qpn:%#x, shca_qpn:%#x, rcqn:%#x, scqn:%#x\n",
					drv_ib_qp_type2str(qp->type), qp->ibqp.qp_num, qp->trans_qp.base.qp.qpn,
					params->attr->recv_cq ? to_scq(params->attr->recv_cq)->scq.cqn : (U32)-EINVAL,
					params->attr->send_cq ? to_scq(params->attr->send_cq)->scq.cqn : (U32)-EINVAL);
out:
	return err;
}

#if defined(HAVE_CREATE_QP_HAS_PARAM_IBQP)
S32 shca_ib_create_qp(struct ib_qp *ibqp, struct ib_qp_init_attr *attr, struct ib_udata *udata)
{
	struct shca_create_qp_params params;
	struct shca_ib_dev *dev = to_dev(ibqp->device);
	struct shca_ib_qp *qp	= to_qp(ibqp);
	struct ib_pd *pd		= ibqp->pd;
	S32 err						   = 0;
	struct shca_core_dev *core_dev = dev->core_dev;

	if (!udata)
		drv_ib_cmr_trace_id_gen();
	else
		drv_ib_cmr_trace_id_clear();

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "%s, cleate_flags:%#x, max_send_wr:%u, max_recv_wr:%u, max_send_sge:%u,"
				 "max_recv_sge:%u, max_inline_data:%u\n",
				 drv_ib_qp_type2str(attr->qp_type), attr->create_flags, attr->cap.max_send_wr,
				 attr->cap.max_recv_wr, attr->cap.max_send_sge,
				 attr->cap.max_recv_sge, attr->cap.max_inline_data);

	err = drv_ib_check_qp_type(attr->qp_type);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "check qp type failed, qp_type:%s, errno:%d(%pe)\n",
			drv_ib_qp_type2str(attr->qp_type), err, ERR_PTR(err));
		goto out;
	}
	qp->type = attr->qp_type;
	err = drv_ib_check_valid_flow(core_dev, attr);
	if (err)
		goto out;

	memset(&params, 0, sizeof(params));
	params.udata = udata;
	params.attr	 = attr;
	mutex_init(&qp->mutex);

	if (udata) {
		err = drv_ib_process_udata_size(core_dev, &params);
		if (err)
			goto out;

		params.ucmd = kzalloc(params.ucmd_size, GFP_KERNEL);
		if (!params.ucmd) {
			err = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(core_dev), "params.ucmd alloc failed, errno:%d(%pe)\n",
				err, ERR_PTR(err));
			goto out;
		}

		INJECT_START(core_dev, "copy_udata_fault_ret", &err)
		err = ib_copy_from_udata(params.ucmd, udata, params.inlen);
		INJECT_END;
		if (err) {
			CMR_LOG_ERROR(DEV_BDF(core_dev), "create qp ib_copy_from_udata failed, errno:%d(%pe)\n",
				err, ERR_PTR(err));
			goto free_ucmd;
		}

		drv_trace_id_set(((struct shca_ib_create_qp *)params.ucmd)->trace_id);

		err = drv_ib_process_vendor_flags(dev, qp, params.ucmd);
		if (err)
			goto free_ucmd;
	}

	err = drv_ib_process_create_flags(dev, qp, attr);
	if (err)
		goto free_ucmd;

	err = drv_ib_create_qp(dev, pd, qp, &params);
	if (err)
		goto free_ucmd;

	kfree(params.ucmd);
	params.ucmd = NULL;

	if (udata) {
		err = ib_copy_to_udata(udata, &params.resp, params.outlen);
		if (err) {
			CMR_LOG_ERROR(DEV_BDF(core_dev), "ib_copy_to_udata failed, errno:%d(%pe)\n",
				err, ERR_PTR(err));
			goto destroy_qp;
		}
	}

	goto out;

destroy_qp:
	if (qp->type == IB_QPT_GSI) {
		shca_ib_destroy_gsi(qp);
	} else {
#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
		drv_ib_destroy_qp_common(dev, qp, udata);
#else
		drv_ib_destroy_qp_common(dev, qp, pd);
#endif
	}

free_ucmd:
	kfree(params.ucmd);
	params.ucmd = NULL;

out:
	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "QP: qpn:%#x, state:%s, type:%s, rq_type:%u, port:%u; SQ: wqebb_cnt:%d, max_gs:%d, "
				 "max_post:%d; RQ: wqe_cnt:%d, max_gs:%d, max_post:%d\n",
				 qp->ibqp.qp_num, drv_ib_qp_state2str(qp->state), drv_ib_qp_type2str(qp->type), qp->rq_type,
				 qp->port, qp->sq.wqe_cnt, qp->sq.max_gs, qp->sq.max_post, qp->rq.wqe_cnt, qp->rq.max_gs,
				 qp->rq.max_post);
	return err;
}

#else
struct ib_qp *shca_ib_create_qp(struct ib_pd *pd, struct ib_qp_init_attr *attr, struct ib_udata *udata)
{
	struct shca_create_qp_params params;
	struct shca_ib_dev *dev = to_dev(pd->device);
	struct shca_ib_qp *qp	= NULL;
	S32 err						   = 0;
	struct shca_core_dev *core_dev = dev->core_dev;
	struct ib_qp *ibqp = NULL;

	if (!udata)
		drv_ib_cmr_trace_id_gen();
	else
		drv_ib_cmr_trace_id_clear();

	qp = kzalloc(sizeof(*qp), GFP_KERNEL);
	if (!qp) {
		err = -ENOMEM;
		ibqp = ERR_PTR(err);
		goto out;
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "%s, cleate_flags:%#x, max_send_wr:%u, max_recv_wr:%u, max_send_sge:%u,"
				 "max_recv_sge:%u, max_inline_data:%u\n",
				 drv_ib_qp_type2str(attr->qp_type), attr->create_flags, attr->cap.max_send_wr,
				 attr->cap.max_recv_wr, attr->cap.max_send_sge,
				 attr->cap.max_recv_sge, attr->cap.max_inline_data);

	err = drv_ib_check_qp_type(attr->qp_type);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "check qp type failed, qp_type:%s, errno:%d(%pe)\n",
			drv_ib_qp_type2str(attr->qp_type), err, ERR_PTR(err));
		goto free_qp;
	}
	qp->type = attr->qp_type;

	err = drv_ib_check_valid_flow(core_dev, attr);
	if (err)
		goto free_qp;

	memset(&params, 0, sizeof(params));
	params.udata = udata;
	params.attr	 = attr;
	mutex_init(&qp->mutex);

	if (udata) {
		err = drv_ib_process_udata_size(core_dev, &params);
		if (err)
			goto free_qp;

		params.ucmd = kzalloc(params.ucmd_size, GFP_KERNEL);
		if (!params.ucmd) {
			err = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(core_dev), "params.ucmd alloc failed, errno:%d(%pe)\n",
				err, ERR_PTR(err));
			goto free_qp;
		}

		INJECT_START(core_dev, "copy_udata_fault_ret", &err)
		err = ib_copy_from_udata(params.ucmd, udata, params.inlen);
		INJECT_END;
		if (err) {
			CMR_LOG_ERROR(DEV_BDF(core_dev), "create qp ib_copy_from_udata failed, errno:%d(%pe)\n",
				err, ERR_PTR(err));
			goto free_ucmd;
		}

		drv_trace_id_set(((struct shca_ib_create_qp *)params.ucmd)->trace_id);

		err = drv_ib_process_vendor_flags(dev, qp, params.ucmd);
		if (err)
			goto free_ucmd;
	}

	err = drv_ib_process_create_flags(dev, qp, attr);
	if (err)
		goto free_ucmd;

	err = drv_ib_create_qp(dev, pd, qp, &params);
	if (err)
		goto free_ucmd;

	kfree(params.ucmd);
	params.ucmd = NULL;

	if (udata) {
		err = ib_copy_to_udata(udata, &params.resp, params.outlen);
		if (err) {
			CMR_LOG_ERROR(DEV_BDF(core_dev), "ib_copy_to_udata failed, errno:%d(%pe)\n",
				err, ERR_PTR(err));
			goto destroy_qp;
		}
	}
	ibqp = &qp->ibqp;

	goto out;

destroy_qp:
	if (qp->type == IB_QPT_GSI) {
		shca_ib_destroy_gsi(qp);
	} else {
#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
		drv_ib_destroy_qp_common(dev, qp, udata);
#else
		drv_ib_destroy_qp_common(dev, qp, pd);
#endif
	}

free_ucmd:
	kfree(params.ucmd);
	params.ucmd = NULL;

free_qp:
	kfree(qp);
	ibqp = ERR_PTR(err);

out:
	return ibqp;
}

#endif
STATIC BOOL drv_ib_validate_rd_atomic(struct shca_ib_dev *dev, struct ib_qp_attr *attr, S32 attr_mask)
{
	BOOL valid_flag = SHCA_TRUE;
	S32 max_ra_res	= 1 << SHCA_CAP_GEN(dev->core_dev, log_max_ra_res_qp);
	S32 max_ra_req	= 1 << SHCA_CAP_GEN(dev->core_dev, log_max_ra_req_qp);

	if (max_ra_res == IB_QP_INVALID_RD_ATOMIC)
		max_ra_res -= 1;

	if (max_ra_req == IB_QP_INVALID_RD_ATOMIC)
		max_ra_req -= 1;

	if (attr_mask & IB_QP_MAX_QP_RD_ATOMIC && attr->max_rd_atomic > max_ra_res) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"max_rd_atomic invalid, max_rd_atomic:%d, max_ra_res:%d\n",
			attr->max_rd_atomic, max_ra_res);
		valid_flag = SHCA_FALSE;
		goto out;
	}

	if (attr_mask & IB_QP_MAX_DEST_RD_ATOMIC && attr->max_dest_rd_atomic > max_ra_req) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"max_dest_rd_atomic invalid,.max_dest_rd_atomic:%d, max_ra_req:%d\n",
			attr->max_dest_rd_atomic, max_ra_req);
		valid_flag = SHCA_FALSE;
	}

out:
	return valid_flag;
}

STATIC U32 ib_to_shca_rate_map(U8 rate)
{
	switch (rate) {
	case IB_RATE_PORT_CURRENT:
		return SHCA_IB_RATE_TAG_0;
	case IB_RATE_2_5_GBPS:
		return SHCA_IB_RATE_TAG_1;
	case IB_RATE_5_GBPS:
		return SHCA_IB_RATE_TAG_2;
	case IB_RATE_10_GBPS:
		return SHCA_IB_RATE_TAG_3;
	case IB_RATE_20_GBPS:
		return SHCA_IB_RATE_TAG_4;
	case IB_RATE_30_GBPS:
		return SHCA_IB_RATE_TAG_5;
	case IB_RATE_40_GBPS:
		return SHCA_IB_RATE_TAG_6;
#if defined(HAVE_IB_RATE_50_400_GBPS)
	case IB_RATE_50_GBPS:
		return SHCA_IB_RATE_TAG_7;
#endif
	case IB_RATE_60_GBPS:
		return SHCA_IB_RATE_TAG_8;
	case IB_RATE_80_GBPS:
		return SHCA_IB_RATE_TAG_9;
	case IB_RATE_100_GBPS:
		return SHCA_IB_RATE_TAG_10;
	case IB_RATE_120_GBPS:
		return SHCA_IB_RATE_TAG_11;
	case IB_RATE_200_GBPS:
		return SHCA_IB_RATE_TAG_12;
	default:
		return rate + SHCA_STAT_RATE_OFFSET;
	}
}

STATIC S32 ib_rate_to_shca(struct shca_ib_dev *dev, U8 rate)
{
	U64 stat_rate_support = 0;
	S32 ret				  = 0;

#if defined(HAVE_IB_RATE_50_400_GBPS)
	if ((rate == IB_RATE_300_GBPS) || (rate == IB_RATE_400_GBPS)) {
#else
	if (rate == IB_RATE_300_GBPS) {
#endif
		ret = SHCA_IB_RATE_TAG_0;
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "rate over 200GBPS, use rate:%u\n", ret);
		goto out;
	}

	if (rate == IB_RATE_PORT_CURRENT) {
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "use current rate:%u\n", rate);
		goto out;
	}

	if (rate < IB_RATE_2_5_GBPS ||
#if defined(HAVE_IB_RATE_50_400_GBPS)
			rate > IB_RATE_400_GBPS
#else
			rate > IB_RATE_300_GBPS
#endif
) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"rate invalid, rate:%u, errno:%d(%pe)\n", rate, ret, ERR_PTR(ret));
		goto out;
	}

	stat_rate_support = (U64)SHCA_CAP_GEN(dev->core_dev, stat_rate_support);
	while (rate != IB_RATE_PORT_CURRENT && !(1ULL << ib_to_shca_rate_map(rate) & stat_rate_support))
		--rate;

	ret = ib_to_shca_rate_map(rate);
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "ib_rate:%u map to shca_rate:%d\n", rate, ret);
out:
	return ret;
}

STATIC VOID drv_ib_qpc_timeout_conf(CONST struct ib_qp_attr *attr, struct shca_ifc_qpc *qpc)
{
	qpc->ack_timeout = attr->timeout;

	if (qpc->ack_timeout >= SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_1 &&
			qpc->ack_timeout <= SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_14) {
		qpc->log_rtm = SHCA_IB_LOG_RTM_FW_CFG_2;
	} else if (qpc->ack_timeout >= SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_15 &&
			qpc->ack_timeout <= SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_27) {
		qpc->log_rtm = SHCA_IB_LOG_RTM_FW_CFG_1;
	} else
		qpc->log_rtm = SHCA_IB_LOG_RTM_FW_CFG_0;
}

STATIC S32 shca_set_path(struct shca_ib_dev *dev, CONST struct rdma_ah_attr *ah, struct shca_ifc_qpc *qpc, U8 port,
						 S32 attr_mask, U32 path_flags, CONST struct ib_qp_attr *attr)
{
	CONST struct ib_global_route *grh = rdma_ah_read_grh(ah);
	S32 err							  = 0;
	S32 stat_rate;
	U8 ah_flags = rdma_ah_get_ah_flags(ah);
	U8 sl		= rdma_ah_get_sl(ah);

	if (attr_mask & IB_QP_PKEY_INDEX)
		qpc->pkey_index = attr->pkey_index;

	if (ah_flags & IB_AH_GRH) {
		#if defined(HAVE_IB_PORT_IMMUTABLE_READ)
		CONST struct ib_port_immutable *immutable;

		immutable = ib_port_immutable_read(&dev->ib_dev, port);
		if (grh->sgid_index >= immutable->gid_tbl_len) {
			err = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
				"sgid_index invalid, sgid_index:%u, max:%d, errno:%d(%pe)\n",
				grh->sgid_index, immutable->gid_tbl_len, err, ERR_PTR(err));
			goto out;
		}
		#endif
		qpc->src_addr_index = grh->sgid_index;
	}

	qpc->fl	  = !!(path_flags & SHCA_PATH_FLAG_FL);
	qpc->DLID = rdma_ah_get_dlid(ah);
	qpc->sl	  = sl;
	qpc->mlid = rdma_ah_get_path_bits(ah);

	stat_rate = ib_rate_to_shca(dev, rdma_ah_get_static_rate(ah));
	if (stat_rate < 0) {
		err = stat_rate;
		goto out;
	}

	qpc->stat_rate = stat_rate;
	qpc->lport_num = port - 1;
	if (attr_mask & IB_QP_TIMEOUT)
		drv_ib_qpc_timeout_conf(attr, qpc);

out:
	return err;
}

#ifdef HAVE_IB_QP_RMPN_XRQN
STATIC S32 drv_ib_set_qp_srqn(struct shca_ifc_qpc *qpc, struct ib_qp *qp, U32 srqn)
{
	S32 ret						 = 0;
	U32 rq_type					 = to_qp(qp)->rq_type;
	struct shca_ib_dev *dev		 = to_dev(qp->device);
	struct shca_srq_table *table = &dev->srq_table;
	struct shca_core_srq *core_srq;

	if (rq_type != SHCA_SRQ_RQ) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"rq type invalid, rq_type:%u, errno:%d(%pe)\n", rq_type, ret, ERR_PTR(ret));
		goto out;
	}

	xa_lock(&table->array);
	core_srq = (struct shca_core_srq *)xa_load(&table->array, srqn);
	xa_unlock(&table->array);
	if (!core_srq) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"no such srq, srqn:%#x, errno:%d(%pe)\n", srqn, ret, ERR_PTR(ret));
		goto out;
	}

	qp->srq	  = &to_sib_srq(core_srq)->ibsrq;
	qpc->srqn = srqn;
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "set srqn:%#x\n", qpc->srqn);

out:
	return ret;
}
#endif

U8 shca_qp_state_trans(U16 opcode)
{
	switch (opcode) {
	case SHCA_CMD_OP_RST2INIT_QP:
		return SHCA_QP_STATE_RST2INIT;
	case SHCA_CMD_OP_INIT2RTR_QP:
		return SHCA_QP_STATE_INIT2RTR;
	case SHCA_CMD_OP_RTR2RTS_QP:
		return SHCA_QP_STATE_RTR2RTS;
	case SHCA_CMD_OP_2RST_QP:
		return SHCA_QP_STATE_2RST;
	case SHCA_CMD_OP_SQERR2RTS_QP:
		return SHCA_QP_STATE_SQE2RTS;
	case SHCA_CMD_OP_2ERR_QP:
		return SHCA_QP_STATE_2ERR;
	default:
		return SHCA_QP_STATE_OTHERS;
	}
}

STATIC S32 __shca_ib_modify_qp(struct ib_qp *ibqp, CONST struct ib_qp_attr *attr, S32 attr_mask,
							   enum ib_qp_state cur_state, enum ib_qp_state new_state)
{
	S32 err = 0;
	STATIC CONST U16 optab[SHCA_QP_NUM_STATE][SHCA_QP_NUM_STATE] = {
		[SHCA_QP_STATE_RST] = {

				[SHCA_QP_STATE_RST]	 = SHCA_CMD_OP_2RST_QP,
				[SHCA_QP_STATE_ERR]	 = SHCA_CMD_OP_2ERR_QP,
				[SHCA_QP_STATE_INIT] = SHCA_CMD_OP_RST2INIT_QP,
			},
		[SHCA_QP_STATE_INIT] = {

				[SHCA_QP_STATE_RST]	 = SHCA_CMD_OP_2RST_QP,
				[SHCA_QP_STATE_ERR]	 = SHCA_CMD_OP_2ERR_QP,
				[SHCA_QP_STATE_INIT] = SHCA_CMD_OP_INIT2INIT_QP,
				[SHCA_QP_STATE_RTR]	 = SHCA_CMD_OP_INIT2RTR_QP,
			},
		[SHCA_QP_STATE_RTR] = {

				[SHCA_QP_STATE_RST] = SHCA_CMD_OP_2RST_QP,
				[SHCA_QP_STATE_ERR] = SHCA_CMD_OP_2ERR_QP,
				[SHCA_QP_STATE_RTS] = SHCA_CMD_OP_RTR2RTS_QP,
			},
		[SHCA_QP_STATE_RTS] = {

				[SHCA_QP_STATE_RST] = SHCA_CMD_OP_2RST_QP,
				[SHCA_QP_STATE_ERR] = SHCA_CMD_OP_2ERR_QP,
				[SHCA_QP_STATE_RTS] = SHCA_CMD_OP_RTS2RTS_QP,
			},
		[SHCA_QP_STATE_SQE] = {

				[SHCA_QP_STATE_RST] = SHCA_CMD_OP_2RST_QP,
				[SHCA_QP_STATE_ERR] = SHCA_CMD_OP_2ERR_QP,
				[SHCA_QP_STATE_RTS] = SHCA_CMD_OP_SQERR2RTS_QP,
			},
		[SHCA_QP_STATE_ERR] = {
			[SHCA_QP_STATE_RST] = SHCA_CMD_OP_2RST_QP,
			[SHCA_QP_STATE_ERR] = SHCA_CMD_OP_2ERR_QP,
		}};
	struct shca_ib_dev *dev		 = to_dev(ibqp->device);
	struct shca_ib_qp *qp		 = to_qp(ibqp);
	struct shca_ib_cq *send_cq;
	struct shca_ib_cq *recv_cq;
	struct shca_ib_qp_base *base = &qp->trans_qp.base;
	enum shca_qp_state shca_cur;
	enum shca_qp_state shca_new;
#ifdef HAVE_IB_QP_RMPN_XRQN
	struct ib_srq *old_srq	 = NULL;
#endif
	struct shca_ifc_qpc *qpc = NULL;
	struct shca_core_dev *core_dev = dev->core_dev;
	struct shca_ifc_rewrite_qpc_in *qpc_in;
	struct shca_ifc_rewrite_qpc_out *qpc_out;

	qpc_in = kmalloc(sizeof(*qpc_in), GFP_KERNEL);
	qpc_out = kmalloc(sizeof(*qpc_out), GFP_KERNEL);
	if (unlikely(!qpc_in || !qpc_out)) {
		err = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"qpn:%#x, qpc_in or qpc_out alloc failed, errno:%d(%pe)\n",
			ibqp->qp_num, err, ERR_PTR(err));
		goto out;
	}

	memset(qpc_in, 0, sizeof(*qpc_in));
	qpc = &qpc_in->write_ctx.qpc;
	memcpy(qpc, &base->qp.qpc, sizeof(*qpc));

	drv_ib_cmr_trace_id_gen();

	INJECT_START(core_dev, "qpc_log_ack_req_freq", qpc)
	qpc->log_ack_req_freq = SHCA_IB_ACK_REQ_FREQ;
	INJECT_END;

	if (drv_ib_is_sqp(qp->type)) {
		qpc->PMTU		 = IB_MTU_256;
		qpc->log_msg_max = SHCA_LOG_MSG_MAX_8;
	} else if (qp->type == IB_QPT_UD) {
		qpc->PMTU		 = IB_MTU_4096;
		qpc->log_msg_max = SHCA_LOG_MSG_MAX_12;
	} else if (attr_mask & IB_QP_PATH_MTU) {
		if (attr->path_mtu < IB_MTU_256 || attr->path_mtu > IB_MTU_4096) {
			err = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"qpn:%#x, mtu invalid, mtu %d, errno:%d(%pe)\n",
				ibqp->qp_num, attr->path_mtu, err, ERR_PTR(err));
			goto out;
		}
		qpc->PMTU		 = attr->path_mtu;
		qpc->log_msg_max = SHCA_CAP_GEN(core_dev, log_max_msg);
	}

	if (attr_mask & IB_QP_DEST_QPN)
		qpc->remote_qpn = attr->dest_qp_num;

	if (attr_mask & IB_QP_PKEY_INDEX)
		qpc->pkey_index = attr->pkey_index;
	if (drv_ib_is_sqp(qp->type)) {
		qpc->lport_num = qp->port - 1;
	}

	if (attr_mask & IB_QP_PORT) {
		qpc->lport_num = attr->port_num - 1;
	}

	if (attr_mask & IB_QP_AV) {
		err = shca_set_path(dev, &attr->ah_attr, qpc, attr_mask & IB_QP_PORT ? attr->port_num : qp->port,
							attr_mask, 0, attr);
		if (err)
			goto out;
	}

	if (attr_mask & IB_QP_TIMEOUT)
		drv_ib_qpc_timeout_conf(attr, qpc);

	if (attr_mask & IB_QP_RNR_RETRY)
		qpc->rnr_retry_num = attr->rnr_retry;
	if (attr_mask & IB_QP_RETRY_CNT)
		qpc->tmo_retry_num = attr->retry_cnt;

	if (attr_mask & IB_QP_MAX_DEST_RD_ATOMIC && attr->max_dest_rd_atomic) {
		if (attr->max_dest_rd_atomic == (IB_QP_INVALID_RD_ATOMIC - 1))
			qpc->log_rra_max = ilog2(IB_QP_INVALID_RD_ATOMIC);
		else
			qpc->log_rra_max = ilog2(attr->max_dest_rd_atomic);
	}

	if (attr_mask & IB_QP_MAX_QP_RD_ATOMIC && attr->max_rd_atomic) {
		if (attr->max_rd_atomic == (IB_QP_INVALID_RD_ATOMIC - 1))
			qpc->log_sra_max = ilog2(IB_QP_INVALID_RD_ATOMIC);
		else
			qpc->log_sra_max = ilog2(attr->max_rd_atomic);
	}

	if (attr_mask & IB_QP_MIN_RNR_TIMER)
		qpc->min_rnr_nak = attr->min_rnr_timer;

	if (attr_mask & IB_QP_SQ_PSN)
		qpc->send_start_psn = attr->sq_psn;
	if (attr_mask & IB_QP_RQ_PSN)
		qpc->rcv_start_psn = attr->rq_psn;

	if (attr_mask & IB_QP_QKEY)
		qpc->q_key = attr->qkey;

	if (qp->rq.wqe_cnt && (cur_state == IB_QPS_RESET) && (new_state == IB_QPS_INIT))
		qpc->dbr_addr = qp->db.dma;

	shca_cur = to_shca_state(cur_state);
	shca_new = to_shca_state(new_state);
	INJECT_START(core_dev, "shca_qp_state", &shca_new)
	INJECT_END;
	if (shca_cur >= SHCA_QP_NUM_STATE || shca_new >= SHCA_QP_NUM_STATE || !optab[shca_cur][shca_new]) {
		err = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"qpn:%#x, shca_cur:%s, shca_new:%s, qp state check failed, errno:%d(%pe)\n",
			ibqp->qp_num, shca_qp_state2str(shca_cur), shca_qp_state2str(shca_new), err, ERR_PTR(err));
		goto out;
	}

	if (shca_new == SHCA_QP_STATE_RTR)
		qpc->comm_set = 1;
	qpc->qp_state				= shca_new;
	qpc_in->write_ctx.qp_state_trans = shca_qp_state_trans(optab[shca_cur][shca_new]);

	#ifdef HAVE_IB_QP_RMPN_XRQN
	if (attr_mask & IB_QP_RMPN_XRQN) {
		old_srq = ibqp->srq;
		err		= drv_ib_set_qp_srqn(qpc, ibqp, attr->rmpn_xrqn);
		if (err) {
			old_srq = NULL;
			goto out;
		}
		atomic_dec(&old_srq->usecnt);
		atomic_inc(&ibqp->srq->usecnt);
	}
	#endif

	INJECT_START(core_dev, "qpc_lport_num", qpc)
	INJECT_END;

	INJECT_START(core_dev, "state_trans_check_fail", &qpc_in->write_ctx);
	INJECT_END;

	drv_ib_qp_fill_db_cfg(optab[shca_cur][shca_new], &qpc_in->write_ctx);
	drv_ib_debug_print_qpc(dev->core_dev, base->qp.qpn, &qpc_in->write_ctx.qpc);
	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[start]context_rewrite. qp_state_trans:%u, qpn:%#x\n",
				  qpc_in->write_ctx.qp_state_trans, base->qp.qpn);
	INJECT_START(core_dev, "modify_qpc_fail", &err)
	err = shca_icm_context_rewrite(dev->core_dev, SHCA_CONTEXT_TYPE_QP, base->qp.qpn,
			(void *)&qpc_in->write_ctx, (void *)qpc_out);
	INJECT_END;
	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[End]context_rewrite. qp_state_trans:%u, qpn:%#x\n",
				  qpc_in->write_ctx.qp_state_trans, base->qp.qpn);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"qpn:%#x, qp icm context rewrite failed, errno:%d(%pe)\n", ibqp->qp_num, err, ERR_PTR(err));
		goto out;
	}

	memcpy(&base->qp.qpc, &qpc_out->qpc, sizeof(base->qp.qpc));

	qp->state = new_state;
	if (attr_mask & IB_QP_PORT)
		qp->port = attr->port_num;

	if (new_state == IB_QPS_RESET && !ibqp->uobject) {
		drv_ib_get_cqs(qp->type, qp->ibqp.send_cq, qp->ibqp.recv_cq, &send_cq, &recv_cq);
		shca_ib_cq_clean(recv_cq, base->qp.qpn, ibqp->srq ? to_srq(ibqp->srq) : NULL);
		if (send_cq != recv_cq)
			shca_ib_cq_clean(send_cq, base->qp.qpn, NULL);
		qp->rq.head		= 0;
		qp->rq.tail		= 0;
		qp->sq.head		= 0;
		qp->sq.tail		= 0;
		qp->sq.cur_post = 0;
		if (qp->sq.wqe_cnt)
			qp->sq.cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, 0);
		qp->sq.last_poll		= 0;
		qp->db.db[SHCA_RCV_DBR] = 0;
		qp->db.db[SHCA_SND_DBR] = 0;
	}

out:
#ifdef HAVE_IB_QP_RMPN_XRQN
	if (err && old_srq) {
		atomic_dec(&ibqp->srq->usecnt);
		atomic_inc(&old_srq->usecnt);
		ibqp->srq = old_srq;
	}
#endif

	kfree(qpc_in);
	qpc_in = NULL;

	kfree(qpc_out);
	qpc_out = NULL;
	return err;
}

S32 shca_ib_modify_qp(struct ib_qp *ibqp, struct ib_qp_attr *attr, S32 attr_mask, struct ib_udata *udata)
{
	S32 err						   = 0;
	struct shca_ib_dev *dev = to_dev(ibqp->device);
	struct shca_ib_qp *qp	= to_qp(ibqp);
	struct shca_ib_modify_qp ucmd;
	enum ib_qp_type qp_type;
	enum ib_qp_state cur_state = 0;
	enum ib_qp_state new_state = 0;
	struct shca_core_dev *core_dev = dev->core_dev;

	drv_ib_cmr_trace_id_gen();

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "qpn:%#x, qp_type:%s, qp_state:%s, port:%u, attr_mask:%#x, attr->cur_qp_state:%s, attr->qp_state:%s\n",
				 ibqp->qp_num, drv_ib_qp_type2str(qp->type),
				 drv_ib_qp_state2str(qp->state), qp->port,
				 attr_mask, drv_ib_qp_state2str(attr->cur_qp_state),
				 drv_ib_qp_state2str(attr->qp_state));

	if (attr_mask & ~(
		IB_QP_RATE_LIMIT | IB_QP_ATTR_STANDARD_BITS
	#if defined(HAVE_IB_QP_RMPN_XRQN)
		| IB_QP_RMPN_XRQN
	#endif
)) {
		err = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"qpn:%#x, attr_mask invalid, mask:%d, errno:%d(%pe)\n",
			ibqp->qp_num, attr_mask, err, ERR_PTR(err));
		goto out;
	}

	if (ibqp->rwq_ind_tbl) {
		err = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "qpn:%#x, unsupport rwq_ind_tbl, errno:%d(%pe)\n",
			ibqp->qp_num, err, ERR_PTR(err));
		goto out;
	}

	memset(&ucmd, 0, sizeof(ucmd));
	if (udata && udata->inlen) {
		if (udata->inlen < sizeof(ucmd)) {
			err = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(core_dev), "qpn:%#x, inlen of udate invalid, inlen:%zu, ucmd_size:%zu, errno:%d(%pe)\n",
				ibqp->qp_num, udata->inlen, sizeof(ucmd), err, ERR_PTR(err));
			goto out;
		}

		if (ib_copy_from_udata(&ucmd, udata, min(udata->inlen, sizeof(ucmd)))) {
			err = -EFAULT;
			CMR_LOG_ERROR(DEV_BDF(core_dev), "qpn:%#x, ib_copy_from_udata failed, errno:%d(%pe)\n",
				ibqp->qp_num, err, ERR_PTR(err));
			goto out;
		}

		drv_trace_id_set(ucmd.trace_id);
	}

	if (qp->type == IB_QPT_GSI) {
		err = shca_ib_gsi_modify_qp(ibqp, attr, attr_mask);
		goto out;
	}
	qp_type = (qp->type == SHCA_IB_QPT_HW_GSI) ? IB_QPT_GSI : qp->type;

	mutex_lock(&qp->mutex);
	cur_state = attr_mask & IB_QP_CUR_STATE ? attr->cur_qp_state : qp->state;
	new_state = attr_mask & IB_QP_STATE ? attr->qp_state : cur_state;
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(qpn:%#x) modfiy qp state. old:%s->new:%s.\n",
				ibqp->qp_num, drv_ib_qp_state2str(cur_state), drv_ib_qp_state2str(new_state));
	if (!ib_modify_qp_is_ok(cur_state, new_state, qp_type, attr_mask
#if defined(HAVE_IB_MODIFY_QP_IS_OK_HAS_PARAM_RDMA_LINK_LAYER)
, IB_LINK_LAYER_INFINIBAND
#endif
)) {
		err = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"qpn:%#x, invalid QP state transition %s-->%s, qp_type %s, attr_mask 0x%x, errno:%d(%pe)\n",
			ibqp->qp_num, drv_ib_qp_state2str(cur_state), drv_ib_qp_state2str(new_state),
			drv_ib_qp_type2str(qp->type), attr_mask, err, ERR_PTR(err));
		goto unlock;
	}

	INJECT_START(core_dev, "attr_port", &attr->port_num)
	INJECT_END;
	if ((attr_mask & IB_QP_PORT) && (attr->port_num == 0 || attr->port_num > (U32)dev->num_ports)) {
		err = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"qpn:%#x, port_num invalid, the number of ports should be from 1 to %d, port_num:%d, errno:%d(%pe)\n",
			ibqp->qp_num, dev->num_ports, attr->port_num, err, ERR_PTR(err));
		goto unlock;
	}

	if ((attr_mask & IB_QP_PKEY_INDEX) && attr->pkey_index >= dev->pkey_table_len) {
		err = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"qpn:%#x, pkey_index invalid, pkey_index:%d, pkey_table_len:%d, errno:%d(%pe)\n",
			ibqp->qp_num, attr->pkey_index, dev->pkey_table_len, err, ERR_PTR(err));
		goto unlock;
	}

	if (!drv_ib_validate_rd_atomic(dev, attr, attr_mask)) {
		err = -EINVAL;
		goto unlock;
	}

	if (cur_state == new_state && cur_state == IB_QPS_RESET) {
		err = 0;
		goto unlock;
	}

	drv_ib_qp_gsi_smi_inner_qpn(qp);

	err = __shca_ib_modify_qp(ibqp, attr, attr_mask, cur_state, new_state);
	if (err)
		goto unlock;

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "qp modify success,.qpn:%#x qp_type:%s, qp_state:%s, port:%u\n",
				ibqp->qp_num, drv_ib_qp_type2str(qp->type), drv_ib_qp_state2str(cur_state), qp->port);

unlock:
	mutex_unlock(&qp->mutex);
out:
	return err;
}

U8 drv_ib_to_ib_qp_state(struct shca_core_dev *core_dev, struct shca_ifc_qpc *qpc)
{
	U8 state;
	U8 tmp_state = qpc->qp_state;

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "qp_state:%s, rx_tgt_qp_state:%s, tx_qp_state:%s, rx_ini_qp_state:%s\n",
				 shca_qp_state2str(qpc->qp_state), shca_qp_state2str(qpc->rx_tgt_qp_state),
				 shca_qp_state2str(qpc->tx_qp_state), shca_qp_state2str(qpc->rx_ini_qp_state));

	INJECT_START(core_dev, "qpc_qp_state", &tmp_state)
	INJECT_END;

#if defined(SHCA_SUPPORT_FPGA) || defined(SHCA_SUPPORT_ASIC)
	if (qpc->qp_state == SHCA_QP_STATE_RTS && qpc->rx_ini_qp_state == SHCA_QP_STATE_RTS &&
		qpc->rx_tgt_qp_state == SHCA_QP_STATE_RTS) {
		tmp_state = (qpc->tx_ud_sqer2rts_flag != qpc->qpc_ud_sqer2rts_flag) ? qpc->qp_state : qpc->tx_qp_state;
	}

	if (qpc->rx_tgt_qp_state == SHCA_QP_STATE_ERR || qpc->tx_qp_state == SHCA_QP_STATE_ERR ||
		qpc->rx_ini_qp_state == SHCA_QP_STATE_ERR || qpc->qp_state == SHCA_QP_STATE_ERR) {
		tmp_state = IB_QPS_ERR;
	}
#endif

	switch (tmp_state) {
	case SHCA_QP_STATE_RST:
		state = IB_QPS_RESET;
		break;
	case SHCA_QP_STATE_INIT:
		state = IB_QPS_INIT;
		break;
	case SHCA_QP_STATE_RTR:
		state = IB_QPS_RTR;
		break;
	case SHCA_QP_STATE_RTS:
		state = IB_QPS_RTS;
		break;
	case SHCA_QP_STATE_SQE:
		state = IB_QPS_SQE;
		break;
	case SHCA_QP_STATE_ERR:
		state = IB_QPS_ERR;
		break;
	default:
		state = -1;
		break;
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "soft update to state:%s\n", drv_ib_qp_state2str(state));
	return state;
}

S32 shca_to_ib_rate_map(U8 rate)
{
	S32 result = 0;

	STATIC CONST S8 rates[] = {IB_RATE_PORT_CURRENT, IB_RATE_2_5_GBPS, IB_RATE_5_GBPS,	 IB_RATE_10_GBPS,
							   IB_RATE_20_GBPS,		 IB_RATE_30_GBPS,  IB_RATE_40_GBPS,
#if defined(HAVE_IB_RATE_50_400_GBPS)
							   IB_RATE_50_GBPS,
#endif
							   IB_RATE_60_GBPS,		 IB_RATE_80_GBPS,  IB_RATE_100_GBPS, IB_RATE_120_GBPS,
							   IB_RATE_200_GBPS};

	if (rate < ARRAY_SIZE(rates)) {
		result = rates[rate];
		goto out;
	}

	result = rate - SHCA_STAT_RATE_OFFSET;

out:
	return result;
}

void drv_ib_to_rdma_ah_attr(struct shca_ib_dev *ibdev, struct rdma_ah_attr *ah_attr,
								   struct shca_ifc_qpc *qpc)
{
	U32 port = qpc->lport_num;
	U8 static_rate;

	memset(ah_attr, 0, sizeof(*ah_attr));
	if (!port || port > (U32)ibdev->num_ports) {
		CMR_LOG_ERROR(DEV_BDF(ibdev->core_dev),
			"port_num invalid, the number of ports should be from 1 to %d, port_num:%u\n", ibdev->num_ports, port);
		goto out;
	}

	ah_attr->type = rdma_ah_find_type(&ibdev->ib_dev, port);
	rdma_ah_set_port_num(ah_attr, port);
	rdma_ah_set_sl(ah_attr, qpc->sl);
	rdma_ah_set_dlid(ah_attr, qpc->DLID);
	static_rate = qpc->stat_rate;
	rdma_ah_set_static_rate(ah_attr, shca_to_ib_rate_map(static_rate));
	ah_attr->grh.sgid_index = qpc->src_addr_index;
out:
	return;
}

S32 drv_ib_query_qp_attr(struct shca_ib_dev *dev, struct shca_ib_qp *qp, struct ib_qp_attr *qp_attr)
{
	S32 err;
	enum shca_context_type ctx_type = SHCA_CONTEXT_TYPE_QP;
	struct shca_ifc_qpc qpc;

	memset(&qpc, 0, sizeof(qpc));

	INJECT_START(dev->core_dev, "query_read_qpc_fail", &err)
	err = shca_icm_context_read(dev->core_dev, ctx_type, qp->trans_qp.base.qp.qpn, &qpc);
	INJECT_END;
	if (err < 0) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"query qp read context failed, qpn:%#x, errno:%d(%pe)\n",
			qp->trans_qp.base.qp.qpn, err, ERR_PTR(err));
	}
	qpc.lport_num = qpc.lport_num + 1;

	qp->state = drv_ib_to_ib_qp_state(dev->core_dev, &qpc);
	if (qp->state > IB_QPS_ERR) {
		err = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"drv_ib_to_ib_qp_state failed, qpn:%#x, errno:%d(%pe)\n",
			qp->trans_qp.base.qp.qpn, err, ERR_PTR(err));
		goto out;
	}

	qp_attr->path_mtu = qpc.PMTU;
	qp_attr->qkey	  = qpc.q_key;
	qp_attr->sq_psn = qpc.qp_init_rtr2rts_flag ? qpc.npsn : qpc.send_start_psn;
	qp_attr->rq_psn		   = qpc.epsn;
	qp_attr->dest_qp_num   = qpc.remote_qpn;
	qp_attr->max_rd_atomic = 1 << qpc.log_sra_max;
	if (1 << qpc.log_sra_max == IB_QP_INVALID_RD_ATOMIC)
		qp_attr->max_rd_atomic -= 1;
	qp_attr->max_dest_rd_atomic = 1 << qpc.log_rra_max;
	if (1 << qpc.log_rra_max == IB_QP_INVALID_RD_ATOMIC)
		qp_attr->max_dest_rd_atomic -= 1;
	qp_attr->min_rnr_timer = qpc.min_rnr_nak;
	qp_attr->retry_cnt	   = qpc.tmo_retry_num;
	qp_attr->rnr_retry	   = qpc.rnr_retry_num;

	if (qp->type == IB_QPT_RC || qp->type == IB_QPT_UC)
		drv_ib_to_rdma_ah_attr(dev, &qp_attr->ah_attr, &qpc);
	qp_attr->pkey_index = qpc.pkey_index;
	qp_attr->timeout	= qpc.ack_timeout;
	qp_attr->port_num	= qpc.lport_num;
out:
	return err;
}

S32 shca_ib_query_qp(struct ib_qp *ibqp, struct ib_qp_attr *qp_attr, S32 qp_attr_mask,
					 struct ib_qp_init_attr *qp_init_attr)
{
	struct shca_ib_dev *dev = to_dev(ibqp->device);
	struct shca_ib_qp *qp	= to_qp(ibqp);
	S32 err					= 0;

	drv_ib_cmr_trace_id_gen();

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "qpn:%#x, qp_attr_mask:%#x, type:%s, state:%s\n", ibqp->qp_num,
				  qp_attr_mask, drv_ib_qp_type2str(qp->type), drv_ib_qp_state2str(qp->state));

	if (ibqp->rwq_ind_tbl) {
		err = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"qpn:%#x, unsupport rwq_ind_tbl, errno:%d(%pe)\n", ibqp->qp_num, err, ERR_PTR(err));
		goto out;
	}

	if (qp->type == IB_QPT_GSI) {
		err = shca_ib_gsi_query_qp(ibqp, qp_attr, qp_attr_mask, qp_init_attr);
		goto out;
	}

	memset(qp_init_attr, 0, sizeof(*qp_init_attr));
	memset(qp_attr, 0, sizeof(*qp_attr));

	mutex_lock(&qp->mutex);

	drv_ib_qp_gsi_smi_inner_qpn(qp);

	err = drv_ib_query_qp_attr(dev, qp, qp_attr);
	if (err)
		goto unlock;

	qp_attr->qp_state		  = qp->state;
	qp_attr->cur_qp_state	  = qp_attr->qp_state;
	qp_attr->cap.max_recv_wr  = qp->rq.wqe_cnt;
	qp_attr->cap.max_recv_sge = qp->rq.max_gs;

	if (!ibqp->uobject) {
		qp_attr->cap.max_send_wr  = qp->sq.max_post;
		qp_attr->cap.max_send_sge = qp->sq.max_gs;
		qp_init_attr->qp_context  = ibqp->qp_context;
	} else {
		qp_attr->cap.max_send_wr  = 0;
		qp_attr->cap.max_send_sge = 0;
	}
	qp_attr->cap.max_inline_data = qp->max_inline_data;

	qp_init_attr->qp_type	   = qp->type;
	qp_init_attr->recv_cq	   = ibqp->recv_cq;
	qp_init_attr->send_cq	   = ibqp->send_cq;
	qp_init_attr->srq		   = ibqp->srq;
	qp_init_attr->cap		   = qp_attr->cap;
	qp_init_attr->create_flags = qp->flags;
	qp_init_attr->sq_sig_type = qp->sq_signal_bits & SHCA_WQE_CTRL_CQ_UPDATE ? IB_SIGNAL_ALL_WR : IB_SIGNAL_REQ_WR;

unlock:
	mutex_unlock(&qp->mutex);
out:
	return err;
}

S32 shca_ib_qp_init_table(struct shca_ib_dev *dev)
{
	S32 ret						   = 0;
	struct shca_ib_qp_table *table = &dev->qp_table;

	spin_lock_init(&table->lock);
	INIT_RADIX_TREE(&table->tree, GFP_ATOMIC);

	dev->qp_event_proc_wq = alloc_ordered_workqueue("shca_qp_event_proc_wq", WQ_UNBOUND);
	if (!dev->qp_event_proc_wq) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(dev->core_dev), "alloc_ordered_workqueue fail. ret:%d\n", ret);
	}

	table->nb.notifier_call = drv_ib_rsc_event_notifier;
	(void) shca_drv_core_notifier_register(dev->core_dev, &table->nb);

	return ret;
}

void shca_ib_qp_cleanup_table(struct shca_ib_dev *dev)
{
	struct shca_ib_qp_table *table = &dev->qp_table;

	(void) shca_drv_core_notifier_unregister(dev->core_dev, &table->nb);

	if (dev->qp_event_proc_wq)
		destroy_workqueue(dev->qp_event_proc_wq);
}
