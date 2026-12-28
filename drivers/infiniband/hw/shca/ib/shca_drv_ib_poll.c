// SPDX-License-Identifier: GPL-2.0-only

#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/workqueue.h>
#include <linux/compiler.h>
#include <linux/kernel.h>
#include <rdma/ib_umem.h>
#include <rdma/ib_verbs.h>
#include <rdma/ib_cache.h>
#include "shca_drv_log.h"
#include "shca_types.h"
#include "shca_drv_ib.h"
#include "shca_driver.h"
#include "shca_drv_ib_qp.h"
#include "shca_drv_ib_gsi.h"
#include "shca_drv_ib_poll.h"
#include "shca_drv_ib_post.h"
#include "shca_drv_core_types.h"

#define IO_CQ_REPORT_MISSED_EVENTS_ERR		(1)
#define IO_CQE_SIZE_64						(64)

#ifdef SHCA_SUPPORT_DEBUG
#define DUMP_CQE_INFO_BUF_SIZE (256)
#endif

STATIC void drv_ib_handle_converted_opcode(struct ib_wc *wc, struct shca_ib_wq *wq, U16 head)
{
	if (wq->w_list[head].original_opcode == wq->w_list[head].converted_opcode)
		return;

	switch (wq->w_list[head].original_opcode) {
	case SHCA_OPCODE_LOCAL_INV:
		wc->opcode = IB_WC_LOCAL_INV;
		break;
	case SHCA_OPCODE_REG_MR:
		wc->opcode = IB_WC_REG_MR;
		break;
	}
}

S32 shca_ib_nofity_cq(struct ib_cq *ibcq, enum ib_cq_notify_flags flags)
{
	struct shca_core_dev *core_dev;
	struct shca_ib_cq *cq;
	void __iomem *uar_page;
	ULong irq_flags;
	S32 ret = 0;

	core_dev = to_dev(ibcq->device)->core_dev;
	cq = to_scq(ibcq);
	uar_page = core_dev->priv.uar->map;

	if (unlikely(shca_drv_core_get_dev_state(core_dev) == SHCA_DEVICE_STATE_INTERNAL_ERROR)) {
		LOG_LIMIT_ERROR(DEV_BDF(core_dev), 1, 3,
						"core dev state error, state = %d, not notify cq 0x%x, diretctly return 0\n",
						core_dev->state, cq->scq.cqn);
		goto out;
	}

	spin_lock_irqsave(&cq->lock, irq_flags);
	if (cq->notify_flags != IB_CQ_NEXT_COMP)
		cq->notify_flags = flags & IB_CQ_SOLICITED_MASK;

	if ((flags & IB_CQ_REPORT_MISSED_EVENTS) && !list_empty(&cq->wc_list))
		ret = IO_CQ_REPORT_MISSED_EVENTS_ERR;
	spin_unlock_irqrestore(&cq->lock, irq_flags);

	shca_drv_ib_cq_notify(&cq->scq,
			(flags & IB_CQ_SOLICITED_MASK) == IB_CQ_SOLICITED ?
			SHCA_CQ_DB_REQ_NOTIFY_SOL : SHCA_CQ_DB_REQ_NOTIFY_ALL,
			uar_page, to_scq(ibcq)->scq.cons_index);

out:
	return ret;
}

STATIC S32 drv_ib_poll_soft_wc(struct shca_ib_cq *cq, S32 num_entries,
		struct ib_wc *wc, BOOL is_fatal_err)
{
	struct drv_ib_wc *soft_wc;
	struct drv_ib_wc *next;
	S32 npolled = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(cq->ibcq.device)->core_dev;
	list_for_each_entry_safe(soft_wc, next, &cq->wc_list, list) {
		if (npolled >= num_entries)
			break;

		LOG_LIMIT_DEBUG(DEV_BDF(core_dev), 1, 3, "polled software generated completion on CQ 0x%x\n", cq->scq.cqn);

		if (unlikely(is_fatal_err)) {
			soft_wc->wc.status = IB_WC_WR_FLUSH_ERR;
			soft_wc->wc.vendor_err = SHCA_CQE_SYNDROME_WR_FLUSH_ERR;
		}

		wc[npolled] = soft_wc->wc;
		npolled++;
		list_del(&soft_wc->list);
		atomic_set(&soft_wc->in_use, 0);
	}

	return npolled;
}

STATIC void drv_ib_sw_comp(struct shca_ib_qp *qp, S32 num_entries, struct ib_wc *wc,
		S32 *npolled, BOOL is_send)
{
	struct shca_ib_wq *wq;
	U32 cur;
	S32 np;
	U32 i;
	U32 idx;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(qp->ibqp.device)->core_dev;
	wq = (is_send) ? &qp->sq : &qp->rq;
	cur = wq->head - wq->tail;
	np = *npolled;

	if (cur == 0) {
		LOG_LIMIT_DEBUG(DEV_BDF(core_dev), 1, 6, "no outstanding wqe req to handle!\n");
		goto end;
	}

	for (i = 0;  i < cur && np < num_entries; i++) {
		idx = (is_send) ? wq->last_poll : wq->tail;
		idx &= (wq->wqe_cnt - 1);
		wc->wr_id = wq->wrid[idx];
		wc->status = IB_WC_WR_FLUSH_ERR;
		wc->vendor_err = SHCA_CQE_SYNDROME_WR_FLUSH_ERR;
		wq->tail++;
		if (is_send)
			wq->last_poll = wq->w_list[idx].next;
		np++;
		wc->qp = &qp->ibqp;
		wc++;
	}
	*npolled = np;

end:
	return;
}

STATIC void drv_ib_poll_sw_comp(struct shca_ib_cq *cq, S32 num_entries,
		struct ib_wc *wc, S32 *npolled)
{
	struct shca_ib_qp *qp;

	*npolled = 0;
	list_for_each_entry(qp, &cq->list_send_qp, cq_send_list) {
		drv_ib_sw_comp(qp, num_entries, wc + *npolled, npolled, SHCA_TRUE);
		if (*npolled >= num_entries)
			goto end;
	}

	list_for_each_entry(qp, &cq->list_recv_qp, cq_recv_list) {
		drv_ib_sw_comp(qp, num_entries, wc + *npolled, npolled, SHCA_FALSE);
		if (*npolled >= num_entries)
			goto end;
	}
end:
	return;
}

static inline S32 drv_ib_cqe_is_sw_owned(U8 own, S32 index, S32 mask)
{
	return own == !(index & mask);
}

void *shca_drv_ib_get_cqe(struct shca_ib_cq *cq, S32 n)
{
	return shca_drv_core_frag_buf_get_wqe(&cq->buf.fbc, n);
}

void *drv_ib_get_sw_cqe(struct shca_ib_cq *cq, S32 n)
{
	void *cqe;
	struct shca_cqe64 *cqe64;

	cqe = shca_drv_ib_get_cqe(cq, n & cq->ibcq.cqe);

	cqe64 = (cq->scq.cqe_sz == IO_CQE_SIZE_64) ? cqe : cqe + IO_CQE_SIZE_64;

	if (likely(cqe64->opcode != SHCA_CQE_INVALID) &&
			(drv_ib_cqe_is_sw_owned(cqe64->owner, n, cq->ibcq.cqe + 1))) {
		goto end;
	} else {
		cqe = NULL;
		goto end;
	}

end:
	return cqe;
}

STATIC void *drv_ib_next_cqe_sw(struct shca_ib_cq *cq)
{
	return drv_ib_get_sw_cqe(cq, cq->scq.cons_index);
}

STATIC void drv_ib_handle_good_req(struct ib_wc *wc, struct shca_cqe64 *cqe)
{
	wc->wc_flags = 0;
	switch (cqe->wqe_opcode) {
	case SHCA_OPCODE_RDMA_WRITE_IMM:
		wc->wc_flags |= IB_WC_WITH_IMM;
		fallthrough;
	case SHCA_OPCODE_RDMA_WRITE:
		wc->opcode    = IB_WC_RDMA_WRITE;
		break;
	case SHCA_OPCODE_SEND_IMM:
		wc->wc_flags |= IB_WC_WITH_IMM;
		fallthrough;
	case SHCA_OPCODE_NOP:
	case SHCA_OPCODE_SEND:
		wc->opcode    = IB_WC_SEND;
		break;
	case SHCA_OPCODE_RDMA_READ:
		wc->opcode    = IB_WC_RDMA_READ;
		wc->byte_len  = cqe->byte_cnt;
		break;
	case SHCA_OPCODE_ATOMIC_CS:
		wc->opcode    = IB_WC_COMP_SWAP;
		wc->byte_len  = 8;
		break;
	case SHCA_OPCODE_ATOMIC_FA:
		wc->opcode    = IB_WC_FETCH_ADD;
		wc->byte_len  = 8;
		break;
	}
}

STATIC void drv_ib_handle_atomics(struct shca_ib_qp *qp, U16 tail, U16 head)
{
	U16 idx;

	do {
		idx = tail & (qp->sq.wqe_cnt - 1);
		if (idx == head)
			break;

		tail = qp->sq.w_list[idx].next;
	} while (1);
	tail = qp->sq.w_list[idx].next;
	qp->sq.last_poll = tail;
}

STATIC void drv_ib_handle_cqe_in_resp(struct ib_wc *wc, struct shca_cqe64 *cqe,
		struct shca_ib_qp *qp, struct shca_ib_srq **srq)
{
	struct shca_ib_dev *dev;
	struct shca_ib_wq *wq;
	U8 opcode;
	U16 wqe_idx;
	U32 send_option = shca_get_send_option_mode();
	U32 immediate = cqe->immediate;
	U8 inv_enable = SHCA_FALSE;

	dev = to_dev(qp->ibqp.device);

	if (qp->ibqp.srq) {
		*srq = to_srq(qp->ibqp.srq);
		if (*srq) {
			wqe_idx = cqe->wqe_counter & ((*srq)->core_srq.max_wqe_num_usr_cfg - 1);
			wc->wr_id = (*srq)->wrid[wqe_idx];
		}
	} else {
		*srq = NULL;
		wq   = &qp->rq;
		wc->wr_id = wq->wrid[wq->tail & (wq->wqe_cnt - 1)];
++wq->tail;
	}

	wc->byte_len = cqe->byte_cnt;
	wc->status = IB_WC_SUCCESS;

	opcode = cqe->opcode;
	switch (opcode) {
	case SHCA_CQE_RESP_WR_IMM:
		wc->opcode      = IB_WC_RECV_RDMA_WITH_IMM;
		wc->wc_flags    = IB_WC_WITH_IMM;
		wc->ex.imm_data = immediate;
		break;
	case SHCA_CQE_RESP_SEND:
		wc->opcode   = IB_WC_RECV;
		wc->wc_flags = IB_WC_IP_CSUM_OK;
		break;
	case SHCA_CQE_RESP_SEND_IMM:
		if (send_option == SHCA_DRV_SEND_OPTION_BOTH && immediate & (1U << 31)) {
			immediate &= ~(1U << 31);
			inv_enable = SHCA_TRUE;
		}

		wc->opcode = IB_WC_RECV;
		if (send_option == SHCA_DRV_SEND_OPTION_INV_ENABLE || inv_enable) {
			wc->wc_flags           = IB_WC_WITH_INVALIDATE;
			wc->ex.invalidate_rkey = immediate;
		} else {
			wc->wc_flags    = IB_WC_WITH_IMM;
			wc->ex.imm_data = immediate;
		}
		break;
	default:
		wc->status = IB_WC_GENERAL_ERR;
		LOG_DEV_ERROR(DEV_BDF(dev->core_dev), "invalid cqe opcode:0x%x\n", opcode);
		break;
	}

	wc->src_qp = cqe->rqpn;
	wc->dlid_path_bits = cqe->ml_path;
	if (unlikely(drv_ib_is_qp1(qp->ibqp.qp_type))) {
		ib_find_cached_pkey(&dev->ib_dev, qp->port, cqe->pkey & 0xffff,
			   &wc->pkey_index);
	} else
		wc->pkey_index = 0;

	wc->slid = cqe->slid;
	wc->sl = cqe->sl;
}

#ifdef SHCA_SUPPORT_DEBUG
STATIC void drv_ib_deal_cqe(struct shca_cqe64 *cqe64, struct shca_ib_dev *dev)
{
	S8 cqe_buf[DUMP_CQE_INFO_BUF_SIZE] = {0};
	S8 *buf_start = cqe_buf;
	S8 *buf_end = cqe_buf + DUMP_CQE_INFO_BUF_SIZE - 1;
	S32 out_control = drv_ib_get_io_debug_log_enable(dev->core_dev);

	if (!(out_control & SHCA_IB_IO_DEBUG_ON_QP_ALL ||
		(out_control & SHCA_IB_IO_DEBUG_ON_QP0_QP1 &&
		((cqe64->qpn_dctn == SHCA_SMI_QP0) || (cqe64->qpn_dctn == SHCA_GSI_QP1))))) {
		goto out;
	}

	if ((cqe64->opcode == SHCA_CQE_REQ_ERR) || (cqe64->opcode == SHCA_CQE_RESP_ERR))
		goto out;

	snprintf(buf_start, buf_end - buf_start, "CQE_%s ", shca_drv_ib_cqe_opcode_str(cqe64->opcode));
	buf_start += strlen(buf_start);

	if ((cqe64->opcode < SHCA_CQE_RESP_WR_IMM) || (cqe64->opcode > SHCA_CQE_RESP_MIRROR)) {
		snprintf(buf_start, buf_end - buf_start, "OPCODE_%s ", shca_ib_opcode_type_str(cqe64->wqe_opcode));
		buf_start += strlen(buf_start);
	}

	snprintf(buf_start, buf_end - buf_start,
			"srqn 0x%x qpn 0x%x own %d se %d wqe_idx 0x%x ml_path:%d slid %d rqpn 0x%x "
			"sl %d grh %d fl %d imm_pkey 0x%x bytes %d timestamp %u(clk)",
			cqe64->srqn, cqe64->qpn_dctn, cqe64->owner, cqe64->se, cqe64->wqe_counter,
			cqe64->ml_path, cqe64->slid, cqe64->rqpn, cqe64->sl, cqe64->grh, cqe64->fl, cqe64->immediate,
			cqe64->byte_cnt, cqe64->timestamp);
	buf_start += strlen(buf_start);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "%s\n", cqe_buf);

out:
	return;
}
STATIC __maybe_unused void
drv_ib_dump_cqe(struct shca_cqe64 *cqe, struct shca_ib_dev *dev)
{
	LOG_DEBUG_DATA_DUMP(cqe, sizeof(*cqe), "Hex data, Low-->High");
	drv_ib_deal_cqe(cqe, dev);
}
#endif

STATIC void drv_ib_handle_error_cqe(struct shca_err_cqe *cqe, struct ib_wc *wc)
{
	switch (cqe->syndrome) {
	case SHCA_CQE_SYNDROME_LOCAL_LENGTH_ERR:
		wc->status = IB_WC_LOC_LEN_ERR;
		break;
	case SHCA_CQE_SYNDROME_LOCAL_QP_OP_ERR:
		wc->status = IB_WC_LOC_QP_OP_ERR;
		break;
	case SHCA_CQE_SYNDROME_LOCAL_PROT_ERR:
		wc->status = IB_WC_LOC_PROT_ERR;
		break;
	case SHCA_CQE_SYNDROME_WR_FLUSH_ERR:
		wc->status = IB_WC_WR_FLUSH_ERR;
		break;
	case SHCA_CQE_SYNDROME_BAD_RESP_ERR:
		wc->status = IB_WC_BAD_RESP_ERR;
		break;
	case SHCA_CQE_SYNDROME_LOCAL_ACCESS_ERR:
		wc->status = IB_WC_LOC_ACCESS_ERR;
		break;
	case SHCA_CQE_SYNDROME_REMOTE_INVAL_REQ_ERR:
		wc->status = IB_WC_REM_INV_REQ_ERR;
		break;
	case SHCA_CQE_SYNDROME_REMOTE_ACCESS_ERR:
		wc->status = IB_WC_REM_ACCESS_ERR;
		break;
	case SHCA_CQE_SYNDROME_REMOTE_OP_ERR:
		wc->status = IB_WC_REM_OP_ERR;
		break;
	case SHCA_CQE_SYNDROME_TRANSPORT_RETRY_EXC_ERR:
		wc->status = IB_WC_RETRY_EXC_ERR;
		break;
	case SHCA_CQE_SYNDROME_RNR_RETRY_EXC_ERR:
		wc->status = IB_WC_RNR_RETRY_EXC_ERR;
		break;
	case SHCA_CQE_SYNDROME_REMOTE_ABORTED_ERR:
		wc->status = IB_WC_REM_ABORT_ERR;
		break;
	default:
		wc->status = IB_WC_GENERAL_ERR;
		break;
	}
}

STATIC void drv_ib_handle_cqe_in_req(struct shca_ib_qp *cur_qp, struct shca_cqe64 *cqe64, struct ib_wc *wc)
{
	U16 wqe_ctr = 0;
	S32 idx = 0;
	struct shca_ib_wq *wq = NULL;

	wq = &cur_qp->sq;

	wqe_ctr = cqe64->wqe_counter;
	idx = wqe_ctr & (wq->wqe_cnt - 1);
	drv_ib_handle_good_req(wc, cqe64);
	drv_ib_handle_converted_opcode(wc, wq, idx);
	drv_ib_handle_atomics(cur_qp, wq->last_poll, idx);
	wc->wr_id = wq->wrid[idx];
	wq->tail = wq->wqe_head[idx] + 1;
	wc->status = IB_WC_SUCCESS;
}

STATIC void drv_ib_handle_cqe_in_err(struct shca_ib_cq *cq, struct ib_wc *wc,
		U8 opcode, struct shca_ib_qp *cur_qp, struct shca_ib_srq **srq, struct shca_cqe64 *cqe64)
{
	S32 idx = 0;
	struct shca_err_cqe *err_cqe;
	struct shca_ib_wq *wq;
	U16 wqe_ctr;
	struct shca_core_dev *core_dev;
	U16 wqe_idx;

	err_cqe = (struct shca_err_cqe *)cqe64;
	core_dev = to_dev(cq->ibcq.device)->core_dev;

	drv_ib_handle_error_cqe(err_cqe, wc);
	if (err_cqe->syndrome == SHCA_CQE_SYNDROME_WR_FLUSH_ERR) {
		LOG_LIMIT_DEBUG(DEV_BDF(core_dev), 1, 3,
			"%s error cqe on cqn:0x%x, syndrome:0x%x, srqn:0x%x, qpn:0x%x, own:%d, se:%d, wqe_idx:0x%x\n",
			opcode == SHCA_CQE_REQ_ERR ? "Requestor" : "Responder",
			cq->scq.cqn, err_cqe->syndrome, err_cqe->srqn, err_cqe->qpn_dctn,
			err_cqe->owner, err_cqe->se, err_cqe->wqe_counter);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev),
			"%s error cqe on cqn:0x%x, syndrome:0x%x, srqn:0x%x, qpn:0x%x, own:%d, se:%d, wqe_idx:0x%x\n",
			opcode == SHCA_CQE_REQ_ERR ? "Requestor" : "Responder",
			cq->scq.cqn, err_cqe->syndrome, err_cqe->srqn, err_cqe->qpn_dctn,
			err_cqe->owner, err_cqe->se, err_cqe->wqe_counter);
	}

	if (opcode == SHCA_CQE_REQ_ERR) {
		wq = &cur_qp->sq;
		wqe_ctr = cqe64->wqe_counter;
		idx = wqe_ctr & (wq->wqe_cnt - 1);
		wc->wr_id = wq->wrid[idx];
		wq->tail = wq->wqe_head[idx] + 1;
		drv_ib_handle_atomics(cur_qp, wq->last_poll, idx);
	} else {
		if (cur_qp->ibqp.srq) {
			*srq = to_srq(cur_qp->ibqp.srq);
			if (*srq) {
				wqe_idx = err_cqe->wqe_counter & ((*srq)->core_srq.max_wqe_num_usr_cfg - 1);
				wc->wr_id = (*srq)->wrid[wqe_idx];
			}
		} else {
			*srq = NULL;
			wq = &cur_qp->rq;
			wc->wr_id = wq->wrid[wq->tail & (wq->wqe_cnt - 1)];
			++wq->tail;
		}
	}
}

S32 shca_ib_poll_cq(struct ib_cq *ibcq, S32 num_entries, struct ib_wc *wc)
{
	struct shca_ib_cq *cq;
	struct shca_ib_qp *cur_qp = NULL;
	struct shca_ib_dev *dev;
	ULong cq_flags;
	S32 soft_polled = 0;
	S32 npolled = 0;
	struct shca_cqe64 *cqe64 = NULL;
	struct shca_core_qp *sqp = NULL;
	U8 opcode = 0;
	U32 qpn = 0;
	void *cqe = NULL;
	struct shca_ib_srq *srq = NULL;
	struct shca_ib_srq *cur_srq;
	ULong srq_flags;
	U16 access_index;
	U16 cur_wqe_index;
	U16 temp_index;
	U16 index;
#ifdef SHCA_SUPPORT_DEBUG
	S32 out_control;
#endif

	cq = to_scq(ibcq);
	dev = to_dev(cq->ibcq.device);
#ifdef SHCA_SUPPORT_DEBUG
	out_control = drv_ib_get_io_debug_log_enable(dev->core_dev);
#endif

	spin_lock_irqsave(&cq->lock, cq_flags);
	if (dev->ib_active == SHCA_FALSE) {
		if (unlikely(!list_empty(&cq->wc_list)))
			soft_polled = drv_ib_poll_soft_wc(cq, num_entries, wc, SHCA_TRUE);

		drv_ib_poll_sw_comp(cq, num_entries - soft_polled,
				   wc + soft_polled, &npolled);
		goto out;
	}

	if (unlikely(!list_empty(&cq->wc_list)))
		soft_polled = drv_ib_poll_soft_wc(cq, num_entries, wc, SHCA_FALSE);

	cur_srq = cq->cur_srq;

	if (cur_srq) {
		spin_lock_irqsave(&cur_srq->lock, srq_flags);
		#ifdef SHCA_SUPPORT_DEBUG
		if ((out_control & SHCA_IB_IO_DEBUG_ON_SRQ_SORT) && cur_srq->wc_buf.cached_wc) {
			LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "cq[0x%x] use srq[0x%x] flush cached wc next:%u "
				"cached_last:%u cached_wc:%u max_post:%d ne:%u\n",
				cq->scq.cqn, cur_srq->core_srq.srqn, cur_srq->wc_buf.next,
				cur_srq->wc_buf.cached_last_index, cur_srq->wc_buf.cached_wc, cur_srq->core_srq.max_wqe_num_usr_cfg,
				num_entries - soft_polled);
		}
		#endif
		while (cur_srq->wc_buf.cached_wc > 0 && npolled < num_entries - soft_polled) {
			access_index = cur_srq->wc_buf.next & (cur_srq->core_srq.max_wqe_num_usr_cfg - 1);

			if (cur_srq->wc_buf.wc[access_index].cqn != cq->scq.cqn) {
				#ifdef SHCA_SUPPORT_DEBUG
				if (out_control & SHCA_IB_IO_DEBUG_ON_SRQ_SORT) {
					LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "cq[0x%x] use srq[0x%x] flush cached wc[%u] "
						"with cqn[0x%x] not matched, just skip!\n",
						cq->scq.cqn, cur_srq->core_srq.srqn,
						cur_srq->wc_buf.next, cur_srq->wc_buf.wc[access_index].cqn);
				}
				#endif
				break;
			}

			memcpy(&wc[soft_polled + npolled], &cur_srq->wc_buf.wc[access_index].wc_entry,
				sizeof(cur_srq->wc_buf.wc[access_index].wc_entry));
			cur_srq->wc_buf.wc[access_index].used = 0;
			cur_srq->wc_buf.next++;
			cur_srq->wc_buf.cached_wc--;
			npolled++;

			cur_srq->tail++;
		}
		spin_unlock_irqrestore(&cur_srq->lock, srq_flags);
	}

	wc += soft_polled;
	while (npolled < num_entries - soft_polled) {
		cqe = drv_ib_next_cqe_sw(cq);
		if (!cqe)
			break;

		cqe64 = (cq->scq.cqe_sz == IO_CQE_SIZE_64) ? cqe : cqe + IO_CQE_SIZE_64;

++cq->scq.cons_index;

		rmb();

		qpn = cqe64->qpn_dctn;
		if (!cur_qp || (qpn != cur_qp->ibqp.qp_num)) {
			sqp = radix_tree_lookup(&dev->qp_table.tree, qpn);

			if (sqp) {
				cur_qp = to_sib_qp(sqp);
			} else {
				LOG_DEV_WARN(DEV_BDF(dev->core_dev), "get sqp failed by cqe_qpn:0x%x\n", qpn);
				break;
			}
		}

		wc[npolled].qp = &cur_qp->ibqp;

		opcode = cqe64->opcode;
		switch (opcode) {
		case SHCA_CQE_REQ:
			drv_ib_handle_cqe_in_req(cur_qp, cqe64, &wc[npolled]);
			break;
		case SHCA_CQE_RESP_WR_IMM:
		case SHCA_CQE_RESP_SEND:
		case SHCA_CQE_RESP_SEND_IMM:
			drv_ib_handle_cqe_in_resp(&wc[npolled], cqe64, cur_qp, &srq);
			break;
		case SHCA_CQE_REQ_ERR:
		case SHCA_CQE_RESP_ERR:
			drv_ib_handle_cqe_in_err(cq, &wc[npolled], opcode, cur_qp, &srq, cqe64);
			break;
		}

		if ((opcode == SHCA_CQE_RESP_WR_IMM  ||
			opcode == SHCA_CQE_RESP_SEND     ||
			opcode == SHCA_CQE_RESP_SEND_IMM ||
			opcode == SHCA_CQE_RESP_MIRROR   ||
			opcode == SHCA_CQE_RESP_ERR) &&
			srq) {
			cur_wqe_index = cqe64->wqe_counter;
			#ifdef SHCA_SUPPORT_DEBUG
			if (out_control & SHCA_IB_IO_DEBUG_ON_SRQ_SORT) {
				LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "cq[0x%x] use srq[0x%x] cur:%u next:%u cached_last:%u cached_wc:%u\n",
					cq->scq.cqn, srq->core_srq.srqn, cur_wqe_index, srq->wc_buf.next,
					srq->wc_buf.cached_last_index, srq->wc_buf.cached_wc);
			}
			#endif

			cq->cur_srq = srq;

			spin_lock_irqsave(&srq->lock, srq_flags);
			if (cur_wqe_index == srq->wc_buf.next) {
				npolled++;

				srq->wc_buf.next++;

				for (index = cur_wqe_index + 1;; index++) {
					access_index = index & (srq->core_srq.max_wqe_num_usr_cfg - 1);
					if (srq->wc_buf.wc[access_index].used) {
						srq->wc_buf.cached_wc++;
						srq->wc_buf.cached_last_index = index;
					} else
						break;
				}

				srq->tail++;

				if (srq->wc_buf.cached_wc) {
					spin_unlock_irqrestore(&srq->lock, srq_flags);
					break;
				}
			} else {
				access_index = cur_wqe_index & (srq->core_srq.max_wqe_num_usr_cfg - 1);
				srq->wc_buf.wc[access_index].cqn = cq->scq.cqn;
				memcpy(&srq->wc_buf.wc[access_index].wc_entry, &wc[npolled], sizeof(wc[npolled]));
				srq->wc_buf.wc[access_index].used = 1;

				temp_index = srq->wc_buf.cached_last_index + 1;
				if (srq->wc_buf.cached_wc > 0 && temp_index == cur_wqe_index) {
					index = cur_wqe_index;
					while (srq->wc_buf.wc[index & (srq->core_srq.max_wqe_num_usr_cfg - 1)].used) {
						srq->wc_buf.cached_wc++;
						srq->wc_buf.cached_last_index = index;
						index++;
					}
				}
			}
			spin_unlock_irqrestore(&srq->lock, srq_flags);
		} else
			npolled++;

		if (srq)
			srq = NULL;

#ifdef SHCA_SUPPORT_DEBUG
		drv_ib_deal_cqe(cqe64, dev);
#endif

		switch (opcode) {
		case SHCA_CQE_REQ:
		case SHCA_CQE_REQ_ERR:
			cur_qp->trans_qp.base.qp.wc_stats.cqe_count_req++;
			break;
		case SHCA_CQE_RESP_WR_IMM:
		case SHCA_CQE_RESP_SEND:
		case SHCA_CQE_RESP_SEND_IMM:
		case SHCA_CQE_RESP_ERR:
			cur_qp->trans_qp.base.qp.wc_stats.cqe_count_resp++;
			break;
		}
	}

	shca_cq_set_ci(&cq->scq);
out:
	spin_unlock_irqrestore(&cq->lock, cq_flags);

	return soft_polled + npolled;
}

#ifdef SHCA_SUPPORT_POLLING_CQE
S32 drv_ib_poll_has_cqe(struct shca_ib_cq *cq)
{
	void *cqe = NULL;
	struct shca_cqe64 *cqe64;
	int ret = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(cq->ibcq.device)->core_dev;

	cqe = drv_ib_next_cqe_sw(cq);
	if (!cqe) {
		ret = 0;
	} else {
		cqe64 = (struct shca_cqe64 *)cqe;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "cqe sqpn:0x%x, rqpn:0x%x\n", cqe64->rqpn, cqe64->qpn_dctn);
		ret = 1;
	}

	return ret;
}
#endif
