// SPDX-License-Identifier: GPL-2.0-only

#include <linux/spinlock.h>
#include <linux/compiler.h>
#include <linux/kernel.h>
#include <asm/barrier.h>
#include <rdma/ib_umem.h>
#include <rdma/ib_user_verbs.h>
#include <rdma/ib_verbs.h>
#include "shca_drv_log.h"
#include "shca_drv_ib.h"
#include "shca_drv_ib_post.h"
#include "shca_drv_ib_gsi.h"
#include "shca_driver.h"
#include "shca_drv_ib_poll.h"
#include "shca_drv_ib_srq.h"
#include "shca_drv_core_types.h"
#include "shca_ifc_fw.h"

#define IO_WQE_CTRL_FM_CE_SE_SHIFT	(8)
#define IO_RQ_PI_MASK				(0xffff)
#define IO_IB_QP1_QKEY				(0x80010000)
#define DRV_IB_SEND_WQE_DATA_SIZE_SHIFT (4)

enum DRV_IB_DBR_TYPE {
	DRV_IB_RCV_DBR	= 0,
	DRV_IB_SND_DBR	= 1,
};

STATIC const U32 drv_ib_opcode[] = {
	[IB_WR_SEND]                = SHCA_OPCODE_SEND,
	[IB_WR_SEND_WITH_IMM]       = SHCA_OPCODE_SEND_IMM,
	[IB_WR_RDMA_WRITE]          = SHCA_OPCODE_RDMA_WRITE,
	[IB_WR_RDMA_WRITE_WITH_IMM] = SHCA_OPCODE_RDMA_WRITE_IMM,
	[IB_WR_RDMA_READ]           = SHCA_OPCODE_RDMA_READ,
	[IB_WR_ATOMIC_CMP_AND_SWP]  = SHCA_OPCODE_ATOMIC_CS,
	[IB_WR_ATOMIC_FETCH_AND_ADD] = SHCA_OPCODE_ATOMIC_FA,
	[IB_WR_LOCAL_INV]           = SHCA_OPCODE_LOCAL_INV,
	[IB_WR_REG_MR]              = SHCA_OPCODE_REG_MR,
	[IB_WR_SEND_WITH_INV]       = SHCA_OPCODE_SEND_WITH_INV,
};

#ifdef SHCA_SUPPORT_DEBUG
#define DUMP_WQE_INFO_BUF_SIZE (512)
#define DUMP_WQE_SEG_LIST_SIZE (16)
#define DUMP_WQE_SIZE_BASE_DS (4)
#endif

STATIC U16 drv_ib_shca_opcode(U16 shca_opcode)
{
	U16 opcode;

	switch (shca_opcode) {
	case SHCA_OPCODE_LOCAL_INV:
	case SHCA_OPCODE_REG_MR:
		opcode = SHCA_OPCODE_RDMA_WRITE;
		break;
	case SHCA_OPCODE_SEND_WITH_INV:
		opcode = SHCA_OPCODE_SEND_IMM;
		break;
	default:
		opcode = shca_opcode;
		break;
	}

	return opcode;
}

STATIC U32 drv_ib_num_sge(const struct ib_send_wr *wr)
{
	S32 num_sge;

	switch (wr->opcode) {
	case IB_WR_LOCAL_INV:
	case IB_WR_REG_MR:
		num_sge = 0;
		break;
	default:
		num_sge = wr->num_sge;
		break;
	}

	return num_sge;
}

STATIC void drv_ib_handle_post_send_edge(struct shca_ib_wq *sq, void **seg,
		U32 wqe_sz, void **cur_edge)
{
	U32 idx;

	if (likely(*seg != *cur_edge))
		goto end;
	idx = (sq->cur_post + (wqe_sz >> 2)) & (sq->wqe_cnt - 1);
	*cur_edge = shca_drv_ib_get_sq_edge(sq, idx);

	*seg = shca_drv_ib_frag_buf_get_wqe(&sq->fbc, idx);
end:
	return;
}

STATIC S32 drv_ib_wq_overflow(struct shca_ib_wq *wq, S32 nreq,
		struct ib_cq *ib_cq)
{
	struct shca_ib_cq *cq;
	S32 cur;
	BOOL overflow = SHCA_FALSE;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(ib_cq->device)->core_dev;
	cur = wq->head - wq->tail;
	if (likely(cur + nreq < wq->max_post)) {
		overflow = SHCA_FALSE;
		goto end;
	}

	cq = to_scq(ib_cq);
	spin_lock(&cq->lock);
	cur = wq->head - wq->tail;
	spin_unlock(&cq->lock);

	if (cur + nreq >= wq->max_post) {
		overflow = SHCA_TRUE;
		LOG_DEV_ERROR(DEV_BDF(core_dev),
			"trigger wq overflow, cur = %d, nreq = %d, max_post = %d\n", cur, nreq, wq->max_post);
	}

end:
	return overflow;
}

STATIC U32 drv_ib_send_imm(const struct ib_send_wr *wr)
{
	U32 imm = 0;
	U32 send_option = shca_get_send_option_mode();

	switch (wr->opcode) {
	case IB_WR_SEND_WITH_IMM:
	case IB_WR_RDMA_WRITE_WITH_IMM:
		imm = wr->ex.imm_data;
		break;
	case IB_WR_SEND_WITH_INV:
		if (send_option == SHCA_DRV_SEND_OPTION_INV_ENABLE) {
			imm = wr->ex.invalidate_rkey;
		} else if (send_option == SHCA_DRV_SEND_OPTION_BOTH) {
			imm = wr->ex.invalidate_rkey;
			imm |= (1U << 31);
		}
		break;
	default:
		imm = 0;
		break;
	}

	return imm;
}

STATIC S32 drv_ib_get_begin_wqe(struct shca_ib_qp *qp, void **seg,
		struct shca_wqe_ctrl_seg **ctrl,
		const struct ib_send_wr *wr, U32 *idx,
		S32 *size, void **cur_edge, S32 nreq,
		BOOL send_signaled, BOOL solicited)
{
	S32 ret = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(qp->ibqp.device)->core_dev;

	if (unlikely(drv_ib_wq_overflow(&qp->sq, nreq, qp->ibqp.send_cq))) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "trigger qpn 0x%x sq overflow!\n", qp->ibqp.qp_num);
		ret = -ENOMEM;
		goto end;
	}

	*idx = qp->sq.cur_post & (qp->sq.wqe_cnt - 1);
	*seg = shca_drv_ib_frag_buf_get_wqe(&qp->sq.fbc, *idx);
	*ctrl = *seg;
	*(U32 *)(*seg + IO_WQE_CTRL_FM_CE_SE_SHIFT) = 0;
	(*ctrl)->imm = drv_ib_send_imm(wr);
	(*ctrl)->ce = (send_signaled ? SHCA_TRUE : SHCA_FALSE);
	(*ctrl)->se = (solicited ? SHCA_TRUE : SHCA_FALSE);
	(*ctrl)->fm_ce_se |= qp->sq_signal_bits;

	*seg += sizeof(**ctrl);
	*size = sizeof(**ctrl) / SHCA_SEND_WQE_DS;
	*cur_edge = qp->sq.cur_edge;

end:
	return ret;
}

STATIC S32 drv_ib_begin_wqe(struct shca_ib_qp *qp, void **seg,
		struct shca_wqe_ctrl_seg **ctrl,
		const struct ib_send_wr *wr, U32 *idx, S32 *size,
		void **cur_edge, S32 nreq)
{
	return drv_ib_get_begin_wqe(qp, seg, ctrl, wr, idx, size, cur_edge, nreq,
			   wr->send_flags & IB_SEND_SIGNALED,
			   wr->send_flags & IB_SEND_SOLICITED);
}

static inline void drv_ib_set_raddr_seg(struct shca_wqe_raddr_seg *rseg,
		U64 remote_addr, U32 rkey)
{
	rseg->raddr = remote_addr;
	rseg->rkey  = rkey;
	rseg->reserved = 0;
}

STATIC void drv_ib_handle_rdma_op(struct shca_ib_qp *qp, U64 remote_addr, U32 rkey,
		void **seg, S32 *size, void **cur_edge)
{
	drv_ib_set_raddr_seg(*seg, remote_addr, rkey);
	*seg += sizeof(struct shca_wqe_raddr_seg);
	*size += sizeof(struct shca_wqe_raddr_seg) / SHCA_SEND_WQE_DS;
	drv_ib_handle_post_send_edge(&qp->sq, seg, *size, cur_edge);
}

STATIC S32 drv_ib_handle_qpt_rc(struct shca_ib_qp *qp, const struct ib_send_wr *wr,
		void **seg, S32 *size, void **cur_edge)
{
	S32 err = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(qp->ibqp.device)->core_dev;

	switch (wr->opcode) {
	case IB_WR_RDMA_READ:
	case IB_WR_RDMA_WRITE:
	case IB_WR_RDMA_WRITE_WITH_IMM:
		drv_ib_handle_rdma_op(qp, rdma_wr(wr)->remote_addr, rdma_wr(wr)->rkey, seg, size, cur_edge);
		break;
	case IB_WR_SEND:
	case IB_WR_SEND_WITH_IMM:
	case IB_WR_SEND_WITH_INV:
		break;
	case IB_WR_REG_MR:
		shca_ib_reg_mr_wr_handle(reg_wr(wr)->mr);
		fallthrough;
	case IB_WR_LOCAL_INV:
		drv_ib_handle_rdma_op(qp, 0, 0, seg, size, cur_edge);
		break;
	case IB_WR_ATOMIC_CMP_AND_SWP:
	case IB_WR_ATOMIC_FETCH_AND_ADD:
	default:
		LOG_DEV_ERROR(DEV_BDF(core_dev), "operation not supported yet, opcode = 0x%x, qpn = 0x%x\n",
			wr->opcode, qp->ibqp.qp_num);
		err = -EOPNOTSUPP;
		break;
	}

	return err;
}

STATIC void drv_ib_set_datagram_seg(struct shca_wqe_datagram_seg *dseg,
		const struct ib_send_wr *wr)
{
	memcpy(&dseg->av, &to_sah(ud_wr(wr)->ah)->av, sizeof(struct shca_wqe_av));
	dseg->av.dst_qp_dct = ud_wr(wr)->remote_qpn;
	dseg->av.key.qkey.qkey = ud_wr(wr)->remote_qkey;
}

STATIC void drv_ib_handle_datagram_op(struct shca_ib_qp *qp, const struct ib_send_wr *wr,
		void **seg, S32 *size, void **cur_edge)
{
	drv_ib_set_datagram_seg(*seg, wr);
	*seg += sizeof(struct shca_wqe_datagram_seg);
	*size += sizeof(struct shca_wqe_datagram_seg) / SHCA_SEND_WQE_DS;
	drv_ib_handle_post_send_edge(&qp->sq, seg, *size, cur_edge);
}

STATIC S32 drv_ib_handle_qpt_ud(struct shca_ib_qp *qp, const struct ib_send_wr *wr,
		void **seg, S32 *size, void **cur_edge)
{
	S32 err = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(qp->ibqp.device)->core_dev;

	switch (wr->opcode) {
	case IB_WR_SEND:
	case IB_WR_SEND_WITH_IMM:
		drv_ib_handle_datagram_op(qp, wr, seg, size, cur_edge);
		break;
	case IB_WR_RDMA_WRITE:
	case IB_WR_RDMA_WRITE_WITH_IMM:
	case IB_WR_RDMA_READ:
	case IB_WR_ATOMIC_CMP_AND_SWP:
	case IB_WR_ATOMIC_FETCH_AND_ADD:
	default:
		LOG_DEV_ERROR(DEV_BDF(core_dev), "operation not supported yet, opcode = 0x%x, qpn = 0x%x\n",
			wr->opcode, qp->ibqp.qp_num);
		err = -EOPNOTSUPP;
		break;
	}

	return err;
}

STATIC S32 drv_ib_set_data_inl_seg(struct shca_ib_qp *qp, const struct ib_send_wr *wr,
		void **wqe, S32 *wqe_sz, void **cur_edge)
{
	struct shca_wqe_inline_seg *seg = NULL;
	size_t offset = 0;
	S32 inl = 0;
	S32 i = 0;
	size_t len = 0;
	void *addr = NULL;
	size_t leftlen = 0;
	size_t copysz = 0;
	S32 ret = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(qp->ibqp.device)->core_dev;

	seg = *wqe;
	*wqe += sizeof(*seg);
	offset = sizeof(*seg);

	for (i = 0; i < wr->num_sge; i++) {
		len  = wr->sg_list[i].length;
		addr = (void *)(ULong)(wr->sg_list[i].addr);

		inl += len;

		if (unlikely(inl > qp->max_inline_data)) {
			LOG_DEV_ERROR(DEV_BDF(core_dev),
				"data length exceed the max inline data length, cur = %d, max = %d, qpn = 0x%x\n",
					inl, qp->max_inline_data, qp->ibqp.qp_num);
			ret = -ENOMEM;
			goto end;
		}

		while (likely(len)) {
			drv_ib_handle_post_send_edge(&qp->sq, wqe, *wqe_sz + (offset >> 4), cur_edge);

			leftlen = *cur_edge - *wqe;
			copysz = min_t(size_t, leftlen, len);

			memcpy(*wqe, addr, copysz);
			len -= copysz;
			addr += copysz;
			*wqe += copysz;
			offset += copysz;
		}
	}

	seg->data_len = inl;
	seg->send_type = SHCA_WQE_SEND_INLINE;

	*wqe_sz +=  ALIGN(inl + sizeof(seg->byte_count), SHCA_SEND_WQE_DS) / SHCA_SEND_WQE_DS;

end:
	return ret;
}

STATIC void drv_ib_set_data_ptr_seg(struct shca_wqe_data_seg *dseg, struct ib_sge *sg)
{
	dseg->byte_count	= sg->length;
	dseg->lkey			= sg->lkey;
	dseg->addr			= sg->addr;
}

STATIC U8 drv_ib_calc_wq_sig(void *wqe, struct shca_ib_qp *qp, S32 idx)
{
	U32 i, j;
	U8 *p = (U8 *)wqe;
	struct shca_wqe_ctrl_seg *ctrl = wqe;
	U32 size = ctrl->ds << DRV_IB_SEND_WQE_DATA_SIZE_SHIFT;
	U8 res = 0;

	for (i = 0, j = 0; i < size; i++) {
		if (i % SHCA_SEND_WQE_BB == 0) {
			p = shca_drv_ib_frag_buf_get_wqe(&qp->sq.fbc, idx);
			idx = (idx + 1) & (qp->sq.wqe_cnt - 1);
			j = 0;
		}
		res ^= p[j];
		j++;
	}

	return ~res;
}

STATIC void drv_ib_finish_wqe(struct shca_ib_qp *qp,
		struct shca_wqe_ctrl_seg *ctrl,
		void *seg, U8 size, void *cur_edge,
		U32 idx, U64 wr_id, S32 nreq, BOOL fence,
		U32 shca_opcode)
{
	ctrl->opcode = drv_ib_shca_opcode(shca_opcode);
	ctrl->wqe_index = qp->sq.cur_post;
	ctrl->bf_flag = SHCA_FALSE;
	ctrl->ds = size;
	ctrl->qpn = qp->trans_qp.base.qp.qpn;
	ctrl->fm = fence;
	if (unlikely(qp->flags & SHCA_IB_QP_FLAG_SIGNATURE))
		ctrl->signature = drv_ib_calc_wq_sig(ctrl, qp, idx);

	qp->sq.wrid[idx] = wr_id;
	qp->sq.w_list[idx].original_opcode = shca_opcode;
	qp->sq.w_list[idx].converted_opcode = drv_ib_shca_opcode(shca_opcode);
	qp->sq.wqe_head[idx] = qp->sq.head + nreq;
	qp->sq.cur_post += DIV_ROUND_UP(size * SHCA_SEND_WQE_DS, SHCA_SEND_WQE_BB);
	qp->sq.w_list[idx].next = qp->sq.cur_post;

	seg = PTR_ALIGN(seg, SHCA_SEND_WQE_BB);
	qp->sq.cur_edge = (unlikely(seg == cur_edge)) ?
			  shca_drv_ib_get_sq_edge(&qp->sq, qp->sq.cur_post &
					  (qp->sq.wqe_cnt - 1)) :
			  cur_edge;
}

#ifdef SHCA_SUPPORT_DEBUG
STATIC void drv_ib_deal_raddr_seg(void **seg, S8 *buf, size_t max)
{
	struct shca_wqe_raddr_seg *rseg = *seg;

	snprintf(buf, max, "[rva 0x%llx rkey 0x%x] ", rseg->raddr, rseg->rkey);
	*seg = rseg + 1;
}
STATIC void drv_ib_deal_atomic_seg(void **seg, S8 *buf, size_t max, U8 opcode)
{
	struct shca_wqe_atomic_seg *atomic_seg = *seg;

	if (opcode == SHCA_OPCODE_ATOMIC_CS)
		snprintf(buf, max, "[cmp %llx swap %llx] ", atomic_seg->compare, atomic_seg->swap_add);
	else if (opcode == SHCA_OPCODE_ATOMIC_FA)
		snprintf(buf, max, "[add %llx] ", atomic_seg->swap_add);
	*seg = atomic_seg + 1;
}
STATIC void drv_ib_deal_datagram_seg(void **seg, S8 *buf, size_t max)
{
	struct shca_wqe_datagram_seg *dgram_seg = *seg;
	S8 *p, *endp;

	p    = buf;
	endp = buf + max - 1;

	snprintf(p, endp - p, "[qkey 0x%x dqpn 0x%x lport %d fl %d sl %d stat_rate %d ",
			dgram_seg->av.key.qkey.qkey, dgram_seg->av.dst_qp_dct, dgram_seg->av.mlid,
			dgram_seg->av.fl, dgram_seg->av.sl, dgram_seg->av.state_rate);
	p += strlen(p);

	snprintf(p, endp - p, "rlid 0x%x hop_lim %d tclass %d addridx %d grh %d ",
			dgram_seg->av.rlid, dgram_seg->av.hop_limit, dgram_seg->av.tclass,
			dgram_seg->av.src_addr_index, dgram_seg->av.grh);
	p += strlen(p);

	snprintf(p, endp - p, "rgid %02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x] ",
			 dgram_seg->av.rgid[0], dgram_seg->av.rgid[1], dgram_seg->av.rgid[2], dgram_seg->av.rgid[3],
			 dgram_seg->av.rgid[4], dgram_seg->av.rgid[5], dgram_seg->av.rgid[6], dgram_seg->av.rgid[7],
			 dgram_seg->av.rgid[8], dgram_seg->av.rgid[9], dgram_seg->av.rgid[10], dgram_seg->av.rgid[11],
			 dgram_seg->av.rgid[12], dgram_seg->av.rgid[13], dgram_seg->av.rgid[14], dgram_seg->av.rgid[15]);

	*seg = dgram_seg + 1;
}
STATIC S32 drv_ib_deal_data_seg(void **seg, struct shca_ib_qp *qp, S32 *wqe_index, void **cur_edge,
								struct ib_sge *sg_list, S32 *sg_index, S32 *is_inline)
{
	struct shca_wqe_data_seg *data_seg;
	struct shca_wqe_inline_seg *inl_seg;
	struct ib_sge *sg = &sg_list[*sg_index];
	S32 ds;
	void *addr;
	U32 byte_count;

	if (*seg == *cur_edge) {
		*seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, *wqe_index);
		*cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, *wqe_index);
		*wqe_index = (*wqe_index + 1) & (qp->sq.wqe_cnt - 1);
	}

	inl_seg = *seg;
	if (inl_seg->send_type) {
		addr       = inl_seg + 1;
		*is_inline   = SHCA_TRUE;
		sg->addr   = (uintptr_t)addr;
		sg->lkey     = 0;
		byte_count = inl_seg->data_len;
		if (SHCA_PTR_BYTE_OFFSET(addr, byte_count) > *cur_edge) {
			sg->length       = SHCA_PTR_BYTE_DIFF(addr, *cur_edge);
			(sg + 1)->addr   = (uintptr_t)shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, *wqe_index);
			(sg + 1)->lkey   = 0;
			(sg + 1)->length = byte_count - sg->length;
			++(*sg_index);
		} else
			sg->length = byte_count;
		ds = DIV_ROUND_UP(sizeof(*inl_seg) + inl_seg->data_len, SHCA_SEND_WQE_DS);
		++(*sg_index);
		*wqe_index = (*wqe_index + (ds >> 2) - 1) & (qp->sq.wqe_cnt - 1);
	} else {
		data_seg     = *seg;
		sg->addr     = data_seg->addr;
		sg->length   = data_seg->data_len;
		sg->lkey     = data_seg->lkey;
		ds           = 1;
		*is_inline   = SHCA_FALSE;
		++(*sg_index);
	}
	*seg = SHCA_PTR_BYTE_OFFSET(*seg, ds * SHCA_SEND_WQE_DS);
	if (*seg >= *cur_edge) {
		*seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, *wqe_index);
		*cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, *wqe_index);
		*wqe_index = (*wqe_index + 1) & (qp->sq.wqe_cnt - 1);
	}

	return ds;
}
STATIC void drv_ib_dump_sg_list(char *buf, size_t max, struct ib_sge *sg_list,
							S32 num_sge, U64 inline_bitmap)
{
	S8 *s    = buf;
	S8 *ends = buf + max;
	S32 i;

	for (i = 0; i < num_sge; ++i) {
		if (inline_bitmap & SHCA_BIT(i)) {
			snprintf(s, ends - s, "[inl len %d] ", sg_list[0].length);
		} else {
			snprintf(s, ends - s, "[va 0x%llx len %d lkey 0x%x] ",
					sg_list[i].addr, sg_list[i].length, sg_list[i].lkey);
		}
		s += strlen(s);
	}
}
STATIC void drv_ib_deal_wqe(struct shca_ib_qp *qp, S32 wqe_index, struct shca_ib_dev *dev)
{
	S8 wqe_buf[DUMP_WQE_INFO_BUF_SIZE] = {0};
	S8 *buf_start = wqe_buf;
	S8 *buf_end = wqe_buf + DUMP_WQE_INFO_BUF_SIZE - 1;
	struct shca_wqe_ctrl_seg *ctrl_seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, wqe_index);
	enum ib_qp_type qp_type = qp->type;
	S32 data_size = ctrl_seg->ds;
	U8 opcode     = ctrl_seg->opcode;
	void *seg, *cur_edge;
	struct ib_sge sg_list[DUMP_WQE_SEG_LIST_SIZE];
	S32 sg_idx, is_inline;
	U64 inline_bitmap;
	S32 out_control = drv_ib_get_io_debug_log_enable(dev->core_dev);

	if (!(out_control & SHCA_IB_IO_DEBUG_ON_QP_ALL ||
		(out_control & SHCA_IB_IO_DEBUG_ON_QP0_QP1 &&
		((ctrl_seg->qpn == SHCA_SMI_QP0) || (ctrl_seg->qpn == SHCA_GSI_QP1))))) {
		goto out;
	}

	snprintf(buf_start, buf_end - buf_start, "%s ", shca_ib_opcode_type_str(opcode));
	buf_start += strlen(buf_start);

	snprintf(buf_start, buf_end - buf_start,
			"wqe_idx 0x%x ds %d qpn 0x%x se %d ce %d fm %d imm 0x%x sig 0x%x",
			ctrl_seg->wqe_index, ctrl_seg->ds, ctrl_seg->qpn, ctrl_seg->se, ctrl_seg->ce,
			ctrl_seg->fm, ctrl_seg->imm, ctrl_seg->signature);
	buf_start += strlen(buf_start);

	--data_size;
	seg = ctrl_seg + 1;
	cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, wqe_index);
	wqe_index = (wqe_index + 1) & (qp->sq.wqe_cnt - 1);
	if (seg == cur_edge) {
		seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, wqe_index);
		cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, wqe_index);
		wqe_index = (wqe_index + 1) & (qp->sq.wqe_cnt - 1);
	}

	switch (qp_type) {
	case IB_QPT_RC:
		switch (opcode) {
		case SHCA_OPCODE_RDMA_READ:
		case SHCA_OPCODE_RDMA_WRITE:
		case SHCA_OPCODE_RDMA_WRITE_IMM:
			drv_ib_deal_raddr_seg(&seg, buf_start, buf_end - buf_start);
			buf_start += strlen(buf_start);
			--data_size;
			if (seg == cur_edge) {
				seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, wqe_index);
				cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, wqe_index);
				wqe_index = (wqe_index + 1) & (qp->sq.wqe_cnt - 1);
			}
			break;
		case SHCA_OPCODE_ATOMIC_CS:
		case SHCA_OPCODE_ATOMIC_FA:
			drv_ib_deal_raddr_seg(&seg, buf_start, buf_end - buf_start);
			buf_start += strlen(buf_start);
			drv_ib_deal_atomic_seg(&seg, buf_start, buf_end - buf_start, opcode);
			buf_start += strlen(buf_start);
			data_size = data_size - 2;
			if (seg == cur_edge) {
				seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, wqe_index);
				cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, wqe_index);
				wqe_index = (wqe_index + 1) & (qp->sq.wqe_cnt - 1);
			}
			break;
		default:
			break;
		}
		break;
	case IB_QPT_UC:
		switch (opcode) {
		case SHCA_OPCODE_RDMA_WRITE:
		case SHCA_OPCODE_RDMA_WRITE_IMM:
			drv_ib_deal_raddr_seg(&seg, buf_start, buf_end - buf_start);
			buf_start += strlen(buf_start);
			--data_size;
			if (seg == cur_edge) {
				seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, wqe_index);
				cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, wqe_index);
				wqe_index = (wqe_index + 1) & (qp->sq.wqe_cnt - 1);
			}
			break;
		default:
			break;
		}
		break;
	case IB_QPT_SMI:
	case SHCA_IB_QPT_HW_GSI:
	case IB_QPT_UD:
			drv_ib_deal_datagram_seg(&seg, buf_start, buf_end - buf_start);
			buf_start += strlen(buf_start);
			data_size = data_size - 3;
			if (seg == cur_edge) {
				seg = shca_drv_core_frag_buf_get_wqe(&qp->sq.fbc, wqe_index);
				cur_edge = shca_drv_ib_get_sq_edge(&qp->sq, wqe_index);
				wqe_index = (wqe_index + 1) & (qp->sq.wqe_cnt - 1);
			}
		break;
	default:
		break;
	}

	sg_idx = 0;
	is_inline = 0;
	inline_bitmap = 0;
	while ((data_size > 0) &&  ((U32)sg_idx < ARRAY_SIZE(sg_list))) {
		data_size -= drv_ib_deal_data_seg(&seg, qp, &wqe_index, &cur_edge, sg_list, &sg_idx, &is_inline);
		if (is_inline) {
			inline_bitmap |= SHCA_BIT(sg_idx - 1);
		}
	}

	drv_ib_dump_sg_list(buf_start, buf_end - buf_start, sg_list, sg_idx, inline_bitmap);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "%s\n", wqe_buf);

out:
	return;
}
STATIC __maybe_unused void
drv_ib_dump_wqe(struct shca_ib_qp *qp, U32 idx, S32 size_16, struct shca_ib_dev *dev)
{
	__maybe_unused U32 *p = NULL;
	S32 i;
	S32 size = size_16;
	S32 wqe_index = idx;
	S32 cur_size = 0;
	BOOL is_next_wqe = SHCA_FALSE;

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "dump wqe index:%u start\n", idx);
	for (i = 0; i < size; i += DUMP_WQE_SIZE_BASE_DS) {
		if ((i & 0x4) == 0) {
			p = shca_drv_ib_frag_buf_get_wqe(&qp->sq.fbc, idx);
			is_next_wqe = SHCA_TRUE;
			idx = (idx + 1) & (qp->sq.wqe_cnt - 1);
		}
		cur_size = size - i;
		if (is_next_wqe) {
			is_next_wqe = SHCA_FALSE;
			if (cur_size >= DUMP_WQE_SIZE_BASE_DS)
				LOG_DEBUG_DATA_DUMP(p, SHCA_SEND_WQE_BB, "Hex data, Low-->High");
			else
				LOG_DEBUG_DATA_DUMP(p, cur_size * SHCA_SEND_WQE_DS, "Hex data, Low-->High");
		}
	}

	drv_ib_deal_wqe(qp, wqe_index, dev);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "dump wqe index:%u end\n", idx);
}
#endif

STATIC void drv_ib_generate_completions(struct shca_ib_qp *sqp)
{
	struct shca_ib_gsi_qp *gsi;
	struct ib_cq *gsi_cq;
	struct shca_ib_gsi_wr *wr;
	U32 index;

	gsi = &sqp->gsi;
	gsi_cq = sqp->ibqp.send_cq;

	for (index = gsi->outstanding_ci; index != gsi->outstanding_pi; index++) {
		wr = &gsi->outstanding_wrs[index % gsi->cap.max_send_wr];

		if (!wr->completed)
			break;
		shca_ib_generate_wc(gsi_cq, &wr->swc);
		wr->completed = SHCA_FALSE;
	}

	gsi->outstanding_ci = index;
}

STATIC void drv_ib_handle_single_completion(struct ib_cq *cq, struct ib_wc *wc)
{
	struct shca_ib_gsi_qp *gsi;
	struct shca_ib_gsi_wr *wr;
	struct shca_ib_qp *sqp;
	U64 wr_id;
	ULong flags;

	gsi = cq->cq_context;
	wr = container_of(wc->wr_cqe, struct shca_ib_gsi_wr, cqe);
	sqp = container_of(gsi, struct shca_ib_qp, gsi);

	spin_lock_irqsave(&gsi->lock, flags);
	wr->completed = SHCA_TRUE;
	wr_id = wr->swc.wc.wr_id;
	wr->swc.wc = *wc;
	wr->swc.wc.wr_id = wr_id;
	wr->swc.wc.qp = &sqp->ibqp;

	drv_ib_generate_completions(sqp);
	spin_unlock_irqrestore(&gsi->lock, flags);
}

STATIC S32 drv_ib_add_outstanding_wr(struct shca_ib_qp *sqp,
		struct ib_ud_wr *wr, struct ib_wc *wc)
{
	struct shca_ib_gsi_qp *gsi;
	struct shca_ib_gsi_wr *gsi_wr;
	S32 ret = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(sqp->ibqp.device)->core_dev;

	gsi = &sqp->gsi;
	if (gsi->outstanding_pi == gsi->outstanding_ci + gsi->cap.max_send_wr) {
		LOG_DEV_ERROR(DEV_BDF(core_dev),
			"no available GSI work request, pi = %d, ci = %d, max_send_wr = %d, qpn = 0x%x\n",
			gsi->outstanding_pi, gsi->outstanding_ci, gsi->cap.max_send_wr, sqp->ibqp.qp_num);
		ret = -ENOMEM;
		goto end;
	}

	gsi_wr = &gsi->outstanding_wrs[gsi->outstanding_pi %
					   gsi->cap.max_send_wr];
	if (atomic_read(&gsi_wr->swc.in_use)) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "no available GSI work completion, qpn = 0x%x\n",
			sqp->ibqp.qp_num);
		ret = -ENOMEM;
		goto end;
	}

	gsi->outstanding_pi++;

	if (!wc) {
		memset(&gsi_wr->swc.wc, 0, sizeof(gsi_wr->swc.wc));
		gsi_wr->swc.wc.pkey_index = wr->pkey_index;
		gsi_wr->swc.wc.wr_id = wr->wr.wr_id;
		gsi_wr->completed = SHCA_FALSE;
	} else {
		gsi_wr->swc.wc = *wc;
		gsi_wr->completed = SHCA_TRUE;
	}

	gsi_wr->cqe.done = &drv_ib_handle_single_completion;
	wr->wr.wr_cqe = &gsi_wr->cqe;

end:
	return ret;
}

STATIC S32 drv_ib_gsi_silent_drop(struct shca_ib_qp *sqp, struct ib_ud_wr *wr)
{
	struct ib_wc wc;
	S32 ret = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(sqp->ibqp.device)->core_dev;

	wc.wr_id = wr->wr.wr_id;
	wc.status = IB_WC_SUCCESS;
	wc.opcode = IB_WC_SEND;
	wc.qp = &sqp->ibqp;

	ret = drv_ib_add_outstanding_wr(sqp, wr, &wc);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "add outstanding wr error, ret = %d, qpn = 0x%x\n",
			ret, sqp->ibqp.qp_num);
		goto end;
	}

	drv_ib_generate_completions(sqp);
end:
	return ret;
}

STATIC struct ib_qp *drv_ib_get_tx_qp(struct shca_ib_gsi_qp *gsi, struct ib_ud_wr *wr)
{
	struct ib_qp *qp = NULL;
	S32 qp_index = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(gsi->cq->device)->core_dev;
	qp_index = wr->pkey_index;

	if (!gsi->num_qps) {
		LOG_DEV_WARN(DEV_BDF(core_dev), "gsi qp num is 0!\n");
		qp = gsi->rx_qp;
		goto end;
	}

	if (qp_index >= gsi->num_qps) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "get gsi tx qp error, qp_index = %d, num_qps = %d!\n", qp_index, gsi->num_qps);
		qp = NULL;
		goto end;
	}

	qp = gsi->tx_qps[qp_index];

end:
	return qp;
}

S32 shca_ib_gsi_post_recv(struct ib_qp *qp, const struct ib_recv_wr *wr,
		const struct ib_recv_wr **bad_wr)
{
	struct shca_ib_qp *sqp;
	struct shca_ib_gsi_qp *gsi;

	sqp = to_qp(qp);
	gsi = &sqp->gsi;

	return ib_post_recv(gsi->rx_qp, wr, bad_wr);
}

S32 shca_ib_gsi_post_send(struct ib_qp *qp, const struct ib_send_wr *wr,
		const struct ib_send_wr **bad_wr)
{
	struct shca_ib_qp *sqp;
	struct shca_ib_gsi_qp *gsi;
	struct ib_qp *tx_qp;
	ULong flags = 0;
	S32 ret = 0;
	struct ib_ud_wr cur_wr;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(qp->device)->core_dev;

	sqp = to_qp(qp);
	gsi = &sqp->gsi;

	for (; wr; wr = wr->next) {
		cur_wr = *ud_wr(wr);

		cur_wr.remote_qkey = IO_IB_QP1_QKEY;
		cur_wr.wr.next = NULL;

		spin_lock_irqsave(&gsi->lock, flags);
		tx_qp = drv_ib_get_tx_qp(gsi, &cur_wr);
		if (!tx_qp) {
			ret = drv_ib_gsi_silent_drop(sqp, &cur_wr);
			if (ret)
				goto err;
			spin_unlock_irqrestore(&gsi->lock, flags);
			continue;
		}

		ret = drv_ib_add_outstanding_wr(sqp, &cur_wr, NULL);
		if (ret) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "add outstanding wr error, ret = %d, qpn = 0x%x\n",
				ret, sqp->ibqp.qp_num);
			goto err;
		}

		ret = ib_post_send(tx_qp, &cur_wr.wr, bad_wr);
		if (ret) {
			gsi->outstanding_pi--;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "post send error, ret = %d, qpn = 0x%x\n",
				ret, sqp->ibqp.qp_num);
			goto err;
		}
		spin_unlock_irqrestore(&gsi->lock, flags);
	}

	goto end;
err:
	spin_unlock_irqrestore(&gsi->lock, flags);
	*bad_wr = wr;
end:
	return ret;
}

#ifdef SHCA_SUPPORT_MERGE_SGE
int check_continuous_sge(struct ib_qp *ibqp, int num_sge, struct ib_sge *sg_list)
{
	int i = 0;
	int ret = 0;
	int total_len = 0;
	struct shca_core_dev *core_dev;

	core_dev = to_dev(ibqp->device)->core_dev;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "%s start, num_sge = %d\n", __func__, num_sge);

	for (i = 0; i < num_sge - 1; i++) {
		total_len += sg_list[i].length;
		LOG_DEV_DEBUG(DEV_BDF(core_dev),
			"%s i = %d, addr = 0x%llx, len = %d, addr++ = 0x%llx, total_len = %d\n",
			__func__, i, sg_list[i].addr, sg_list[i].length, sg_list[i+1].addr, total_len);
		if (sg_list[0].addr + total_len != sg_list[i + 1].addr) {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "%s error\n", __func__);
			goto end;
		}
	}
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "%s success\n", __func__);
	ret = 1;
end:
	return ret;
}
#endif

S32 shca_ib_post_send(struct ib_qp *ibqp, const struct ib_send_wr *wr,
		const struct ib_send_wr **bad_wr, BOOL drain)
{
	struct shca_wqe_ctrl_seg *ctrl = NULL;
	struct shca_ib_dev *dev;
	struct shca_core_dev *core_dev;
	struct shca_ib_qp *qp;
	struct shca_ib_fwb *fwb;
	void *cur_edge;
	S32 size;
	ULong flags;
	U32 idx;
	S32 err = 0;
	S32 num_sge;
	void *seg;
	S32 nreq;
	S32 i;
	BOOL fence;
	U32 send_option = shca_get_send_option_mode();
	#ifdef SHCA_SUPPORT_MERGE_SGE
	struct ib_sge sg_list;
	#endif

	dev = to_dev(ibqp->device);
	core_dev = dev->core_dev;
	qp = to_qp(ibqp);
	fwb = &qp->fwb;

	if (unlikely(shca_drv_core_get_dev_state(core_dev) == SHCA_DEVICE_STATE_INTERNAL_ERROR &&
		!drain)) {
		LOG_LIMIT_ERROR(DEV_BDF(core_dev), 1, 3, "dev state error, state = %d, qpn = 0x%x\n",
			core_dev->state, qp->ibqp.qp_num);
		*bad_wr = wr;
		err = -EIO;
		goto end;
	}

	if (unlikely(qp->type == IB_QPT_GSI)) {
		err = shca_ib_gsi_post_send(ibqp, wr, bad_wr);
		goto end;
	}

	spin_lock_irqsave(&qp->sq.lock, flags);

	for (nreq = 0; wr; nreq++, wr = wr->next) {
		if (unlikely(wr->opcode >= ARRAY_SIZE(drv_ib_opcode))) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "wr opcode invalid, opcode = %d, qpn = 0x%x\n",
				wr->opcode, qp->ibqp.qp_num);
			err = -EINVAL;
			*bad_wr = wr;
			goto out;
		}

		if ((send_option == SHCA_DRV_SEND_OPTION_DEFAULT && wr->opcode == IB_WR_SEND_WITH_INV)
			|| (send_option == SHCA_DRV_SEND_OPTION_INV_ENABLE && wr->opcode == IB_WR_SEND_WITH_IMM)) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "wr opcode invalid, opcode = %d, qpn = 0x%x\n",
				wr->opcode, qp->ibqp.qp_num);
			err = -EINVAL;
			*bad_wr = wr;
			goto out;
		}

		if (send_option == SHCA_DRV_SEND_OPTION_BOTH
			&& ((wr->opcode == IB_WR_SEND_WITH_IMM
					&& wr->ex.imm_data & (1U << 31))
				|| (wr->opcode == IB_WR_SEND_WITH_INV
					&& wr->ex.invalidate_rkey & (1U << 31)))) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "imm_data or invalidate_rkey exceeds 31-bit width, qpn = 0x%x\n",
				qp->ibqp.qp_num);
			err = -EINVAL;
			*bad_wr = wr;
			goto out;
		}

		num_sge = drv_ib_num_sge(wr);
		if (unlikely(num_sge > qp->sq.max_gs)) {
			LOG_DEV_ERROR(DEV_BDF(core_dev),
				"wr seg num exceed the max gs, seg_num = %d, max_gs = %d, qpn = 0x%x\n",
				num_sge, qp->sq.max_gs, qp->ibqp.qp_num);
			err = -EINVAL;
			*bad_wr = wr;
			goto out;
		}

		err = drv_ib_begin_wqe(qp, &seg, &ctrl, wr, &idx, &size, &cur_edge, nreq);
		if (err) {
			*bad_wr = wr;
			goto out;
		}

		if (wr->send_flags & IB_SEND_FENCE)
			fence = SHCA_TRUE;

		qp->sq.wr_data[idx] = 0;

		switch (qp->type) {
		case IB_QPT_RC:
			err = drv_ib_handle_qpt_rc(qp, wr, &seg, &size, &cur_edge);
			if (unlikely(err)) {
				*bad_wr = wr;
				goto out;
			}
			break;
		case IB_QPT_SMI:
			if (unlikely(!dev->port_caps[qp->port - 1].has_smi)) {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "Send SMP MADs is not allowed, qpn = 0x%x\n",
					qp->ibqp.qp_num);
				err = -EPERM;
				*bad_wr = wr;
				goto out;
			}
			fallthrough;
		case SHCA_IB_QPT_HW_GSI:
		case IB_QPT_UD:
			err = drv_ib_handle_qpt_ud(qp, wr, &seg, &size, &cur_edge);
			if (unlikely(err)) {
				*bad_wr = wr;
				goto out;
			}
			break;
		default:
			LOG_DEV_ERROR(DEV_BDF(core_dev), "qp type invalid, qp type = %d, qpn = 0x%x\n",
				qp->type, qp->ibqp.qp_num);
			err = -EINVAL;
			*bad_wr = wr;
			goto out;
		}

		if (wr->send_flags & IB_SEND_INLINE && num_sge) {
			err = drv_ib_set_data_inl_seg(qp, wr, &seg, &size, &cur_edge);
			if (unlikely(err)) {
				*bad_wr = wr;
				goto out;
			}
		} else {
			#ifdef SHCA_SUPPORT_MERGE_SGE
			if (check_continuous_sge(ibqp, num_sge, wr->sg_list)) {
				LOG_DEV_DEBUG(DEV_BDF(core_dev), "enter merge\n");
				memset(&sg_list, 0, sizeof(sg_list));
				drv_ib_handle_post_send_edge(&qp->sq, &seg, size, &cur_edge);

				sg_list.addr = wr->sg_list->addr;
				sg_list.lkey = wr->sg_list->lkey;
				for (i = 0; i < num_sge; i++)
					sg_list.length += wr->sg_list[i].length;

				drv_ib_set_data_ptr_seg((struct shca_wqe_data_seg *)seg, &sg_list);
				size += sizeof(struct shca_wqe_data_seg) / SHCA_SEND_WQE_DS;
				seg += sizeof(struct shca_wqe_data_seg);
			} else
			#endif
			{
				for (i = 0; i < num_sge; i++) {
					drv_ib_handle_post_send_edge(&qp->sq, &seg, size, &cur_edge);
					drv_ib_set_data_ptr_seg((struct shca_wqe_data_seg *)seg, wr->sg_list + i);
					size += sizeof(struct shca_wqe_data_seg) / SHCA_SEND_WQE_DS;
					seg += sizeof(struct shca_wqe_data_seg);
				}
			}
		}

		drv_ib_finish_wqe(qp, ctrl, seg, size, cur_edge, idx, wr->wr_id, nreq,
			   fence, drv_ib_opcode[wr->opcode]);

#ifdef SHCA_SUPPORT_DEBUG
			drv_ib_deal_wqe(qp, idx, dev);
#endif
	}

out:
	if (likely(nreq)) {
		qp->sq.head += nreq;

		wmb();

		qp->db.db[DRV_IB_SND_DBR] = qp->sq.cur_post;

		wmb();

		shca_drv_ib_write64((U32 *)ctrl, fwb->fwb_reg->map + fwb->offset);
		fwb->offset ^= fwb->buf_size;

		qp->trans_qp.base.qp.wc_stats.wqe_count += nreq;
	}

	spin_unlock_irqrestore(&qp->sq.lock, flags);

end:
	return err;
}

S32 shca_ib_post_recv(struct ib_qp *ibqp, const struct ib_recv_wr *wr,
		const struct ib_recv_wr **bad_wr, BOOL drain)
{
	struct shca_ib_qp *qp;
	struct shca_wqe_data_seg *scat;
	struct shca_ib_dev *dev;
	struct shca_core_dev *core_dev;
	ULong flags;
	S32 err = 0;
	S32 nreq;
	S32 ind;
	S32 i;

	qp = to_qp(ibqp);
	dev = to_dev(ibqp->device);
	core_dev = dev->core_dev;

	if (unlikely(shca_drv_core_get_dev_state(core_dev) == SHCA_DEVICE_STATE_INTERNAL_ERROR && !drain)) {
		LOG_LIMIT_ERROR(DEV_BDF(core_dev), 1, 3, "dev state error, state = %d, qpn = 0x%x\n",
			core_dev->state, qp->ibqp.qp_num);
		*bad_wr = wr;
		err = -EIO;
		goto end;
	}

	if (unlikely(qp->type == IB_QPT_GSI)) {
		err = shca_ib_gsi_post_recv(ibqp, wr, bad_wr);
		goto end;
	}

	spin_lock_irqsave(&qp->rq.lock, flags);

	ind = qp->rq.head & (qp->rq.wqe_cnt - 1);

	for (nreq = 0; wr; nreq++, wr = wr->next) {
		if (drv_ib_wq_overflow(&qp->rq, nreq, qp->ibqp.recv_cq)) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "trigger qpn 0x%x rq overflow!\n", qp->ibqp.qp_num);
			err = -ENOMEM;
			*bad_wr = wr;
			goto out;
		}

		if (unlikely(wr->num_sge > qp->rq.max_gs)) {
			LOG_DEV_ERROR(DEV_BDF(core_dev),
				"wr seg num exceed the max gs, seg_num = %d, max_gs = %d, qpn = 0x%x\n",
				wr->num_sge, qp->rq.max_gs, qp->ibqp.qp_num);
			err = -EINVAL;
			*bad_wr = wr;
			goto out;
		}

		scat = shca_drv_ib_frag_buf_get_wqe(&qp->rq.fbc, ind);

		for (i = 0; i < wr->num_sge; i++)
			drv_ib_set_data_ptr_seg(scat + i, wr->sg_list + i);

		if (i < qp->rq.max_gs) {
			scat[i].byte_count   = 0;
			scat[i].lkey         = DRV_IB_INVALID_LKEY;
			scat[i].addr         = 0;
		}

		qp->rq.wrid[ind] = wr->wr_id;

		ind = (ind + 1) & (qp->rq.wqe_cnt - 1);
	}

out:
	if (likely(nreq)) {
		qp->rq.head += nreq;

		wmb();

		*qp->db.db = qp->rq.head & IO_RQ_PI_MASK;
	}

	spin_unlock_irqrestore(&qp->rq.lock, flags);

end:
	return err;
}

STATIC S32 drv_ib_srq_overflow(struct shca_ib_srq *srq, S32 nreq)
{
	S32 cur;
	BOOL overflow = SHCA_FALSE;

	cur = srq->head - srq->tail;
	if (likely(cur + nreq < srq->core_srq.max_wqe_num_usr_cfg)) {
		overflow = SHCA_FALSE;
		goto end;
	}

	cur = srq->head - srq->tail;

	if (cur + nreq >= srq->core_srq.max_wqe_num_usr_cfg)
		overflow = SHCA_TRUE;

end:
	return overflow;
}

void *shca_drv_ib_get_wqe(struct shca_ib_srq *srq, S32 n)
{
	return shca_drv_core_frag_buf_get_wqe(&srq->fbc, n);
}

S32 shca_ib_post_srq_recv(struct ib_srq *ibsrq, const struct ib_recv_wr *wr,
		const struct ib_recv_wr **bad_wr)
{
	struct shca_ib_srq *srq;
	struct shca_wqe_data_seg *scat;
	struct shca_ib_dev *dev;
	struct shca_core_dev *core_dev;
	ULong flags;
	S32 err = 0;
	S32 nreq;
	S32 ind;
	size_t i;

	srq = to_srq(ibsrq);
	dev = to_dev(ibsrq->device);
	core_dev = dev->core_dev;

	spin_lock_irqsave(&srq->lock, flags);

	if (unlikely(shca_drv_core_get_dev_state(core_dev) == SHCA_DEVICE_STATE_INTERNAL_ERROR)) {
		LOG_LIMIT_ERROR(DEV_BDF(core_dev), 1, 3, "dev state error, state = %d, srqn = 0x%x\n",
			core_dev->state, srq->core_srq.srqn);
		err = -EIO;
		*bad_wr = wr;
		goto out;
	}

	ind = srq->head & (srq->core_srq.max_wqe_num_usr_cfg - 1);

	for (nreq = 0; wr; nreq++, wr = wr->next) {
		if (drv_ib_srq_overflow(srq, nreq)) {
			err = -ENOMEM;
			*bad_wr = wr;
			break;
		}

		if (unlikely((U32)wr->num_sge > srq->core_srq.max_wqe_data_seg_usr_cfg)) {
			LOG_DEV_ERROR(DEV_BDF(core_dev),
				"wr seg num exceed the max gs, seg_num = %d, max_gs = %zd, srqn = 0x%x\n",
				wr->num_sge,  srq->core_srq.max_wqe_data_seg_usr_cfg, srq->core_srq.srqn);
			err = -EINVAL;
			*bad_wr = wr;
			break;
		}

		srq->wrid[ind] = wr->wr_id;

		scat = shca_drv_ib_get_wqe(srq, ind);

		for (i = 0; i < (U32)wr->num_sge; i++)
			drv_ib_set_data_ptr_seg(scat + i, wr->sg_list + i);

		if (likely(i < srq->core_srq.max_wqe_data_seg)) {
			scat[i].byte_count = 0;
			scat[i].lkey       = DRV_IB_INVALID_LKEY;
			scat[i].addr       = 0;
		}

		ind = (ind + 1) & (srq->core_srq.max_wqe_num_usr_cfg - 1);
	}

	if (likely(nreq)) {
		srq->head += nreq;

		wmb();

		*srq->db.db = srq->head & IO_RQ_PI_MASK;
	}
out:
	spin_unlock_irqrestore(&srq->lock, flags);

	return err;
}
