// SPDX-License-Identifier: GPL-2.0-only

#ifdef SHCA_SUPPORT_KIB_TEST
#include "shca_drv_log.h"
#include "shca_drv_ib_test.h"

static S32 ib_test_alloc_qe(struct rdma_test_device *nio_dev, struct rdma_qe *qe,
	size_t capsule_size, enum dma_data_direction dir);
static void ib_test_free_ring(struct rdma_test_device *dev,
		struct rdma_qe *ring, size_t capsule_size, enum dma_data_direction dir);
static void ib_test_muti_qp_recv_done(struct ib_cq *cq, struct ib_wc *wc);
static struct rdma_qe *ib_test_muti_qp_get_qe(struct rdma_muti_qp_test *muti_qp, BOOL type);
static void ib_test_sge_send_done(struct ib_cq *cq, struct ib_wc *wc);
static void ib_test_sge_recv_done(struct ib_cq *cq, struct ib_wc *wc);
static void ib_test_muti_qp_put_qe(struct rdma_muti_qp_test *muti_qp, struct rdma_qe *qe, BOOL is_recv);

struct rdma_test_device *global_dev;
S32 g_get_cqe;
S32 g_get_scqe;
S32 g_post_wqe;

static void ib_test_print_post_list(struct rdma_test_device *dev, u64 wr_id)
{
	switch (wr_id) {
	case WC_ID_SEND:
		LOG_DEV_DEBUG(NULL, "post list send complete\n");
		break;
	case WC_ID_RECV:
		LOG_DEV_DEBUG(NULL, "post list recv complete\n");
		break;
	case WC_ID_RDMA_WRITE:
		LOG_DEV_DEBUG(NULL, "post list rdma write complete\n");
		break;
	case WC_ID_RDMA_READ:
		LOG_DEV_DEBUG(NULL, "post list rdma read complete\n");
		break;
	default:
		LOG_DEV_DEBUG(NULL, "not support operation\n");
		break;
	}
}

static void ib_test_print_data(struct rdma_test_device *dev, u64 wr_id)
{
	struct rdma_recv_buf *buf;
	BOOL type;

	if (wr_id & (WC_ID_SEND | WC_ID_RECV | WC_ID_RDMA_WRITE))
		type = true;
	else if (wr_id & WC_ID_RDMA_READ)
		type = false;
	else {
		LOG_DEV_DEBUG(NULL, "not support wc operation\n");
		return;
	}

	ib_dma_sync_single_for_cpu(dev->device, type ? dev->recv_ring.dma : dev->send_ring.dma,
										dev->buf_length, DMA_FROM_DEVICE);
	switch (wr_id) {
	case WC_ID_SEND:
		LOG_DEV_DEBUG(NULL, "send complete\n");
		break;
	case WC_ID_RECV:
		LOG_DEV_DEBUG(NULL, "recv complete\n");

		buf = (struct rdma_recv_buf *)dev->recv_ring.data;
		LOG_DEV_DEBUG(NULL, "recv data = 0x%x\n", buf->rkey);
		memset(buf, 0, dev->buf_length);
		memset(dev->send_ring.data, 0, dev->buf_length);

		break;
	case WC_ID_RDMA_WRITE:
		LOG_DEV_DEBUG(NULL, "rdma write complete\n");

		buf = (struct rdma_recv_buf *)dev->normal.target_qe.data;
		LOG_DEV_DEBUG(NULL, "target data = 0x%x\n", buf->rkey);
		memset(buf, 0, dev->buf_length);
		memset(dev->normal.host_qe.data, 0, dev->buf_length);

		break;
	case WC_ID_RDMA_READ:
		LOG_DEV_DEBUG(NULL, "rdma read complete\n");

		buf = (struct rdma_recv_buf *)dev->normal.host_qe.data;
		LOG_DEV_DEBUG(NULL, "host data = 0x%x\n", buf->rkey);
		memset(buf, 0, dev->buf_length);
		memset(dev->normal.target_qe.data, 0, dev->buf_length);

		break;
	default:
		LOG_DEV_DEBUG(NULL, "not support operation\n");
		break;
	}

	ib_dma_sync_single_for_device(dev->device, type ? dev->recv_ring.dma : dev->send_ring.dma,
											dev->buf_length, DMA_FROM_DEVICE);
}

static void ib_test_cq_work(struct work_struct *w)
{
	struct rdma_test_device *dev = container_of(w, struct rdma_test_device, cq_work);
	struct ib_wc wc[4];
	struct ib_qp *qp;
	struct shca_test_case_info *tmp = NULL;
	S32 n, i;

	n = ib_poll_cq(dev->cq, 1, wc);
	for (i = 0; i < n; i++) {

		switch (dev->test_type) {
		case SRN_TEST_NORMAL:
			if (wc[i].status)
				LOG_DEV_WARN(NULL, "The operation is error 0x%x\n", wc[i].status);

			LOG_DEV_DEBUG(NULL, "wc opcode = %d\n", wc[i].opcode);

			qp = wc[i].qp;
			if (wc[i].wr_id == WC_ID_RDMA_WRITE_IMM)
				LOG_DEV_DEBUG(NULL, "wc imm_data = 0x%x\n", wc[i].ex.imm_data);

			LOG_DEV_DEBUG(NULL, "QP 0x%x corresponds to CQE\n", qp->qp_num);
			ib_test_print_data(dev, wc[i].wr_id);
			break;
		case SRN_TEST_POST_LIST:
			if (wc[i].status)
				LOG_DEV_DEBUG(NULL, "The operation is error 0x%x\n", wc[i].status);
			ib_test_print_post_list(dev, wc[i].wr_id);
			break;
		case SRN_TEST_MUTI_QP:
			if (wc[i].status) {
				LOG_DEV_DEBUG(NULL, "The operation is error 0x%x\n", wc[i].status);
				return;
			}

			if (wc[i].wr_cqe)
				wc->wr_cqe->done(dev->cq, &wc[i]);
			break;
		case SRN_TEST_SGE:
			if (wc[i].status) {
				LOG_DEV_DEBUG(NULL, "The TEST SGE operation is error 0x%x\n", wc[i].status);
				return;
			}
			if (wc[i].wr_cqe)
				wc->wr_cqe->done(dev->cq, &wc[i]);
			break;
		default:
			LOG_DEV_ERROR(NULL, "ib test not support type\n");
			break;
		}
	}

	if (n) {
		g_get_cqe += n;
		LOG_DEV_DEBUG(NULL, "cq get cqe num is %d wqe cnt %d\n", g_get_scqe, g_post_wqe);
		if (g_get_cqe == g_post_wqe) {
			tmp = shca_drv_ib_in_test_case_get(to_dev(dev->device)->test_priv);
			if (tmp) {
				g_get_cqe = 0;
				g_post_wqe = 0;
				complete(&tmp->free);
				return;
			}
		}
	}

	schedule_work(&dev->cq_work);
}

static void ib_test_scq_work(struct work_struct *w)
{
	struct rdma_test_device *dev = container_of(w, struct rdma_test_device, scq_work);
	struct ib_wc wc[4];
	struct ib_qp *qp;
	struct shca_test_case_info *tmp = NULL;
	S32 n, i;

	n = ib_poll_cq(dev->scq, 1, wc);
	for (i = 0; i < n; i++) {

		switch (dev->test_type) {
		case SRN_TEST_NORMAL:
			if (wc[i].status)
				LOG_DEV_WARN(NULL, "The operation is error 0x%x\n", wc[i].status);

			LOG_DEV_DEBUG(NULL, "wc opcode = %d\n", wc[i].opcode);

			qp = wc[i].qp;
			if (wc[i].wr_id == WC_ID_RDMA_WRITE_IMM)
				LOG_DEV_DEBUG(NULL, "wc imm_data = 0x%x\n", wc[i].ex.imm_data);

			LOG_DEV_DEBUG(NULL, "QP 0x%x corresponds to CQE\n", qp->qp_num);
			ib_test_print_data(dev, wc[i].wr_id);
			break;
		case SRN_TEST_POST_LIST:
			if (wc[i].status)
				LOG_DEV_DEBUG(NULL, "The operation is error 0x%x\n", wc[i].status);
			ib_test_print_post_list(dev, wc[i].wr_id);
			break;
		case SRN_TEST_MUTI_QP:
			if (wc[i].status) {
				LOG_DEV_DEBUG(NULL, "The operation is error 0x%x\n", wc[i].status);
				return;
			}

			if (wc[i].wr_cqe)
				wc->wr_cqe->done(dev->scq, &wc[i]);
			break;
		case SRN_TEST_SGE:
			if (wc[i].status) {
				LOG_DEV_DEBUG(NULL, "The TEST SGE operation is error 0x%x\n", wc[i].status);
				return;
			}
			if (wc[i].wr_cqe)
				wc->wr_cqe->done(dev->scq, &wc[i]);
			break;
		default:
			LOG_DEV_DEBUG(NULL, "ib test not support type\n");
			break;
		}

	}

	if (n) {
		g_get_scqe += n;
		LOG_DEV_DEBUG(NULL, "scq get cqe num is %d wqe cnt %d\n", g_get_scqe, g_post_wqe);
		if (g_get_scqe == g_post_wqe) {
			tmp = shca_drv_ib_in_test_case_get(to_dev(dev->device)->test_priv);
			if (tmp) {
				g_get_scqe = 0;
				g_post_wqe = 0;
				complete(&tmp->free);
				return;
			}
		}
	}

	schedule_work(&dev->scq_work);
}

static S32 ib_test_muti_data_buf(struct rdma_test_device *dev, S32 length, struct rdma_qe *recv_ring,
										struct rdma_qe *send_ring)
{
	S32 ret;

	ret = ib_test_alloc_qe(dev, recv_ring, length, DMA_BIDIRECTIONAL);
	if (ret)
		return -ENOMEM;

	LOG_DEV_DEBUG(NULL, " recv dma addr = 0x%llx\n", recv_ring->dma);

	ret = ib_test_alloc_qe(dev, send_ring, length, DMA_BIDIRECTIONAL);
	if (ret) {
		ret = -ENOMEM;
		goto free_recv;
	}

	LOG_DEV_DEBUG(NULL, "send dma addr = 0x%llx\n", send_ring->dma);

	return 0;

free_recv:
	ib_test_free_ring(dev, &dev->recv_ring, length, DMA_BIDIRECTIONAL);
	return ret;
}

static void ib_test_init_data(struct rdma_test_device *nio_dev, S32 op)
{
	struct rdma_recv_buf *buf;

	if (op) {
		ib_dma_sync_single_for_cpu(nio_dev->device, nio_dev->recv_ring.dma,
			nio_dev->buf_length, DMA_TO_DEVICE);

		buf = (struct rdma_recv_buf *)nio_dev->recv_ring.data;
		buf->rkey = 0x1234;

		ib_dma_sync_single_for_device(nio_dev->device, nio_dev->recv_ring.dma,
			nio_dev->buf_length, DMA_TO_DEVICE);
	} else {
		ib_dma_sync_single_for_cpu(nio_dev->device, nio_dev->send_ring.dma,
			nio_dev->buf_length, DMA_TO_DEVICE);

		buf = (struct rdma_recv_buf *)nio_dev->send_ring.data;
		buf->rkey = 0x1234;

		ib_dma_sync_single_for_device(nio_dev->device, nio_dev->send_ring.dma,
			nio_dev->buf_length, DMA_TO_DEVICE);
	}
}

static S32 __ib_test_write_with_imm(struct rdma_test_device *nio_dev, struct rdma_qe *qe,
		struct ib_sge *sge, u32 num_sge, S32 wr_opcode)
{
	struct ib_rdma_wr rdma_wr;
	struct rdma_recv_buf *buf;
	struct ib_qp_attr qp_attr;
	struct ib_qp_init_attr query_init_attr;
	S32 ret;

	if (nio_dev->qp->qp_type == IB_QPT_UD) {
		LOG_DEV_DEBUG(NULL, "ud type not support rdma operation\n");
		return -ENOMEM;
	}

	ret = ib_query_qp(nio_dev->qp, &qp_attr, IB_QP_STATE, &query_init_attr);
	if (ret) {
		LOG_DEV_ERROR(NULL, "Failed to query QP ret: %d\n", ret);
		return -ENOMEM;
	}
	LOG_DEV_WARN(NULL, "QP: 0x%x is in state: %d, max_inline_data: %d\n",
		nio_dev->qp->qp_num, qp_attr.qp_state, qp_attr.cap.max_inline_data);

	if (qp_attr.qp_state != IB_QPS_RTS) {
		LOG_DEV_DEBUG(NULL, "qp state error\n");
		return -ENOMEM;
	}

	sge->addr = qe->dma;
	sge->length = nio_dev->buf_length;
	sge->lkey = nio_dev->pd->local_dma_lkey;

	buf = (struct rdma_recv_buf *)nio_dev->normal.host_qe.data;
	buf->rkey = 0x123445;

	rdma_wr.remote_addr = nio_dev->normal.target_qe.dma;
	rdma_wr.rkey = nio_dev->pd->local_dma_lkey;

	LOG_DEV_DEBUG(NULL, "remote_addr 0x%llx\n", (S64)rdma_wr.remote_addr);

	rdma_wr.wr.next = NULL;

	rdma_wr.wr.wr_id = WC_ID_RDMA_WRITE_IMM;
	rdma_wr.wr.opcode = wr_opcode;
	rdma_wr.wr.ex.imm_data = 0x1234;

	rdma_wr.wr.sg_list = sge;
	rdma_wr.wr.num_sge = num_sge;
	rdma_wr.wr.send_flags = IB_SEND_SIGNALED;

	ret = ib_post_send(nio_dev->qp, &rdma_wr.wr, NULL);
	if (ret)
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}

static S32 __ib_test_rdma_operation(struct rdma_test_device *nio_dev, struct rdma_qe *qe,
		struct ib_sge *sge, u32 num_sge, S32 is_read, S32 wr_opocode)
{
	struct ib_rdma_wr rdma_wr;
	struct rdma_recv_buf *buf;
	struct ib_qp_attr qp_attr;
	struct ib_qp_init_attr query_init_attr;
	S32 ret;

	if (nio_dev->qp->qp_type == IB_QPT_UD) {
		LOG_DEV_ERROR(NULL, "ud type not support rdma operation\n");
		return -ENOMEM;
	}

	ret = ib_query_qp(nio_dev->qp, &qp_attr, IB_QP_STATE, &query_init_attr);
	if (ret) {
		LOG_DEV_ERROR(NULL, "Failed to query QP ret: %d\n", ret);
		return -ENOMEM;
	}
	LOG_DEV_WARN(NULL, "QP: 0x%x is in state: %d, max_inline_data: %d\n",
		nio_dev->qp->qp_num, qp_attr.qp_state, qp_attr.cap.max_inline_data);

	if (qp_attr.qp_state != IB_QPS_RTS) {
		LOG_DEV_ERROR(NULL, "qp state error\n");
		return -ENOMEM;
	}

	sge->addr = qe->dma;
	sge->length = nio_dev->buf_length;
	sge->lkey = nio_dev->pd->local_dma_lkey;

	if (is_read) {
		buf = (struct rdma_recv_buf *)nio_dev->normal.target_qe.data;
		buf->rkey = 0x123445;
		rdma_wr.wr.wr_id = WC_ID_RDMA_READ;
	} else {
		buf = (struct rdma_recv_buf *)nio_dev->normal.host_qe.data;
		buf->rkey = 0x123445;
		rdma_wr.wr.wr_id = WC_ID_RDMA_WRITE;
	}

	rdma_wr.remote_addr = nio_dev->normal.target_qe.dma;
	rdma_wr.rkey = nio_dev->pd->local_dma_lkey;

	LOG_DEV_DEBUG(NULL, "remote_addr 0x%llx\n", (S64)rdma_wr.remote_addr);

	rdma_wr.wr.next = NULL;
	rdma_wr.wr.opcode = wr_opocode;
	rdma_wr.wr.sg_list = sge;
	rdma_wr.wr.num_sge = num_sge;
	rdma_wr.wr.send_flags = IB_SEND_SIGNALED;

	ret = ib_post_send(nio_dev->qp, &rdma_wr.wr, NULL);
	if (ret)
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}

static S32 __ib_test_post_send(struct rdma_test_device *nio_dev, struct rdma_qe *qe,
		struct ib_sge *sge, u32 num_sge, S32 is_read, S32 wr_opcode)
{
	struct ib_ud_wr ud_wr;
	struct ib_send_wr wr;
	S32 ret;
	BOOL type;

	sge->addr = qe->dma;
	sge->length = nio_dev->buf_length;
	sge->lkey = nio_dev->pd->local_dma_lkey;

	ib_test_init_data(nio_dev, is_read);

	LOG_DEV_DEBUG(NULL, "sge->addr 0x%llx\n", (S64)sge->addr);

	if (nio_dev->qp->qp_type == IB_QPT_UD) {
		ud_wr.ah = nio_dev->ah;
		ud_wr.remote_qkey = 0xff33;
		ud_wr.remote_qpn = nio_dev->qp->qp_num;

		LOG_DEV_DEBUG(NULL, "remote_qpn %d\n", ud_wr.remote_qpn);

		sge->length = nio_dev->buf_length - 40;
		ud_wr.wr.next = NULL;
		ud_wr.wr.wr_id = WC_ID_SEND;
		ud_wr.wr.sg_list = sge;
		ud_wr.wr.num_sge = num_sge;
		ud_wr.wr.opcode = wr_opcode;
		ud_wr.wr.send_flags = IB_SEND_SIGNALED | IB_SEND_SOLICITED;
		type = true;
	} else {
		wr.next		= NULL;
		wr.wr_id		= WC_ID_SEND;
		wr.sg_list		= sge;
		wr.num_sge		= num_sge;
		wr.opcode		= wr_opcode;
		wr.send_flags	= IB_SEND_SIGNALED | IB_SEND_SOLICITED;

		type = false;
	}

	ret = ib_post_send(nio_dev->qp, type ? &ud_wr.wr : &wr, NULL);
	if (ret)
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}

S32 ib_test_create_ah(void)
{
	struct rdma_ah_attr ah_attr;
	struct rdma_test_device *nio_dev = global_dev;

	memset(&ah_attr, 0, sizeof(ah_attr));

	ah_attr.ah_flags = 1 << 1;

	ah_attr.type = RDMA_AH_ATTR_TYPE_IB;
	ah_attr.ib.dlid.v = 1;
	ah_attr.sl = 0;
	ah_attr.port_num = 1;
	ah_attr.ib.src_path_bits = 0;

	nio_dev->ah = rdma_create_ah(nio_dev->pd, &ah_attr, RDMA_CREATE_AH_SLEEPABLE);
	if (IS_ERR(nio_dev->ah)) {
		LOG_DEV_WARN(NULL, "Couldn't create new test AH\n");
		return -ENOMEM;
	}
	return 0;
}
EXPORT_SYMBOL(ib_test_create_ah);

static void ib_test_muti_qp_free_buf(struct rdma_muti_qp_test *muti_qp)
{
	S32 i;

	for (i = 0; i < 1024; i++) {
		ib_test_free_ring(muti_qp->dev, &muti_qp->recv_qe[i], muti_qp->length, DMA_BIDIRECTIONAL);
		ib_test_free_ring(muti_qp->dev, &muti_qp->send_qe[i], muti_qp->length, DMA_BIDIRECTIONAL);
	}

	kfree(muti_qp->recv_qe);
	kfree(muti_qp->send_qe);
}

void ib_test_muti_qp_free(void)
{
	struct rdma_test_device *nio_dev = global_dev;
	S32 i;
	struct rdma_muti_qp_test *muti_qp;

	for (i = 0; i < nio_dev->muti_qp_num; i++) {
		muti_qp = &nio_dev->muti_qp[i];
		ib_test_muti_qp_free_buf(muti_qp);

		ib_destroy_qp(muti_qp->qp);
	}

	kfree(nio_dev->muti_qp);
}

static S32 ib_test_muti_qp_buf(struct rdma_test_device *nio_dev, struct rdma_muti_qp_test *muti_qp, S32 packet_num)
{
	S32 i, ret;
	struct rdma_qe *send_qe;
	struct rdma_qe *recv_qe;

	muti_qp->send_qe = kcalloc(packet_num, sizeof(struct rdma_qe), GFP_ATOMIC);
	if (!muti_qp->send_qe)
		return -ENOMEM;

	muti_qp->recv_qe = kcalloc(packet_num, sizeof(struct rdma_qe), GFP_ATOMIC);
	if (!muti_qp->recv_qe)
		goto free_recv;

	for (i = 0; i < packet_num; i++) {
		send_qe = &muti_qp->send_qe[i];
		recv_qe = &muti_qp->recv_qe[i];

		ret = ib_test_muti_data_buf(nio_dev, muti_qp->length, recv_qe, send_qe);
		if (ret)
			goto free_muti_data;

		list_add_tail(&send_qe->send_qe_list, &muti_qp->send_packet_list);
		list_add_tail(&recv_qe->recv_qe_list, &muti_qp->recv_packet_list);
	}

	return 0;

free_muti_data:
	for (i = i - 1; i >= 0; i--) {
		ib_test_free_ring(nio_dev, &muti_qp->recv_qe[i], muti_qp->length, DMA_BIDIRECTIONAL);
		ib_test_free_ring(nio_dev, &muti_qp->send_qe[i], muti_qp->length, DMA_BIDIRECTIONAL);
	}

	kfree(muti_qp->recv_qe);

free_recv:
	kfree(muti_qp->send_qe);
	return -ENOMEM;
}

S32 ib_test_muti_qp_rst2rts(struct rdma_test_device *nio_dev, U32 dlid, struct rdma_muti_qp_test *muti_qp)
{
	struct ib_qp *qp = muti_qp->qp;
	struct ib_qp_attr *attr;
	S32 ret;

	if (!qp) {
		LOG_DEV_ERROR(NULL, "muti_qp is null\n");
		return -ENOMEM;
	}

	attr = kzalloc(sizeof(*attr), GFP_KERNEL);
	if (!attr)
		return -ENOMEM;

	if (qp->qp_type == IB_QPT_UD) {
		attr->qp_state = IB_QPS_INIT;
		attr->pkey_index = 0;
		attr->port_num = 1;
		attr->qkey = 0xff33;
		ret = ib_modify_qp(qp, attr, IB_QP_STATE |
						 IB_QP_PKEY_INDEX | IB_QP_QKEY | IB_QP_PORT);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to INIT: %d\n", ret);
			return -ENOMEM;
		}

		attr->qp_state = IB_QPS_RTR;

		ret = ib_modify_qp(qp, attr, IB_QP_STATE);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTR: %d\n", ret);
			return -ENOMEM;
		}

		attr->qp_state = IB_QPS_RTS;
		attr->sq_psn = 0;
		ret = ib_modify_qp(qp, attr, IB_QP_STATE | IB_QP_SQ_PSN);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTS: %d\n", ret);
			return -ENOMEM;
		}
	} else if (qp->qp_type == IB_QPT_RC) {
		attr->qp_state = IB_QPS_INIT;
		attr->pkey_index = 0;
		attr->port_num = 1;
		attr->qp_access_flags = 0;
		ret = ib_modify_qp(qp, attr, IB_QP_STATE |
						 IB_QP_PKEY_INDEX | IB_QP_ACCESS_FLAGS | IB_QP_PORT);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to INIT: %d\n", ret);
			return -ENOMEM;
		}

		LOG_DEV_DEBUG(NULL, "test qp num %d\n", qp->qp_num);

		attr->qp_state = IB_QPS_RTR;
		attr->path_mtu = 5;
		attr->dest_qp_num = qp->qp_num;
		attr->max_dest_rd_atomic = 1;
		attr->rq_psn = 0;
		attr->min_rnr_timer = 12;

		attr->ah_attr.ah_flags = 1 << 1;
		attr->ah_attr.type = RDMA_AH_ATTR_TYPE_IB;
		attr->ah_attr.ib.dlid.v = dlid;
		attr->ah_attr.sl = 0;
		attr->ah_attr.ib.src_path_bits = 0;
		attr->ah_attr.port_num = nio_dev->port_num;

		ret = ib_modify_qp(qp, attr, IB_QP_STATE | IB_QP_AV | IB_QP_PATH_MTU
									| IB_QP_DEST_QPN | IB_QP_MAX_DEST_RD_ATOMIC | IB_QP_RQ_PSN | IB_QP_MIN_RNR_TIMER);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTR: %d\n", ret);
			return -ENOMEM;
		}

		attr->qp_state = IB_QPS_RTS;
		attr->sq_psn = 0;
		attr->retry_cnt = 3;
		attr->rnr_retry = 3;
		attr->max_rd_atomic = 1;
		attr->timeout = 0;

		ret = ib_modify_qp(qp, attr, IB_QP_STATE | IB_QP_SQ_PSN
									| IB_QP_RETRY_CNT | IB_QP_RNR_RETRY | IB_QP_MAX_QP_RD_ATOMIC | IB_QP_TIMEOUT);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTS: %d\n", ret);
			return -ENOMEM;
		}
	} else {
		LOG_DEV_ERROR(NULL, "Couldn't support QP state\n");
		return -ENOMEM;
	}

	return 0;
}

S32 ib_test_muti_qp_create(S32 depth, S32 max_sge, S32 qp_type, struct rdma_muti_qp_test *muti_qp,
				struct rdma_test_device *nio_dev)
{
	struct ib_qp_init_attr	qp_init_attr;

	memset(&qp_init_attr, 0, sizeof(qp_init_attr));

	switch (qp_type) {
	case 0:
		qp_init_attr.qp_type = IB_QPT_RC;
		break;
	case 1:
		qp_init_attr.qp_type = IB_QPT_UD;
		break;
	case 2:
		qp_init_attr.qp_type = IB_QPT_UC;
		break;
	default:
		LOG_DEV_ERROR(NULL, "Count't support QP type\n");
		qp_init_attr.qp_type = IB_QPT_RC;
		break;
	}

	qp_init_attr.send_cq = nio_dev->cq;
	qp_init_attr.recv_cq = nio_dev->cq;
	qp_init_attr.sq_sig_type = IB_SIGNAL_ALL_WR;
	qp_init_attr.cap.max_send_wr = depth;
	qp_init_attr.cap.max_recv_wr = depth;
	qp_init_attr.cap.max_send_sge = max_sge;
	qp_init_attr.cap.max_recv_sge = max_sge;
	qp_init_attr.port_num = nio_dev->port_num;
	qp_init_attr.qp_context = muti_qp;
	qp_init_attr.event_handler = NULL;

	muti_qp->qp = ib_create_qp(nio_dev->pd, &qp_init_attr);
	if (IS_ERR(muti_qp->qp)) {
		LOG_DEV_ERROR(NULL, "Couldn't create ib_test QP\n");
		return -ENOMEM;
	}

	return 0;
}

static S32 __ib_test_muti_qp_post_recv(struct ib_qp *qp, struct rdma_qe *qe,
				struct rdma_test_device *dev, S32 length)
{
	struct ib_sge sge;
	struct ib_recv_wr wr;
	S32 ret;

	sge.addr = qe->dma;
	sge.length = length;
	sge.lkey = dev->pd->local_dma_lkey;

	qe->cqe.done = ib_test_muti_qp_recv_done;

	wr.next = NULL;
	wr.wr_cqe = &qe->cqe;
	wr.sg_list = &sge;
	wr.num_sge = 1;

	ret = ib_post_recv(qp, &wr, NULL);
	if (unlikely(ret))
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return 0;
}

static S32 ib_test_muti_qp_post_recv(struct rdma_muti_qp_test *muti_qp, S32 packet_num)
{
	S32 i, ret;
	struct rdma_qe *recv_qe;

	for (i = 0; i < packet_num; i++) {
		recv_qe = ib_test_muti_qp_get_qe(muti_qp, false);
		if (!recv_qe)
			return -ENOMEM;

		ret = __ib_test_muti_qp_post_recv(muti_qp->qp, recv_qe, muti_qp->dev, muti_qp->length);
		if (ret)
			return -ENOMEM;
	}

	return 0;
}

static void ib_test_muti_qp_recv_done(struct ib_cq *cq, struct ib_wc *wc)
{
	struct rdma_qe *recv_qe = container_of(wc->wr_cqe, struct rdma_qe, cqe);
	struct rdma_muti_qp_test *muti_qp = wc->qp->qp_context;
	struct ib_device *ibdev = muti_qp->dev->device;
	struct rdma_recv_buf *buf = recv_qe->data;

	ib_dma_sync_single_for_cpu(ibdev, recv_qe->dma, muti_qp->length, DMA_FROM_DEVICE);

	LOG_DEV_WARN(NULL, "ib test qp0x%x 0x%x operation complete\n", wc->qp->qp_num, wc->opcode);
	LOG_DEV_WARN(NULL, "ib test buf rkey = 0x%x\n", buf->rkey);

	memset(buf, 0, muti_qp->length);

	ib_dma_sync_single_for_device(ibdev, recv_qe->dma, muti_qp->length, DMA_FROM_DEVICE);

	__ib_test_muti_qp_post_recv(wc->qp, recv_qe, muti_qp->dev, muti_qp->length);

	if (recv_qe->tmp) {
		ib_test_free_ring(muti_qp->dev, recv_qe, muti_qp->length, DMA_BIDIRECTIONAL);
		kfree(recv_qe);
	} else
		ib_test_muti_qp_put_qe(muti_qp, recv_qe, false);
}

static struct rdma_qe *ib_test_muti_qp_alloc_qe(struct rdma_muti_qp_test *muti_qp)
{
	struct rdma_qe *qe;
	struct rdma_test_device *dev = muti_qp->dev;
	S32 ret;

	qe = kzalloc(sizeof(struct rdma_qe), GFP_ATOMIC);
	if (!qe)
		return NULL;

	ret = ib_test_alloc_qe(dev, qe, muti_qp->length, DMA_BIDIRECTIONAL);
	if (ret) {
		kfree(qe);
		return NULL;
	}

	qe->tmp = true;

	return qe;
}

static struct rdma_qe *ib_test_muti_qp_get_qe(struct rdma_muti_qp_test *muti_qp, BOOL type)
{
	struct rdma_qe *qe;
	ULong flags;

	spin_lock_irqsave(&muti_qp->qe_lock, flags);
	if (type) {
		qe = list_first_entry_or_null(&muti_qp->send_packet_list, struct rdma_qe, send_qe_list);
		if (qe) {
			list_del_init(&qe->send_qe_list);
		} else {
			LOG_DEV_DEBUG(NULL, "no qe resource for this operation\n");
			qe = ib_test_muti_qp_alloc_qe(muti_qp);
			if (!qe)
				return NULL;
		}
	} else {
		qe = list_first_entry_or_null(&muti_qp->recv_packet_list, struct rdma_qe, recv_qe_list);
		if (qe) {
			list_del_init(&qe->recv_qe_list);
		} else {
			LOG_DEV_DEBUG(NULL, "no qe resource for this operation\n");
			qe = ib_test_muti_qp_alloc_qe(muti_qp);
			if (!qe)
				return NULL;
		}
	}
	spin_unlock_irqrestore(&muti_qp->qe_lock, flags);

	return qe;
}

static void ib_test_muti_qp_put_qe(struct rdma_muti_qp_test *muti_qp, struct rdma_qe *qe, BOOL is_recv)
{
	ULong flags;

	spin_lock_irqsave(&muti_qp->qe_lock, flags);

	if (is_recv)
		list_add_tail(&qe->recv_qe_list, &muti_qp->recv_packet_list);
	else
		list_add_tail(&qe->send_qe_list, &muti_qp->send_packet_list);

	spin_unlock_irqrestore(&muti_qp->qe_lock, flags);
}

static void ib_test_muti_qp_send_done(struct ib_cq *cq, struct ib_wc *wc)
{
	struct rdma_qe *qe =
		container_of(wc->wr_cqe, struct rdma_qe, cqe);
	struct rdma_muti_qp_test *muti_qp = wc->qp->qp_context;
	struct ib_device *ibdev = muti_qp->dev->device;
	struct rdma_qe *recv_qe;
	struct rdma_recv_buf *buf;

	LOG_DEV_WARN(NULL, "ib test qp0x%x 0x%x operation complete\n", wc->qp->qp_num, wc->opcode);

	if (qe->opcode != IB_TEST_SEND) {
		recv_qe = qe->recv_qe;

		if (qe->opcode == IB_TEST_RDMA_WRITE) {
			buf = recv_qe->data;
			ib_dma_sync_single_for_cpu(ibdev, recv_qe->dma, muti_qp->length, DMA_FROM_DEVICE);
			LOG_DEV_WARN(NULL, "ib test write buf rkey = 0x%x\n", buf->rkey);
			ib_dma_sync_single_for_device(ibdev, recv_qe->dma, muti_qp->length, DMA_FROM_DEVICE);
		} else if (qe->opcode == IB_TEST_RDMA_READ) {
			buf = qe->data;
			ib_dma_sync_single_for_cpu(ibdev, qe->dma, muti_qp->length, DMA_FROM_DEVICE);
			LOG_DEV_WARN(NULL, "ib test read buf rkey = 0x%x\n", buf->rkey);
			ib_dma_sync_single_for_device(ibdev, qe->dma, muti_qp->length, DMA_FROM_DEVICE);
		}

		memset(recv_qe->data, 0, muti_qp->length);

		if (recv_qe->tmp) {
			ib_test_free_ring(muti_qp->dev, recv_qe, muti_qp->length, DMA_BIDIRECTIONAL);
			kfree(recv_qe);
		} else
			ib_test_muti_qp_put_qe(muti_qp, recv_qe, true);
	}

	memset(qe->data, 0, muti_qp->length);

	if (qe->tmp) {
		ib_test_free_ring(muti_qp->dev, qe, muti_qp->length, DMA_BIDIRECTIONAL);
		kfree(qe);
	} else
		ib_test_muti_qp_put_qe(muti_qp, qe, false);
}

static void ib_test_muti_qp_init_buf(struct rdma_muti_qp_test *muti_qp,
struct rdma_qe *send_qe, struct rdma_qe *recv_qe, S32 opcode)
{
	struct rdma_recv_buf *buf;
	struct rdma_test_device *dev = muti_qp->dev;

	if (opcode == IB_TEST_RDMA_READ) {
		ib_dma_sync_single_for_cpu(dev->device, recv_qe->dma,
			muti_qp->length, DMA_TO_DEVICE);

		buf = (struct rdma_recv_buf *)recv_qe->data;
		buf->rkey = 0x9876;
		buf->buf = 0x235123;

		ib_dma_sync_single_for_device(dev->device, recv_qe->dma,
			muti_qp->length, DMA_TO_DEVICE);
	} else {
		ib_dma_sync_single_for_cpu(dev->device, send_qe->dma,
			muti_qp->length, DMA_TO_DEVICE);

		buf = (struct rdma_recv_buf *)send_qe->data;
		buf->rkey = 0x8888;
		buf->buf = 0x121212;

		ib_dma_sync_single_for_device(dev->device, send_qe->dma,
			muti_qp->length, DMA_TO_DEVICE);
	}
}

static S32 __ib_test_muti_qp_post_send(struct rdma_muti_qp_test *muti_qp, struct rdma_qe *send_qe,
							struct rdma_qe *recv_qe, S32 opcode)
{
	struct ib_send_wr wr;
	struct ib_sge sge;
	struct ib_rdma_wr rdma_wr;
	struct ib_ud_wr ud_wr;
	S32 ret = 0;
	BOOL is_rdma;

	sge.addr = send_qe->dma;
	sge.length = muti_qp->length;
	sge.lkey = muti_qp->dev->pd->local_dma_lkey;

	ib_test_muti_qp_init_buf(muti_qp, send_qe, recv_qe, opcode);

	send_qe->cqe.done = ib_test_muti_qp_send_done;

	if (muti_qp->qp->qp_type == IB_QPT_UD) {
		if (!muti_qp->dev->ah) {
			LOG_DEV_DEBUG(NULL, "ud not create ah\n");
			return -ENOMEM;
		}

		if (opcode != IB_TEST_SEND) {
			LOG_DEV_DEBUG(NULL, "ud only support send operation\n");
			return -ENOMEM;
		}
		ud_wr.ah = muti_qp->dev->ah;
		ud_wr.remote_qkey = 0xff33;
		ud_wr.remote_qpn = muti_qp->qp->qp_num;

		LOG_DEV_DEBUG(NULL, "remote_qpn %d\n", ud_wr.remote_qpn);

		ud_wr.wr.next = NULL;
		ud_wr.wr.wr_cqe = &send_qe->cqe;
		ud_wr.wr.sg_list = &sge;
		ud_wr.wr.num_sge = 1;
		ud_wr.wr.opcode = IB_WR_SEND;
		ud_wr.wr.send_flags = IB_SEND_SIGNALED;

		ret = ib_post_send(muti_qp->qp, &ud_wr.wr, NULL);
		if (ret)
			LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

		return ret;
	}
	if (opcode == IB_TEST_SEND) {
		wr.next		= NULL;
		wr.wr_cqe		= &send_qe->cqe;
		wr.sg_list		= &sge;
		wr.num_sge		= 1;
		wr.opcode		= IB_WR_SEND;
		wr.send_flags	= IB_SEND_SIGNALED;

		is_rdma = false;
	} else if (opcode == IB_TEST_RDMA_WRITE) {
		LOG_DEV_DEBUG(NULL, "rdma write operation\n");
		rdma_wr.remote_addr	= recv_qe->dma;
		rdma_wr.rkey			= muti_qp->dev->pd->unsafe_global_rkey;
		rdma_wr.wr.next		= NULL;
		rdma_wr.wr.wr_cqe		= &send_qe->cqe;
		rdma_wr.wr.sg_list		= &sge;
		rdma_wr.wr.num_sge		= 1;
		rdma_wr.wr.opcode		= IB_WR_RDMA_WRITE;
		rdma_wr.wr.send_flags	= IB_SEND_SIGNALED;
		is_rdma = true;
	} else {
		LOG_DEV_DEBUG(NULL, "rdma read operation\n");
		rdma_wr.remote_addr	= recv_qe->dma;
		rdma_wr.rkey			= muti_qp->dev->pd->local_dma_lkey;
		rdma_wr.wr.next		= NULL;
		rdma_wr.wr.wr_cqe		= &send_qe->cqe;
		rdma_wr.wr.sg_list		= &sge;
		rdma_wr.wr.num_sge		= 1;
		rdma_wr.wr.opcode		= IB_WR_RDMA_READ;
		rdma_wr.wr.send_flags	= IB_SEND_SIGNALED;
		is_rdma = true;
	}

	ret = ib_post_send(muti_qp->qp, is_rdma ? &rdma_wr.wr : &wr, NULL);
	if (ret)
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}

static S32 ib_test_muti_qp_post_send(struct rdma_muti_qp_test *muti_qp, S32 opcode)
{
	struct rdma_qe *send_qe = NULL;
	struct rdma_qe *recv_qe = NULL;
	S32 ret;

	send_qe = ib_test_muti_qp_get_qe(muti_qp, true);
	if (!send_qe)
		return -ENOMEM;

	if (opcode != IB_TEST_SEND) {
		recv_qe = ib_test_muti_qp_get_qe(muti_qp, false);
		if (!recv_qe)
			return -ENOMEM;

		send_qe->recv_qe = recv_qe;
		send_qe->opcode = opcode;
	}

	ret = __ib_test_muti_qp_post_send(muti_qp, send_qe, recv_qe, opcode);
	if (ret)
		return -ENOMEM;

	return 0;
}

static void ib_test_init_muti_wr(struct rdma_muti_qp_test *muti_qp, struct ib_send_wr *wr, struct ib_send_wr *next_wr,
						struct rdma_qe *send_qe, struct rdma_qe *recv_qe, S32 opcode, struct ib_sge *sge)
{
	sge->addr = send_qe->dma;
	sge->length = muti_qp->length;
	sge->lkey = muti_qp->dev->pd->local_dma_lkey;

	ib_test_muti_qp_init_buf(muti_qp, send_qe, recv_qe, opcode);

	send_qe->cqe.done = ib_test_muti_qp_send_done;

	wr->next = next_wr;
	wr->num_sge = 1;
	wr->send_flags = IB_SEND_SIGNALED;
	wr->sg_list = sge;

	wr->wr_cqe = &send_qe->cqe;

	if (opcode == IB_TEST_SEND)
		wr->opcode = IB_WR_SEND;
	else if (opcode == IB_TEST_RDMA_WRITE)
		wr->opcode = IB_WR_RDMA_WRITE;
	else
		wr->opcode = IB_WR_RDMA_READ;
}

static S32 ib_test_muti_qp_list_send(struct rdma_muti_qp_test *muti_qp, S32 num, S32 opcode)
{
	S32 ret, i;
	struct ib_send_wr *wrs;
	struct ib_sge *sge;
	struct rdma_qe *send_qe;
	BOOL last_wr;

	if (muti_qp->qp->qp_type == IB_QPT_UD) {
		LOG_DEV_DEBUG(NULL, "cur version is not support ud post list\n");
		return -ENOMEM;
	}

	wrs = kcalloc(num, sizeof(struct ib_send_wr), GFP_ATOMIC);
	if (!wrs)
		return -ENOMEM;

	sge = kcalloc(num, sizeof(struct ib_sge), GFP_ATOMIC);
	if (!sge) {
		kfree(wrs);
		return -ENOMEM;
	}

	for (i = 0; i < num; i++) {
		if (i == num - 1)
			last_wr = true;
		else
			last_wr = false;

		send_qe = ib_test_muti_qp_get_qe(muti_qp, true);
		if (!send_qe) {
			LOG_DEV_DEBUG(NULL, "muti qp list get send qe failed\n");
			return -ENOMEM;
		}

		ib_test_init_muti_wr(muti_qp, &wrs[i], last_wr ? NULL : &wrs[i + 1], send_qe, NULL, opcode, &sge[i]);
	}

	ret = ib_post_send(muti_qp->qp, wrs, NULL);
	if (ret) {
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);
		kfree(wrs);
	}

	kfree(wrs);
	kfree(sge);

	return ret;
}

static S32 ib_test_muti_qp_list_rdma(struct rdma_muti_qp_test *muti_qp, S32 num, S32 opcode)
{
	struct ib_rdma_wr *rdma_wr;
	struct ib_sge *sge;
	struct rdma_qe *send_qe;
	struct rdma_qe *recv_qe;
	S32 ret, i;
	BOOL last_wr;

	if (muti_qp->qp->qp_type == IB_QPT_UD) {
		LOG_DEV_DEBUG(NULL, "ud type not support rdma operation\n");
		return -ENOMEM;
	}

	rdma_wr = kcalloc(num, sizeof(struct ib_rdma_wr), GFP_ATOMIC);
	if (!rdma_wr)
		return -ENOMEM;

	sge = kcalloc(num, sizeof(struct ib_sge), GFP_ATOMIC);
	if (!sge) {
		kfree(rdma_wr);
		return -ENOMEM;
	}

	for (i = 0; i < num; i++) {

		if (i == num - 1)
			last_wr = true;
		else
			last_wr = false;

		send_qe = ib_test_muti_qp_get_qe(muti_qp, true);
		if (!send_qe) {
			LOG_DEV_DEBUG(NULL, "muti qp list get send qe failed\n");
			kfree(rdma_wr);
			kfree(sge);
			return -ENOMEM;
		}

		if (opcode != IB_TEST_SEND) {
			recv_qe = ib_test_muti_qp_get_qe(muti_qp, false);
			if (!recv_qe) {
				kfree(rdma_wr);
				kfree(sge);
				return -ENOMEM;
			}

			send_qe->recv_qe = recv_qe;
			send_qe->opcode = opcode;
		}

		rdma_wr[i].remote_addr = recv_qe->dma;
		rdma_wr[i].rkey = muti_qp->dev->pd->local_dma_lkey;
		LOG_DEV_DEBUG(NULL, "remote_addr[%d] 0x%llx\n", i, (S64)rdma_wr[i].remote_addr);

		ib_test_init_muti_wr(muti_qp, &rdma_wr[i].wr,
			last_wr ? NULL : &rdma_wr[i + 1].wr, send_qe, recv_qe, opcode, &sge[i]);

		LOG_DEV_DEBUG(NULL, "srn test wr[%d] addr = 0x%llx\n", i, (S64)&rdma_wr[i].wr);

	}

	if (rdma_wr->wr.next == NULL)
		LOG_DEV_DEBUG(NULL, "first wr next is null\n");
	else
		LOG_DEV_DEBUG(NULL, "rdma_wr->wr.next = 0x%llx\n", (S64)rdma_wr->wr.next);

	ret = ib_post_send(muti_qp->qp, &rdma_wr->wr, NULL);
	if (ret) {
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);
		kfree(rdma_wr);
	}

	kfree(rdma_wr);
	kfree(sge);

	return ret;
}

S32 ib_test_muti_qp(S32 qp_of_num, S32 depth, S32 max_sge, S32 qp_type, S32 opcode,
					S32 packet_num, S32 length, S32 type)
{
	struct rdma_test_device *dev = global_dev;
	struct rdma_muti_qp_test *muti_qp;
	S32 i, ret;

	dev->muti_qp = kcalloc(qp_of_num, sizeof(struct rdma_muti_qp_test), GFP_ATOMIC);
	if (!dev->muti_qp)
		return -ENOMEM;

	dev->muti_qp_num = qp_of_num;
	dev->test_type = SRN_TEST_MUTI_QP;

	for (i = 0; i < qp_of_num; i++) {

		muti_qp = &dev->muti_qp[i];

		muti_qp->length = length;
		muti_qp->dev = dev;
		muti_qp->packet_num = packet_num;

		spin_lock_init(&muti_qp->qe_lock);
		INIT_LIST_HEAD(&muti_qp->send_packet_list);
		INIT_LIST_HEAD(&muti_qp->recv_packet_list);

		ret = ib_test_muti_qp_create(depth, max_sge, qp_type, muti_qp, dev);
		if (ret) {
			LOG_DEV_WARN(NULL, "QP: 0x%x create failed\n", i);
			goto free_qp;
		}

		ret = ib_test_muti_qp_rst2rts(dev, 1, muti_qp);
		if (ret)
			goto free_qp;

		ret = ib_test_muti_qp_buf(dev, muti_qp, 1024);
		if (ret)
			goto free_qp;

	}

	LOG_DEV_DEBUG(NULL, "init muti qp complete\n");

	if (opcode ==  IB_TEST_SEND) {
		for (i = 0; i < qp_of_num; i++) {
			ret = ib_test_muti_qp_post_recv(&dev->muti_qp[i], 1024);
			if (ret)
				goto free_buf;
		}
	}

	LOG_DEV_DEBUG(NULL, "muti qp post recv complete\n");

	if (type) {
		for (i = 0; i < qp_of_num; i++) {
			if (opcode == IB_TEST_SEND) {
				ret = ib_test_muti_qp_list_send(&dev->muti_qp[i], packet_num, opcode);
				if (ret)
					goto free_buf;
			} else {
				ret = ib_test_muti_qp_list_rdma(&dev->muti_qp[i], packet_num, opcode);
				if (ret)
					goto free_buf;
			}
		}
	} else {
		while (packet_num) {
			for (i = 0; i < qp_of_num; i++) {
				ret = ib_test_muti_qp_post_send(&dev->muti_qp[i], opcode);
				if (ret)
					goto free_buf;
			}
			packet_num--;
		}
	}
	return 0;

free_buf:
	for (i = 0; i < qp_of_num; i++)
		ib_test_muti_qp_free_buf(&dev->muti_qp[i]);

free_qp:
	for (i = 0; i < qp_of_num; i++) {
		if (dev->muti_qp[i].qp)
			ib_destroy_qp(dev->muti_qp[i].qp);
		else
			break;
	}

	kfree(dev->muti_qp);
	return ret;
}

void ib_test_free_post_list(void)
{
	struct rdma_test_device *dev = global_dev;
	S32 i;

	for (i = 0; i < dev->post_list.list_num; i++) {
		ib_test_free_ring(dev, &dev->post_list.recv_qe[i], dev->post_list.length, DMA_BIDIRECTIONAL);
		ib_test_free_ring(dev, &dev->post_list.send_qe[i], dev->post_list.length, DMA_BIDIRECTIONAL);
	}

	kfree(dev->post_list.recv_qe);
	kfree(dev->post_list.send_qe);
}

static void ib_test_init_post_list_recv(struct rdma_test_device *dev, struct rdma_qe *qe,
							 struct ib_recv_wr *wr, struct ib_recv_wr *next_wr, struct ib_sge *sge)
{
	sge->addr = qe->dma;
	sge->length = dev->post_list.length;
	sge->lkey = dev->pd->local_dma_lkey;

	wr->next = next_wr;
	wr->wr_id = WC_ID_RECV;
	wr->sg_list = sge;
	wr->num_sge = 1;

}

static void ib_test_init_post_list_wr(struct rdma_test_device *dev, struct ib_send_wr *wr, struct ib_send_wr *next_wr,
						struct rdma_qe *qe, S32 opcode, struct ib_sge *sge)
{
	sge->addr = qe->dma;
	sge->length = dev->post_list.length;
	sge->lkey = dev->pd->local_dma_lkey;

	wr->next = next_wr;
	wr->num_sge = 1;
	wr->send_flags = IB_SEND_SIGNALED;
	wr->sg_list = sge;
	if (opcode == IB_TEST_SEND) {
		wr->opcode = IB_WR_SEND;
		wr->wr_id = WC_ID_SEND;
	} else if (opcode == IB_TEST_RDMA_WRITE) {
		wr->opcode = IB_WR_RDMA_WRITE;
		wr->wr_id  = WC_ID_RDMA_WRITE;
	} else {
		wr->opcode = IB_WR_RDMA_READ;
		wr->wr_id  = WC_ID_RDMA_READ;
	}
}

static S32 ib_test_post_list_recv(struct rdma_test_device *nio_dev, S32 num,
							struct rdma_qe *qe, struct ib_sge *sge)
{
	S32 ret, i;
	struct ib_recv_wr *wrs;
	BOOL last_wr;

	wrs =  kcalloc(num, sizeof(struct ib_recv_wr), GFP_ATOMIC);
	if (!wrs)
		return -ENOMEM;

	for (i = 0; i < num; i++) {
		if (i == num - 1)
			last_wr = true;
		else
			last_wr = false;

		ib_test_init_post_list_recv(nio_dev, &qe[i], &wrs[i], last_wr ? NULL : &wrs[i + 1], &sge[i]);
	}

	ret = ib_post_recv(nio_dev->qp, wrs, NULL);
	if (unlikely(ret))
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}

static S32 ib_test_post_list_send(struct rdma_test_device *nio_dev, S32 num,
									S32 opcode, struct rdma_qe *send_qe, struct ib_sge *sge)
{
	S32 ret, i;
	struct ib_send_wr *wrs;
	BOOL last_wr;

	if (nio_dev->qp->qp_type == IB_QPT_UD) {
		LOG_DEV_ERROR(NULL, "cur version is not support ud post list\n");
		return -ENOMEM;
	}

	wrs =  kcalloc(num, sizeof(struct ib_send_wr), GFP_ATOMIC);
	if (!wrs)
		return -ENOMEM;

	for (i = 0; i < num; i++) {
		if (i == num - 1)
			last_wr = true;
		else
			last_wr = false;

		ib_test_init_post_list_wr(nio_dev, &wrs[i], last_wr ? NULL : &wrs[i + 1], &send_qe[i], opcode, &sge[i]);
	}

	ret = ib_post_send(nio_dev->qp, wrs, NULL);
	if (ret) {
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);
		kfree(wrs);
	}

	return ret;
}

static S32 ib_test_post_list_rdma(struct rdma_test_device *nio_dev, S32 opcode,
							struct rdma_qe *remote_qe, struct rdma_qe *local_qe, const S32 num, struct ib_sge *lsge)
{
	struct ib_rdma_wr *rdma_wr;
	S32 ret, i;
	BOOL last_wr;

	if (nio_dev->qp->qp_type == IB_QPT_UD) {
		LOG_DEV_ERROR(NULL, "ud type not support rdma operation\n");
		return -ENOMEM;
	}

	rdma_wr = kcalloc(num, sizeof(struct ib_rdma_wr), GFP_ATOMIC);
	if (!rdma_wr)
		return -ENOMEM;

	for (i = 0; i < num; i++) {

		if (i == num - 1)
			last_wr = true;
		else
			last_wr = false;

		rdma_wr[i].remote_addr = remote_qe[i].dma;
		rdma_wr[i].rkey = nio_dev->pd->local_dma_lkey;
		LOG_DEV_DEBUG(NULL, "remote_addr[%d] 0x%llx\n", i, (S64)rdma_wr[i].remote_addr);

		ib_test_init_post_list_wr(nio_dev, &rdma_wr[i].wr,
			last_wr ? NULL : &rdma_wr[i + 1].wr, &local_qe[i], opcode, &lsge[i]);

		LOG_DEV_DEBUG(NULL, "srn test wr[%d] addr = 0x%llx\n", i, (S64)&rdma_wr[i].wr);
	}

	LOG_DEV_DEBUG(NULL, "rdma_wr->wr.next = 0x%llx\n", (S64)rdma_wr->wr.next);

	ret = ib_post_send(nio_dev->qp, &rdma_wr->wr, NULL);
	if (ret) {
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);
		kfree(rdma_wr);
	}

	return ret;
}

S32 ib_test_post_list(const	   S32 num, S32 length, S32 opcode)
{
	struct rdma_test_device *nio_dev = global_dev;
	struct rdma_post_list *post_list = &nio_dev->post_list;
	S32 i, ret;
	struct ib_sge *host_sges;
	struct ib_sge *target_sges;

	nio_dev->test_type = SRN_TEST_POST_LIST;

	post_list->list_num = num;
	post_list->length = length;

	post_list->send_qe = kcalloc(num, sizeof(struct rdma_qe), GFP_KERNEL);
	if (!post_list->send_qe)
		return -ENOMEM;
	post_list->recv_qe = kcalloc(num, sizeof(struct rdma_qe), GFP_KERNEL);
	if (!post_list->recv_qe)
		goto free_send_qe;

	host_sges = kcalloc(num, sizeof(struct ib_sge), GFP_ATOMIC);
	if (!host_sges)
		goto free_host_sges;

	target_sges = kcalloc(num, sizeof(struct ib_sge), GFP_ATOMIC);
	if (!target_sges)
		goto free_target_sges;

	for (i = 0; i < num; i++) {
		ret = ib_test_muti_data_buf(nio_dev, length, &post_list->recv_qe[i], &post_list->send_qe[i]);
		if (ret)
			goto free_data;
	}

	if (opcode == IB_TEST_SEND) {
		ret = ib_test_post_list_recv(nio_dev, num, post_list->recv_qe, target_sges);
		if (ret)
			goto free_data;

		ib_test_post_list_send(nio_dev, num, opcode, post_list->send_qe, host_sges);
	} else {
		ib_test_post_list_rdma(nio_dev, opcode, post_list->recv_qe, post_list->send_qe,
						num, host_sges);
	}

	kfree(target_sges);
	kfree(host_sges);

	return 0;
free_data:
	for (i = i - 1; i >= 0; i--) {
		ib_test_free_ring(nio_dev, &post_list->recv_qe[i], length, DMA_BIDIRECTIONAL);
		ib_test_free_ring(nio_dev, &post_list->send_qe[i], length, DMA_BIDIRECTIONAL);
	}
	kfree(target_sges);
free_target_sges:
	kfree(host_sges);
free_host_sges:
	kfree(post_list->recv_qe);
free_send_qe:
	kfree(post_list->send_qe);
	return -ENOMEM;
}

static S32 __ib_test_rdma_sge(struct rdma_test_device *nio_dev,
					struct ib_sge *sge, S32 is_read, S32 wr_opcode)
{
	struct ib_rdma_wr rdma_wr;
	struct ib_qp_attr qp_attr;
	struct ib_qp_init_attr query_init_attr;
	S32 ret;

	if (nio_dev->qp->qp_type == IB_QPT_UD) {
		LOG_DEV_ERROR(NULL, "ud type not support rdma operation\n");
		return -ENOMEM;
	}

	ret = ib_query_qp(nio_dev->qp, &qp_attr, IB_QP_STATE, &query_init_attr);
	if (ret) {
		LOG_DEV_ERROR(NULL, "Failed to query QP ret: %d\n", ret);
		return -ENOMEM;
	}
	LOG_DEV_WARN(NULL, "QP: 0x%x is in state: %d, max_inline_data: %d\n",
		nio_dev->qp->qp_num, qp_attr.qp_state, qp_attr.cap.max_inline_data);

	if (qp_attr.qp_state != IB_QPS_RTS) {
		LOG_DEV_ERROR(NULL, "qp state error\n");
		return -ENOMEM;
	}

	rdma_wr.remote_addr = nio_dev->test_sge.remote_qe.dma;
	rdma_wr.rkey = nio_dev->pd->local_dma_lkey;

	LOG_DEV_DEBUG(NULL, "remote_addr 0x%llx\n", (S64)rdma_wr.remote_addr);

	rdma_wr.wr.next = NULL;

	if (is_read)
		rdma_wr.wr.wr_id = WC_ID_RDMA_READ;
	else
		rdma_wr.wr.wr_id = WC_ID_RDMA_WRITE;
	rdma_wr.wr.opcode = wr_opcode;

	nio_dev->test_sge.remote_qe.cqe.done = ib_test_sge_send_done;

	rdma_wr.wr.wr_cqe = &nio_dev->test_sge.remote_qe.cqe;

	rdma_wr.wr.sg_list = sge;
	rdma_wr.wr.num_sge = nio_dev->test_sge.max_sge;
	rdma_wr.wr.send_flags = IB_SEND_SIGNALED;

	ret = ib_post_send(nio_dev->qp, &rdma_wr.wr, NULL);
	if (ret)
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}

static S32 __ib_test_sge_post_send(struct rdma_test_device *nio_dev, struct ib_sge *sge,
						struct rdma_qe *qe)
{
	struct ib_send_wr wr;
	S32 ret;

	qe->cqe.done = ib_test_sge_send_done;

	wr.next		= NULL;
	wr.wr_cqe		= &qe->cqe;
	wr.sg_list		= sge;
	wr.num_sge		= nio_dev->test_sge.max_sge;
	wr.opcode		= IB_WR_SEND;
	wr.send_flags	= IB_SEND_SIGNALED;

	ret = ib_post_send(nio_dev->qp, &wr, NULL);
	if (ret)
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}

S32 ib_test_char_write(S32 opcode, S32 is_read, S32 wr_opcode)
{
	struct rdma_test_device *nio_dev = global_dev;
	struct rdma_qe *sqe = &nio_dev->send_ring;
	struct rdma_qe *rdma_sqe = &nio_dev->normal.host_qe;
	struct ib_sge sge;
	S32 ret;

	nio_dev->test_type = SRN_TEST_NORMAL;

	switch (opcode) {
	case 0:
		ret = __ib_test_post_send(nio_dev, sqe, &sge, 1,
							is_read, wr_opcode);
		break;
	case 1:
		ret = __ib_test_rdma_operation(nio_dev, rdma_sqe, &sge, 1,
							is_read, wr_opcode);
		break;
	case 2:
		nio_dev->test_type = SRN_TEST_SGE;
		ret = __ib_test_rdma_sge(nio_dev, nio_dev->test_sge.sge,
							is_read, wr_opcode);
		break;
	case 3:
		nio_dev->test_type = SRN_TEST_SGE;
		ret = __ib_test_sge_post_send(nio_dev, nio_dev->test_sge.sge,
								nio_dev->test_sge.send_qe);
		break;
	case 4:
		ret = __ib_test_write_with_imm(nio_dev, rdma_sqe, &sge, 1, wr_opcode);
		break;
	default:
		ret = -ENOMEM;
		break;
	}

	if (!ret)
		g_post_wqe++;
	else
		ret = -ENOMEM;

	return ret;
}
EXPORT_SYMBOL(ib_test_char_write);

S32 ib_test_post_recv(void)
{
	struct rdma_test_device *nio_dev = global_dev;
	struct ib_recv_wr wr;
	struct ib_sge list;
	S32 ret;

	list.addr = nio_dev->recv_ring.dma;
	list.length = nio_dev->buf_length;
	list.lkey = nio_dev->pd->local_dma_lkey;

	LOG_DEV_DEBUG(NULL, "qe->data 0x%llx\n", (S64)nio_dev->recv_ring.data);
	LOG_DEV_DEBUG(NULL, "qe->dma 0x%llx\n", nio_dev->recv_ring.dma);

	wr.next = NULL;
	wr.wr_id = WC_ID_RECV;
	wr.sg_list = &list;
	wr.num_sge = 1;

	ret = ib_post_recv(nio_dev->qp, &wr, NULL);
	if (unlikely(ret))
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}
EXPORT_SYMBOL(ib_test_post_recv);

static void ib_test_free_ring(struct rdma_test_device *dev,
		struct rdma_qe *ring, size_t capsule_size, enum dma_data_direction dir)
{
	ib_dma_unmap_single(dev->device, ring->dma, capsule_size, dir);

	kfree(ring->data);
}

static S32 ib_test_alloc_qe(struct rdma_test_device *nio_dev, struct rdma_qe *qe,
	size_t capsule_size, enum dma_data_direction dir)
{
	qe->data = kzalloc(capsule_size, GFP_KERNEL);

	if (!qe->data)
		return -ENOMEM;

	qe->dma = ib_dma_map_single(nio_dev->device, qe->data, capsule_size, dir);
	if (!qe->dma) {
		kfree(qe->data);
		qe->data = NULL;
		return -ENOMEM;
	}
	return 0;
}
static void ib_test_sge_send_done(struct ib_cq *cq, struct ib_wc *wc)
{
	struct rdma_test_device *dev = global_dev;

	LOG_DEV_WARN(NULL, "ib test qp0x%x 0x%x operation sge send complete\n",
									wc->qp->qp_num, wc->opcode);
	if (dev->is_complete == true)
		complete(&dev->done);
}

static void ib_test_sge_recv_done(struct ib_cq *cq, struct ib_wc *wc)
{
	struct rdma_qe *recv_qe = container_of(wc->wr_cqe, struct rdma_qe, cqe);
	struct rdma_test_device *dev = global_dev;
	struct rdma_recv_buf *buf;
	S32 i;

	LOG_DEV_WARN(NULL, " ib test qp0x%x 0x%x operation sge recv complete\n",
									wc->qp->qp_num, wc->opcode);
	for (i = 0; i < dev->test_sge.max_sge; i++) {

		buf = (struct rdma_recv_buf *)recv_qe->data;
		LOG_DEV_WARN(NULL, "recv qe sge%d buf->buf 0x%llx, buf->rkey 0x%x, buf->size 0x%x\n",
									i, buf->buf, buf->rkey, buf->size);
		memset(buf, 0, dev->test_sge.len);

		recv_qe++;
	}
}

S32 ib_test_sge_post_recv(void)
{
	struct rdma_test_device *dev = global_dev;
	struct ib_recv_wr wr;
	struct ib_sge *list = dev->test_sge.recv_sge;
	struct rdma_qe *qe = dev->test_sge.recv_qe;
	S32 ret, i;

	for (i = 0; i < dev->test_sge.max_sge; i++) {
		list->addr = qe->dma;
		list->length = dev->test_sge.len;
		list->lkey = dev->pd->local_dma_lkey;
		list++;
		qe++;
	}

	dev->test_sge.recv_qe->cqe.done = ib_test_sge_recv_done;

	wr.next = NULL;
	wr.wr_cqe = &dev->test_sge.recv_qe->cqe;
	wr.sg_list = dev->test_sge.recv_sge;
	wr.num_sge = dev->test_sge.max_sge;

	ret = ib_post_recv(dev->qp, &wr, NULL);
	if (unlikely(ret))
		LOG_DEV_ERROR(NULL, "failed with error code %d\n", ret);

	return ret;
}
EXPORT_SYMBOL(ib_test_sge_post_recv);

static S32 ib_test_map_sge_inline(struct rdma_test_device *dev, struct ib_sge *sge, struct rdma_qe *qe,
							S32 max_segs, S32 length)
{
	S32 i;

	for (i = 0; i < max_segs; i++) {
		sge->addr = qe->dma;
		sge->length = length;
		sge->lkey = dev->pd->local_dma_lkey;
		sge++;
		qe++;
	}

	return 0;
}

void ib_test_free_map_sge(void)
{
	struct rdma_test_device *dev = global_dev;
	S32 i;

	kfree(dev->test_sge.recv_sge);
	kfree(dev->test_sge.sge);

	for (i = 0; i < dev->test_sge.max_sge; i++) {
		ib_test_free_ring(dev, &dev->test_sge.recv_qe[i], dev->test_sge.len, DMA_BIDIRECTIONAL);
		ib_test_free_ring(dev, &dev->test_sge.send_qe[i], dev->test_sge.len, DMA_BIDIRECTIONAL);
	}

	kfree(dev->test_sge.recv_qe);
	kfree(dev->test_sge.send_qe);
}
EXPORT_SYMBOL(ib_test_free_map_sge);

static void ib_test_init_send_sge(struct rdma_qe *qe, S32 len)
{
	struct rdma_recv_buf *buf;

	buf = (struct rdma_recv_buf *)qe->data;
	buf->buf = 0x12334235;
	buf->rkey = 0x0988;
	buf->size = len;
}

S32 ib_test_alloc_map_sge(S32 num_seg, S32 len, S32 opcode)
{
	struct rdma_test_device *dev = global_dev;
	S32 i, ret;

	dev->test_sge.send_qe = kcalloc(num_seg, sizeof(struct rdma_qe), GFP_KERNEL);
	if (!dev->test_sge.send_qe)
		return -ENOMEM;
	dev->test_sge.recv_qe = kcalloc(num_seg, sizeof(struct rdma_qe), GFP_KERNEL);
	if (!dev->test_sge.recv_qe)
		goto free_qe;

	for (i = 0; i < num_seg; i++) {
		ret = ib_test_muti_data_buf(dev, len, &dev->test_sge.recv_qe[i], &dev->test_sge.send_qe[i]);
		if (ret)
			goto free_data;

		ib_test_init_send_sge(&dev->test_sge.send_qe[i], len);
	}

	dev->test_sge.sge = kcalloc(num_seg, sizeof(struct ib_sge), GFP_KERNEL);
	if (!dev->test_sge.sge)
		goto free_data;

	dev->test_sge.recv_sge = kcalloc(num_seg, sizeof(struct ib_sge), GFP_KERNEL);
	if (!dev->test_sge.recv_sge)
		goto free_sge;

	ret = ib_test_alloc_qe(dev, &dev->test_sge.remote_qe, num_seg * len, DMA_BIDIRECTIONAL);
	if (ret)
		goto free_recv_sge;

	ib_test_map_sge_inline(dev, &dev->test_sge.sge[0], &dev->test_sge.send_qe[0], num_seg, len);

	dev->test_sge.max_sge = num_seg;
	dev->test_sge.len = len;

	return 0;
free_recv_sge:
	kfree(dev->test_sge.recv_sge);
free_sge:
	kfree(dev->test_sge.sge);
free_data:
	for (i = i - 1; i >= 0; i--) {
		ib_test_free_ring(dev, &dev->test_sge.recv_qe[i], len, DMA_BIDIRECTIONAL);
		ib_test_free_ring(dev, &dev->test_sge.send_qe[i], len, DMA_BIDIRECTIONAL);
	}
	kfree(dev->test_sge.recv_qe);

free_qe:
	kfree(dev->test_sge.send_qe);
	return -ENOMEM;
}
EXPORT_SYMBOL(ib_test_alloc_map_sge);

S32 ib_test_wqe_sges(S32 loop, S32 max_sge, S32 opcode, S32 op)
{
	struct rdma_test_device *dev = global_dev;
	S32 i, j, ret;

	dev->is_complete = true;
	for (i = 0; i < loop; i++) {
		for (j = 1; j <= max_sge; j++) {

			init_completion(&dev->done);
			ib_test_alloc_map_sge(j, 4096, opcode);

			if (opcode == 3)
				ib_test_sge_post_recv();

			if (opcode == 2)
				op = ((op == 1) ? 0 : 1);
			ret = ib_test_char_write(opcode, op, IB_WR_SEND);
			if (ret)
				break;
			wait_for_completion(&dev->done);
			ib_test_free_map_sge();

			opcode++;
			if (opcode > 3)
				opcode = 2;
		}
	}

	return 0;
}
EXPORT_SYMBOL(ib_test_wqe_sges);

S32 ib_test_data_buf(S32 length)
{
	struct rdma_test_device *dev = global_dev;
	S32 ret;

	ret = ib_test_alloc_qe(dev, &dev->recv_ring, length, DMA_FROM_DEVICE);
	if (ret)
		return -ENOMEM;

	LOG_DEV_DEBUG(NULL, "recv dma addr = 0x%llx\n", (S64)dev->recv_ring.dma);

	ret = ib_test_alloc_qe(dev, &dev->send_ring, length, DMA_TO_DEVICE);
	if (ret) {
		ret = -ENOMEM;
		goto free_recv;
	}

	LOG_DEV_DEBUG(NULL, "send dma addr = 0x%llx\n", (S64)dev->send_ring.dma);

	ret = ib_test_alloc_qe(dev, &dev->normal.host_qe, length, DMA_BIDIRECTIONAL);
	if (ret) {
		ret = -ENOMEM;
		goto free_send;
	}

	ret = ib_test_alloc_qe(dev, &dev->normal.target_qe, length, DMA_BIDIRECTIONAL);
	if (ret) {
		ret = -ENOMEM;
		goto free_host;
	}

	dev->buf_length = length;
	return 0;

free_host:
	ib_test_free_ring(dev, &dev->normal.host_qe, length, DMA_BIDIRECTIONAL);
free_send:
	ib_test_free_ring(dev, &dev->send_ring, length, DMA_TO_DEVICE);
free_recv:
	ib_test_free_ring(dev, &dev->recv_ring, length, DMA_FROM_DEVICE);
	return ret;
}
EXPORT_SYMBOL(ib_test_data_buf);

S32 ib_test_create_pd(void)
{
	struct rdma_test_device *nio_dev = global_dev;
	struct ib_device *device = nio_dev->device;

	nio_dev->pd = ib_alloc_pd(device, IB_PD_UNSAFE_GLOBAL_RKEY);
	if (IS_ERR(nio_dev->pd)) {
		LOG_DEV_ERROR(NULL, "Couldn't create rdma_test PD\n");
		return -ENOMEM;
	}

	return 0;
}
EXPORT_SYMBOL(ib_test_create_pd);

static void ib_test_cq_event(struct ib_cq *ibcq, void *ctx)
{
	struct rdma_test_device *nio_dev = global_dev;

	schedule_work(&nio_dev->cq_work);
}

static void ib_test_scq_event(struct ib_cq *ibcq, void *ctx)
{
	struct rdma_test_device *nio_dev = global_dev;

	schedule_work(&nio_dev->scq_work);
}

S32 ib_test_create_cq(S32 cq_depth)
{
	S32 ret = 0;
	struct ib_cq_init_attr cq_attr = {};
	struct rdma_test_device *nio_dev = global_dev;
	struct ib_device *device = nio_dev->device;

	cq_attr.cqe = cq_depth;

	nio_dev->cq = ib_create_cq(device, ib_test_cq_event, NULL, nio_dev, &cq_attr);
	if (IS_ERR(nio_dev->cq)) {
		LOG_DEV_ERROR(NULL, "Couldn't create ib_mad CQ\n");
		ret = -ENOMEM;
		goto end;
	}
	INIT_WORK(&nio_dev->cq_work, ib_test_cq_work);

	ret = ib_req_notify_cq(nio_dev->cq, 0);
	if (ret) {
		LOG_DEV_ERROR(NULL, "notfiy error cqcqcq\n");
		goto destroy_cq;
	}

	nio_dev->scq = ib_create_cq(device, ib_test_scq_event, NULL, nio_dev, &cq_attr);
	if (IS_ERR(nio_dev->scq)) {
		LOG_DEV_ERROR(NULL, "Couldn't create ib_mad CQ\n");
		ret = -ENOMEM;
		goto destroy_cq;
	}
	INIT_WORK(&nio_dev->scq_work, ib_test_scq_work);
	ret = ib_req_notify_cq(nio_dev->scq, 0);
	if (ret) {
		LOG_DEV_ERROR(NULL, "notfiy error scqscq\n");
		goto destroy_scq;
	}

end:
	return 0;
destroy_cq:
	(void)ib_destroy_cq(nio_dev->cq);
	nio_dev->cq = NULL;
destroy_scq:
	(void)ib_destroy_cq(nio_dev->scq);
	nio_dev->scq = NULL;
	goto end;
}
EXPORT_SYMBOL(ib_test_create_cq);

S32 ib_test_free_cq(void)
{
	struct rdma_test_device *nio_dev = global_dev;

	flush_work(&nio_dev->cq_work);
	cancel_work_sync(&nio_dev->cq_work);

	ib_destroy_cq(nio_dev->cq);

	flush_work(&nio_dev->scq_work);
	cancel_work_sync(&nio_dev->scq_work);

	ib_destroy_cq(nio_dev->scq);

	return 0;
}
EXPORT_SYMBOL(ib_test_free_cq);

S32 ib_test_free_qp(void)
{
	struct rdma_test_device *nio_dev = global_dev;

	ib_destroy_qp(nio_dev->qp);

	return 0;
}
EXPORT_SYMBOL(ib_test_free_qp);

S32 ib_test_create_qp(S32 depth, S32 max_sge, S32 qp_type, S32 same_cq)
{
	struct rdma_test_device *nio_dev = global_dev;
	struct ib_qp_init_attr	qp_init_attr;

	memset(&qp_init_attr, 0, sizeof(qp_init_attr));

	qp_init_attr.qp_type = qp_type;
	if ((qp_type != IB_QPT_RC) &&
		(qp_type != IB_QPT_UD) &&
		(qp_type != IB_QPT_UC))
		qp_init_attr.qp_type = IB_QPT_RC;

	if (same_cq)
		qp_init_attr.send_cq = nio_dev->cq;
	else
		qp_init_attr.send_cq = nio_dev->scq;

	qp_init_attr.recv_cq = nio_dev->cq;
	qp_init_attr.sq_sig_type = IB_SIGNAL_ALL_WR;
	qp_init_attr.cap.max_send_wr = depth;
	qp_init_attr.cap.max_recv_wr = depth;
	qp_init_attr.cap.max_send_sge = max_sge;
	qp_init_attr.cap.max_recv_sge = max_sge;
	qp_init_attr.port_num = nio_dev->port_num;
	qp_init_attr.qp_context = nio_dev;
	qp_init_attr.event_handler = NULL;

	nio_dev->qp = ib_create_qp(nio_dev->pd, &qp_init_attr);
	if (IS_ERR(nio_dev->qp)) {
		LOG_DEV_ERROR(NULL, "Couldn't create ib_test QP\n");
		return -ENOMEM;
	}

	return 0;
}
EXPORT_SYMBOL(ib_test_create_qp);

S32 ib_test_modify_qp_rst2rts(U32 dlid)
{
	struct rdma_test_device *nio_dev = global_dev;
	struct ib_qp *qp = nio_dev->qp;
	struct ib_qp_attr *attr;
	S32 ret;

	attr = kzalloc(sizeof(*attr), GFP_KERNEL);
	if (!attr)
		return -ENOMEM;

	if (qp->qp_type == IB_QPT_UD) {
		attr->qp_state = IB_QPS_INIT;
		attr->pkey_index = 0;
		attr->port_num = 1;
		attr->qkey = 0xff33;
		ret = ib_modify_qp(nio_dev->qp, attr, IB_QP_STATE |
						 IB_QP_PKEY_INDEX | IB_QP_QKEY | IB_QP_PORT);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to INIT: %d\n", ret);
			return -ENOMEM;
		}

		attr->qp_state = IB_QPS_RTR;

		ret = ib_modify_qp(nio_dev->qp, attr, IB_QP_STATE);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTR: %d\n", ret);
			return -ENOMEM;
		}

		attr->qp_state = IB_QPS_RTS;
		attr->sq_psn = 0;
		ret = ib_modify_qp(nio_dev->qp, attr, IB_QP_STATE | IB_QP_SQ_PSN);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTS: %d\n", ret);
			return -ENOMEM;
		}
	} else if (qp->qp_type == IB_QPT_RC) {
		attr->qp_state = IB_QPS_INIT;
		attr->pkey_index = 0;
		attr->port_num = 1;
		attr->qp_access_flags = 0;
		ret = ib_modify_qp(nio_dev->qp, attr, IB_QP_STATE |
						 IB_QP_PKEY_INDEX | IB_QP_ACCESS_FLAGS | IB_QP_PORT);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to INIT: %d\n", ret);
			return -ENOMEM;
		}

		LOG_DEV_DEBUG(NULL, "test qp num %d\n", nio_dev->qp->qp_num);

		attr->qp_state = IB_QPS_RTR;
		attr->path_mtu = 5;
		attr->dest_qp_num = qp->qp_num;
		attr->max_dest_rd_atomic = 1;
		attr->rq_psn = 0;
		attr->min_rnr_timer = 12;

		attr->ah_attr.ah_flags = 1 << 1;
		attr->ah_attr.type = RDMA_AH_ATTR_TYPE_IB;
		attr->ah_attr.ib.dlid.v = dlid;
		attr->ah_attr.sl = 0;
		attr->ah_attr.ib.src_path_bits = 0;
		attr->ah_attr.port_num = nio_dev->port_num;

		ret = ib_modify_qp(nio_dev->qp, attr, IB_QP_STATE | IB_QP_AV | IB_QP_PATH_MTU
									| IB_QP_DEST_QPN | IB_QP_MAX_DEST_RD_ATOMIC | IB_QP_RQ_PSN | IB_QP_MIN_RNR_TIMER);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTR: %d\n", ret);
			return -ENOMEM;
		}

		attr->qp_state = IB_QPS_RTS;
		attr->sq_psn = 0;
		attr->retry_cnt = 3;
		attr->rnr_retry = 3;
		attr->max_rd_atomic = 1;
		attr->timeout = 0;

		ret = ib_modify_qp(nio_dev->qp, attr, IB_QP_STATE | IB_QP_SQ_PSN
									| IB_QP_RETRY_CNT | IB_QP_RNR_RETRY | IB_QP_MAX_QP_RD_ATOMIC | IB_QP_TIMEOUT);
		if (ret) {
			LOG_DEV_ERROR(NULL, "Couldn't change QP state to RTS: %d\n", ret);
			return -ENOMEM;
		}
	} else {
		LOG_DEV_ERROR(NULL, "Couldn't support QP state\n");
		return -ENOMEM;
	}

	return 0;
}
EXPORT_SYMBOL(ib_test_modify_qp_rst2rts);

S32 ib_test_init_device(struct ib_device *device)
{
	struct rdma_test_device *nio_dev;

	nio_dev = kzalloc(sizeof(*nio_dev), GFP_KERNEL);
	if (!nio_dev)
		return -ENOMEM;
	nio_dev->port_num = 1;
	nio_dev->device = device;

	LOG_DEV_DEBUG(NULL, "get ib device guid = 0x%llx\n", (S64)device->node_guid);

	global_dev = nio_dev;

	return 0;
}
EXPORT_SYMBOL(ib_test_init_device);

void ib_test_free_data_buf(void)
{
	struct rdma_test_device *nio_dev = global_dev;

	ib_test_free_ring(nio_dev, &nio_dev->normal.host_qe, nio_dev->buf_length, DMA_BIDIRECTIONAL);
	ib_test_free_ring(nio_dev, &nio_dev->normal.target_qe, nio_dev->buf_length, DMA_BIDIRECTIONAL);

	ib_test_free_ring(nio_dev, &nio_dev->recv_ring, nio_dev->buf_length, DMA_FROM_DEVICE);
	ib_test_free_ring(nio_dev, &nio_dev->send_ring, nio_dev->buf_length, DMA_TO_DEVICE);

}
EXPORT_SYMBOL(ib_test_free_data_buf);

void ib_test_remove_device(struct ib_device *device, void *client_data)
{
	struct rdma_test_device *nio_dev;

	nio_dev = global_dev;

	if (nio_dev->post_list.send_qe)
		ib_test_free_post_list();

	if (nio_dev->ah)
		rdma_destroy_ah(nio_dev->ah, 0);

	if (nio_dev->qp)
		ib_destroy_qp(nio_dev->qp);

	if (nio_dev->cq) {
		flush_work(&nio_dev->cq_work);
		cancel_work_sync(&nio_dev->cq_work);
		ib_destroy_cq(nio_dev->cq);
	}

	if (nio_dev->scq) {
		flush_work(&nio_dev->scq_work);
		cancel_work_sync(&nio_dev->scq_work);
		ib_destroy_cq(nio_dev->scq);
	}

	if (nio_dev->pd)
		ib_dealloc_pd(nio_dev->pd);

	kfree(nio_dev);
}
EXPORT_SYMBOL(ib_test_remove_device);

#endif
