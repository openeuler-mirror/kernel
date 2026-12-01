// SPDX-License-Identifier: GPL-2.0-only

#include <linux/kref.h>
#include <linux/sched/mm.h>
#include <linux/bitmap.h>
#include <linux/dma-mapping.h>
#include <rdma/ib_umem.h>
#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_driver.h"
#include "shca_drv_ib_gsi.h"
#include "shca_drv_ib_qp.h"
#include <linux/bug.h>
#include <linux/atomic.h>
#include "rdma/ib_mad.h"

S32 shca_ib_create_gsi(struct ib_pd *pd, struct shca_ib_qp *sqp,
					   struct ib_qp_init_attr *attr)
{
	struct shca_ib_dev *dev				= to_dev(pd->device);
	struct shca_ib_gsi_qp *gsi			= NULL;
	struct ib_qp_init_attr hw_init_attr = *attr;

	CONST U8 port_num					= attr->port_num;
	S32 num_qps							= 0;
	S32 ret								= 0;
	U32 i;
	struct shca_core_dev *core_dev = dev->core_dev;

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "will create_gsi, port_num:%u, qp_type:%u, max_pkys:%u\n",
				 port_num, hw_init_attr.qp_type, pd->device->attrs.max_pkeys);
	if (SHCA_CAP_GEN(dev->core_dev, port_type) == SHCA_CAP_PORT_TYPE_IB)
		num_qps = pd->device->attrs.max_pkeys;

	gsi = &sqp->gsi;

	if (num_qps) {
		gsi->tx_qps = kcalloc(num_qps, sizeof(*gsi->tx_qps), GFP_KERNEL);
		if (!gsi->tx_qps) {
			ret = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"gsi tx qp alloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
			goto out;
		}
	}

	gsi->outstanding_wrs = kcalloc(attr->cap.max_send_wr,
								   sizeof(*gsi->outstanding_wrs), GFP_KERNEL);
	if (!gsi->outstanding_wrs) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"gsi qp outstanding wrs alloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_free_tx;
	}

	for (i = 0; i < attr->cap.max_send_wr; i++)
		atomic_set(&gsi->outstanding_wrs[i].swc.in_use, 0);

	if (dev->dev_rsc.ports[port_num - 1].gsi) {
		ret = -EBUSY;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "gsi qp already exists on port:%u, errno:%d(%pe)\n",
			port_num, ret, ERR_PTR(ret));
		goto err_free_wrs;
	}
	gsi->num_qps = num_qps;

	spin_lock_init(&gsi->lock);
	gsi->cap	  = attr->cap;
	gsi->port_num = port_num;
	sqp->port	  = port_num;

	gsi->cq =
		ib_alloc_cq(pd->device, gsi, attr->cap.max_send_wr, 0, IB_POLL_SOFTIRQ);
	if (IS_ERR(gsi->cq)) {
		ret = PTR_ERR(gsi->cq);
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"unable to alloc send CQ for GSI QP, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_free_wrs;
	}

	hw_init_attr.qp_type = SHCA_IB_QPT_HW_GSI;
	hw_init_attr.send_cq = gsi->cq;
	if (num_qps) {
		hw_init_attr.cap.max_send_wr	 = 0;
		hw_init_attr.cap.max_send_sge	 = 0;
		hw_init_attr.cap.max_inline_data = 0;
	}

	gsi->rx_qp = ib_create_qp(pd, &hw_init_attr);
	if (IS_ERR(gsi->rx_qp)) {
		ret = PTR_ERR(gsi->rx_qp);
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"unable to create hardware GSI QP, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_destroy_cq;
	}

	dev->dev_rsc.ports[attr->port_num - 1].gsi = gsi;
	goto out;

err_destroy_cq:
	ib_free_cq(gsi->cq);
err_free_wrs:
	kfree(gsi->outstanding_wrs);
	gsi->outstanding_wrs = NULL;
err_free_tx:
	kfree(gsi->tx_qps);
	gsi->tx_qps = NULL;
out:
	return ret;
}

S32 shca_ib_destroy_gsi(struct shca_ib_qp *sqp)
{
	struct shca_ib_dev *dev	   = to_dev(sqp->ibqp.device);
	struct shca_ib_gsi_qp *gsi = &sqp->gsi;
	const S32 port_num		   = gsi->port_num;
	S32 qp_index;
	S32 ret;

	ret = ib_destroy_qp(gsi->rx_qp);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"unable to destroy hardware GSI QP, qpn:%#x, errno:%d(%pe)\n",
			sqp->ibqp.qp_num, ret, ERR_PTR(ret));
		goto out;
	}
	dev->dev_rsc.ports[port_num - 1].gsi = NULL;
	gsi->rx_qp							 = NULL;

	for (qp_index = 0; qp_index < gsi->num_qps; ++qp_index) {
		if (!gsi->tx_qps[qp_index])
			continue;
		WARN_ON_ONCE(ib_destroy_qp(gsi->tx_qps[qp_index]));
		gsi->tx_qps[qp_index] = NULL;
	}

	drv_ib_debug_tx_qp_delete(dev->core_dev);

	ib_free_cq(gsi->cq);
	kfree(gsi->outstanding_wrs);
	gsi->outstanding_wrs = NULL;
	kfree(gsi->tx_qps);
	gsi->tx_qps = NULL;
#ifndef HAVE_CREATE_QP_HAS_PARAM_IBQP
	kfree(sqp);
#endif

out:
	return ret;
}

STATIC struct ib_qp *drv_ib_create_gsi_ud_qp(struct shca_ib_gsi_qp *gsi)
{
	struct ib_qp_init_attr init_attr = {
		.event_handler = gsi->rx_qp->event_handler,
		.qp_context	   = gsi->rx_qp->qp_context,
		.send_cq	   = gsi->cq,
		.recv_cq	   = gsi->rx_qp->recv_cq,
		.cap = {

				.max_send_wr	 = gsi->cap.max_send_wr,
				.max_send_sge	 = gsi->cap.max_send_sge,
				.max_inline_data = gsi->cap.max_inline_data,
			},
		.qp_type	  = IB_QPT_UD,
		.create_flags = SHCA_IB_CREATE_GSI_TX_QP,
	};

	return ib_create_qp(gsi->rx_qp->pd, &init_attr);
}

STATIC S32 drv_ib_modify_to_rts(struct shca_ib_gsi_qp *gsi, struct ib_qp *qp,
								U16 pkey_index)
{
	struct ib_qp_attr attr;
	S32 mask = IB_QP_STATE | IB_QP_PKEY_INDEX | IB_QP_QKEY | IB_QP_PORT;
	S32 ret;
	struct shca_core_dev *core_dev = to_dev(qp->device)->core_dev;
	attr.qp_state	= IB_QPS_INIT;
	attr.pkey_index = pkey_index;
	attr.qkey		= IB_QP1_QKEY;
	attr.port_num	= gsi->port_num;
	ret				= ib_modify_qp(qp, &attr, mask);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"change QP state to INIT failed, qpn:%#x, errno:%d(%pe)\n", qp->qp_num,
			ret, ERR_PTR(ret));
		goto out;
	}

	attr.qp_state = IB_QPS_RTR;
	ret			  = ib_modify_qp(qp, &attr, IB_QP_STATE);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"change QP state to RTR failed, qpn:%#x, errno:%d(%pe)\n", qp->qp_num,
			ret, ERR_PTR(ret));
		goto out;
	}

	attr.qp_state = IB_QPS_RTS;
	attr.sq_psn	  = 0;
	ret			  = ib_modify_qp(qp, &attr, IB_QP_STATE | IB_QP_SQ_PSN);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"change QP state to RTS failed, qpn:%#x, errno:%d(%pe)\n", qp->qp_num,
			ret, ERR_PTR(ret));
	}

out:
	return ret;
}

STATIC S32 drv_ib_gsi_tx_qp_create(struct shca_ib_gsi_qp *gsi, U16 qp_index)
{
	struct ib_device *device	   = gsi->rx_qp->device;
	struct shca_core_dev *core_dev = to_dev(device)->core_dev;
	U16 pkey_index				   = qp_index;
	struct ib_qp *qp;
	ULong flags;
	U16 pkey;
	S32 ret;

	if (SHCA_CAP_GEN(core_dev, port_type) != SHCA_CAP_PORT_TYPE_IB)
		pkey_index = 0;

	ret = ib_query_pkey(device, gsi->port_num, pkey_index, &pkey);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"unable to read P_Key at port:%u, index:%u, errno:%d(%pe)\n",
			gsi->port_num, qp_index, ret, ERR_PTR(ret));
		goto out;
	}

	if (!pkey) {
		ret = -EINVAL;
		goto out;
	}

	spin_lock_irqsave(&gsi->lock, flags);
	qp = gsi->tx_qps[qp_index];
	spin_unlock_irqrestore(&gsi->lock, flags);
	if (qp) {
		CMR_LOG_DEBUG(
			DEV_BDF(core_dev),
			"already existing GSI TX QP at port:%u, index:%u. Skipping\n",
			gsi->port_num, qp_index);
		ret = SHCA_GSI_TX_QP_EXIST;
		goto out;
	}

	qp = drv_ib_create_gsi_ud_qp(gsi);
	if (IS_ERR(qp)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"unable to create hardware UD QP for GSI, errno:%ld(%pe)\n",
			PTR_ERR(qp), ERR_PTR(PTR_ERR(qp)));
		goto out;
	}

	ret = drv_ib_modify_to_rts(gsi, qp, pkey_index);
	if (ret)
		goto err_destroy_qp;

	spin_lock_irqsave(&gsi->lock, flags);
	WARN_ON_ONCE(gsi->tx_qps[qp_index]);
	gsi->tx_qps[qp_index] = qp;
	spin_unlock_irqrestore(&gsi->lock, flags);

	(void)drv_ib_debug_tx_qp_add(core_dev, gsi, qp_index);
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "create gsi tx_qp(qpn:%#x) success. qp_index:%u, pkey_index:%u, pkey:%#x\n",
			qp->qp_num, qp_index, pkey_index, pkey);
	goto out;

err_destroy_qp:
	ib_destroy_qp(qp);
out:
	return ret;
}

S32 shca_ib_gsi_modify_qp(struct ib_qp *qp, struct ib_qp_attr *attr,
						  S32 attr_mask)
{
	struct shca_ib_qp *sqp	   = to_qp(qp);
	struct shca_ib_gsi_qp *gsi = &sqp->gsi;
	enum ib_qp_state state;
	U16 qp_index;
	S32 ret;
	struct shca_core_dev *core_dev = to_dev(sqp->ibqp.device)->core_dev;

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "modifying GSI QP to state:%s\n",
				 drv_ib_qp_state2str(attr->qp_state));

	ret = ib_modify_qp(gsi->rx_qp, attr, attr_mask);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"unable to modify GSI rx QP, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	state = to_qp(gsi->rx_qp)->state;
	if (state != IB_QPS_RTS) {
		CMR_LOG_DEBUG(DEV_BDF(core_dev),
			"rx_qp not RTS, at state:%u, errno:%d(%pe)\n", state, ret, ERR_PTR(ret));
		goto out;
	}

	for (qp_index = 0; qp_index < gsi->num_qps; ++qp_index)
		(void)drv_ib_gsi_tx_qp_create(gsi, qp_index);

out:
	return ret;
}

S32 shca_ib_gsi_query_qp(struct ib_qp *ib_qp, struct ib_qp_attr *qp_attr,
						 S32 qp_attr_mask, struct ib_qp_init_attr *qp_init_attr)
{
	struct shca_ib_qp *qp	   = to_qp(ib_qp);
	struct shca_ib_gsi_qp *gsi = &qp->gsi;
	S32 ret;

	ret = ib_query_qp(gsi->rx_qp, qp_attr, qp_attr_mask, qp_init_attr);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(to_dev(ib_qp->device)->core_dev),
			"ib_query_qp failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}
	qp_init_attr->cap = gsi->cap;
end:
	return ret;
}

VOID shca_ib_gsi_pkey_change(struct shca_ib_gsi_qp *gsi)
{
	S32 ret;
	U16 qp_index;
	struct ib_qp_attr *attr;
	struct shca_core_dev *core_dev = to_dev(gsi->rx_qp->device)->core_dev;

	attr = kmalloc(sizeof(*attr), GFP_KERNEL);
	if (!attr) {
		CMR_LOG_DEBUG(DEV_BDF(core_dev), "gsi alloc attr memory failed :%#lx\n", sizeof(*attr));
		goto end;
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "will proc gsi_pkey_change, gsi->num_qps:%u\n", gsi->num_qps);

	for (qp_index = 0; qp_index < gsi->num_qps; ++qp_index) {
		ret = drv_ib_gsi_tx_qp_create(gsi, qp_index);

		if (ret != SHCA_GSI_TX_QP_EXIST)
			continue;

		attr->qp_state = IB_QPS_RTS;
		attr->cur_qp_state = IB_QPS_SQE;
		ret = ib_modify_qp(gsi->tx_qps[qp_index], attr,
							IB_QP_STATE | IB_QP_CUR_STATE);
		if (ret) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"unable to modify GSI tx QP(idx:%#x - %#x), errno:%d(%pe)\n",
				qp_index, gsi->tx_qps[qp_index]->qp_num, ret, ERR_PTR(ret));
			continue;
		}

		CMR_LOG_DEBUG(DEV_BDF(core_dev), "gsi tx QP(idx:%#x - %#x) resume sucess\n",
					qp_index, gsi->tx_qps[qp_index]->qp_num);
	}

	kfree(attr);

end:
	return;
}
