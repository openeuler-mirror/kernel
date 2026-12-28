// SPDX-License-Identifier: GPL-2.0-only

#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <rdma/ib_verbs.h>
#include "shca_types.h"
#include "shca_drv_ib.h"
#include "shca_drv_ib_post.h"
#include "shca_drv_ib_poll.h"
#include "shca_drv_log.h"
#include "shca_drv_core_types.h"

struct drv_ib_drain_cqe {
	struct ib_cqe cqe;
	struct completion done;
};

STATIC void drv_ib_handle_drain_completion(struct ib_cq *cq, struct drv_ib_drain_cqe *sdrain,
										   struct shca_ib_dev *dev)
{
	struct shca_ib_cq *scq;
	struct shca_core_dev *core_dev = dev->core_dev;
	BOOL triggered;
	ULong flags;

	if (cq->poll_ctx == IB_POLL_DIRECT) {
		while (wait_for_completion_timeout(&sdrain->done, HZ / 10) <= 0)
			ib_process_cq_direct(cq, SHCA_CQ_POLL_BUDGET_NO_LIMIT);
		goto end;
	}

	if (dev->ib_active == SHCA_FALSE) {
		scq		  = to_scq(cq);
		triggered = SHCA_FALSE;

		spin_lock_irqsave(&dev->reset_flow_resource_lock, flags);
		if (!scq->scq.reset_notify_added)
			scq->scq.reset_notify_added = 1;
		else
			triggered = SHCA_TRUE;
		spin_unlock_irqrestore(&dev->reset_flow_resource_lock, flags);

		if (triggered) {
			switch (cq->poll_ctx) {
			case IB_POLL_SOFTIRQ:
				irq_poll_disable(&cq->iop);
				irq_poll_enable(&cq->iop);
				break;
			case IB_POLL_WORKQUEUE:
				cancel_work_sync(&cq->work);
				break;
			default:
				CMR_LOG_ERROR(DEV_BDF(core_dev), "poll_ctx unkonw: %d\n", cq->poll_ctx);
			}
		}

		scq->scq.comp(&scq->scq, NULL);
	}

	wait_for_completion(&sdrain->done);

end:
	return;
}

STATIC void drv_ib_drain_qp_done(struct ib_cq *cq, struct ib_wc *wc)
{
	struct drv_ib_drain_cqe *cqe = container_of(wc->wr_cqe, struct drv_ib_drain_cqe, cqe);

	complete(&cqe->done);
	(void)cq;
}

void shca_ib_drain_sq(struct ib_qp *qp)
{
	S32 ret;
	struct ib_cq *cq = qp->send_cq;
	const struct ib_send_wr *bad_swr = NULL;
	struct shca_ib_dev *dev		   = to_dev(qp->device);
	struct shca_core_dev *core_dev = dev->core_dev;
	struct drv_ib_drain_cqe sdrain;
	struct ib_rdma_wr swr;
	struct ib_qp_attr attr = {
		.qp_state = IB_QPS_ERR,
	};
	struct ib_sge sg_list;

	memset(&sdrain, 0, sizeof(sdrain));
	memset(&swr, 0, sizeof(swr));
	memset(&sg_list, 0, sizeof(sg_list));

	drv_ib_cmr_trace_id_gen();

	ret = ib_modify_qp(qp, &attr, IB_QP_STATE);
	if (ret && dev->ib_active) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(qpn:%#x)ib_modify_qp failed, errno:%d(%pe)\n", qp->qp_num, ret, ERR_PTR(ret));
		goto end;
	}

	swr.wr.next	  = NULL;
	swr.wr.wr_cqe = &sdrain.cqe;
	swr.wr.opcode = IB_WR_RDMA_WRITE;
	swr.wr.num_sge = 1;
	swr.wr.sg_list = &sg_list;
	sdrain.cqe.done = drv_ib_drain_qp_done;
	init_completion(&sdrain.done);

	ret = shca_ib_post_send_drain(qp, &swr.wr, &bad_swr);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(qpn:%#x)shca_ib_post_send_drain failed, errno:%d(%pe)\n", qp->qp_num, ret, ERR_PTR(ret));
		goto end;
	}

	drv_ib_handle_drain_completion(cq, &sdrain, dev);

end:
	return;
}

void shca_ib_drain_rq(struct ib_qp *qp)
{
	S32 ret;
	struct shca_ib_qp *sqp	= to_qp(qp);
	struct ib_cq *cq			   = qp->recv_cq;
	struct shca_ib_dev *dev		   = to_dev(qp->device);
	struct shca_core_dev *core_dev = dev->core_dev;
	const struct ib_recv_wr *bad_rwr = NULL;
	struct drv_ib_drain_cqe rdrain;
	struct ib_recv_wr rwr;
	struct ib_qp_attr attr = {
		.qp_state = IB_QPS_ERR,
	};
	struct ib_sge sg_list;

	if (sqp->state == IB_QPS_ERR)
		goto end;

	memset(&rdrain, 0, sizeof(rdrain));
	memset(&rwr, 0, sizeof(rwr));
	memset(&sg_list, 0, sizeof(sg_list));

	drv_ib_cmr_trace_id_gen();

	rwr.wr_cqe		= &rdrain.cqe;
	rwr.num_sge		= 1;
	rwr.sg_list	= &sg_list;
	rdrain.cqe.done = drv_ib_drain_qp_done;
	init_completion(&rdrain.done);

	ret = shca_ib_post_recv_drain(qp, &rwr, &bad_rwr);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(qpn:%#x)shca_ib_post_recv_drain failed, errno:%d(%pe)n", qp->qp_num, ret, ERR_PTR(ret));
		goto end;
	}

	drv_ib_handle_drain_completion(cq, &rdrain, dev);

	ret = ib_modify_qp(qp, &attr, IB_QP_STATE);
	if (ret && dev->ib_active) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(qpn:%#x)ib_modify_qp failed, errno:%d(%pe)\n", qp->qp_num, ret, ERR_PTR(ret));
		goto end;
	}

end:
	return;
}
