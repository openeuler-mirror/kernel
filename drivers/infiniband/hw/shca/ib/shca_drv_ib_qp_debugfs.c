// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include "shca_drv_log.h"
#include "shca_ifc.h"
#include "shca_ifc_fw.h"
#include "shca_drv_ib.h"
#include "shca_drv_ib_qp.h"

#define DRV_IB_DEBUG_FILE_ONLY_READ	 (0400)
#define SHCA_GSI_TX_QPN_STR_BUF_LEN (10 * SHCA_GSI_TX_QP_NUM_MAX)

enum {
	QP_DFX_FIELDS = 0,
};

STATIC ssize_t drv_ib_gsi_tx_qpn_read(struct file *filp, S8 __user *buf,
									 size_t count, loff_t *pos)
{
	U32 i;
	U32 len				  = 0;
	S32 ret				  = 0;
	struct shca_ib_gsi_qp *gsi = (struct shca_ib_gsi_qp *)filp->private_data;
	S8 *out_buf = NULL;

	out_buf = kmalloc(SHCA_GSI_TX_QPN_STR_BUF_LEN, GFP_KERNEL);
	if (unlikely(!out_buf)) {
		CMR_LOG_DEBUG(NULL, "out_buf alloc failed\n");
		ret = -ENOMEM;
		goto end;
	}

	if (*pos != 0) {
		ret = 0;
		goto end;
	}

	gsi = (struct shca_ib_gsi_qp *)filp->private_data;
	if (!gsi) {
		ret = -ENXIO;
		CMR_LOG_DEBUG(NULL, "gsi find fail\n");
		goto end;
	}

	for (i = 0; i < SHCA_GSI_TX_QP_NUM_MAX; i++) {
		if ((i != 0) && (i % 8 == 0))
			len += snprintf(out_buf + len, SHCA_GSI_TX_QPN_STR_BUF_LEN - len, "\n");
		len += snprintf(out_buf + len, SHCA_GSI_TX_QPN_STR_BUF_LEN - len,
			"0x%-5x ", gsi->dbg_tx_qp[i]);
	}
	len += snprintf(out_buf + len, SHCA_GSI_TX_QPN_STR_BUF_LEN - len, "\n");

	ret = simple_read_from_buffer(buf, count, pos, out_buf, len);
end:
	kfree(out_buf);
	out_buf = NULL;
	return ret;
}

STATIC const struct file_operations gsi_tx_qpn_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.read  = drv_ib_gsi_tx_qpn_read,
};

S32 drv_ib_debug_tx_qp_add(struct shca_core_dev *dev, struct shca_ib_gsi_qp *gsi, U16 qp_index)
{
	S32 ret = 0;

	if (!dev->priv.gsi_tx_qp_debugfs) {
		dev->priv.gsi_tx_qp_debugfs = shca_debugfs_create_file("gsi_tx_qpn", DRV_IB_DEBUG_FILE_ONLY_READ,
							dev->priv.qp_debugfs, gsi, &gsi_tx_qpn_fops);
		if (!dev->priv.gsi_tx_qp_debugfs) {
			ret = -EFAULT;
			CMR_LOG_DEBUG(DEV_BDF(dev),
				"debugfs file gsi_tx_qpn create failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
			goto out;
		}
	}

	gsi->dbg_tx_qp[qp_index] = gsi->tx_qps[qp_index]->qp_num;

out:
	return ret;
}

VOID drv_ib_debug_tx_qp_delete(struct shca_core_dev *dev)
{

	if (!dev->priv.gsi_tx_qp_debugfs) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "gsi_tx_qp_debugfs not exist\n");
		goto out;
	}

	debugfs_remove(dev->priv.gsi_tx_qp_debugfs);
	dev->priv.gsi_tx_qp_debugfs = NULL;

out:
	return;
}

STATIC S8 *g_qp_fields[] = {
	[QP_DFX_FIELDS] = "dfx_fields",
};

STATIC CONST S8 *drv_ib_qp_type_str(U32 type)
{
	switch (type) {
	case SHCA_QP_ST_RC:
		return "RC";
	case SHCA_QP_ST_UD:
		return "UD";
	case SHCA_QP_ST_QP0:
		return "QP0/SMI";
	case SHCA_QP_ST_QP1:
		return "QP1/GSI";
	default:
		return "Invaild transport type";
	}
}

STATIC CONST S8 *drv_ib_qp_state_str(U32 state)
{
	switch (state) {
	case SHCA_QP_STATE_RST:
		return "RST";
	case SHCA_QP_STATE_INIT:
		return "INIT";
	case SHCA_QP_STATE_RTR:
		return "RTR";
	case SHCA_QP_STATE_RTS:
		return "RTS";
	case SHCA_QP_STATE_ERR:
		return "ERR";
	default:
		return "Invalid QP state";
	}
}

STATIC U64 drv_ib_qp_mtu(U32 ib_mtu)
{
	U64 shca_mtu = 0;

	switch (ib_mtu) {
	case IB_MTU_256:
		shca_mtu = SHCA_IB_MTU_256;
		break;
	case IB_MTU_512:
		shca_mtu = SHCA_IB_MTU_512;
		break;
	case IB_MTU_1024:
		shca_mtu = SHCA_IB_MTU_1024;
		break;
	case IB_MTU_2048:
		shca_mtu = SHCA_IB_MTU_2048;
		break;
	case IB_MTU_4096:
		shca_mtu = SHCA_IB_MTU_4096;
		break;
	default:
		break;
	}

	return shca_mtu;
}

VOID drv_ib_qp_debugfs_init(struct shca_core_dev *dev)
{
	dev->priv.qp_debugfs  = shca_debugfs_create_dir("QPs", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dev->priv.qp_debugfs))
		CMR_LOG_DEBUG(DEV_BDF(dev), "create debugfs QPs dir fail!\n");

}

VOID drv_ib_qp_debugfs_cleanup(struct shca_core_dev *dev)
{
	debugfs_remove_recursive(dev->priv.qp_debugfs);

}

STATIC S32 drv_ib_qp_read_field(struct shca_core_dev *dev, VOID *data, S32 index, S8 *out_buf)
{
	S32 len = 0;
	struct shca_core_qp *qp = (struct shca_core_qp *)data;
	struct shca_ifc_qpc *qpc = &qp->qpc;

	switch (index) {
	case QP_DFX_FIELDS:
		len = snprintf(out_buf, SHCA_DEBUG_READ_BUF_LEN,
			"qpn:%#x\n"
			"pid:%d\n"
			"wqe_count:%llu\n"
			"cqe_count_req:%llu\n"
			"cqe_count_resp:%llu\n"
			"pf_id:%u\n"
			"qp_type:%u(%s)\n"
			"qp_state:%u(%s)\n"
			"pd:%#x\n"
			"ack_mode:%u\n"
			"block_lb_mc:%u\n"
			"log_sq_size:%u\n"
			"log_rq_stride:%u\n"
			"log_rq_size:%u\n"
			"log_msg_max:%u\n"
			"PMTU:%u(shca_mtu:%llu)\n"
			"rq_lwm:%u\n"
			"tph_st:%u\n"
			"payload_wr_th:%u\n"
			"payload_wr_ph:%u\n"
			"payload_rd_th:%u\n"
			"payload_rd_ph:%u\n"
			"wqe_rd_th:%u\n"
			"wqe_rd_ph:%u\n"
			"rqe_rd_th:%u\n"
			"rqe_rd_ph:%u\n"
			"wq_signature:%u\n"
			"remote_qpn:%#x\n"
			"log_page_size:%u\n"
			"pkey_index:%#x\n"
			"fl:%u\n"
			"DLID:%#x\n"
			"mlid:%u\n"
			"stat_rate:%u\n"
			"log_rtm:%u\n"
			"src_addr_index:%u\n"
			"ack_timeout:%u\n"
			"local_qpn:%u\n"
			"cur_retry_count:%u\n"
			"cur_rnr_retry:%u\n"
			"rnr_retry_num:%u\n"
			"tmo_retry_num:%u\n"
			"log_sra_max:%u\n"
			"log_ack_req_freq:%u\n"
			"lport_num:%u\n"
			"sl:%u\n"
			"vl:%u\n"
			"page_offset:%u\n"
			"log_rra_max:%u\n"
			"send_start_psn:%#x\n"
			"min_rnr_nak:%u\n"
			"cqn_rcv:%#x\n"
			"dbr_addr:%#llx\n"
			"q_key:%#x\n"
			"srqn:%#x\n"
			"rq_type:%u\n"
			"cqn_snd:%#x\n"
			"comm_set:%u\n"
			"mirror_qp:%u\n"
			"rcv_start_psn:%#x\n"
			"pbl_pointer:%#llx\n"
			"wq_access_mode:%u\n",
			qp->qpn, qp->pid, qp->wc_stats.wqe_count, qp->wc_stats.cqe_count_req, qp->wc_stats.cqe_count_resp,
			qpc->pf_id, qpc->qp_type, drv_ib_qp_type_str(qpc->qp_type), qpc->qp_state,
			drv_ib_qp_state_str(qpc->qp_state), qpc->pd, qpc->ack_mode, qpc->block_lb_mc, qpc->log_sq_size,
			qpc->log_rq_stride, qpc->log_rq_size, qpc->log_msg_max, qpc->PMTU, drv_ib_qp_mtu(qpc->PMTU),
			qpc->rq_lwm, qpc->tph_st, qpc->payload_wr_th, qpc->payload_wr_ph,
			qpc->payload_rd_th, qpc->payload_rd_ph, qpc->wqe_rd_th, qpc->wqe_rd_ph, qpc->rqe_rd_th,
			qpc->rqe_rd_ph, qpc->wq_signature, qpc->remote_qpn, qpc->log_page_size,
			qpc->pkey_index, qpc->fl, qpc->DLID, qpc->mlid, qpc->stat_rate, qpc->log_rtm, qpc->src_addr_index,
			qpc->ack_timeout, qpc->local_qpn, qpc->cur_retry_count, qpc->cur_rnr_retry, qpc->rnr_retry_num,
			qpc->tmo_retry_num, qpc->log_sra_max, qpc->log_ack_req_freq, qpc->lport_num, qpc->sl, qpc->vl,
			qpc->page_offset, qpc->log_rra_max, qpc->send_start_psn, qpc->min_rnr_nak, qpc->cqn_rcv, qpc->dbr_addr,
			qpc->q_key, qpc->srqn, qpc->rq_type, qpc->cqn_snd,
			qpc->comm_set, qpc->mirror_qp, qpc->rcv_start_psn, qpc->pbl_pointer, qpc->wq_access_mode);
		break;
	default:
		CMR_LOG_DEBUG(DEV_BDF(dev), "invalid index %d\n", index);
		break;
	}

	return len;
}

S32 drv_ib_debug_qp_add(enum drv_core_dbg_rsc_type type, struct shca_core_dev *dev, VOID *data)
{
	S32 ret						 = 0;
	struct shca_core_qp *core_qp = NULL;

	if (!shca_drv_debugfs_get_dev_root(dev)) {
		ret = -EFAULT;
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist!\n");
		goto out;
	}

	core_qp		 = (struct shca_core_qp *)data;
	core_qp->dbg = drv_core_add_res_tree(dev, type, dev->priv.qp_debugfs, drv_ib_qp_read_field, core_qp->qpn,
										 g_qp_fields, (S32)ARRAY_SIZE(g_qp_fields), (VOID *)core_qp);
	if (!core_qp->dbg) {
		ret = -EFAULT;
		CMR_LOG_DEBUG(DEV_BDF(dev), "QP drv_core_add_res_tree fail, ret:%d\n", ret);
	}

out:
	return ret;
}

VOID drv_ib_debug_qp_delete(struct shca_core_dev *dev, VOID *data)
{
	struct shca_core_qp *core_qp = NULL;

	if (!shca_drv_debugfs_get_dev_root(dev)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist\n");
		goto out;
	}

	core_qp = (struct shca_core_qp *)data;
	if (core_qp->dbg) {
		drv_core_rm_res_tree(core_qp->dbg);
		core_qp->dbg = NULL;
	}

out:
	return;
}
