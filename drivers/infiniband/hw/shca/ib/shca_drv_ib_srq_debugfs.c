// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include "shca_drv_log.h"
#include "shca_drv_core_icm.h"
#include "shca_ifc_fw.h"
#include "shca_drv_ib_srq.h"

enum {
	SRQ_DFX_FILEDS = 0,
};

STATIC S8 *g_srq_fields[] = {
	[SRQ_DFX_FILEDS] = "dfx_fields",
};

S32 drv_ib_srq_debugfs_init(struct shca_core_dev *dev)
{
	S32 ret = 0;

	dev->priv.srq_debugfs = shca_debugfs_create_dir("SRQs", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dev->priv.srq_debugfs)) {
		ret = -ENOMEM;
		CMR_LOG_DEBUG(DEV_BDF(dev), "debugfs_create_dir fail\n");
	}

	return ret;
}

VOID drv_ib_srq_debugfs_clean(struct shca_core_dev *dev)
{
	debugfs_remove_recursive(dev->priv.srq_debugfs);
}

STATIC S32 drv_ib_srq_read_field(struct shca_core_dev *dev, void *data,
								 S32 index, S8 *out_buf)
{
	S32 len = 0;
	struct shca_core_srq *srq = (struct shca_core_srq *)data;
	struct shca_srq_ctx *srqc = &srq->srqc;

	switch (index) {
	case SRQ_DFX_FILEDS:
		len = snprintf(out_buf, SHCA_DEBUG_READ_BUF_LEN,
			"srqn:%#x\n"
			"max_wqe_num_usr_cfg:%d\n"
			"max_wqe_data_seg_usr_cfg:%u\n"
			"pd:%u\n"
			"log_srq_size:%u\n"
			"state:%u\n"
			"srq_cq_vld:%u\n"
			"cqn:%#x\n"
			"log_page_size:%u\n"
			"lwm:%u\n"
			"log_rq_stride:%u\n"
			"srq_access_mode:%u\n"
			"page_offest:%u\n"
			"dbr_addr:%#llx\n"
			"pbl_pointer:%#llx\n",
			srq->srqn, srq->max_wqe_num_usr_cfg, (U32)srq->max_wqe_data_seg_usr_cfg,
			srqc->pd, srqc->log_srq_size, srqc->stat, srqc->srq_cq_vld, srqc->cqn,
			srqc->log_page_size, srqc->lwm, srqc->log_srq_stride, srqc->srq_access_mode,
			srqc->page_offset, srqc->dbr_addr, srqc->srq_pbl_pointer);
		break;
	default:
		CMR_LOG_DEBUG(DEV_BDF(dev), "invalid debugfs index, index:%d\n", index);
	}

	return len;
}

VOID drv_ib_srq_debugfs_add(struct shca_core_dev *dev,
							struct shca_core_srq *srq)
{
	if (!shca_drv_debugfs_get_dev_root(dev)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist\n");
		goto end;
	}

	srq->dbg = drv_core_add_res_tree(
		dev, SHCA_DBG_RSC_SRQ, dev->priv.srq_debugfs, drv_ib_srq_read_field,
		srq->srqn, g_srq_fields, (S32)ARRAY_SIZE(g_srq_fields), (VOID *)srq);
	if (!srq->dbg)
		CMR_LOG_DEBUG(DEV_BDF(dev), "drv_core_add_res_tree fail\n");
end:
	return;
}

VOID drv_ib_srq_debugfs_delete(struct shca_core_dev *dev,
							   struct shca_core_srq *srq)
{
	if (!shca_drv_debugfs_get_dev_root(dev)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist\n");
		goto end;
	}

	if (!dev->priv.srq_debugfs) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "srq debugfs dir not exist\n");
		goto end;
	}

	if (srq->dbg) {
		drv_core_rm_res_tree(srq->dbg);
		srq->dbg = NULL;
	}
end:
	return;
}
