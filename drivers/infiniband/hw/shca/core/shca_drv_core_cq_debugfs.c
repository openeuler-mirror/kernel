// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include "shca_define.h"
#include "shca_drv_cq.h"
#include "shca_ifc.h"
#include "shca_drv_core_icm.h"
#define SHCA_DEBUG_FILE_ONLY_READ	 (0400)

enum {
	CQ_DFX_FIELDS = 0,
};

static S8 *cq_fields[] = {
	[CQ_DFX_FIELDS] = "dfx_fields",
};

void drv_core_cq_debugfs_init(struct shca_core_dev *dev)
{
	dev->priv.cq_debugfs = shca_debugfs_create_dir("CQs", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dev->priv.cq_debugfs))
		CMR_LOG_DEBUG(DEV_BDF(dev), "create cq debugfs dir fail!\n");
}

void drv_core_cq_debugfs_cleanup(struct shca_core_dev *dev)
{
	debugfs_remove_recursive(dev->priv.cq_debugfs);
	dev->priv.cq_debugfs = NULL;
}

S32 drv_core_cq_read_field(struct shca_core_dev *dev, void *data, S32 index, S8 *out_buf)
{
	S32 len = 0;
	struct shca_drv_core_cq *cq = (struct shca_drv_core_cq *)data;

	switch (index) {
	case CQ_DFX_FIELDS:
		len = snprintf(out_buf, SHCA_DEBUG_READ_BUF_LEN,
			"cqn:%#x\n"
			"cons_index:%u\n"
			"prev_ci:%u\n"
			"record sn_index:%d\n"
			"record sn_info:%d,%d,%d,%d,%d,%d,%d,%d\n"
			"CQC SEG0 = ceqn:%#x\n"
			"dbrsz:%u\n"
			"cqsz:%u\n"
			"break_moderation_en:%u\n"
			"oi:%u\n"
			"sw_owner_id:%u\n"
			"status:%s\n"
			"pbl_mode:%u\n"
			"pbl_index:%#llx\n"
			"dbr_addr:%#llx\n"
			"cem_max_cnt:%u\n"
			"cem_max_period:%u\n"
			"empty_ignore:%u\n"
			"pf_id:%u\n"
			"pgsz:%u\n"
			"page_offset:%u\n"
			"TPH_en:%u\n"
			"TPH_value:%#x\n",
			cq->cqn, cq->cons_index, cq->prev_ci,
			cq->dbg_sn_index % CQ_SN_RECORD_NUM,
			cq->dbg_sn[0], cq->dbg_sn[1], cq->dbg_sn[2], cq->dbg_sn[3],
			cq->dbg_sn[4], cq->dbg_sn[5], cq->dbg_sn[6], cq->dbg_sn[7],
			cq->scqc.c_eqn, cq->scqc.log_dbr_size, cq->scqc.log_cq_size,
			cq->scqc.scqe_break_moderation_en, cq->scqc.oi, cq->scqc.sw_owner_id,
			(cq->scqc.status == DRV_CQ_STATUS_OK ? "ok" : "invalid"),
			cq->scqc.pbl_mode, cq->scqc.pbl_index,
			cq->scqc.dbr_addr, cq->scqc.cq_max_count, cq->scqc.cq_period,
			cq->scqc.empty_ignore, cq->scqc.pf_id, cq->scqc.log_page_size,
			cq->scqc.page_offset, cq->scqc.TPH_en, cq->scqc.TPH_Value);
		break;
	default:
		CMR_LOG_DEBUG(DEV_BDF(dev), "invalid index %d\n", index);
		break;
	}

	LOG_DEBUG_DATA_DUMP(&(cq->scqc), sizeof(cq->scqc), "cq scqc hex data");
	return len;
}

S32 drv_core_debug_cq_add(struct shca_core_dev *dev,
						  struct shca_drv_core_cq *cq)
{
	S32 ret = 0;

	if (!shca_drv_debugfs_get_dev_root(dev)) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist, ret (%d)\n", ret);
		goto end;
	}

	if (!dev->priv.cq_debugfs) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "cq debugfs dir not exist, ret (%d)\n", ret);
		goto end;
	}

	cq->dbg = drv_core_add_res_tree(dev, SHCA_DBG_RSC_CQ, dev->priv.cq_debugfs,
									drv_core_cq_read_field, cq->cqn, cq_fields,
									(S32)ARRAY_SIZE(cq_fields), cq);
	if (!cq->dbg) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "debug res tree add failed ret (%d)\n", ret);
	}

end:
	return ret;
}

void drv_core_debug_cq_remove(struct shca_core_dev *dev,
							  struct shca_drv_core_cq *cq)
{
	if (!shca_drv_debugfs_get_dev_root(dev)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist\n");
		goto end;
	}

	if (!dev->priv.cq_debugfs) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "cq debugfs dir not exist\n");
		goto end;
	}

	if (cq->dbg) {
		drv_core_rm_res_tree(cq->dbg);
		cq->dbg = NULL;
	}

end:
	return;
}
