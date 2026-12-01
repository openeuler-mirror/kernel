// SPDX-License-Identifier: GPL-2.0-only

#ifdef SHCA_SUPPORT_INJECT

#include <linux/delay.h>
#include "shca_drv_inject.h"
#include "shca_define.h"
#include "shca_drv_core_inject_reg.h"
#include "shca_drv_core_fw_reset.h"
#include "shca_drv_core_fw_reset_debugfs.h"

#define INJECT_DEFAULT_RET (-1)
#define INJECT_COMMON_RET (-EFAULT)
#define INJECT_COMMON_ERR_PTR ERR_PTR(INJECT_COMMON_RET)

STATIC VOID drv_core_inject_return_fail(char *user_data, int *ptr)
{
	*ptr = INJECT_COMMON_RET;

	if (user_data)
		*ptr = (S32)simple_strtol(user_data, NULL, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_return_null_ptr(S8 *user_data, VOID **ptr)
{
	(VOID) user_data;
	*ptr = NULL;
}

STATIC VOID drv_core_inject_aeq_add_cq(char *user_data, int *ptr)
{
	S8 *after = NULL;

	if (user_data) {
		*ptr = (S32)simple_strtol(user_data, &after, SHCA_INJECT_STRTOL_BASE);
	} else
		*ptr = INJECT_DEFAULT_RET;

}

STATIC VOID drv_core_inject_cqc_pbl_index(S8 *user_data,
										  struct drv_core_soft_cqc *scqc)
{
	S8 *after = NULL;

	scqc->pbl_index =
		(U64)simple_strtoull(user_data, &after, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_cqc_pbl_mode(S8 *user_data,
										 struct drv_core_soft_cqc *scqc)
{
	S8 *after = NULL;

	scqc->pbl_mode =
		(U32)simple_strtoul(user_data, &after, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_cqc_status(S8 *user_data,
									   struct drv_core_soft_cqc *scqc)
{
	S8 *after = NULL;

	scqc->status =
		(U32)simple_strtoul(user_data, &after, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_cq_icm_ctx_destroy(char *user_data, int *ptr)
{
	S8 *after = NULL;

	if (user_data) {
		*ptr = (S32)simple_strtol(user_data, &after, SHCA_INJECT_STRTOL_BASE);
	} else
		*ptr = INJECT_DEFAULT_RET;

}

STATIC VOID drv_core_inject_cq_icm_ctx_create(char *user_data, int *ptr)
{
	S8 *after = NULL;

	if (user_data) {
		*ptr = (S32)simple_strtol(user_data, &after, SHCA_INJECT_STRTOL_BASE);
	} else
		*ptr = INJECT_DEFAULT_RET;

}

STATIC VOID drv_core_inject_qpc_destroy(char *user_data, int *ptr)
{
	*ptr = INJECT_DEFAULT_RET;

	if (user_data)
		*ptr = (S32)simple_strtol(user_data, NULL, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_eqc_pbl_index(S8 *user_data,
										  struct drv_core_soft_eqc *seqc)
{
	S8 *after = NULL;

	U64 pbl_index =
		(U64)simple_strtoull(user_data, &after, SHCA_INJECT_STRTOL_BASE);
	seqc->pbl_index = pbl_index;

}

STATIC VOID drv_core_inject_eqc_pbl_mode(S8 *user_data,
										 struct drv_core_soft_eqc *seqc)
{
	S8 *after = NULL;

	seqc->pbl_mode =
		(U32)simple_strtoul(user_data, &after, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_eqc_state(S8 *user_data,
									  struct drv_core_soft_eqc *seqc)
{
	S8 *after = NULL;

	seqc->sw_status =
		(U32)simple_strtoul(user_data, &after, SHCA_INJECT_STRTOL_BASE);

}

S32 shca_drv_core_cq_inject_reg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_REG(dev, "core_aeq_add_cq", drv_core_inject_aeq_add_cq,
					 SHCA_INJECT_MID_CQ);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'aeq add cq' inject reg fail, ret %d\n", ret);
	}

	ret = INJECT_REG(dev, "core_cqc_pbl_index", drv_core_inject_cqc_pbl_index,
					 SHCA_INJECT_MID_CQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'cqc pbl index' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "core_cqc_pbl_mode", drv_core_inject_cqc_pbl_mode,
					 SHCA_INJECT_MID_CQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'cqc pbl mode' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "core_cqc_status", drv_core_inject_cqc_status,
					 SHCA_INJECT_MID_CQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'cqc status' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "core_cq_icm_ctx_destroy", drv_core_inject_cq_icm_ctx_destroy,
					 SHCA_INJECT_MID_CQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'icm ctx destroy' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "core_cq_icm_ctx_create", drv_core_inject_cq_icm_ctx_create,
					 SHCA_INJECT_MID_CQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'icm ctx create' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "qpc_destroy", drv_core_inject_qpc_destroy, SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "drv_core_inject_qpc_destroy reg fail, ret %d\n", ret);

	return ret;
}

S32 shca_drv_core_cq_inject_unreg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev, "core_cqc_status");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'cqc status' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "core_cqc_pbl_mode");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'cqc pbl mode' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "core_cqc_pbl_index");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'cqc pbl index' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "core_aeq_add_cq");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'aeq add cq' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "core_cq_icm_ctx_destroy");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'icm ctx destroy' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "core_cq_icm_ctx_create");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq 'icm ctx create' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "qpc_destroy");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qpc_destroy inject unreg fail, ret %d\n", ret);

	return ret;
}

STATIC VOID drv_core_inject_state(char *user_data, unsigned char *ptr)
{
	S8 *after = NULL;

	if (user_data)
		*ptr = (U8)simple_strtol(user_data, &after, SHCA_INJECT_STRTOL_BASE);

}

S32 shca_drv_core_inject_function_for_hca_reset(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_REG(dev, DRV_CORE_INJECT_SETUP_RESET_INJECT_NAME, drv_core_inject_state,
					 SHCA_INJECT_MID_RESET);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject reg fail, ret %d\n", DRV_CORE_INJECT_SETUP_RESET_INJECT_NAME, ret);
	}
	ret = INJECT_REG(dev, DRV_CORE_INJECT_TEARDOWN_RESET_INJECT_NAME, drv_core_inject_state,
					 SHCA_INJECT_MID_RESET);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject reg fail, ret %d\n", DRV_CORE_INJECT_TEARDOWN_RESET_INJECT_NAME, ret);
	}
	return ret;
}

S32 shca_drv_core_uninject_function_for_hca_reset(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev, DRV_CORE_INJECT_SETUP_RESET_INJECT_NAME);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject unreg fail, ret %d\n", DRV_CORE_INJECT_SETUP_RESET_INJECT_NAME, ret);
	ret = INJECT_UNREG(dev, DRV_CORE_INJECT_TEARDOWN_RESET_INJECT_NAME);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject unreg fail, ret %d\n", DRV_CORE_INJECT_TEARDOWN_RESET_INJECT_NAME, ret);
	return ret;
}

S32 shca_drv_core_inject_timeout_for_hca_reset(struct shca_core_dev *dev)
{
	S32 ret;
	ret = INJECT_REG(dev, DRV_CORE_INJECT_SW_RESET_TIMEOUT_INJECT_NAME, drv_core_inject_state,
					 SHCA_INJECT_MID_RESET);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject reg fail, ret %d\n",
						DRV_CORE_INJECT_SW_RESET_TIMEOUT_INJECT_NAME, ret);
	}
	ret = INJECT_REG(dev, DRV_CORE_INJECT_GLOBAL_RESET_TIMEOUT_INJECT_NAME, drv_core_inject_state,
					 SHCA_INJECT_MID_RESET);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject reg fail, ret %d\n",
						DRV_CORE_INJECT_GLOBAL_RESET_TIMEOUT_INJECT_NAME, ret);
	}
	return ret;
}

S32 shca_drv_core_uninject_timeout_for_hca_reset(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev, DRV_CORE_INJECT_SW_RESET_TIMEOUT_INJECT_NAME);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject unreg fail, ret %d\n",
						DRV_CORE_INJECT_SW_RESET_TIMEOUT_INJECT_NAME, ret);
	}
	ret = INJECT_UNREG(dev, DRV_CORE_INJECT_GLOBAL_RESET_TIMEOUT_INJECT_NAME);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev), "%s inject unreg fail, ret %d\n",
						DRV_CORE_INJECT_GLOBAL_RESET_TIMEOUT_INJECT_NAME, ret);
	}
	return ret;
}

S32 shca_drv_core_eq_inject_reg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_REG(dev, "core_eqc_pbl_index", drv_core_inject_eqc_pbl_index,
					 SHCA_INJECT_MID_EQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq 'eqc pbl index' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "core_eqc_pbl_mode", drv_core_inject_eqc_pbl_mode,
					 SHCA_INJECT_MID_EQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq 'eqc pbl mode' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "core_eqc_state", drv_core_inject_eqc_state,
					 SHCA_INJECT_MID_EQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq 'eqc state' inject reg fail, ret %d\n", ret);

	return ret;
}

S32 shca_drv_core_eq_inject_unreg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev, "core_eqc_state");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq 'eqc state' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "core_eqc_pbl_mode");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq 'eqc pbl mode' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "core_eqc_pbl_index");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq 'eqc pbl index' inject unreg fail, ret %d\n", ret);

	return ret;
}

STATIC VOID drv_core_inject_umem_get_peer_fail(S8 *user_data, U64 *ptr)
{
	*ptr = (U64)INJECT_COMMON_ERR_PTR;

	if (user_data)
		*ptr = (U64)ERR_PTR(simple_strtol(user_data, NULL, SHCA_INJECT_STRTOL_BASE));

}

STATIC VOID drv_core_inject_find_best_pgsz(char *user_data, unsigned long *ptr)
{
	*ptr = 0;

	if (user_data)
		*ptr = (ULong)simple_strtoull(user_data, NULL, 0);

}

STATIC VOID drv_core_inject_attr_port(char *user_data, unsigned int *ptr)
{
	*ptr = 0;

	if (user_data)
		*ptr = (U32)simple_strtoul(user_data, NULL, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_qpc_lport_num(S8 *user_data,
										 struct shca_ifc_qpc *qpc)
{
	qpc->lport_num =
		(U32)simple_strtoul(user_data, NULL, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_qpc_log_ack_req_freq(S8 *user_data,
										 struct shca_ifc_qpc *qpc)
{
	qpc->log_ack_req_freq =
		(U32)simple_strtoul(user_data, NULL, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_shca_qp_state(char *user_data, unsigned char *ptr)
{
	*ptr = SHCA_QP_NUM_STATE;

	if (user_data)
		*ptr = (U8)simple_strtoul(user_data, NULL, SHCA_INJECT_STRTOL_BASE);

}

STATIC VOID drv_core_inject_state_trans_check_fail(S8 *user_data,
	struct shca_ifc_qp_write_ctx *write_ctx)
{
	U8 qp_state_trans = 0;

	if (user_data)
		qp_state_trans = (U8)simple_strtoul(user_data, NULL, SHCA_INJECT_STRTOL_BASE);

	switch (qp_state_trans) {
	case SHCA_QP_STATE_RST2INIT:
		write_ctx->qpc.qp_state = SHCA_QP_STATE_ERR;
		break;
	case SHCA_QP_STATE_INIT2RTR:
		write_ctx->qpc.qp_state = SHCA_QP_STATE_SQE;
		break;
	case SHCA_QP_STATE_RTR2RTS:
		write_ctx->qpc.qp_state = SHCA_QP_STATE_INIT;
		break;
	case SHCA_QP_STATE_2RST:
		write_ctx->qpc.qp_state = SHCA_QP_STATE_RTS;
		break;
	case SHCA_QP_STATE_SQE2RTS:
		write_ctx->qpc.qp_state = SHCA_QP_STATE_RTR;
		break;
	case SHCA_QP_STATE_OTHERS:
	case SHCA_QP_STATE_2ERR:
		write_ctx->qpc.qp_state = SHCA_QP_STATE_RST;
		break;
	default:
		break;
	}
}

STATIC S32 shca_drv_core_qp_inject_reg(struct shca_core_dev *dev)
{
	S32 ret;
	ret = INJECT_REG(dev, "qpc_lport_num", drv_core_inject_qpc_lport_num,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qpc_lport_num inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "attr_port", drv_core_inject_attr_port,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "attr_port inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "umem_get_peer_fail", drv_core_inject_umem_get_peer_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "umem_get_peer_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "find_best_pgsz", drv_core_inject_find_best_pgsz,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "umem_get_peer_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "qpc_log_ack_req_freq", drv_core_inject_qpc_log_ack_req_freq,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qpc_log_ack_req_freq inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "shca_qp_state", drv_core_inject_shca_qp_state,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "shca_qp_state inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "qpc_qp_state", drv_core_inject_shca_qp_state,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qpc_qp_state inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "copy_udata_fault_ret", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "copy_udata_fault_ret inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "get_qpn_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "get_qpn_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "qpc_pbl_alloc_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "get_qpn_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "create_qpc", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "get_qpn_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "radix_tree_insert_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "get_qpn_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "qp_db_map_user_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qp_db_map_user_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "modify_qpc_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "modify_qpc_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "query_read_qpc_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "query_read_qpc_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "destroy_qpc_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "destroy_qpc_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "destroy_qp_fail", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "destroy_qp_fail inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "qp_to_err", drv_core_inject_return_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qp_to_err inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev, "state_trans_check_fail", drv_core_inject_state_trans_check_fail,
					 SHCA_INJECT_MID_QP);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "state_trans_check_fail inject reg fail, ret %d\n", ret);

	return ret;
}

STATIC S32 shca_drv_core_qp_inject_unreg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev, "qpc_lport_num");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qpc_lport_num inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "attr_port");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "attr_port inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "qpc_log_ack_req_freq");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qpc_log_ack_req_freq inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "copy_udata_fault_ret");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "copy_udata_fault_ret inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "get_qpn_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "get_qpn_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "qpc_pbl_alloc_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "get_qpn_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "create_qpc");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "create_qpc inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "radix_tree_insert_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "radix_tree_insert_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "umem_get_peer_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "umem_get_peer_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "find_best_pgsz");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "find_best_pgsz inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "qp_db_map_user_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qp_db_map_user_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "shca_qp_state");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "shca_qp_state inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "qpc_qp_state");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qpc_qp_state inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "modify_qpc_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "modify_qpc_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "query_read_qpc_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "query_read_qpc_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "destroy_qpc_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "destroy_qpc_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "destroy_qp_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "destroy_qp_fail inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "qp_to_err");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qp_to_err inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev, "state_trans_check_fail");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "state_trans_check_fail inject reg fail, ret %d\n", ret);

	return ret;
}

STATIC VOID drv_core_inject_srq_icm_ctx_destroy(S8 *user_data, S32 *ptr)
{
	S8 *after = NULL;

	if (user_data) {
		*ptr = (S32)simple_strtol(user_data, &after, SHCA_INJECT_STRTOL_BASE);
	} else
		*ptr = INJECT_DEFAULT_RET;

}

S32 shca_drv_core_srq_inject_reg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_REG(dev, "core_srq_icm_ctx_destroy", drv_core_inject_srq_icm_ctx_destroy,
					 SHCA_INJECT_MID_SRQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core srq 'icm ctx destroy' inject reg fail, ret %d\n", ret);

	return ret;
}

S32 shca_drv_core_srq_inject_unreg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev, "core_srq_icm_ctx_destroy");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core srq 'icm ctx destroy' inject unreg fail, ret %d\n", ret);

	return ret;
}

S32 shca_drv_core_inject_reg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = shca_drv_core_cq_inject_reg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq inject reg fail, ret %d\n", ret);
	ret = shca_drv_core_inject_function_for_hca_reset(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "function_for_hca_reset reg fail, ret %d\n", ret);
	ret = shca_drv_core_inject_timeout_for_hca_reset(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "timeout_for_hca_reset reg fail, ret %d\n", ret);
	ret = shca_drv_core_eq_inject_reg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq inject reg fail, ret %d\n", ret);

	ret = shca_drv_core_qp_inject_reg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core qp inject reg fail, ret %d\n", ret);
	ret = shca_drv_core_srq_inject_reg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core srq inject reg fail, ret %d\n", ret);

	return ret;
}

VOID shca_drv_core_inject_unreg(struct shca_core_dev *dev)
{
	S32 ret;

	ret = shca_drv_core_eq_inject_unreg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core eq inject unreg fail, ret %d\n", ret);
	ret = shca_drv_core_uninject_timeout_for_hca_reset(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "timeout_for_hca_reset unreg fail, ret %d\n", ret);
	ret = shca_drv_core_uninject_function_for_hca_reset(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "function_for_hca_reset unreg fail, ret %d\n", ret);
	ret = shca_drv_core_cq_inject_unreg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "core cq inject unreg fail, ret %d\n", ret);

	ret = shca_drv_core_qp_inject_unreg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "qp inject unreg fail, ret %d\n", ret);
	ret = shca_drv_core_srq_inject_unreg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev), "srq inject unreg fail, ret %d\n", ret);
}

#endif
