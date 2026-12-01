// SPDX-License-Identifier: GPL-2.0-only

#include <linux/string.h>
#include "cmr/shca_ib_abi.h"
#include "shca_drv_ib.h"
#include "rdma/ib_verbs.h"
#include "shca_drv_ib_qp.h"
#include "shca_drv_log.h"
#include "shca_define.h"
#include "shca_traceid.h"
#include "shca_drv_core_register.h"
#include "shca_ifc.h"
#include "shca_drv_core_uar.h"

#define CMR_MAX_WQE_SZ_SQ_DEFAULT (256)
#define CMR_MAX_AH				  (0x7FFFFFFF)
#define SHCA_MAX_SGE_RD			  (14)

STATIC VOID drv_ib_get_atomic_caps_qp(struct shca_ib_dev *dev, struct ib_device_attr *props)
{
	U32 atomic_size_qp				 = SHCA_CAP_ATO(dev->core_dev, atomic_size_qp);
	U32 atomic_operations			 = SHCA_CAP_ATO(dev->core_dev, atomic_operations);
	U32 atomic_req_8B_endianness_mod = SHCA_CAP_ATO(dev->core_dev, atomic_req_8B_endianness_mod);
	U32 atomic_operations_mask		 = SHCA_ATOMIC_OPS_CMP_SWAP | SHCA_ATOMIC_OPS_FETCH_ADD;

	if (((atomic_operations & atomic_operations_mask) == atomic_operations_mask) &&
		(atomic_size_qp & SHCA_ATOMIC_SIZE_QP_8BYTES) && (atomic_req_8B_endianness_mod)) {
		props->atomic_cap = IB_ATOMIC_HCA;
	} else
		props->atomic_cap = IB_ATOMIC_NONE;
}

#ifdef HAVE_IB_DEALLOC_UCONTEXT_RETURN_INT
S32 shca_ib_dealloc_ucontext(struct ib_ucontext *ibuctx)
#else
VOID shca_ib_dealloc_ucontext(struct ib_ucontext *ibuctx)
#endif
{
#if !defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE) || defined(HAVE_IB_ALLOC_UCONTEXT_WITH_IB_DEVICE)
	struct shca_ib_ucontext *sctx = to_sucontext(ibuctx);
#else
	(void)ibuctx;
#endif
#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
	struct ib_device *ibdev = ibuctx->device;
	struct shca_ib_dev *dev = to_dev(ibdev);
	struct shca_fwb_info *fwb_info = &sctx->fwb_info;
	S32 i;

	for (i = 0; i < fwb_info->uar_total_num &&
		fwb_info->uar_indexs[i] != SHCA_IB_INVALID_UAR_INDEX; i++) {
		shca_drv_core_uarn_free(dev->core_dev, fwb_info->uar_indexs[i]);
	}

	kfree(fwb_info->uar_indexs);
	fwb_info->uar_indexs = NULL;
#else
	(void)ibuctx;
#endif

#ifdef HAVE_IB_ALLOC_UCONTEXT_WITH_IB_DEVICE
	kfree(sctx);
	sctx = NULL;
#endif

#ifdef HAVE_IB_DEALLOC_UCONTEXT_RETURN_INT
	return 0;
#else
	return;
#endif
}

STATIC VOID drv_ib_set_device_cap_flgs(struct ib_device *ibdev, struct ib_device_attr *props)
{
	struct shca_ib_dev *sdev	   = to_dev(ibdev);
	struct shca_core_dev *core_dev = sdev->core_dev;

	props->device_cap_flags = IB_DEVICE_CHANGE_PHY_PORT | IB_DEVICE_PORT_ACTIVE_EVENT | IB_DEVICE_SYS_IMAGE_GUID |
							  IB_DEVICE_RC_RNR_NAK_GEN;

	if (SHCA_CAP_GEN(core_dev, pkv)) {
		props->device_cap_flags |= IB_DEVICE_BAD_PKEY_CNTR;
	}
	if (SHCA_CAP_GEN(core_dev, qkv)) {
		props->device_cap_flags |= IB_DEVICE_BAD_QKEY_CNTR;
	}

#if defined(HAVE_IB_DEVICE_ATTR_HAS_KERNEL_CAP_FLAGS)
	if (SHCA_CAP_GEN(core_dev, block_lb_mc)) {
		props->kernel_cap_flags |= IBK_BLOCK_MULTICAST_LOOPBACK;
	}
#endif
}

STATIC S32 drv_ib_query_device_attr_origin(struct ib_device *ibdev, struct ib_device_attr *props)
{
	struct shca_ib_dev *sdev	   = to_dev(ibdev);
	struct shca_core_dev *core_dev = sdev->core_dev;
	S32 max_sq_desc;
	S32 max_rq_sg;
	S32 max_sq_sg;
	S32 ret;

	ret = shca_drv_ib_query_mad_ifc_system_image_guid(ibdev, &props->sys_image_guid);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "shca drv ib query mad ifc system image guid fail, ret:%d\n", ret);
		goto end;
	}

	props->max_pkeys = sdev->pkey_table_len;
	ret = shca_drv_ib_query_mad_ifc_vendor_id(ibdev, &props->vendor_id);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "shca drv ib query mad ifc vendor id fail, ret:%d\n", ret);
		goto end;
	}

	drv_ib_set_device_cap_flgs(ibdev, props);

	props->fw_ver =
		((U64)drv_core_get_fw_rev_major(sdev->core_dev) << WORD_OFFSET_56 |
		 ((U64)drv_core_get_fw_rev_minor(sdev->core_dev) << WORD_OFFSET_40) |
		 ((U64)drv_core_get_fw_rev_subminor(sdev->core_dev) << WORD_OFFSET_32) |
		 ((U64)drv_core_get_fw_rev_build_num(sdev->core_dev)));

	props->vendor_part_id = core_dev->pdev->device;
	props->hw_ver		  = core_dev->pdev->revision;
	props->max_mr_size	  = INVALID_U64;
	props->page_size_cap  = ~((1ull << SHCA_CAP_GEN(core_dev, log_pg_sz)) - 1);
	props->max_qp		  = 1 << SHCA_CAP_GEN(core_dev, log_max_qp);
	props->max_qp_wr	  = 1 << SHCA_CAP_GEN(core_dev, log_max_qp_sz);
	max_rq_sg			  = SHCA_CAP_GEN(core_dev, max_wqe_sz_rq) / sizeof(struct shca_wqe_data_seg);
	max_sq_desc			  = min_t(S32, SHCA_CAP_GEN(core_dev, max_wqe_sz_sq), CMR_MAX_WQE_SZ_SQ_DEFAULT);
	max_sq_sg			  = (max_sq_desc
							- sizeof(struct shca_wqe_ctrl_seg)
							- sizeof(struct shca_wqe_datagram_seg))
							/ sizeof(struct shca_wqe_data_seg);

	props->max_send_sge					 = max_sq_sg;
	props->max_recv_sge					 = max_rq_sg;
	props->max_sge_rd					 = max_sq_sg;
	props->max_cq						 = 1 << SHCA_CAP_GEN(core_dev, log_max_cq);
	props->max_cqe						 = (1 << SHCA_CAP_GEN(core_dev, log_max_cq_sz)) - 1;
	props->max_mr						 = 1 << SHCA_CAP_GEN(core_dev, log_max_mkey);
	props->max_pd						 = 1 << SHCA_CAP_GEN(core_dev, log_max_pd);
	props->max_qp_rd_atom				 = (1 << SHCA_CAP_GEN(core_dev, log_max_ra_req_qp)) - 1;
	props->max_qp_init_rd_atom			 = (1 << SHCA_CAP_GEN(core_dev, log_max_ra_res_qp)) - 1;
	props->max_srq						 = 1 << SHCA_CAP_GEN(core_dev, log_max_srq);
	props->max_srq_wr					 = (1 << SHCA_CAP_GEN(core_dev, log_max_srq_sz)) - 1;
	props->local_ca_ack_delay			 = SHCA_CAP_GEN(core_dev, local_ca_ack_delay);
	props->max_res_rd_atom				 = props->max_qp_rd_atom * props->max_qp;
	props->max_srq_sge					 = max_rq_sg;

	props->max_fast_reg_page_list_len	 = 1 << SHCA_CAP_GEN(core_dev, log_max_klm_list_size);
#ifdef HAVE_DEVICE_ATTR_HAS_PARAM_MAX_PI_FAST_REG_PAGE_LIST_LEN
	props->max_pi_fast_reg_page_list_len = props->max_fast_reg_page_list_len / 2;
#endif
	props->device_cap_flags |= IB_DEVICE_MEM_MGT_EXTENSIONS;

#ifdef HAVE_DEVICE_ATTR_HAS_PARAM_MAX_SGL_RD
	props->max_sgl_rd					 = SHCA_CAP_GEN(core_dev, max_sgl_for_optimized_performance);
#endif
	drv_ib_get_atomic_caps_qp(sdev, props);
	props->masked_atomic_cap = IB_ATOMIC_NONE;
	props->max_mcast_grp			 = (1 << SHCA_CAP_GEN(core_dev, log_max_mcg)) + 1;
	props->max_mcast_qp_attach		 = SHCA_CAP_GEN(core_dev, max_qp_mcg);
	props->max_total_mcast_qp_attach = props->max_mcast_qp_attach * props->max_mcast_grp;
	props->max_ah					 = CMR_MAX_AH;
	CMR_LOG_DEBUG(DEV_BDF(sdev->core_dev), "props->max_cq %d max_cqe : %d\n",
					props->max_cq, props->max_cqe);

	if (SHCA_CAP_GEN(core_dev, cq_moderation)) {
		props->cq_caps.max_cq_moderation_count	= SHCA_MAX_CQ_COUNT;
		props->cq_caps.max_cq_moderation_period = SHCA_MAX_CQ_PERIOD;
	}
end:
	return ret;
}

STATIC VOID drv_ib_query_device_attr_user_ex(struct ib_device *ibdev, struct shca_ib_query_device_resp *resp)
{
	(void)ibdev;
	resp->response_lenghth = sizeof(*resp);
}

S32 shca_ib_query_device(struct ib_device *ibdev, struct ib_device_attr *ib_attr, struct ib_udata *udata)
{
	struct shca_ib_query_device_resp resp;
	size_t uhw_outlen = (udata) ? udata->outlen : 0;
	S32 ret;
	struct shca_ib_dev *sdev = to_dev(ibdev);

	drv_ib_cmr_trace_id_gen();

	memset(&resp, 0, sizeof(resp));
	memset(ib_attr, 0, sizeof(*ib_attr));

	ret = drv_ib_query_device_attr_origin(ibdev, ib_attr);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(sdev->core_dev), "drv ib query device attr origin fail, ret : %d\n", ret);
		goto end;
	}
	drv_ib_query_device_attr_user_ex(ibdev, &resp);

	if (uhw_outlen) {
		ret = ib_copy_to_udata(udata, &resp, resp.response_lenghth);
		if (ret)
			CMR_LOG_ERROR(DEV_BDF(sdev->core_dev), "ib copy to udata fail, ret:%d\n", ret);
	}

end:
	return ret;
}

STATIC VOID drv_ib_set_ucontext_resp(struct ib_ucontext *uctx,
	struct shca_ib_alloc_ucontext_req *req, struct shca_ib_alloc_ucontext_resp *resp)
{
	struct ib_device *ibdev			 = uctx->device;
	struct shca_ib_dev *dev			 = to_dev(ibdev);
	struct shca_ib_ucontext *context = to_sucontext(uctx);

	INIT_LIST_HEAD(&context->db_page_list);
	mutex_init(&context->db_page_mutex);

	resp->response_length = sizeof(*resp);

	resp->dump_fill_mkey = INVALID_U32;
	resp->qp_tab_size	 = 1 << SHCA_CAP_GEN(dev->core_dev, log_max_qp);
	if (dev->wc_support)
		resp->fwb_reg_size = SHCA_FWB_REG_SIZE;
	resp->cache_line_size = cache_line_size();
	resp->max_sq_desc_sz  = SHCA_CAP_GEN(dev->core_dev, max_wqe_sz_sq);
	resp->max_rq_desc_sz  = SHCA_CAP_GEN(dev->core_dev, max_wqe_sz_rq);
	resp->max_send_wqebb  = 1 << SHCA_CAP_GEN(dev->core_dev, log_max_qp_sz);
	resp->max_recv_wr	  = 1 << SHCA_CAP_GEN(dev->core_dev, log_max_qp_sz);
	resp->max_srq_recv_wr = 1 << SHCA_CAP_GEN(dev->core_dev, log_max_srq_sz);
	resp->num_ports		  = dev->num_ports;
	resp->cmds_supp_uhw |= CMR_USER_CMDS_SUPP_UHW_QUERY_DEVICE | CMR_USER_CMDS_SUPP_UHW_CREATE_AH;
	resp->comp_mask |= CMR_IB_ALLOC_UCONTEXT_RESP_MASK_MKEY_UPDATE_TAG;
	strncpy((S8 *)resp->bdf, dev->core_dev->bdf, sizeof(resp->bdf) - 1);
#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
	(void)req;
	resp->uar_total_num = 0;
#else
	resp->uar_total_num = req->uar_total_num;
#endif
}

#ifdef HAVE_DEVICE_OPS_ALLOC_UCONTEXT_HAS_PARA_UCTX
S32 shca_ib_alloc_ucontext(struct ib_ucontext *uctx, struct ib_udata *udata)
{
	struct ib_device *ibdev = uctx->device;
	struct shca_ib_dev *dev = to_dev(ibdev);
	struct shca_ib_alloc_ucontext_req req;
	struct shca_ib_alloc_ucontext_resp resp;
	S32 ret;
#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
	struct shca_ib_ucontext *sctx = to_sucontext(uctx);
	struct shca_fwb_info *fwb_info = &sctx->fwb_info;
	S32 i;
#endif

	memset(&resp, 0, sizeof(resp));
	if (!dev->ib_active) {
		ret = -EAGAIN;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "dev is inactive\n");
		goto end;
	}

	ret = ib_copy_from_udata(&req, udata, min(udata->inlen, sizeof(req)));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib copy from udata fail, ret:%d\n", ret);
		goto end;
	}

	drv_trace_id_set(req.trace_id);

#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
	fwb_info->uar_total_num = req.uar_total_num;
	fwb_info->uar_indexs = kcalloc(fwb_info->uar_total_num,
		sizeof(*fwb_info->uar_indexs), GFP_KERNEL);

	if (!fwb_info->uar_indexs) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "dev is inactive\n");
		goto end;
	}

	for (i = 0; i < fwb_info->uar_total_num; i++)
		fwb_info->uar_indexs[i] = SHCA_IB_INVALID_UAR_INDEX;
#endif
	drv_ib_set_ucontext_resp(uctx, &req, &resp);

	ret = ib_copy_to_udata(udata, &resp, sizeof(resp));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib copy to udata fail, ret:%d\n", ret);
#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
		goto free_fwbinfo;
#endif
	}
	goto end;

#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
free_fwbinfo:
	kfree(fwb_info->uar_indexs);
	fwb_info->uar_indexs = NULL;
#endif

end:
	return ret;
}

#else
struct ib_ucontext *shca_ib_alloc_ucontext(struct ib_device *ibdev,
						  struct ib_udata *udata)
{
	struct shca_ib_dev *dev = to_dev(ibdev);
	struct shca_ib_alloc_ucontext_req req;
	struct shca_ib_alloc_ucontext_resp resp;
	S32 ret;
	struct shca_ib_ucontext *sctx;
#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
	struct shca_fwb_info *fwb_info = NULL;
	S32 i;
#endif

	memset(&resp, 0, sizeof(resp));
	if (!dev->ib_active) {
		ret = -EAGAIN;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "dev is inactive\n");
		goto end;
	}

	ret = ib_copy_from_udata(&req, udata, min(udata->inlen, sizeof(req)));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib copy from udata fail, ret:%d\n", ret);
		goto end;
	}

	sctx = kzalloc(sizeof(*sctx), GFP_KERNEL);
	if (!sctx) {
		ret = -ENOMEM;
		goto end;
	}

	drv_trace_id_set(req.trace_id);

#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
	fwb_info = &sctx->fwb_info;
	fwb_info->uar_total_num = req.uar_total_num;
	fwb_info->uar_indexs = kcalloc(fwb_info->uar_total_num,
		sizeof(*fwb_info->uar_indexs), GFP_KERNEL);

	if (!fwb_info->uar_indexs) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "dev is inactive\n");
		goto free_ctx;
	}

	for (i = 0; i < fwb_info->uar_total_num; i++)
		fwb_info->uar_indexs[i] = SHCA_IB_INVALID_UAR_INDEX;
#endif
	sctx->ibucontext.device = ibdev;
	drv_ib_set_ucontext_resp(&sctx->ibucontext, &req, &resp);

	ret = ib_copy_to_udata(udata, &resp, sizeof(resp));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib copy to udata fail, ret:%d\n", ret);
#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
		goto free_fwbinfo;
#else
		goto free_ctx;
#endif
	}

	goto end;

#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
free_fwbinfo:
	kfree(fwb_info->uar_indexs);
	fwb_info->uar_indexs = NULL;
#endif
free_ctx:
	kfree(sctx);
	sctx = NULL;
end:
	return (ret == 0) ? &sctx->ibucontext : ERR_PTR(ret);
}
#endif
