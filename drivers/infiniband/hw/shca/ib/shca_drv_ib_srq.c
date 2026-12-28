// SPDX-License-Identifier: GPL-2.0-only

#include <linux/string.h>
#include "linux/mm.h"
#include "rdma/uverbs_ioctl.h"
#include "rdma/ib_umem.h"
#include "rdma/ib_verbs.h"
#include "cmr/shca_ib_abi.h"
#include "shca_drv_log.h"
#include "shca_define.h"
#include "shca_drv_ib_srq.h"
#include "shca_drv_core_icm.h"
#include "shca_driver.h"
#include "shca_drv_ib_qp.h"
#include "shca_ifc_hw.h"
#include "shca_drv_ib.h"
#include "shca_traceid.h"
#include "shca_drv_ib_post.h"

#define SRQ_ACCESS_MODE_SRQ_BUFFER (0X0)
#define SRQ_ACCESS_MODE_PBL_BUFFER (0X1)

#define HUGE_PAGE_SIZE			  (0x200000)
#define MIN_WQE_SIZE			  (16)
#define LOG_WQE_TO_LOG_SRQ_STRIDE (4)
#define QP_SRQ_NUM_VALID_WIDTH	  (0XFFFFFF)
#define MAX_SGE_NUM				  (16)
#define SHCA_INVAL_SRQN			  (0xffffff)

STATIC VOID drv_ib_core_put_rsc(struct shca_core_rsc_common *common)
{
	if (refcount_dec_and_test(&common->refcount))
		complete(&common->free);
}

STATIC S32 drv_ib_set_srq_pbl_pointer(struct shca_core_dev *core_dev, U64 *pas, struct ib_srq *ib_srq,
									  struct shca_srq_ctx *srq_ctx)
{
	U64 index;
	S32 ret = 0;
	U32 count;
	U64 pbl_entry;
	U8 pbl_mode				= 0;
	struct shca_ib_srq *srq = to_srq(ib_srq);
	U8 prefered_pa			= SHCA_CAP_GEN(core_dev, prefered_pa);

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "prefered_pa:%u, page_num:%llu\n",
				  prefered_pa, srq->srq_buf_page_num);
	if (prefered_pa && srq->srq_buf_page_num == SHCA_NUM_OF_PAGES_FOR_PA_MODE) {
		srq->is_sup_huge_page = SHCA_SUPPORT_HUGE_PAGE;
		srq_ctx->srq_access_mode = SRQ_ACCESS_MODE_SRQ_BUFFER;
		srq_ctx->srq_pbl_pointer = pas[0];
	} else {
		srq->is_sup_huge_page = SHCA_NOT_SUPPORT_HUGE_PAGE;
		ret = shca_icm_pbl_alloc(core_dev, SHCA_CONTEXT_TYPE_SRQ,
								srq->srq_buf_page_num, &pbl_mode, &srq->pbl_index);
		if (ret || (srq->pbl_index == INVALID_U64)) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"srq icm pbl alloc failed, pbl_index:%#llx, errno:%d(%pe)\n",
				srq->pbl_index, ret, ERR_PTR(ret));
			goto end;
		}
		index = srq->pbl_index;
		for (count = 0; count < srq->srq_buf_page_num; count++) {
			pbl_entry = pas[count];
			shca_icm_pbl_set(core_dev, index, pbl_entry);
			index++;
		}
		shca_icm_pbl_index2paddr(core_dev, srq->pbl_index,
								 &srq_ctx->srq_pbl_pointer);

		srq_ctx->srq_access_mode = SRQ_ACCESS_MODE_PBL_BUFFER;
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "srq->is_sup_huge_page:%u, srq_ctx->srq_access_mode:%u\n",
				 srq->is_sup_huge_page, srq_ctx->srq_access_mode);

end:
	return ret;
}

STATIC S32 drv_ib_create_srq_cmd(struct shca_core_dev *core_dev, U64 *pas,
								 struct ib_srq *ib_srq,
								 struct shca_srq_ctx *srq_ctx)
{
	S32 ret;
	U32 srqn					   = SHCA_INVAL_SRQN;
	struct shca_ib_srq *srq		   = to_srq(ib_srq);

	ret = shca_icm_context_num_get(core_dev, SHCA_CONTEXT_TYPE_SRQ,
								   &srq->core_srq.srqn);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "srqn get failed, errno:%d(%pe)\n",
			ret, ERR_PTR(ret));
		goto end;
	}
	srqn = srq->core_srq.srqn;
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(srqn:%#x) get success\n", srqn);

	ret = drv_ib_set_srq_pbl_pointer(core_dev, pas, ib_srq, srq_ctx);
	if (ret)
		goto free_icm_srq_num;

	CMR_LOG_DEBUG(
		DEV_BDF(core_dev),
		"\n***srqn:%#x***\npd:%u\nlog_srq_size:%u\nstat:%u\ncqn:%#x\n"
		"log_page_size:%u\nlwm:%u\nlog_rq_stride:%u\n"
		"srq_access_mode:%u\npage_offest:%u\ndbr_addr:%#llx\n"
		"pbl_pointer:%#llx\nsrq_cq_vld:%u\n",
		srqn, srq_ctx->pd, srq_ctx->log_srq_size, srq_ctx->stat, srq_ctx->cqn,
		srq_ctx->log_page_size, srq_ctx->lwm,
		srq_ctx->log_srq_stride, srq_ctx->srq_access_mode, srq_ctx->page_offset,
		srq_ctx->dbr_addr, srq_ctx->srq_pbl_pointer, srq_ctx->srq_cq_vld);
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(srqn:%#x) srqc raw data\n", srqn);
	LOG_DEBUG_DATA_DUMP(srq_ctx, sizeof(*srq_ctx), "srqc hex data\n");
	ret =
		shca_icm_context_create(core_dev, SHCA_CONTEXT_TYPE_SRQ, srqn, srq_ctx);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(srqn:%#x)srq icm context create failed, errno:%d(%pe)\n",
			srqn, ret, ERR_PTR(ret));
		goto free_pbl;
	}
	memcpy(&srq->core_srq.srqc, srq_ctx, sizeof(srq->core_srq.srqc));
	goto end;

free_pbl:
	shca_icm_pbl_free(core_dev, srq->pbl_index, srq->srq_buf_page_num);
free_icm_srq_num:
	shca_icm_context_num_put(core_dev, SHCA_CONTEXT_TYPE_SRQ, srqn);
end:
	return ret;
}

STATIC S32 drv_ib_destroy_srq_cmd(struct shca_core_dev *core_dev, struct ib_srq *ib_srq)
{
	S32 ret					= 0;
	struct shca_ib_srq *srq = to_srq(ib_srq);

	INJECT_START(core_dev, "core_srq_icm_ctx_destroy", &ret)
	ret = shca_icm_context_destroy(core_dev, SHCA_CONTEXT_TYPE_SRQ,
								   srq->core_srq.srqn);
	INJECT_END;
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(srqn:%#x) srq icm context destroy failed, errno:%d(%pe)\n",
			srq->core_srq.srqn, ret, ERR_PTR(ret));
		goto out;
	}
	if (!srq->is_sup_huge_page) {
		shca_icm_pbl_free(core_dev, srq->pbl_index, srq->srq_buf_page_num);
	}

	shca_icm_context_num_put(core_dev, SHCA_CONTEXT_TYPE_SRQ,
							 srq->core_srq.srqn);

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "(srqn:%#x) destroy ctx and free pbl finish\n",
				 srq->core_srq.srqn);
out:
	return ret;
}

STATIC S32 drv_ib_query_srq_cmd(struct ib_srq *ib_srq,
								struct ib_srq_attr *srq_attr)
{
	struct shca_ib_dev *dev = to_dev(ib_srq->device);
	struct shca_ib_srq *srq = to_srq(ib_srq);
	struct shca_srq_ctx srq_ctx;
	S32 ret;

	memset(&srq_ctx, 0, sizeof(srq_ctx));
	ret = shca_icm_context_read(dev->core_dev, SHCA_CONTEXT_TYPE_SRQ,
								srq->core_srq.srqn, (VOID *)(&srq_ctx));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"(srqn:%#x)srq icm context read failed, errno:%d(%pe)\n",
			srq->core_srq.srqn, ret, ERR_PTR(ret));
		goto end;
	}
	srq_attr->srq_limit = srq_ctx.lwm;
	srq_attr->max_wr	= srq->core_srq.max_wqe_num_usr_cfg - 1;
	srq_attr->max_sge	= srq->core_srq.max_wqe_data_seg_usr_cfg;
end:
	return ret;
}

STATIC S32 drv_ib_modify_srq_cmd(struct ib_srq *ib_srq, U32 lwm)
{
	struct shca_ib_dev *dev = to_dev(ib_srq->device);
	struct shca_ib_srq *srq = to_srq(ib_srq);
	struct shca_srq_ctx srq_ctx;
	S32 ret;
	U32 srqn = srq->core_srq.srqn;

	drv_ib_cmr_trace_id_gen();
	memcpy(&srq_ctx, &srq->core_srq.srqc, sizeof(srq_ctx));

	srq_ctx.lwm = lwm;
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "(srqn:%#x) srqc raw data\n", srqn);
	LOG_DEBUG_DATA_DUMP(&srq_ctx, sizeof(srq_ctx), "srqc hex data\n");
	ret = shca_icm_context_modify(dev->core_dev, SHCA_CONTEXT_TYPE_SRQ, srqn,
								  (VOID *)(&srq_ctx));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"(srqn:%#x)srq icm context modify failed, errno:%d(%pe)\n",
			srqn, ret, ERR_PTR(ret));
		goto end;
	}
	memcpy(&srq->core_srq.srqc, &srq_ctx, sizeof(srq->core_srq.srqc));

end:
	return ret;
}

STATIC S32 drv_ib_init_srq_usr(struct shca_core_dev *core_dev, struct ib_udata *udata, struct shca_ib_srq *srq)
{
	S32 ret;
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	S32 best_page_cnt;
	S32 best_page_shift;
#else
	ULong page_size;
#endif
	struct shca_ib_create_srq usr_req;
#ifdef HAVE_DEVICE_OPS_CREATE_SRQ_HAS_PARAM_IBSRQ
	struct shca_ib_ucontext *ucontext =
		rdma_udata_to_drv_context(udata, struct shca_ib_ucontext, ibucontext);
#else
	struct shca_ib_ucontext *ucontext = to_sucontext(srq->ibsrq.uobject->context);
#endif

	memset(&usr_req, 0, sizeof(usr_req));

	ret = ib_copy_from_udata(&usr_req, udata, sizeof(usr_req));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"ib_copy_from_udata failed, udata len:%zu, expect:%zu, errno:%d(%pe)\n",
			udata->inlen, sizeof(usr_req), ret, ERR_PTR(ret));
		goto end;
	}

	if (usr_req.cqn == SHCA_INVALID_CQN)
		srq->cqn_vld = 0;
	else
		srq->cqn_vld = 1;
	srq->cqn = usr_req.cqn;
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "srq->cqn_vld(%#x) usr_req.cqn(%#x)\n", srq->cqn_vld, usr_req.cqn);
	drv_trace_id_set(usr_req.trace_id);

	srq->umem =
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE)
	ib_umem_get_peer(srq->ibsrq.device, usr_req.buf_addr,
								 srq->srq_buf_size, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
	ib_umem_get_peer(udata, usr_req.buf_addr, srq->srq_buf_size, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UCONTEXT)
	ib_umem_get(&ucontext->ibucontext, usr_req.buf_addr,
								 srq->srq_buf_size, 0, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA)
	ib_umem_get(udata, usr_req.buf_addr, srq->srq_buf_size, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_DEVICE)
	ib_umem_get(srq->ibsrq.device, usr_req.buf_addr, srq->srq_buf_size, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
	ib_umem_get(udata, usr_req.buf_addr, srq->srq_buf_size, 0, 0);
#else
#error NO IB_UMEM_GET MATCH
#endif

	if (IS_ERR(srq->umem)) {
		ret = PTR_ERR(srq->umem);
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"srq ib_umem_get failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}
#ifdef SHCA_SUPPORT_DEBUG
	drv_ib_umem_dump(core_dev, srq->umem);
#endif

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	drv_ib_cont_pages(srq->umem, usr_req.buf_addr,
						SHCA_CTX_BUF_PAGE_SHIFT_MAX,
						&best_page_shift, &best_page_cnt);
	srq->srq_buf_page_num = best_page_cnt;
	srq->srq_buf_page_size	= 1 << best_page_shift;
#else
	page_size = shca_umem_find_best_pgsz(srq->umem,
		SHCA_ADAPTER_PAGE_SHIFT, SHCA_CTX_BUF_PAGE_SHIFT_MAX, 0);
	if (!page_size || (page_size > SHCA_CTX_BUF_PAGE_SIZE_MAX)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"srq get page size failed, bufaddr %#lx, page_size = %lu, errno:%d(%pe)\n",
			srq->umem->address, page_size, ret, ERR_PTR(ret));
		goto umem_release;
	}

	srq->srq_buf_page_num = ib_umem_num_dma_blocks(srq->umem, page_size);
	srq->srq_buf_page_size	= page_size;
#endif

	ret = shca_drv_ib_db_map_user(ucontext,
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA) || defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA) || \
defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
								udata,
#endif
								  usr_req.db_addr, &srq->db);
	if (ret)
		goto umem_release;

	goto end;

umem_release:
	ib_umem_release(srq->umem);
end:
	return ret;
}

STATIC S32 drv_ib_init_srq_kernel(struct shca_core_dev *core_dev, struct shca_ib_srq *srq)
{
	S32 ret;

	ret = shca_drv_ib_db_alloc(core_dev, &srq->db);
	if (ret)
		goto end;

	ret = shca_drv_core_frag_buf_alloc_node(core_dev, srq->srq_buf_size,
											&srq->buf,
											core_dev->priv.numa_node);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"shca_drv_core_frag_buf_alloc_node fail, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_db_free;
	}

	shca_drv_core_init_fbc(srq->buf.frags, srq->core_srq.wqe_shift,
						   ilog2(srq->core_srq.max_wqe_num_usr_cfg), &srq->fbc);

	srq->srq_buf_page_num = srq->buf.npages;
	srq->head = 0;
	srq->tail = 0;
	srq->cur  = 0;

	srq->cqn_vld = 0;
	srq->cqn = SHCA_INVALID_CQN;

	srq->wrid = kvmalloc_array(srq->core_srq.max_wqe_num_usr_cfg, sizeof(U64),
							   GFP_KERNEL);
	if (!srq->wrid) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"wrid kvmalloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_buf_free;
	}

	srq->wc_buf.wc = kvmalloc_array(srq->core_srq.max_wqe_num_usr_cfg, sizeof(*srq->wc_buf.wc), GFP_KERNEL);
	if (!srq->wc_buf.wc) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "srq wc buf kvmalloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_wrid_free;
	}
	memset(srq->wc_buf.wc, 0, srq->core_srq.max_wqe_num_usr_cfg * sizeof(*srq->wc_buf.wc));
	srq->wc_buf.next = 0;
	srq->wc_buf.cached_last_index = 0;
	srq->wc_buf.cached_wc = 0;

	goto end;

err_wrid_free:
	kvfree(srq->wrid);
	srq->wrid = NULL;
err_buf_free:
	shca_drv_core_frag_buf_free(core_dev, &srq->buf);
err_db_free:
	shca_drv_ib_db_free(core_dev, &srq->db);
end:
	return ret;
}

STATIC S32 drv_ib_init_srq(struct shca_core_dev *core_dev, struct ib_srq_init_attr *init_attr,
						   struct ib_udata *udata, struct shca_ib_srq *srq)
{
	size_t wqe_size;
	S32 ret = 0;

	mutex_init(&srq->mutex);

	spin_lock_init(&srq->lock);

	srq->core_srq.max_wqe_num_usr_cfg =
		roundup_pow_of_two(init_attr->attr.max_wr + 1);
	srq->core_srq.max_wqe_data_seg_usr_cfg = init_attr->attr.max_sge;

	wqe_size = srq->core_srq.max_wqe_data_seg_usr_cfg *
			   sizeof(struct shca_wqe_data_seg);

	wqe_size = (size_t)SHCA_MAX(MIN_WQE_SIZE, roundup_pow_of_two(wqe_size));

	srq->core_srq.max_wqe_data_seg =
		wqe_size / sizeof(struct shca_wqe_data_seg);

	srq->core_srq.wqe_shift = ilog2(wqe_size);

	srq->srq_buf_size = srq->core_srq.max_wqe_num_usr_cfg * wqe_size;
	DRV_IB_BUF_ALIGN(srq->srq_buf_size, SHCA_ALIGN_256);
	if (srq->srq_buf_size > SHCA_SRQ_BUFFER_MAX) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"srq buf inval, wqe num(%d), wqe sz(%zu)>max(%u), errno:%d(%pe)\n",
			srq->core_srq.max_wqe_num_usr_cfg,
			wqe_size, SHCA_SRQ_BUFFER_MAX, ret, ERR_PTR(ret));
		goto end;
	}

	srq->core_srq.max_wqe_num_usr_cfg = srq->srq_buf_size / wqe_size;

	if (udata) {
		ret = drv_ib_init_srq_usr(core_dev, udata, srq);
	} else {
		ret = drv_ib_init_srq_kernel(core_dev, srq);
	}
	if (ret)
		goto end;

	CMR_LOG_DEBUG(
		DEV_BDF(core_dev),
		"max_wqe_data_seg_usr_cfg:%zu, wqe_size:%zu, max_wqe_data_seg:%zu, srq_buf_size:%zu, max_wqe_num_usr_cfg:%d\n",
		srq->core_srq.max_wqe_data_seg_usr_cfg, wqe_size,
		srq->core_srq.max_wqe_data_seg, srq->srq_buf_size,
		srq->core_srq.max_wqe_num_usr_cfg);

end:
	return ret;
}

STATIC S32 drv_ib_set_pas_usr(struct shca_ib_dev *dev, struct shca_ib_srq *srq,
							  struct shca_srq_ctx *srq_ctx, U64 **pas)
{
	S32 ret	= 0;
	ULong pas_size;

	srq_ctx->log_page_size = order_base_2(srq->srq_buf_page_size);
	pas_size = srq->srq_buf_page_num * sizeof(U64);
	*pas = kvzalloc(pas_size, GFP_KERNEL);
	if (!(*pas)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"pas kvzalloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	shca_ib_populate_pas(dev, srq->umem, order_base_2(srq->srq_buf_page_size), *pas);
#else
	drv_ib_calculate_pbl(srq->umem, srq->srq_buf_page_size, *pas);
#endif

end:
	return ret;
}

STATIC S32 drv_ib_set_pas_kernel(struct shca_core_dev *core_dev, struct shca_ib_srq *srq,
								 struct shca_srq_ctx *srq_ctx, U64 **pas)
{
	S32 ret = 0;

	*pas = kvcalloc(srq->srq_buf_page_num, sizeof(U64), GFP_KERNEL);
	if (!(*pas)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"pas kvcalloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}
	shca_drv_core_fill_page_frag_array(&srq->buf, *pas);
	srq_ctx->log_page_size = srq->buf.page_shift;
end:
	return ret;
}

STATIC S32 drv_ib_set_srq_context(struct shca_ib_dev *dev, struct ib_srq *ib_srq, struct ib_udata *udata,
								  struct shca_srq_ctx *srq_ctx, U64 **pas)
{
	struct shca_ib_srq *srq = to_srq(ib_srq);
	S32 ret					= 0;
	U32 invalid_cqn = SHCA_INVALID_CQN;

	srq_ctx->log_srq_size = ilog2(srq->core_srq.max_wqe_num_usr_cfg);
	srq_ctx->log_srq_stride =
		srq->core_srq.wqe_shift - LOG_WQE_TO_LOG_SRQ_STRIDE;

	srq_ctx->pd		  = to_spd(ib_srq->pd)->pdn;
	srq_ctx->dbr_addr = srq->db.dma;
	srq_ctx->srq_cq_vld = srq->cqn_vld;
	if (udata) {
		srq_ctx->cqn = srq->cqn;
		ret = drv_ib_set_pas_usr(dev, srq, srq_ctx, pas);
	} else {
		srq_ctx->cqn = invalid_cqn;
		ret = drv_ib_set_pas_kernel(dev->core_dev, srq, srq_ctx, pas);
	}
	return ret;
}

#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_HAS_PARAM_UDATA
STATIC VOID drv_ib_free_srq_user(struct shca_ib_srq *srq,
								 struct ib_udata *udata)
#else
STATIC VOID drv_ib_free_srq_user(struct shca_ib_srq *srq,
								 struct ib_ucontext *context)
#endif
{
#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_HAS_PARAM_UDATA
	struct shca_ib_ucontext *ucontext =
		rdma_udata_to_drv_context(udata, struct shca_ib_ucontext, ibucontext);
#else
		struct shca_ib_ucontext *ucontext = to_sucontext(context);
#endif

	shca_drv_ib_db_unmap_user(ucontext, &srq->db);
	ib_umem_release(srq->umem);
}

STATIC VOID drv_ib_free_srq_kernel(struct shca_ib_dev *dev,
								   struct shca_ib_srq *srq)
{
	kvfree(srq->wrid);
	srq->wrid = NULL;
	shca_drv_core_frag_buf_free(dev->core_dev, &srq->buf);
	shca_drv_ib_db_free(dev->core_dev, &srq->db);
	kvfree(srq->wc_buf.wc);
	srq->wc_buf.wc = NULL;
}

STATIC void drv_ib_srq_event(struct shca_core_srq *srq,
							 enum drv_core_events_type type)
{
	struct ib_event event;
	struct ib_srq *ibsrq =
		&container_of(srq, struct shca_ib_srq, core_srq)->ibsrq;

	if (ibsrq->event_handler) {
		event.device	  = ibsrq->device;
		event.element.srq = ibsrq;
		switch (type) {
		case SHCA_EVENT_TYPE_SRQ_RQ_LIMIT:
			event.event = IB_EVENT_SRQ_LIMIT_REACHED;
			break;
		default:
			CMR_LOG_DEBUG(DEV_BDF(to_dev(ibsrq->device)->core_dev),
						 "Unexpected event type %d on SRQ %#x\n", type,
						 srq->srqn);
			goto out;
		}
		ibsrq->event_handler(&event, ibsrq->srq_context);
	}

out:
	return;
}

#ifdef HAVE_DEVICE_OPS_CREATE_SRQ_HAS_PARAM_IBSRQ
S32 shca_ib_create_srq(struct ib_srq *ib_srq,
					   struct ib_srq_init_attr *srq_init_attr,
					   struct ib_udata *udata)
{
	struct shca_ib_dev *dev = to_dev(ib_srq->device);
	struct shca_ib_srq *srq = to_srq(ib_srq);
	struct shca_srq_ctx srq_ctx;
	struct shca_ib_create_srq_resp resp;
	struct shca_core_dev *core_dev = dev->core_dev;
	U32 max_srq_wqes			 = 1 << SHCA_CAP_GEN(core_dev, log_max_srq_sz);
	struct shca_srq_table *table = &dev->srq_table;
	U64 *pas					 = NULL;
	S32 ret;
	U32 srqn = SHCA_INVAL_SRQN;

	if (!udata)
		drv_ib_cmr_trace_id_gen();
	else
		drv_ib_cmr_trace_id_clear();

	memset(&srq_ctx, 0, sizeof(srq_ctx));
	memset(&resp, 0, sizeof(resp));
	if (srq_init_attr->srq_type != IB_SRQT_BASIC) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "srq_type invalid, srq_type:%u, errno:%d(%pe)\n",
			srq_init_attr->srq_type, ret, ERR_PTR(ret));
		goto end;
	}

	if (srq_init_attr->attr.max_wr >= max_srq_wqes) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"max_wr invalid, max_wr:%u, max_srq_wqes:%u, errno:%d(%pe)\n",
			srq_init_attr->attr.max_wr, max_srq_wqes, ret, ERR_PTR(ret));
		goto end;
	}

	if (srq_init_attr->attr.max_sge > MAX_SGE_NUM) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "max_sge invalid, max_sge:%u, dev_max_sge:%u, errno:%d(%pe)\n",
			srq_init_attr->attr.max_sge, MAX_SGE_NUM, ret, ERR_PTR(ret));
		goto end;
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "srq attr usr cfg: max_wr(%u) max_sge(%u)\n",
				 srq_init_attr->attr.max_wr, srq_init_attr->attr.max_sge);

	ret = drv_ib_init_srq(core_dev, srq_init_attr, udata, srq);
	if (ret)
		goto end;
	ret = drv_ib_set_srq_context(dev, ib_srq, udata, &srq_ctx, &pas);
	if (ret)
		goto end;

	ret = drv_ib_create_srq_cmd(core_dev, pas, ib_srq, &srq_ctx);
	if (ret)
		goto err_free_srq;
	srqn = srq->core_srq.srqn;

	refcount_set(&srq->core_srq.common.refcount, 1);
	init_completion(&srq->core_srq.common.free);
	ret = xa_err(xa_store_irq(&table->array, srqn, &srq->core_srq, GFP_KERNEL));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(srqn:%#x)xa store irq failed, errno:%d(%pe)\n",
			srqn, ret, ERR_PTR(ret));
		goto err_destroy_srq;
	}

	srq->core_srq.event = drv_ib_srq_event;

	if (udata) {
		resp.srqn = srqn;
		ret = ib_copy_to_udata(udata, &resp, sizeof(resp));
		if (ret) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"(srqn:%#x)ib copy to udata failed, errno:%d(%pe)\n",
				srqn, ret, ERR_PTR(ret));
			goto err_destroy_srq;
		}
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_SRQ_USER, CMR_RSC_CNT_OPT_TYPE_ADD,
			CMR_RSC_USER_SIZE_SRQ+sizeof(*srq), srq->umem->length,
			srq->srq_buf_page_num);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_SRQ,
									  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*srq),
									  srq->buf.size, srq->srq_buf_page_num);
	}
	drv_ib_srq_debugfs_add(core_dev, &srq->core_srq);

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(srqn:%#x) create success, cqn_vld:%d  cqn:%#x, ret:%d\n",
				  srqn, srq->cqn_vld, srq->cqn, ret);
	goto end;
err_destroy_srq:
	drv_ib_destroy_srq_cmd(core_dev, ib_srq);
err_free_srq:
	if (udata) {
		drv_ib_free_srq_user(srq, udata);
	} else {
		drv_ib_free_srq_kernel(dev, srq);
	}
end:
	if (pas) {
		kvfree(pas);
		pas = NULL;
	}

	return ret;
}

#else
struct ib_srq *shca_ib_create_srq(struct ib_pd *pd,
				  struct ib_srq_init_attr *srq_init_attr,
				  struct ib_udata *udata)
{
	struct shca_ib_dev *dev = to_dev(pd->device);
	struct shca_ib_srq *srq = NULL;
	struct shca_srq_ctx srq_ctx;
	struct shca_ib_create_srq_resp resp;
	struct shca_core_dev *core_dev = dev->core_dev;
	U32 max_srq_wqes			 = 1 << SHCA_CAP_GEN(core_dev, log_max_srq_sz);
	struct shca_srq_table *table = &dev->srq_table;
	U64 *pas					 = NULL;
	S32 ret;
	U32 srqn = SHCA_INVAL_SRQN;

	if (!udata)
		drv_ib_cmr_trace_id_gen();
	else
		drv_ib_cmr_trace_id_clear();

	srq = kzalloc(sizeof(*srq), GFP_KERNEL);
	if (!srq) {
		ret = -ENOMEM;
		goto end;
	}

	memset(&srq_ctx, 0, sizeof(srq_ctx));
	memset(&resp, 0, sizeof(resp));
	if (srq_init_attr->srq_type != IB_SRQT_BASIC) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "srq_type invalid, srq_type:%u, errno:%d(%pe)\n",
			srq_init_attr->srq_type, ret, ERR_PTR(ret));
		goto free_srq;
	}

	if (srq_init_attr->attr.max_wr >= max_srq_wqes) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"max_wr invalid, max_wr:%u, max_srq_wqes:%u, errno:%d(%pe)\n",
			srq_init_attr->attr.max_wr, max_srq_wqes, ret, ERR_PTR(ret));
		goto free_srq;
	}

	if (srq_init_attr->attr.max_sge > MAX_SGE_NUM) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev), "max_sge invalid, max_sge:%u, dev_max_sge:%u, errno:%d(%pe)\n",
			srq_init_attr->attr.max_sge, MAX_SGE_NUM, ret, ERR_PTR(ret));
		goto free_srq;
	}

	CMR_LOG_DEBUG(DEV_BDF(core_dev),
				 "srq attr usr cfg: max_wr(%u) max_sge(%u)\n",
				 srq_init_attr->attr.max_wr, srq_init_attr->attr.max_sge);

	srq->ibsrq.uobject = pd->uobject;

	ret = drv_ib_init_srq(core_dev, srq_init_attr, udata, srq);
	if (ret)
		goto free_srq;

	srq->ibsrq.pd = pd;
	ret = drv_ib_set_srq_context(dev, &srq->ibsrq, udata, &srq_ctx, &pas);
	if (ret)
		goto free_srq;

	ret = drv_ib_create_srq_cmd(core_dev, pas, &srq->ibsrq, &srq_ctx);
	if (ret)
		goto err_free_srq;
	srqn = srq->core_srq.srqn;

	refcount_set(&srq->core_srq.common.refcount, 1);
	init_completion(&srq->core_srq.common.free);
	ret = xa_err(xa_store_irq(&table->array, srqn, &srq->core_srq, GFP_KERNEL));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"(srqn:%#x)xa store irq failed, errno:%d(%pe)\n",
			srqn, ret, ERR_PTR(ret));
		goto err_destroy_srq;
	}

	srq->core_srq.event = drv_ib_srq_event;

	if (udata) {
		resp.srqn = srqn;
		ret = ib_copy_to_udata(udata, &resp, sizeof(resp));
		if (ret) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"(srqn:%#x)ib copy to udata failed, errno:%d(%pe)\n",
				srqn, ret, ERR_PTR(ret));
			goto err_destroy_srq;
		}
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_SRQ_USER, CMR_RSC_CNT_OPT_TYPE_ADD,
			CMR_RSC_USER_SIZE_SRQ+sizeof(*srq), srq->umem->length,
			srq->srq_buf_page_num);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_SRQ,
									  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*srq),
									  srq->buf.size, srq->srq_buf_page_num);
	}
	drv_ib_srq_debugfs_add(core_dev, &srq->core_srq);

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "(srqn:%#x) create success, cqn_vld:%d  cqn:%#x, ret:%d\n",
				  srqn, srq->cqn_vld, srq->cqn, ret);
	goto end;
err_destroy_srq:
	drv_ib_destroy_srq_cmd(core_dev, &srq->ibsrq);
err_free_srq:
	if (udata) {
		drv_ib_free_srq_user(srq, pd->uobject->context);
	} else {
		drv_ib_free_srq_kernel(dev, srq);
	}
free_srq:
	kfree(srq);
	srq = NULL;
end:
	if (pas) {
		kvfree(pas);
		pas = NULL;
	}

	return (ret == 0) ? &srq->ibsrq : ERR_PTR(ret);
}

#endif
 #ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_RETURN_INT
S32 shca_ib_destroy_srq(struct ib_srq *ib_srq, struct ib_udata *udata)
#else
VOID shca_ib_destroy_srq(struct ib_srq *ib_srq, struct ib_udata *udata)
#endif
#else
S32 shca_ib_destroy_srq(struct ib_srq *ib_srq)
#endif
{
	struct shca_ib_dev *dev = to_dev(ib_srq->device);
	struct shca_ib_srq *srq = to_srq(ib_srq);
	struct shca_core_srq *tmp_core_srq;
	struct shca_srq_table *table = &dev->srq_table;
	S32 ret						 = 0;
	U32 srqn					 = srq->core_srq.srqn;

	drv_ib_cmr_trace_id_gen();

	tmp_core_srq =
		xa_cmpxchg_irq(&table->array, srqn, &srq->core_srq, XA_ZERO_ENTRY, 0);
	if (WARN_ON(tmp_core_srq != &srq->core_srq)) {
		ret = xa_err(tmp_core_srq) ? xa_err(tmp_core_srq) : -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"(srqn:%#x)xa_cmpxchg_irq failed, errno:%d(%pe)\n", srqn, ret, ERR_PTR(ret));
		goto end;
	}

	ret = drv_ib_destroy_srq_cmd(dev->core_dev, ib_srq);
	if (unlikely(ret)) {
		xa_cmpxchg_irq(&table->array, srqn, XA_ZERO_ENTRY, &srq->core_srq, 0);
		goto end;
	}

	drv_ib_srq_debugfs_delete(dev->core_dev, &srq->core_srq);

	xa_erase_irq(&table->array, srqn);
	drv_ib_core_put_rsc(&srq->core_srq.common);
	wait_for_completion(&srq->core_srq.common.free);

#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_HAS_PARAM_UDATA
	if (udata) {
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_SRQ_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
			CMR_RSC_USER_SIZE_SRQ+sizeof(*srq), srq->umem->length,
			srq->srq_buf_page_num);
		drv_ib_free_srq_user(srq, udata);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_SRQ,
									  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*srq),
									  srq->buf.size, srq->srq_buf_page_num);
		drv_ib_free_srq_kernel(dev, srq);
	}
#else
	if (ib_srq->uobject) {
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_SRQ_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
			CMR_RSC_USER_SIZE_SRQ+sizeof(*srq), srq->umem->length,
			srq->srq_buf_page_num);
		drv_ib_free_srq_user(srq, ib_srq->uobject->context);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_SRQ,
									  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*srq),
									  srq->buf.size, srq->srq_buf_page_num);
		drv_ib_free_srq_kernel(dev, srq);
	}
#endif

#ifndef HAVE_DEVICE_OPS_CREATE_SRQ_HAS_PARAM_IBSRQ
	kfree(srq);
	srq = NULL;
#endif

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "(srqn:%#x) destroy success\n", srqn);
end:
#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_RETURN_INT
	return ret;
#else
	return;
#endif
#else
	return ret;
#endif

}

S32 shca_ib_query_srq(struct ib_srq *ib_srq, struct ib_srq_attr *srq_attr)
{
	drv_ib_cmr_trace_id_gen();
	return drv_ib_query_srq_cmd(ib_srq, srq_attr);
}

S32 shca_ib_modify_srq(struct ib_srq *ib_srq, struct ib_srq_attr *attr,
					   enum ib_srq_attr_mask attr_mask, struct ib_udata *udata)
{
	S32 ret = 0;
	struct shca_ib_modify_srq usr_req;
	struct shca_ib_srq *srq		   = to_srq(ib_srq);
	struct shca_core_dev *core_dev = to_dev(ib_srq->device)->core_dev;
	U32 srqn = srq->core_srq.srqn;

	if (!udata) {
		drv_ib_cmr_trace_id_gen();
	} else {
		memset(&usr_req, 0, sizeof(usr_req));

		ret = ib_copy_from_udata(&usr_req, udata, sizeof(usr_req));
		if (ret) {
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"srqn:%#x, ib_copy_from_udata failed, errno:%d(%pe)\n", srqn, ret, ERR_PTR(ret));
			goto end;
		}
		drv_trace_id_set(usr_req.trace_id);
	}

	if (attr_mask & IB_SRQ_MAX_WR) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"srqn:%#x, attr_mask is illegal, mask:%#x, errno:%d(%pe)\n",
			srqn, attr_mask, ret, ERR_PTR(ret));
		goto end;
	}

	if (attr_mask & IB_SRQ_LIMIT) {
		if (attr->srq_limit >= (U32)srq->core_srq.max_wqe_num_usr_cfg) {
			ret = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(core_dev),
				"srqn:%#x, srq_limit(%u) >= max_wr(%d), errno:%d(%pe)\n",
				srq->core_srq.srqn, attr->srq_limit,
				srq->core_srq.max_wqe_num_usr_cfg, ret, ERR_PTR(ret));
			goto end;
		}

		mutex_lock(&srq->mutex);
		ret = drv_ib_modify_srq_cmd(ib_srq, attr->srq_limit);
		mutex_unlock(&srq->mutex);
	}
end:
	return ret;
}

S32 drv_ib_srq_event_notifier(struct notifier_block *nb, ULong type, void *data)
{
	struct shca_srq_table *table = container_of(nb, struct shca_srq_table, nb);
	struct shca_drv_core_eqe *eqe;
	struct shca_core_srq *srq;
	U32 srqn;
	S32 ret = NOTIFY_OK;
	struct shca_core_dev *core_dev =
		container_of(table, struct shca_ib_dev, srq_table)->core_dev;

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "srq event type:%#lx\n", type);
	if (type != SHCA_EVENT_TYPE_SRQ_RQ_LIMIT) {
		ret = NOTIFY_DONE;
		goto end;
	}

	eqe = data;
	srqn = eqe->data.qp_srq.qp_srq_n & QP_SRQ_NUM_VALID_WIDTH;
	CMR_LOG_DEBUG(DEV_BDF(core_dev), "srq event srqn:%#x\n", srqn);

	xa_lock(&table->array);
	srq = xa_load(&table->array, srqn);
	if (srq) {
		refcount_inc(&srq->common.refcount);
	} else {
		ret = NOTIFY_OK;
		CMR_LOG_WARN(DEV_BDF(core_dev), "xa_load srq fail, srqn:%#x\n", srqn);
		goto get_core_srq_error;
	}
	xa_unlock(&table->array);

	srq->event(srq, eqe->type);
	drv_ib_core_put_rsc(&srq->common);

	goto end;

get_core_srq_error:
	xa_unlock(&table->array);
end:
	return ret;
}
