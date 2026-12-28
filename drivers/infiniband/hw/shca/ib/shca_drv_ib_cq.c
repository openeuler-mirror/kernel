// SPDX-License-Identifier: GPL-2.0-only

#include <rdma/uverbs_ioctl.h>
#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/jiffies.h>
#include "shca_define.h"
#include "shca_ifc.h"
#include "cmr/shca_ib_abi.h"
#include "shca_drv_log.h"
#include "shca_drv_cq.h"
#include "shca_drv_ib.h"
#include "shca_drv_inject.h"
#include "shca_drv_ib_poll.h"
#include "shca_traceid.h"
#include "shca_drv_ib_post.h"

#define DRV_CQE_INIT_OPCODE			 (0xF)
#define DRV_CQE_OPCODE_DCTN_MASK	 (0xFFFFFF)

#ifdef SHCA_SUPPORT_POLLING_CQE
int g_poll_cqe_time = 50;
module_param_named(poll_cqe_mode, g_poll_cqe_time, int, 0400);
MODULE_PARM_DESC(poll_cqe_mode, "poll cqe mode work around");
#endif

#if (defined SHCA_SUPPORT_OFED) || (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)) \
	|| (defined SHCA_HAVE_SG_APPEND_TABLE)
void drv_ib_calculate_pbl(struct ib_umem *umem, size_t page_sz, U64 *pbl)
{
	struct ib_block_iter biter;

	rdma_umem_for_each_dma_block(umem, &biter, page_sz) {
		*pbl = rdma_block_iter_dma_address(&biter);
		pbl++;
	}
}
#endif

STATIC void drv_ib_free_cq_buf(struct shca_ib_dev *dev,
							   struct drv_ib_cq_buf *buf)
{
	shca_drv_core_frag_buf_free(dev->core_dev, &buf->frag_buf);
}

STATIC S32 drv_ib_alloc_cq_frag_buf(struct shca_ib_dev *dev,
									struct drv_ib_cq_buf *buf, S32 nent,
									S32 cqe_size)
{
	S32 ret;
	struct shca_frag_buf *frag_buf = &buf->frag_buf;
	U8 log_wq_stride			   = ilog2(cqe_size);
	U8 log_wq_sz				   = ilog2(cqe_size);

	ret = shca_drv_core_frag_buf_alloc_node(dev->core_dev, nent * cqe_size,
											frag_buf,
											dev->core_dev->priv.numa_node);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"cq alloc frag buf failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

	shca_drv_core_init_fbc(frag_buf->frags, log_wq_stride, log_wq_sz,
						   &buf->fbc);

	buf->cqe_size = cqe_size;
	buf->nent	  = nent;
end:
	return ret;
}

STATIC void drv_ib_cq_comp(struct shca_drv_core_cq *cq,
						   struct shca_drv_core_eqe *eqe)
{
	struct ib_cq *ibcq = &to_sibcq(cq)->ibcq;

	(void)eqe;

	if (ibcq && ibcq->comp_handler) {
		cq->prev_ci = cq->cons_index;
		ibcq->comp_handler(ibcq, ibcq->cq_context);
	}
}

STATIC void drv_ib_cq_event(struct shca_drv_core_cq *cq_in,
							enum drv_core_events_type type)
{
	struct shca_ib_cq *cq	= container_of(cq_in, struct shca_ib_cq, scq);
	struct shca_ib_dev *dev = to_dev(cq->ibcq.device);
	struct ib_cq *ibcq;
	struct ib_event event;

	if (type != SHCA_EVENT_TYPE_CQ_ERR)
		goto end;

	ibcq = &cq->ibcq;

	if (ibcq->event_handler) {
		event.device	 = &dev->ib_dev;
		event.event		 = IB_EVENT_CQ_ERR;
		event.element.cq = ibcq;
		ibcq->event_handler(&event, ibcq->cq_context);
	}

end:
	return;
}

STATIC BOOL drv_ib_param_is_illegal(struct shca_ib_dev *dev, struct shca_ib_create_cq *ucmd)
{
	BOOL is_illegal = SHCA_FALSE;

	if ((ucmd->flags & ~(SHCA_IB_CREATE_CQ_FLAGS_UAR_PAGE_INDEX |
						 SHCA_IB_CREATE_CQ_FLAGS_REAL_TIME_TS |
						 SHCA_IB_CREATE_CQ_FLAGS_EMPTY_IGNORE))) {
		is_illegal = SHCA_TRUE;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"create cq cmd flags invalid, flags %u\n", ucmd->flags);
		goto end;
	}

	if ((ucmd->cqe_size != SHCA_CQE_SIZE) || ucmd->reserved0 ||
		ucmd->reserved1) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"create cq cmd parameters invalid, cqesz:%u, rsv0:%u, rsv1:%u\n",
			ucmd->cqe_size, ucmd->reserved0, ucmd->reserved1);
		is_illegal = SHCA_TRUE;
	}

end:
	return is_illegal;
}

#if defined(HAVE_DEVICE_OPS_CREATE_CQ_HAS_PARAM_IBCQ)
STATIC S32 drv_ib_create_cq_user(struct shca_ib_dev *dev,
								 struct ib_udata *udata, struct shca_ib_cq *cq,
								 struct drv_core_create_cq **in, S32 *index)
#else
STATIC S32 drv_ib_create_cq_user(struct shca_ib_dev *dev,
								 struct ib_ucontext *ibucontext,
								 struct ib_udata *udata, struct shca_ib_cq *cq,
								 struct drv_core_create_cq **in, S32 *index)
#endif
{
	S32 ret;
	U32 ncont;
	ULong page_size;
	size_t ucmdlen;
	U32 cqe_count;
	U32 st_mode = 0;
	S32 cpu_id = 0;
	struct drv_core_soft_cqc *cq_ctx;
	struct shca_ib_create_cq ucmd;
	struct shca_ib_ucontext *ctx;
	U8 prefered_pa = SHCA_CAP_GEN(dev->core_dev, prefered_pa);
	U32 pgsz_shift_max;
#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	S32 best_page_cnt;
	S32 best_page_shift;
#endif

#if defined(HAVE_DEVICE_OPS_CREATE_CQ_HAS_PARAM_IBCQ)
	ctx = rdma_udata_to_drv_context(udata, struct shca_ib_ucontext, ibucontext);
#else
	ctx = to_sucontext(ibucontext);
#endif
	ucmdlen = min(udata->inlen, sizeof(ucmd));
	if (ucmdlen < offsetof(struct shca_ib_create_cq, trace_id)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"create cq ucmdlen invalid, len:%zu, expect:%zu, errno:%d(%pe)\n", ucmdlen,
			offsetof(struct shca_ib_create_cq, trace_id), ret, ERR_PTR(ret));
		goto end;
	}

	memset(&ucmd, 0, sizeof(ucmd));
	if (ib_copy_from_udata(&ucmd, udata, ucmdlen)) {
		ret = -EFAULT;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"create cq ib_copy_from_udata failed, len:%zu, expect:%zu, errno:%d(%pe)\n", ucmdlen,
			offsetof(struct shca_ib_create_cq, trace_id), ret, ERR_PTR(ret));
		goto end;
	}

	if (drv_ib_param_is_illegal(dev, &ucmd)) {
		ret = -EFAULT;
		goto end;
	}

	drv_trace_id_set(ucmd.trace_id);

	cqe_count = cq->ibcq.cqe + 1;

	cq->buf.umem =
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_DEVICE)
		ib_umem_get_peer(&dev->ib_dev, ucmd.buf_addr, cqe_count * ucmd.cqe_size,
						 IB_ACCESS_LOCAL_WRITE, 0);
#elif defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA)
		ib_umem_get_peer(udata, ucmd.buf_addr, cqe_count * ucmd.cqe_size,
						 IB_ACCESS_LOCAL_WRITE, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UCONTEXT)
		ib_umem_get(&ctx->ibucontext, ucmd.buf_addr, cqe_count * ucmd.cqe_size,
						 IB_ACCESS_LOCAL_WRITE, 0);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA)
		ib_umem_get(udata, ucmd.buf_addr, cqe_count * ucmd.cqe_size,
						 IB_ACCESS_LOCAL_WRITE);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_DEVICE)
		ib_umem_get(&dev->ib_dev, ucmd.buf_addr, cqe_count * ucmd.cqe_size,
						 IB_ACCESS_LOCAL_WRITE);
#elif defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
		ib_umem_get(udata, ucmd.buf_addr, cqe_count * ucmd.cqe_size,
						 IB_ACCESS_LOCAL_WRITE, 0);
#else
#error NO IB_UMEM_GET MATCH
#endif
	if (IS_ERR(cq->buf.umem)) {
		ret = PTR_ERR(cq->buf.umem);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"cq ib_umem_get failed, bufaddr %#llx, entrys %u, errno:%d(%pe)\n",
			ucmd.buf_addr, cqe_count, ret, ERR_PTR(ret));
		goto end;
	}

#ifdef SHCA_SUPPORT_DEBUG
	drv_ib_umem_dump(dev->core_dev, cq->buf.umem);
#endif
	if (prefered_pa)
		pgsz_shift_max = SHCA_CQ_BUF_PA_PAGE_SHIFT_MAX;
	else
		pgsz_shift_max = SHCA_CTX_BUF_PAGE_SHIFT_MAX;

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	drv_ib_cont_pages(cq->buf.umem, ucmd.buf_addr, pgsz_shift_max,
						&best_page_shift, &best_page_cnt);
	ncont = best_page_cnt;
	page_size = 1 << best_page_shift;
#else
	page_size = shca_umem_find_best_pgsz(cq->buf.umem,
		SHCA_ADAPTER_PAGE_SHIFT, pgsz_shift_max, 0);
	if (!page_size || (page_size > (1ull << pgsz_shift_max))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"cq get page size failed, bufaddr %#llx, page_size = %lu, errno:%d(%pe)\n",
			ucmd.buf_addr, page_size, ret, ERR_PTR(ret));
		goto err_umem;
	}

	ncont = ib_umem_num_dma_blocks(cq->buf.umem, page_size);
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
				 "cqe cnt %u addr %#llx, size %u, npages %zu, page_size %lu, ncont %u\n",
				 cqe_count, ucmd.buf_addr, cqe_count * ucmd.cqe_size,
				 ib_umem_num_pages(cq->buf.umem), page_size, ncont);

	if (prefered_pa && (ncont > SHCA_NUM_OF_PAGES_FOR_PA_MODE) && (page_size > SHCA_CTX_BUF_PAGE_SIZE_MAX)) {
		page_size = shca_umem_find_best_pgsz(cq->buf.umem,
			SHCA_ADAPTER_PAGE_SHIFT, SHCA_CTX_BUF_PAGE_SHIFT_MAX, 0);
		if (!page_size || (page_size > SHCA_CTX_BUF_PAGE_SIZE_MAX)) {
			ret = -EINVAL;
			CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
				"cq get page size failed, bufaddr %#llx, page_size = %lu, errno:%d(%pe)\n",
				ucmd.buf_addr, page_size, ret, ERR_PTR(ret));
			goto err_umem;
		}

		ncont = ib_umem_num_dma_blocks(cq->buf.umem, page_size);
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
					 "addr %#llx, size %u, npages %zu, page_size %lu, ncont %u\n",
					 ucmd.buf_addr, cqe_count * ucmd.cqe_size,
					 ib_umem_num_pages(cq->buf.umem), page_size, ncont);
	}
#endif
	ret = shca_drv_ib_db_map_user(ctx,
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA) || defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA) || \
defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
								  udata,
#endif
								ucmd.db_addr, &cq->db);
	if (ret)
		goto err_umem;

	*in = kvzalloc(sizeof(**in) + sizeof(U64) * ncont, GFP_KERNEL);
	if (!*in) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"user cqc pbl alloc failed, len:%lu, errno:%d(%pe)\n",
			sizeof(**in) + sizeof(U64) * ncont, ret, ERR_PTR(ret));
		goto err_db;
	}

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
		&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
	shca_ib_populate_pas(dev, cq->buf.umem, best_page_shift, (*in)->pbl);
#else
	drv_ib_calculate_pbl(cq->buf.umem, page_size, (*in)->pbl);
#endif

	cq_ctx = &(((*in)->ctx).scqc);
	cq_ctx->log_page_size = order_base_2(page_size);

	if (dev->core_dev->ido_enable == SHCA_TRUE)
		cq_ctx->pf_id = ucmd.pf_id;
	else
		cq_ctx->pf_id = SHCA_FUNC_ID_0;

	cq_ctx->empty_ignore = dev->core_dev->ceqe_mode;

	cq_ctx->TPH_en = shca_drv_core_is_tph_enable(dev->core_dev, ucmd.tph_en, &st_mode);
	if (cq_ctx->TPH_en) {
		if (st_mode != MODE_NO_ST)
			cpu_id	= TPH_GET_CPU();
		cq_ctx->TPH_Value = (cpu_id & INVALID_U8) | PH_DWHR << 8;
	}

	INJECT_START(dev->core_dev, "ib_cq_inv_flags", &ucmd.flags)
	INJECT_END
	if (ucmd.flags & SHCA_IB_CREATE_CQ_FLAGS_UAR_PAGE_INDEX) {
		*index = ucmd.uar_page_index;
	} else {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"flags invalid, uar not included, flags %hu, errno:%d(%pe)\n",
			ucmd.flags, ret, ERR_PTR(ret));
		goto err_cqb;
	}

	(*in)->pbl_count = ncont;
	goto end;

err_cqb:
	kvfree(*in);
	*in = NULL;

err_db:
	shca_drv_ib_db_unmap_user(ctx, &cq->db);

err_umem:
	ib_umem_release(cq->buf.umem);
	cq->buf.umem = NULL;
end:
	return ret;
}

#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_HAS_PARAM_UDATA
STATIC void drv_ib_destroy_cq_user(struct shca_ib_cq *cq,
								   struct ib_udata *udata)
#else
STATIC void drv_ib_destroy_cq_user(struct shca_ib_cq *cq, struct ib_ucontext *context)
#endif
{
#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_HAS_PARAM_UDATA
	struct shca_ib_ucontext *ctx =
		rdma_udata_to_drv_context(udata, struct shca_ib_ucontext, ibucontext);
#else
	struct shca_ib_ucontext *ctx = to_sucontext(context);
#endif
	shca_drv_ib_db_unmap_user(ctx, &cq->db);
	ib_umem_release(cq->buf.umem);
	cq->buf.umem = NULL;
}

STATIC void drv_ib_init_cq_frag_buf(struct drv_ib_cq_buf *buf)
{
	U32 i;
	struct shca_cqe64 *cqe = NULL;

	for (i = 0; i < buf->nent; i++) {
		cqe			= shca_drv_core_frag_buf_get_wqe(&buf->fbc, i);
		cqe->opcode = DRV_CQE_INIT_OPCODE;
	}
}

STATIC S32 drv_ib_create_cq_kernel(struct shca_ib_dev *dev,
								   struct shca_ib_cq *cq,
								   struct drv_core_create_cq **in, S32 *index)
{
	S32 ret;
	U32 cqe_count;
	U32 cpu_id = 0;
	U32 st_mode = 0;
	struct drv_core_soft_cqc *cq_ctx;

	ret = shca_drv_ib_db_alloc(dev->core_dev, &cq->db);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "cq dbr alloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

	cq->scq.set_ci_db = cq->db.db;
	cq->scq.arm_db	  = cq->db.db + 1;
	cq->scq.cqe_sz	  = SHCA_CQE_SIZE;

	cqe_count = cq->ibcq.cqe + 1;

	ret = drv_ib_alloc_cq_frag_buf(dev, &cq->buf, cqe_count, SHCA_CQE_SIZE);
	if (ret)
		goto err_db;

	drv_ib_init_cq_frag_buf(&cq->buf);

	*in = kvzalloc(sizeof(**in) + sizeof(U64) * cq->buf.frag_buf.npages,
				   GFP_KERNEL);
	if (!*in) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"kernel cqc pbl alloc failed, len:%lu, errno:%d(%pe)\n",
			sizeof(**in) + sizeof(U64) * cq->buf.frag_buf.npages, ret, ERR_PTR(ret));
		goto err_buf;
	}

	shca_drv_core_fill_page_frag_array(&cq->buf.frag_buf, (*in)->pbl);

	(*in)->pbl_count    = cq->buf.frag_buf.npages;
	*index = dev->core_dev->priv.uar->index;

	cq_ctx = &(((*in)->ctx).scqc);
	cq_ctx->log_page_size = cq->buf.frag_buf.page_shift;
	cq_ctx->TPH_en = shca_drv_core_is_tph_enable(
		dev->core_dev, SHCA_KERNEL_TPH_EN_DEFAULT, &st_mode);
	if (cq_ctx->TPH_en) {
		if (st_mode != MODE_NO_ST)
			cpu_id	= TPH_GET_CPU();
		cq_ctx->TPH_Value = (cpu_id & INVALID_U8) | PH_DWHR << 8;
	}

	cq_ctx->pf_id = SHCA_FUNC_ID_0;
	cq_ctx->empty_ignore = dev->core_dev->ceqe_mode;

	cq->cur_srq = NULL;

	ret = 0;
	goto end;

err_buf:
	drv_ib_free_cq_buf(dev, &cq->buf);

err_db:
	shca_drv_ib_db_free(dev->core_dev, &cq->db);

end:
	return ret;
}

STATIC void drv_ib_destroy_cq_kernel(struct shca_ib_dev *dev,
									 struct shca_ib_cq *cq)
{
#ifdef SHCA_SUPPORT_POLLING_CQE
	if (g_poll_cqe_time)
		del_timer_sync(&cq->timer);
#endif
	drv_ib_free_cq_buf(dev, &cq->buf);
	shca_drv_ib_db_free(dev->core_dev, &cq->db);
}

STATIC void drv_ib_notify_soft_wc_handler(struct work_struct *work)
{
	struct shca_ib_cq *cq = container_of(work, struct shca_ib_cq, notify_work);

	cq->ibcq.comp_handler(&cq->ibcq, cq->ibcq.cq_context);
}

#ifdef SHCA_SUPPORT_POLLING_CQE
S32 drv_ib_poll_has_cqe(struct shca_ib_cq *cq);

#if defined(SHCA_HAVE_TIMER_SETUP)
STATIC void drv_ib_poll_cq_timer(struct timer_list *t)
{
	struct shca_ib_cq *cq = from_timer(cq, t, timer);
#else
STATIC void drv_ib_poll_cq_timer(unsigned long ctx)
{
	struct shca_ib_cq *cq = (struct shca_ib_cq *)ctx;
#endif

	struct shca_drv_core_eqe eqe = {0};

	if (!cq) {
		CMR_LOG_ERROR(NULL, "invalid cq\n");
		goto end;
	}

	if (drv_ib_poll_has_cqe(cq)) {
		eqe.type		  = SHCA_EVENT_TYPE_COMP;
		eqe.data.comp.cqn = cq->scq.cqn;
		CMR_LOG_DEBUG(NULL, "has cqe %d eqe.data.comp.cqn %d\n", cq->ibcq.cqe,
				 eqe.data.comp.cqn);
		cq->scq.comp(&cq->scq, &eqe);
	}

	if (!timer_pending(&cq->timer))
		mod_timer(&cq->timer, jiffies + g_poll_cqe_time);
end:
	return;
}
#endif

#if defined(HAVE_DEVICE_OPS_CREATE_CQ_HAS_PARAM_IBCQ)
S32 shca_ib_create_cq(struct ib_cq *ibcq, const struct ib_cq_init_attr *attr,
#if defined(HAVE_DEVICE_OPS_CREATE_CQ_HAS_ATTRS)
					struct uverbs_attr_bundle *attrs)
#else
					struct ib_udata *udata)
#endif
{
	S32 entries;
	U32 vector;
	S32 idx = 0;
	S32 eqn;
	S32 ret;
	struct ib_device *ibdev;
	struct shca_ib_dev *dev;
	struct shca_ib_cq *cq;
	struct drv_core_create_cq *in = NULL;

#if defined(HAVE_DEVICE_OPS_CREATE_CQ_HAS_ATTRS)
	struct ib_udata *udata = &attrs->driver_udata;
#endif

	if (!udata)
		drv_ib_cmr_trace_id_gen();
	else
		drv_ib_cmr_trace_id_clear();

	if (!ibcq || !attr) {
		ret = -EINVAL;
		CMR_LOG_ERROR(NULL, "invalid param create cq, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

	ibdev	= ibcq->device;
	entries = attr->cqe;
	vector	= attr->comp_vector;
	dev		= to_dev(ibdev);
	cq		= to_scq(ibcq);

	INJECT_START(dev->core_dev, "ib_cq_attr_cq_size", &entries)
	INJECT_END

	if ((entries < 0) ||
		(entries > (1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz)))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"invalid cqe, entry:%#x, max_cq_sz:%#x, errno:%d(%pe)\n", entries,
			1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz), ret, ERR_PTR(ret));
		goto end;
	}

	if ((attr->flags & ~(IB_UVERBS_CQ_FLAGS_IGNORE_OVERRUN |
						 IB_UVERBS_CQ_FLAGS_TIMESTAMP_COMPLETION))) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"cq attr flags invalid, flags:%u, errno:%d(%pe)\n",
			attr->flags, ret, ERR_PTR(ret));
		goto end;
	}

	entries = roundup_pow_of_two(entries + 1);
	if (entries > (1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"invalid cqe, entry:%#x, max_cq_sz:%#x, errno:%d(%pe)\n", entries,
			(1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz)), ret, ERR_PTR(ret));
		goto end;
	}

	cq->ibcq.cqe = entries - 1;
	spin_lock_init(&cq->lock);
	cq->create_flags = attr->flags;
	INIT_LIST_HEAD(&cq->list_send_qp);
	INIT_LIST_HEAD(&cq->list_recv_qp);

	if (udata) {
		ret = drv_ib_create_cq_user(dev, udata, cq, &in, &idx);
		if (unlikely(ret))
			goto end;
	} else {
		ret = drv_ib_create_cq_kernel(dev, cq, &in, &idx);
		if (unlikely(ret))
			goto end;
		INIT_WORK(&cq->notify_work, drv_ib_notify_soft_wc_handler);
	}

	ret = shca_drv_core_vector2eqn(dev->core_dev, vector, &eqn,
								   in->ctx.scqc.pf_id);
	if (ret)
		goto err_cqb;

	cq->cqe_size			  = SHCA_CQE_SIZE;
	in->ctx.scqc.status		  = DRV_CQ_STATUS_OK;
	in->ctx.scqc.log_cq_size  = ilog2(entries);
	in->ctx.scqc.log_dbr_size = ilog2(entries / 2);
	in->ctx.scqc.c_eqn		  = eqn;
	in->ctx.scqc.dbr_addr	  = cq->db.dma;
	if (cq->create_flags & IB_UVERBS_CQ_FLAGS_IGNORE_OVERRUN)
		in->ctx.scqc.oi = 1;

	ret = shca_drv_core_create_cq(dev->core_dev, &cq->scq, in);
	if (ret)
		goto err_cqb;

	if (udata)
		cq->scq.tasklet_ctx.comp = drv_ib_cq_comp;
	else
		cq->scq.comp = drv_ib_cq_comp;

	cq->scq.event = drv_ib_cq_event;
	INIT_LIST_HEAD(&cq->wc_list);

	if (udata) {
		ret = ib_copy_to_udata(udata, &cq->scq.cqn, sizeof(U32));
		if (ret < 0) {
			CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "copy2user failed, cqn:%#x\n", cq->scq.cqn);
			goto err_cmd;
		}
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_CQ_USER, CMR_RSC_CNT_OPT_TYPE_ADD,
			CMR_RSC_USER_SIZE_CQ + sizeof(*cq),
			cq->buf.umem->length, cq->scq.pbl_count);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_CQ,
									  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*cq),
									  cq->buf.frag_buf.size, cq->scq.pbl_count);
	}

	kvfree(in);
	in = NULL;

#ifdef SHCA_SUPPORT_POLLING_CQE
	if (!udata && g_poll_cqe_time) {
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
					 "cq start poll cq, cqn:%#x\n", cq->scq.cqn);
#if defined(SHCA_HAVE_TIMER_SETUP)
		timer_setup(&cq->timer, drv_ib_poll_cq_timer, 0);
#else
		setup_timer(&cq->timer, drv_ib_poll_cq_timer, (unsigned long)cq);
#endif
		add_timer(&cq->timer);
	}
#endif
	goto end;

err_cmd:
	shca_drv_core_destroy_cq(dev->core_dev, &cq->scq);

err_cqb:
	kvfree(in);
	in = NULL;
	if (udata)
		drv_ib_destroy_cq_user(cq, udata);
	else
		drv_ib_destroy_cq_kernel(dev, cq);

end:
	return ret;
}
#else
struct ib_cq *shca_ib_create_cq(struct ib_device *ibdev, const struct ib_cq_init_attr *attr,
									struct ib_ucontext *ibucontext, struct ib_udata *udata)
{
	S32 entries;
	U32 vector;
	S32 idx = 0;
	S32 eqn;
	S32 ret;
	struct shca_ib_dev *dev;
	struct shca_ib_cq *cq;
	struct drv_core_create_cq *in = NULL;

	if (!udata)
		drv_ib_cmr_trace_id_gen();
	else
		drv_ib_cmr_trace_id_clear();

	if (!ibdev || !attr) {
		ret = -EINVAL;
		CMR_LOG_ERROR(NULL, "invalid param create cq, errno:%d(%pe), ibdev=%#llx, attr=%#llx\n",
			ret, ERR_PTR(ret), (u64)ibdev, (u64)attr);
		goto end;
	}

	entries = attr->cqe;
	vector	= attr->comp_vector;
	dev		= to_dev(ibdev);

	INJECT_START(dev->core_dev, "ib_cq_attr_cq_size", &entries)
	INJECT_END

	if ((entries < 0) ||
		(entries > (1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz)))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"invalid cqe, entry:%#x, max_cq_sz:%#x, errno:%d(%pe)\n", entries,
			1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz), ret, ERR_PTR(ret));
		goto end;
	}

	if ((attr->flags & ~(IB_UVERBS_CQ_FLAGS_IGNORE_OVERRUN |
						 IB_UVERBS_CQ_FLAGS_TIMESTAMP_COMPLETION))) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"cq attr flags invalid, flags:%u, errno:%d(%pe)\n",
			attr->flags, ret, ERR_PTR(ret));
		goto end;
	}

	entries = roundup_pow_of_two(entries + 1);
	if (entries > (1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz))) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"invalid cqe, entry:%#x, max_cq_sz:%#x, errno:%d(%pe)\n", entries,
			(1 << SHCA_CAP_GEN(dev->core_dev, log_max_cq_sz)), ret, ERR_PTR(ret));
		goto end;
	}

	cq = kzalloc(sizeof(*cq), GFP_KERNEL);
	if (!cq) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "cq kzalloc failed\n");
		goto end;
	}

	cq->ibcq.cqe = entries - 1;
	spin_lock_init(&cq->lock);
	cq->create_flags = attr->flags;
	INIT_LIST_HEAD(&cq->list_send_qp);
	INIT_LIST_HEAD(&cq->list_recv_qp);

	if (ibucontext) {
		ret = drv_ib_create_cq_user(dev, ibucontext, udata, cq, &in, &idx);
		if (unlikely(ret))
			goto free_cq;
	} else {
		ret = drv_ib_create_cq_kernel(dev, cq, &in, &idx);
		if (unlikely(ret))
			goto free_cq;
		INIT_WORK(&cq->notify_work, drv_ib_notify_soft_wc_handler);
	}

	ret = shca_drv_core_vector2eqn(dev->core_dev, vector, &eqn,
								   in->ctx.scqc.pf_id);
	if (ret)
		goto err_cqb;

	cq->cqe_size			  = SHCA_CQE_SIZE;
	in->ctx.scqc.status		  = DRV_CQ_STATUS_OK;
	in->ctx.scqc.log_cq_size  = ilog2(entries);
	in->ctx.scqc.log_dbr_size = ilog2(entries / 2);
	in->ctx.scqc.c_eqn		  = eqn;
	in->ctx.scqc.dbr_addr	  = cq->db.dma;
	if (cq->create_flags & IB_UVERBS_CQ_FLAGS_IGNORE_OVERRUN)
		in->ctx.scqc.oi = 1;

	ret = shca_drv_core_create_cq(dev->core_dev, &cq->scq, in);
	if (ret)
		goto err_cqb;

	if (udata)
		cq->scq.tasklet_ctx.comp = drv_ib_cq_comp;
	else
		cq->scq.comp = drv_ib_cq_comp;

	cq->scq.event = drv_ib_cq_event;
	INIT_LIST_HEAD(&cq->wc_list);

	if (udata) {
		ret = ib_copy_to_udata(udata, &cq->scq.cqn, sizeof(U32));
		if (ret < 0) {
			CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "copy2user failed, cqn:%#x\n", cq->scq.cqn);
			goto err_cmd;
		}
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_CQ_USER, CMR_RSC_CNT_OPT_TYPE_ADD,
			CMR_RSC_USER_SIZE_CQ + sizeof(*cq),
			cq->buf.umem->length, cq->scq.pbl_count);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_CQ,
									  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*cq),
									  cq->buf.frag_buf.size, cq->scq.pbl_count);
	}

	kvfree(in);
	in = NULL;

#ifdef SHCA_SUPPORT_POLLING_CQE
	if (!udata && g_poll_cqe_time) {
		CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
					 "cq start poll cq, cqn:%#x\n", cq->scq.cqn);
#if defined(SHCA_HAVE_TIMER_SETUP)
		timer_setup(&cq->timer, drv_ib_poll_cq_timer, 0);
#else
		setup_timer(&cq->timer, drv_ib_poll_cq_timer, (unsigned long)cq);
#endif
		add_timer(&cq->timer);
	}
#endif
	goto end;

err_cmd:
	shca_drv_core_destroy_cq(dev->core_dev, &cq->scq);

err_cqb:
	kvfree(in);
	in = NULL;
#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_HAS_PARAM_UDATA
	if (udata)
		drv_ib_destroy_cq_user(cq, udata);
	else
		drv_ib_destroy_cq_kernel(dev, cq);
#else
	if (ibucontext)
		drv_ib_destroy_cq_user(cq, ibucontext);
	else
		drv_ib_destroy_cq_kernel(dev, cq);
#endif
free_cq:
	kfree(cq);
end:
	return ret ? ERR_PTR(ret) : &cq->ibcq;
}

#endif

#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_RETURN_INT
S32 shca_ib_destroy_cq(struct ib_cq *cq_in, struct ib_udata *udata)
#else
VOID shca_ib_destroy_cq(struct ib_cq *cq_in, struct ib_udata *udata)
#endif
{
	struct shca_ib_dev *dev;
	struct shca_ib_cq *cq;
	S32 ret;

	drv_ib_cmr_trace_id_gen();

	if (!cq_in) {
		ret = -EINVAL;
		CMR_LOG_ERROR(NULL, "invalid cq resource,errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

	dev = to_dev(cq_in->device);
	cq	= to_scq(cq_in);

	if (!udata)
		cancel_work_sync(&cq->notify_work);
	ret = shca_drv_core_destroy_cq(dev->core_dev, &cq->scq);
	if (unlikely(ret))
		goto end;

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "cq destroy success, cqn:%#x\n", cq->scq.cqn);
	if (udata) {
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_CQ_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
			CMR_RSC_USER_SIZE_CQ + sizeof(*cq),
			cq->buf.umem->length, cq->scq.pbl_count);
		drv_ib_destroy_cq_user(cq, udata);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_CQ,
									  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*cq),
									  cq->buf.frag_buf.size, cq->scq.pbl_count);
		drv_ib_destroy_cq_kernel(dev, cq);
	}

#ifndef HAVE_DEVICE_OPS_CREATE_CQ_HAS_PARAM_IBCQ
	kfree(cq);
	cq = NULL;
#endif

end:
#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_RETURN_INT
	return ret;
#else
	return;
#endif
}
#else
S32 shca_ib_destroy_cq(struct ib_cq *cq_in)
{
	struct shca_ib_dev *dev;
	struct shca_ib_cq *cq;
	S32 ret;
	struct ib_ucontext *context = NULL;

	drv_ib_cmr_trace_id_gen();

	if (!cq_in) {
		ret = -EINVAL;
		CMR_LOG_ERROR(NULL, "invalid cq resource,errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

	dev = to_dev(cq_in->device);
	cq	= to_scq(cq_in);

	if (cq_in->uobject)
		context = cq_in->uobject->context;

	if (!context)
		cancel_work_sync(&cq->notify_work);
	ret = shca_drv_core_destroy_cq(dev->core_dev, &cq->scq);
	if (unlikely(ret))
		goto end;

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "cq destroy success, cqn:%#x\n", cq->scq.cqn);
	if (context) {
		drv_core_cmr_rsc_cnt_info_set(
			dev->core_dev, CMR_RSC_CNT_TYPE_CQ_USER, CMR_RSC_CNT_OPT_TYPE_DEL,
			CMR_RSC_USER_SIZE_CQ + sizeof(*cq),
			cq->buf.umem->length, cq->scq.pbl_count);
		drv_ib_destroy_cq_user(cq, context);
	} else {
		drv_core_cmr_rsc_cnt_info_set(dev->core_dev, CMR_RSC_CNT_TYPE_CQ,
									  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*cq),
									  cq->buf.frag_buf.size, cq->scq.pbl_count);
		drv_ib_destroy_cq_kernel(dev, cq);
	}

#ifndef HAVE_DEVICE_OPS_CREATE_CQ_HAS_PARAM_IBCQ
	kfree(cq);
	cq = NULL;
#endif

end:
	return ret;
}
#endif

STATIC S32 drv_ib_is_equal_rsn(struct shca_cqe64 *cqe, U32 rsn)
{
	return rsn == (cqe->wqe_opcode_qpn_dctn & DRV_CQE_OPCODE_DCTN_MASK);
}

void drv_ib_cq_clean(struct shca_ib_cq *cq, U32 rsn, struct shca_ib_srq *srq)
{
	struct shca_cqe64 *cqe;
	struct shca_cqe64 *dest;
	U32 prod_index;
	S32 nfreed = 0;
	U8 owner_bit;

	if (!cq) {
		CMR_LOG_ERROR(NULL, "Invalid cq res\n");
		goto end;
	}

	for (prod_index = cq->scq.cons_index; drv_ib_get_sw_cqe(cq, prod_index);
		 prod_index++) {
		if (prod_index == cq->scq.cons_index + cq->ibcq.cqe)
			break;
	}

	while ((S32)prod_index - cq->scq.cons_index >= 1) {
		--prod_index;

		cqe = shca_drv_ib_get_cqe(cq, prod_index & cq->ibcq.cqe);
		if (drv_ib_is_equal_rsn(cqe, rsn)) {
			if (srq && (cqe->srqn != SHCA_IB_DEFAULT_UIDX))
				shca_drv_ib_free_srq_wqe(srq);
			++nfreed;
		} else if (nfreed) {
			dest =
				shca_drv_ib_get_cqe(cq, (prod_index + nfreed) & cq->ibcq.cqe);
			owner_bit = dest->owner;
			memcpy(dest, cqe, sizeof(*dest));
			dest->owner = owner_bit;
		}
	}

	if (nfreed) {
		cq->scq.cons_index += nfreed;
		wmb();
		shca_cq_set_ci(&cq->scq);
	}
end:
	return;
}

void shca_ib_cq_clean(struct shca_ib_cq *cq, U32 qpn, struct shca_ib_srq *srq)
{
	if (!cq)
		return;

	spin_lock_irq(&cq->lock);
	drv_ib_cq_clean(cq, qpn, srq);
	spin_unlock_irq(&cq->lock);
}

S32 shca_ib_modify_cq(struct ib_cq *cq_in, U16 cq_count, U16 cq_period)
{
	S32 ret;
	struct shca_ib_dev *dev = to_dev(cq_in->device);
	struct shca_ib_cq *cq	= to_scq(cq_in);

	drv_ib_cmr_trace_id_gen();

	if (!SHCA_CAP_GEN(dev->core_dev, cq_moderation)) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"cq moderation not support, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}

	if (unlikely(cq_period > SHCA_MAX_CQ_PERIOD)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"cq period invalid, cq_period:%u, cq_period_max:%u, errno:%d(%pe)\n",
			cq_period, SHCA_MAX_CQ_PERIOD, ret, ERR_PTR(ret));
		goto end;
	}

	if ((cq->scq.scqc.cq_period >= SHCA_CQ_CEM_OPEN_PERIOD_MIN)
		&& cq->scq.scqc.cq_max_count >= SHCA_CQ_CEM_OPEN_COUNT_MIN) {

		if (cq_period <= SHCA_CQ_CEM_CLOSE_PERIOD_MAX) {
			CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
				"CEM cq_period change user period:%d, limit to period:%d\n",
				cq_period, SHCA_CQ_CEM_OPEN_PERIOD_MIN);
			cq_period = SHCA_CQ_CEM_OPEN_PERIOD_MIN;
		}

		if (cq_count <= SHCA_CQ_CEM_CLOSE_COUNT_MAX) {
			CMR_LOG_DEBUG(DEV_BDF(dev->core_dev),
				"CEM cq_count change user count:%d, limit to count:%d\n",
				cq_count, SHCA_CQ_CEM_OPEN_COUNT_MIN);
			cq_count = SHCA_CQ_CEM_OPEN_COUNT_MIN;
		}
	}

	ret = shca_drv_core_modify_cq_moderation(dev->core_dev, &cq->scq, cq_period, cq_count);

end:
	return ret;
}

S32 drv_ib_get_cqe_size(struct ib_cq *ibcq)
{
	struct shca_ib_cq *cq;

	cq = to_scq(ibcq);
	return cq->cqe_size;
}

void shca_ib_generate_wc(struct ib_cq *ibcq, struct drv_ib_wc *soft_wc)
{
	ULong flags;
	struct shca_ib_cq *cq = to_scq(ibcq);

	spin_lock_irqsave(&cq->lock, flags);
	list_add_tail(&soft_wc->list, &cq->wc_list);
	atomic_set(&soft_wc->in_use, 1);

	if (cq->notify_flags == IB_CQ_NEXT_COMP ||
		soft_wc->wc.status != IB_WC_SUCCESS) {
		cq->notify_flags = 0;
		schedule_work(&cq->notify_work);
	}
	spin_unlock_irqrestore(&cq->lock, flags);
}
