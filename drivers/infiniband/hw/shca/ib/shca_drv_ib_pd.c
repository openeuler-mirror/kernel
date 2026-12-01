// SPDX-License-Identifier: GPL-2.0-only

#include "shca_drv_ib.h"
#include "shca_drv_log.h"
#include <rdma/ib_verbs.h>
#include "shca_drv_core_pd.h"
#include "cmr/shca_ib_abi.h"
#define UVERBS_MODULE_NAME shca_ib

#ifdef HAVE_DEVICE_OPS_ALLOC_PD_HAS_PARAM_IBPD
S32 shca_ib_alloc_pd(struct ib_pd *ibpd, struct ib_udata *udata)
{
	struct shca_ib_pd *pd = to_spd(ibpd);
	struct shca_ib_alloc_pd_resp resp;
	struct shca_ib_alloc_pd ucmd;
	S32 err;
	struct shca_ib_dev *sdev = to_dev(ibpd->device);

	if (!udata) {
		drv_ib_cmr_trace_id_gen();
	} else {
		memset(&ucmd, 0, sizeof(ucmd));
		if (ib_copy_from_udata(&ucmd, udata, sizeof(ucmd))) {
			CMR_LOG_ERROR(DEV_BDF(sdev->core_dev), "copy fail len %zu\n",
						  sizeof(ucmd));
			err = -EFAULT;
			goto end;
		}

		drv_trace_id_set(ucmd.trace_id);
	}

	err = shca_drv_core_pdn_alloc(sdev->core_dev, &pd->pdn);
	if (err != 0) {
		CMR_LOG_ERROR(DEV_BDF(sdev->core_dev),
					  "shca_drv_core_pdn_alloc fail err:%d\n", err);
		goto end;
	}

	if (udata) {
		resp.pdn = pd->pdn;
		if (ib_copy_to_udata(udata, &resp, sizeof(resp))) {
			CMR_LOG_ERROR(DEV_BDF(sdev->core_dev), "ib_copy_to_udata fail\n");
			shca_drv_core_pdn_free(sdev->core_dev, pd->pdn);
			err = -EFAULT;
		}
	}
#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_HAS_PARAM_UDATA
	if (udata) {
		drv_core_cmr_rsc_cnt_info_set(sdev->core_dev, CMR_RSC_CNT_TYPE_PD_USER,
									  CMR_RSC_CNT_OPT_TYPE_ADD,
									  CMR_RSC_USER_SIZE_PD + sizeof(*pd), 0, 0);
	} else {
		drv_core_cmr_rsc_cnt_info_set(sdev->core_dev, CMR_RSC_CNT_TYPE_PD,
									  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*pd), 0,
									  0);
	}
#endif
	CMR_LOG_DEBUG(DEV_BDF(sdev->core_dev), "resp.pdn:%u\n", resp.pdn);
end:
	return err;
}

#else
struct ib_pd *shca_ib_alloc_pd(struct ib_device *ibdev,
					struct ib_ucontext *context, struct ib_udata *udata)
{
	struct shca_ib_pd *pd;
	struct shca_ib_alloc_pd_resp resp;
	struct shca_ib_alloc_pd ucmd;
	S32 err;
	struct shca_ib_dev *sdev = to_dev(ibdev);

	if (!udata) {
		drv_ib_cmr_trace_id_gen();
	} else {
		memset(&ucmd, 0, sizeof(ucmd));
		if (ib_copy_from_udata(&ucmd, udata, sizeof(ucmd))) {
			CMR_LOG_ERROR(DEV_BDF(sdev->core_dev), "copy fail len %zu\n",
						  sizeof(ucmd));
			err = -EFAULT;
			goto end;
		}

		drv_trace_id_set(ucmd.trace_id);
	}

	pd = kzalloc(sizeof(*pd), GFP_KERNEL);
	if (!pd) {
		err = -ENOMEM;
		goto end;
	}

	err = shca_drv_core_pdn_alloc(sdev->core_dev, &pd->pdn);
	if (err != 0) {
		CMR_LOG_ERROR(DEV_BDF(sdev->core_dev),
					  "shca_drv_core_pdn_alloc fail err:%d\n", err);
		goto free_pd;
	}

	if (udata) {
		resp.pdn = pd->pdn;
		if (ib_copy_to_udata(udata, &resp, sizeof(resp))) {
			CMR_LOG_ERROR(DEV_BDF(sdev->core_dev), "ib_copy_to_udata fail\n");
			shca_drv_core_pdn_free(sdev->core_dev, pd->pdn);
			err = -EFAULT;
			goto free_pd;
		}
	}
#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_HAS_PARAM_UDATA
	if (udata) {
		drv_core_cmr_rsc_cnt_info_set(sdev->core_dev, CMR_RSC_CNT_TYPE_PD_USER,
									  CMR_RSC_CNT_OPT_TYPE_ADD,
									  CMR_RSC_USER_SIZE_PD + sizeof(*pd), 0, 0);
	} else {
		drv_core_cmr_rsc_cnt_info_set(sdev->core_dev, CMR_RSC_CNT_TYPE_PD,
									  CMR_RSC_CNT_OPT_TYPE_ADD, sizeof(*pd), 0,
									  0);
	}
#endif
	CMR_LOG_DEBUG(DEV_BDF(sdev->core_dev), "resp.pdn:%u\n", resp.pdn);
	goto end;
free_pd:
	kfree(pd);
	pd = NULL;
end:
	return (err == 0) ? &pd->ibpd : ERR_PTR(err);
}
#endif

#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_RETURN_INT
S32 shca_ib_dealloc_pd(struct ib_pd *pd, struct ib_udata *udata)
#else
void shca_ib_dealloc_pd(struct ib_pd *pd, struct ib_udata *udata)
#endif
#else
S32 shca_ib_dealloc_pd(struct ib_pd *pd)
#endif
{
	struct shca_ib_pd *spd	 = to_spd(pd);
	struct shca_ib_dev *sdev = to_dev(pd->device);

	drv_ib_cmr_trace_id_gen();

	CMR_LOG_DEBUG(DEV_BDF(sdev->core_dev), "spd->pdn:%u\n", spd->pdn);
	shca_drv_core_pdn_free(sdev->core_dev, spd->pdn);
#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_HAS_PARAM_UDATA
	if (udata) {
		drv_core_cmr_rsc_cnt_info_set(sdev->core_dev, CMR_RSC_CNT_TYPE_PD_USER,
									  CMR_RSC_CNT_OPT_TYPE_DEL,
									  CMR_RSC_USER_SIZE_PD + sizeof(*spd), 0, 0);
	} else {
		drv_core_cmr_rsc_cnt_info_set(sdev->core_dev, CMR_RSC_CNT_TYPE_PD,
									  CMR_RSC_CNT_OPT_TYPE_DEL, sizeof(*spd), 0,
									  0);
	}
#endif
#ifndef HAVE_DEVICE_OPS_ALLOC_PD_HAS_PARAM_IBPD
	kfree(spd);
	spd = NULL;
#endif
#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_RETURN_INT
	return 0;
#else
	return;
#endif
#else
	return 0;
#endif
}
