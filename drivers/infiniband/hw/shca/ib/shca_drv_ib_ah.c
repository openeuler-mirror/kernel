// SPDX-License-Identifier: GPL-2.0-only

#include "shca_drv_ib.h"
#include "shca_drv_log.h"
#include "shca_traceid.h"
#include <rdma/ib_verbs.h>

#if defined(HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_IBAH)
#ifdef HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_FLAGS
S32 shca_ib_create_ah(struct ib_ah *ibah, struct rdma_ah_attr *ah_attr,
					  U32 flags, struct ib_udata *udata)
#else
S32 shca_ib_create_ah(struct ib_ah *ibah, struct rdma_ah_init_attr *init_attr, struct ib_udata *udata)
#endif
{
#ifndef HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_FLAGS
	struct rdma_ah_attr *ah_attr = init_attr->ah_attr;
#endif

	struct shca_ib_ah *ah	= to_sah(ibah);
	struct shca_ib_dev *dev = to_dev(ah->ibah.device);
	S32 ret					= 0;
	U32 rgid_idx			= 0;
	U32 av_size				= 0;

#ifdef HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_FLAGS
	(void)flags;
#endif
	(void)udata;

	drv_ib_cmr_trace_id_gen();

	if (ah_attr->type != RDMA_AH_ATTR_TYPE_IB) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ah_attr->type :%d, is error\n",
					  ah_attr->type);
		ret = -EINVAL;
		goto end;
	}

	if (rdma_ah_get_ah_flags(ah_attr) & IB_AH_GRH) {
		const struct ib_global_route *grh = rdma_ah_read_grh(ah_attr);
		av_size = SHCA_MIN(ARRAY_SIZE(ah->av.rgid), ARRAY_SIZE(grh->dgid.raw));
		for (rgid_idx = 0; rgid_idx < av_size; ++rgid_idx)
			ah->av.rgid[rgid_idx] = grh->dgid.raw[av_size - rgid_idx - 1];

		ah->av.grh_gid = (1 << WORD_OFFSET_30) | grh->sgid_index
													 << WORD_OFFSET_20;
		ah->av.hop_limit = grh->hop_limit;
		ah->av.tclass =
			grh->traffic_class;
	}

	ah->av.state_rate_sl = (rdma_ah_get_static_rate(ah_attr) << WORD_OFFSET_4) |
						   (rdma_ah_get_sl(ah_attr) & BM4);
	ah->av.rlid = rdma_ah_get_dlid(ah_attr);
	ah->av.fl_mlid = rdma_ah_get_path_bits(ah_attr) & 0x7f;

	if (ah_attr->ah_flags == (1 << 1)) {
		CMR_LOG_DEBUG(NULL, "ah set force loop\n");
		ah->av.fl_mlid = ah->av.fl_mlid | (1 << 7);
	}

end:
	return ret;
}

#else
struct ib_ah *shca_ib_create_ah(struct ib_pd *pd, struct rdma_ah_attr *ah_attr,
				struct ib_udata *udata)
{
	struct shca_ib_ah *ah;
	struct shca_ib_dev *dev = to_dev(pd->device);
	U32 rgid_idx			= 0;
	U32 av_size				= 0;

	(void)udata;

	drv_ib_cmr_trace_id_gen();

	if (ah_attr->type != RDMA_AH_ATTR_TYPE_IB) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ah_attr->type :%d, is error\n",
					  ah_attr->type);
		ah = ERR_PTR(-EINVAL);
		goto end;
	}

	ah = kzalloc(sizeof(*ah), GFP_ATOMIC);
	if (!ah) {
		ah = ERR_PTR(-ENOMEM);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ah alloc error, sizeof=%zu\n", sizeof(*ah));
		goto end;
	}

	if (rdma_ah_get_ah_flags(ah_attr) & IB_AH_GRH) {
		const struct ib_global_route *grh = rdma_ah_read_grh(ah_attr);
		av_size = SHCA_MIN(ARRAY_SIZE(ah->av.rgid), ARRAY_SIZE(grh->dgid.raw));
		for (rgid_idx = 0; rgid_idx < av_size; ++rgid_idx)
			ah->av.rgid[rgid_idx] = grh->dgid.raw[av_size - rgid_idx - 1];

		ah->av.grh_gid = (1 << WORD_OFFSET_30) | grh->sgid_index
													 << WORD_OFFSET_20;
		ah->av.hop_limit = grh->hop_limit;
		ah->av.tclass =
			grh->traffic_class;
	}

	ah->av.state_rate_sl = (rdma_ah_get_static_rate(ah_attr) << WORD_OFFSET_4) |
						   (rdma_ah_get_sl(ah_attr) & BM4);
	ah->av.rlid = rdma_ah_get_dlid(ah_attr);
	ah->av.fl_mlid = rdma_ah_get_path_bits(ah_attr) & 0x7f;

	if (ah_attr->ah_flags == (1 << 1)) {
		CMR_LOG_DEBUG(NULL, "ah set force loop\n");
		ah->av.fl_mlid = ah->av.fl_mlid | (1 << 7);
	}

end:
	return &ah->ibah;
}

int shca_ib_destroy_ah(struct ib_ah *ah)
{
	kfree(to_sah(ah));
	return 0;
}
#endif

S32 shca_ib_query_ah(struct ib_ah *ibah, struct rdma_ah_attr *ah_attr)
{
	struct shca_ib_ah *ah = to_sah(ibah);
	U32 tmp;

	drv_ib_cmr_trace_id_gen();

	memset(ah_attr, 0, sizeof(*ah_attr));
	ah_attr->type = ibah->type;

	tmp = ah->av.grh_gid;
	if (tmp & (1 << WORD_OFFSET_30)) {
		rdma_ah_set_grh(ah_attr, NULL, tmp & BM20,
						(tmp >> WORD_OFFSET_20) & BM8, ah->av.hop_limit,
						ah->av.tclass);
		rdma_ah_set_dgid_raw(ah_attr, ah->av.rgid);
	}
	rdma_ah_set_dlid(ah_attr, ah->av.rlid);
	rdma_ah_set_static_rate(ah_attr, ah->av.state_rate_sl >> WORD_OFFSET_4);
	rdma_ah_set_sl(ah_attr, ah->av.state_rate_sl & BM4);

	return 0;
}
