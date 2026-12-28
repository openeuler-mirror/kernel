/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_GSI_H__
#define __SHCA_DRV_IB_GSI_H__

#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_drv_ib.h"
#include "shca_driver.h"

#define SHCA_GSI_TX_QP_EXIST (0xEE)

struct shca_ib_gsi_wr {
	struct ib_cqe cqe;
	struct drv_ib_wc swc;
	BOOL completed;
	U32 reserved;
};

S32 shca_ib_create_gsi(struct ib_pd *pd, struct shca_ib_qp *mqp,
					   struct ib_qp_init_attr *attr);

S32 shca_ib_gsi_modify_qp(struct ib_qp *qp, struct ib_qp_attr *attr,
						  S32 attr_mask);

S32 shca_ib_gsi_query_qp(struct ib_qp *ib_qp, struct ib_qp_attr *qp_attr,
						 S32 qp_attr_mask,
						 struct ib_qp_init_attr *qp_init_attr);

S32 shca_ib_destroy_gsi(struct shca_ib_qp *mqp);

#endif
