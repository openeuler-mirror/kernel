/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_SRQ_H__
#define __SHCA_DRV_IB_SRQ_H__

#include "shca_ifc_fw.h"
#include "shca_driver.h"

#include <rdma/ib_verbs.h>

struct shca_wqe_srq_next_seg {
	U16         next_wqe_index;
	U8          reserved[14];
};

struct shca_srq_table {
	struct notifier_block nb;
	struct xarray array;
};

enum {
	SHCA_NOT_SUPPORT_HUGE_PAGE = 0,
	SHCA_SUPPORT_HUGE_PAGE = 1,
};

enum {
	SRQ_WQE_NUM = 0,
	SRQ_SGE_NUM,
	SRQ_LOG_SRQ_SIZE,
	SRQ_LOG_SRQ_STRIDE,
	SRQ_CQN,
	SRQ_CQ_VLD,
	SRQ_ACCESS_MOD,
	SRQ_LOG_PAGE_SIZE,
	SRQ_DBR_ADDR,
	SRQ_LWM,
	SRQ_PBL_POINTER,
	SRQ_PD,
	SRQ_STAT,
	SRQ_PAGE_OFFSET,
	SRQ_SW_SRQ_COUNTER,
	SRQ_HW_SRQ_COUNTER,
	SRQ_PAGE_PA_SEL,
	SRQ_PAGE_PA_VLD,
	SRQ_PAGE_PADDR0,
	SRQ_PAGE_PADDR1,
};

struct shca_core_srq {
	struct shca_core_rsc_common common;
	U32						srqn;
	S32						max_wqe_num_usr_cfg;
	size_t						max_wqe_data_seg_usr_cfg;
	size_t						max_wqe_data_seg;
	S32						wqe_shift;

	VOID(*event)(struct shca_core_srq *srq, enum drv_core_events_type e);
	struct shca_srq_ctx srqc;
	struct shca_rsc_debug *dbg;
};

#endif
