/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file   : shca_ib_abi.h
 * @author : 刘金湘
 * @date   : 2023年4月15日
 * @brief  : verbs扩展命令结构定义
 * @note   : 创建文件:driver与rdma_core/kernel-header下使用
 */

#ifndef __SHCA_IB_ABI_H__
#define __SHCA_IB_ABI_H__

#include <linux/types.h>

#define SHCA_IB_UVERBS_ABI_VERSION 1

enum shca_qp_flags_type {
	SHCA_QP_FLAG_SIGNATURE         = 1 << 0,
	SHCA_QP_FLAG_SCATTER_CQE       = 1 << 1,
	SHCA_QP_FLAG_TUNNEL_OFFLOADS   = 1 << 2,
	SHCA_QP_FLAG_FWB_INDEX         = 1 << 3,
	SHCA_QP_FLAG_TYPE_DCT          = 1 << 4,
	SHCA_QP_FLAG_TYPE_DCI          = 1 << 5,
	SHCA_QP_FLAG_TIR_ALLOW_SELF_UC = 1 << 6,
	SHCA_QP_FLAG_TIR_ALLOW_SELF_MC = 1 << 7,
	SHCA_QP_FLAG_ALLOW_SCATTER2CQE = 1 << 8,
	SHCA_QP_FLAG_PACKET_BASED_CREDIT_MODE = 1 << 9,
	SHCA_QP_FLAG_UAR_PAGE_INDEX    = 1 << 10,
	SHCA_QP_FLAG_DCI_STREAM        = 1 << 11,
};

enum cmr_ib_alloc_ucontext_resp_mask {
	CMR_IB_ALLOC_UCONTEXT_RESP_MASK_DUMP_FILL_MKEY    = 1UL << 1,
	CMR_IB_ALLOC_UCONTEXT_RESP_MASK_MKEY_UPDATE_TAG   = 1UL << 5,
};

enum cmr_user_cmds_supp_uhw {
	CMR_USER_CMDS_SUPP_UHW_QUERY_DEVICE = 1 << 0,
	CMR_USER_CMDS_SUPP_UHW_CREATE_AH    = 1 << 1,
};

enum {
	SHCA_IB_MMAP_CMD_SHIFT_8	= 8,
	SHCA_IB_MMAP_CMD_SHIFT_16	= 16,
	SHCA_IB_MMAP_CMD_MASK		= 0xff,
};

enum shca_ib_mmap_cmd {
	SHCA_IB_MMAP_REGULAR_PAGE               = 0,
	SHCA_IB_MMAP_GET_CONTIGUOUS_PAGES       = 1,
	SHCA_IB_MMAP_ALLOC_WC                   = 2,
	SHCA_IB_MMAP_ALLOC_NC                   = 3,
	SHCA_IB_MMAP_OFFSET_START = 4,
	SHCA_IB_MMAP_OFFSET_END = 255,
};

enum shca_ib_create_cq_flags {
	SHCA_IB_CREATE_CQ_FLAGS_UAR_PAGE_INDEX  = 1 << 0,
	SHCA_IB_CREATE_CQ_FLAGS_REAL_TIME_TS	= 1 << 1,
	SHCA_IB_CREATE_CQ_FLAGS_EMPTY_IGNORE	= 1 << 2
};

struct shca_ib_create_cq {
	__u64 buf_addr;
	__u64 db_addr;
	__u32	cqe_size;
	__u16	flags;
	__u16	uar_page_index;
	__u32	pf_id;
	__u8	tph_en;
	__u8	reserved0;
	__u16	reserved1;
	__u64 trace_id;
};

struct shca_ib_create_cq_resp {
	__u32	cqn;
	__u32	reserved;
};

struct shca_ib_create_srq {
	__u64 buf_addr;
	__u64 db_addr;
	__u32	flags;
	__u32	cqn;
	__u64 trace_id;
};

struct shca_ib_create_srq_resp {
	__u32	srqn;
	__u32	reserved;
};

struct shca_ib_alloc_pd {
	__u64 trace_id;
};

struct shca_ib_alloc_pd_resp {
	__u32	pdn;
};

struct shca_ib_alloc_ucontext_req {
	__u32 uar_total_num;
	__u32 reserved;
	__u64 trace_id;
};

#define SHCA_BDF_BUFF_LEN 16
struct shca_ib_alloc_ucontext_resp {
	__u32 qp_tab_size;
	__u32	fwb_reg_size;
	__u32 cache_line_size;
	__u16 max_sq_desc_sz;
	__u16 max_rq_desc_sz;
	__u32 max_send_wqebb;
	__u32 max_recv_wr;
	__u32 max_srq_recv_wr;
	__u16 num_ports;
	__u32 comp_mask;
	__u32 response_length;
	__u8 cmds_supp_uhw;
	__u32 uar_total_num;
	__u32 reserved1;
	__u32 dump_fill_mkey;
	char bdf[SHCA_BDF_BUFF_LEN];
};

struct shca_ib_reg_mr {
	__u64 cacheable_pbl_pagesize;
	__u64 trace_id;
};

struct shca_ib_create_qp {
	__u64 buf_addr;
	__u64 db_addr;
	__u32 sq_wqe_count;
	__u32 rq_wqe_count;
	__u32 rq_wqe_shift;
	__u32 flags;
	__u32 pf_id;
	__u32 fwb_index;
	union {
		__u64 sq_buf_addr;
		__u64 access_key;
	};
	__u32 enable_sniffer;
	__u32 enable_tph;
	__u64 trace_id;
};

struct shca_ib_create_qp_resp {
	__u32 fwb_index;
	__u32 comp_mask;
};

struct shca_ib_modify_qp {
	__u64 trace_id;
};

struct shca_ib_modify_srq {
	__u64 trace_id;
};

struct shca_ib_query_device_resp {
	__u64 response_lenghth;
};

#endif
