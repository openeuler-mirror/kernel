/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file	shca_ifc.h
 * @date	2023.04.17
 * @brief
 * @note	新增文件
 */

#ifndef __SHCA_IFC_H__
#define __SHCA_IFC_H__

#include "shca_types.h"

enum {
	SHCA_QP_BUFFER_MAX = 2 * 1024 * 1024,
	SHCA_SRQ_BUFFER_MAX = 2 * 1024 * 1024,
};

enum {
	SHCA_CMD_ACTION_SUCCESS,
	SHCA_CMD_GET_CTXN_ERR,
	SHCA_CMD_GET_CTX_ERR,
	SHCA_CMD_GET_PBL_ERR,
	SHCA_CMD_SET_PBL_ERR,
	SHCA_CMD_SET_CTX_ERR,
	SHCA_CMD_ACTION_ERR_MAX,
};

enum {
	SHCA_CMD_SUCCESS,
	SHCA_CMD_CQ_CREATE_ERR,
	SHCA_CMD_CQ_QUERY_ERR,
	SHCA_CMD_QP_CREATE_ERR,
	SHCA_CMD_QP_MODIFY_ERR,
	SHCA_CMD_STATUS_MAX,
};

#define DRV_EQ_STATUS_OK			 (0xf)
#define DRV_EQ_STATUS_INVALID		 (0)
#define DRV_EQ_HW_STATUS_OK			 (0)
#define DRV_EQ_HW_STATUS_INVALID	 (0x1)
#pragma pack(1)
struct drv_core_soft_eqc {
	U32 rsv : 15;
	U32 log_eq_size : 5;
	U32 rsv1 : 2;
	U32 oi : 1;
	U32 sw_owner_bit : 1;
	U32 sw_status : 4;
	U32 rsv2 : 4;

	U64 pbl_index;

	U32 intr : 12;
	U32 rsv3 : 20;
	U32 rsv4;

	U32 rsv5 : 28;
	U32 pbl_mode : 2;
	U32 rsv6 : 1;
	U32 pf_id : 1;

	U32 log_page_size : 5;
	U32 rsv7 : 6;
	U32 TPH_value : 10;
	U32 TPH_en : 1;
	U32 rsv8 : 10;

	U32 rsv9;
};

struct drv_core_hw_eqc {
	U32 rsv_hw1			: 8;
	U32 hw_status		: 1;
	U32 rsv_hw2			: 23;

	U32 rsv_hw3;

	U32 rsv_hw4			: 16;
	U32 consumer_counter_l : 16;

	U32 consumer_counter_h : 8;
	U32 producer_counter : 24;

	U64 page_addr_using;

	U64 page_addr_valid;
};

struct drv_core_eqc {
	struct drv_core_soft_eqc seqc;
	struct drv_core_hw_eqc heqc;
};
#pragma pack(0)

struct shca_ifc_cmd_hca_cap {
	U32         num_ports : 8;
	U32			dump_fill_mkey : 1;
	U32			pkv : 1;
	U32			qkv : 1;
	U32			xrc : 1;
	U32			log_max_mkey : 6;
	U32			umr_modify_entity_size_disabled : 1;
	U32			sho : 1;
	U32			block_lb_mc : 1;
	U32			rts2rts_qp_rmp : 1;
	U32			eth_net_offloads : 1;
	U32			rq_delay_drop : 1;
	U32			general_notification_event : 1;
	U32			end_pad : 1;
	U32			log_pg_sz : 8;
	U32			log_max_qp : 5;
	U32			log_max_qp_sz : 8;
	U32			max_wqe_sz_rq : 10;
	U32			max_wqe_sz_sq : 10;
	U32			log_max_cq : 5;
	U32			log_max_cq_sz : 8;
	U32			log_max_pd : 5;
	U32			log_max_ra_req_qp : 6;
	U32			log_max_ra_res_qp : 6;
	U32			log_max_srq : 8;
	U32			log_fwb_reg_size : 5;
	U32			log_max_srq_sz : 8;
	U32			local_ca_ack_delay : 5;
	U32			log_max_klm_list_size : 6;
	U32			log_max_mcg : 8;
	U32			max_qp_mcg : 22;
	U32			device_frequency_khz : 32;
	U32			log_tag_matching_list_sz : 5;
	U32			rndv_offload_rc : 1;
	U32			cq_moderation : 1;
	U32			qos : 1;
	U32			log_max_dci_stream_channels : 5;
	U32			log_max_dci_errored_streams: 5;
	U32			ece_support : 1;
	U32			max_sgl_for_optimized_performance : 8;
};

#define DRV_CQ_STATUS_OK			 (0xf)
#define DRV_CQ_STATUS_INVALID		 (0)
#define DRV_CQ_HW_STATUS_OK			 (0)
#define DRV_CQ_HW_STATUS_INVALID	 (1)

#pragma pack(1)
struct drv_core_soft_cqc {
	U32 c_eqn			: 10;
	U32 log_dbr_size	: 5;
	U32 log_cq_size	: 5;
	U32 rsv1 : 1;
	U32 scqe_break_moderation_en : 1;
	U32 oi				: 1;
	U32 sw_owner_id	: 1;
	U32 status			: 4;
	U32 rsv2			: 4;

	U64 pbl_index;
	U64 dbr_addr;

	U32 cq_max_count	: 16;
	U32 cq_period		: 12;
	U32 pbl_mode		: 2;
	U32 empty_ignore	: 1;
	U32 pf_id			: 1;

	U32 log_page_size	: 5;
	U32 page_offset		: 6;
	U32 TPH_Value		: 10;
	U32 TPH_en			: 1;
	U32 rsv3			: 10;

	U32 rsv4;
};

struct drv_core_hw_cqc {
	U32 ini_cem_done		: 1;
	U32 notify_st			: 4;
	U32 solicited_cqe_flag	: 1;
	U32 cmd_sn				: 2;
	U32 hw_status			: 1;
	U32 rsv_hw1				: 23;

	U32 last_notified_index : 24;
	U32 last_solicit_index_l : 8;

	U32 last_solicit_index_h : 16;
	U32 consumer_counter_l : 16;

	U32 consumer_counter_h : 8;
	U32 producer_counter : 24;

	U64 page_addr_using;

	U64 page_addr_valid;
};

struct drv_core_cqc {
	struct drv_core_soft_cqc scqc;
	struct drv_core_hw_cqc hcqc;
};
#pragma pack(0)

struct drv_core_create_cq {
	struct drv_core_cqc ctx;
	U64 pbl_count;
	U64 pbl[];
};

struct drv_core_create_cq_res {
	U32 status;
	U32 syndrome;
	U32 cqn;
};

struct drv_core_pcie_reg_in {

};

struct drv_core_pcie_reg_out {
	U32 pwr_status;
	U32 pci_power;
};

#endif
