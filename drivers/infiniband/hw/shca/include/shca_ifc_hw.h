/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_ifc_hw.h
 * @author   zhuguangchuan
 * @date     2023.5.25
 * @brief    硬件相关的结构体和宏定义，包括：BAR空间寄存器定义、
 *           BAR空间地址宏和硬件的各种地址宏定义，PCIe
 * 配置空间的宏（如有自定义宏）等；
 * @note     创建文件
 */

#ifndef __SHCA_IFC_HW_H__
#define __SHCA_IFC_HW_H__

#include "shca_types.h"

#define PCI_VENDOR_ID_STARS	0x1eb6
#define PCI_VENDOR_ID_1FF2	0x1ff2
#define PCI_VENDOR_ID_1CB8	0x1cb8
#define PCI_DEVICE_ID_SHCA	0x10c1
#define PCI_DEVICE_ID_10C2	0x10c2
#define PCI_DEVICE_ID_11A2	0x11a2
#define PCI_DEVICE_ID_11A3	0x11a3
#define PCI_DEVICE_ID_FFA1	0xffa1

#define SHCA_NUM_OF_PORT	1

enum {

	DISABLE_DP_RX   = 1U << 0,
	PRE_SWRESET_CMD = 1U << 1,
	RECEIVED_SOC_HIGH_TEMP = 1U << 2,
};

enum {

	DISABLE_DP_RX_STATUS    = 1U << 0,
	PRE_SWRESET_DONE_STATUS = 1U << 1,
};

#define PCIESYS_R5_READY_STATUS_OK 1

#define SHCA_EVENT_TYPE_IO_MAX	(0x40)

union rfr_reg {
	U32 val;

	struct {
		U32 rfr_global:1;
		U32 rfr_sw:1;
		U32 rsvd0:30;
	} reg;
};

union irisc_index_synd_reg {
	U32 val;

	struct {
		U32 ext_synd : 16;
		U32 synd : 8;
		U32 irisc_index : 8;
	} reg;
};

struct health_buffer {
	U32 hw_id;
	union rfr_reg rfr;
	union irisc_index_synd_reg irisc_index_synd;
};

struct shca_cqdma_reg {
	U32 cmdq_phy_addr_l;
	U32 cmdq_phy_addr_h;
	U32 cmd_dbell;
	U32 cmd_done;
	U32 cqdma_rd_host_addr_l;
	U32 cqdma_rd_host_addr_h;
	U32 cqdma_wr_ocm_addr;
	U32 cqdma_rd_data_len;
	U32 cqdma_rd_status;
	U32 cqdma_rd_ctl_en;
	U32 cqdma_wr_host_addr_l;
	U32 cqdma_wr_host_addr_h;
	U32 cqdma_rd_ocm_addr;
	U32 cqdma_wr_data_len;
	U32 cqdma_wr_status;
	U32 cqdma_wr_ctl_en;
	U32 cqdma_r5_int_src_sts;
	U32 cqdma_r5_int_en;
	U32 cqdma_r5_int_set;
	U32 cqdma_r5_int_clr;
	U32 cmdq_rsvd[0x3B0];
};


union feature_support_reg {
	U32 val;

	struct {
		U32 feature_support_swreset:1;
		U32 feature_support_global_reset:1;
		U32 feature_resvd:30;
	};
};

struct shca_pci_bar_reg {
#ifdef SHCA_SUPPORT_SIM
	U32 rsvd_12k[0xc00];
#endif
	U32 cmdq_phy_addr_l;
	U32 cmdq_phy_addr_h;
	U32 cmd_dbell;
	U32 cmd_done;
	U32 cmdq_rsvd[0x3fc];

	U32 drv_heartbeat;
	U32 resvd_host_rw_fw_r[0xf];
	U32 resvd_nhw_rsc0[0x30];

	U32 fw_majorv_minorv_patchv;
	U32 fw_buildnum_cmdv;
	U32 fw_run_state;
	U32 cmdq_depth_stride;
	U32 cmd_exec_to;
	U32 cmd_q_init_to;
	U32 health_counter;
	struct health_buffer health;
	union feature_support_reg feature_support;
	U32 cmd_completion_status;
	U32 resvd_host_r_fw_rw[0x4];

	U32 resvd_nhw_rsc1[0x30];

	U32 general_irq;

	U32 resvd_nhw_rsc2[0x1f];

	U32 nm_irq;

	U32 resvd_nhw_rsc3[0x1f];

	U32 swreset;

	U32 resvd_nhw_rsc4[0x3f];

	U32 global_reset;

	U32 resvd_nhw_rsc5[0x2ff];

	U32 bar_destroy_mpt;

	U32 resvd_nhw_rsc6[0x3ff];
	U32 rdma_eq_aeqid[SHCA_EVENT_TYPE_IO_MAX];
	U32 soft_eq_data[0x10];
	U32 mgt_eq_aeq_ctrl;
	U32 mgt_eq_aeqid;
	U32 resvd_nhw_rsc7[0x1ae];
	U32 rdma_eq_aeqid_pf1[SHCA_EVENT_TYPE_IO_MAX];
	U32 resvd_nhw_rsc8[0x1c0];
};

enum {
	SHCA_ADAPTER_PAGE_SHIFT = 12,
	SHCA_ADAPTER_PAGE_SIZE	= 1 << SHCA_ADAPTER_PAGE_SHIFT,
};

#define SHCA_DRV_CORE_UAR_NUM				(8192)
#define SHCA_DRV_CORE_BAR0_UAR_OFFSET_INDEX (256)
#define SHCA_DEV_CORE_FWB_OFFSET			(0x800)

#define SHCA_FWB_REGS_PER_UAR (4)
#define SHCA_FWB_REG_SIZE	  (512)

#pragma pack(4)
struct shca_srq_ctx {
	U32 pd : 24;
	U32 log_srq_size : 4;
	U32 stat : 4;

	U32 cqn : 24;
	U32 srq_cq_vld : 1;
	U32 srq_access_mode : 1;
	U32 log_page_size : 6;

	U32 lwm : 16;
	U32 log_srq_stride : 3;
	U32 page_offset : 13;

	U64 dbr_addr;

	U64 reserved1;
	U64 srq_pbl_pointer;

	U32 reserved2;

	U32 hw_srq_counter : 16;
	U32 sw_srq_counter : 16;
	U32 reserved3 : 29;
	U32 srq_page_pa_vld : 2;
	U32 srq_page_pa_sel : 1;

	U64 srq_page_pa_0;
	U64 srq_page_pa_1;
};

struct shca_top_cfg_reg {
	U32 drv_heartbeat;
	U32 resvd_host_rw_fw_r[0xf];
	U32 resvd_nhw_rsc0[0x30];

	U32 fw_majorv_minorv_patchv;
	U32 fw_buildnum_cmdv;
	U32 fw_run_state;
	U32 cmdq_depth_stride;
	U32 cmd_exec_to;
	U32 cmd_q_init_to;
	U32 health_counter;
	struct health_buffer health;
	union feature_support_reg feature_support;
	U32 cmd_completion_status;
	U32 resvd_host_r_fw_rw[0x4];

	U32 resvd_nhw_rsc1[0x30];

	U32 general_irq;

	U32 resvd_nhw_rsc2[0x1f];

	U32 nm_irq;

	U32 resvd_nhw_rsc3[0x1f];

	U32 swreset;

	U32 resvd_nhw_rsc4[0x3f];

	U32 global_reset;

	U32 resvd_nhw_rsc5[0x2ff];

	U32 bar_destroy_mpt;

	U32 resvd_nhw_rsc6[0x3ff];
	U32 rdma_eq_aeqid[SHCA_EVENT_TYPE_IO_MAX];
	U32 soft_eq_data[0x10];
	U32 mgt_eq_aeq_ctrl;
	U32 mgt_eq_aeqid;
	U32 resvd_nhw_rsc7[0x1ae];
	U32 rdma_eq_aeqid_pf1[SHCA_EVENT_TYPE_IO_MAX];
	U32 resvd_nhw_rsc8[0x1c0];
};

#pragma pack()

enum {
	SHCA_MPT_ACCESS_MODE_PA	 = 0x0,
	SHCA_MPT_ACCESS_MODE_MTT = 0x1,
};

#pragma pack(1)
struct shca_icm_mpt {
	U32 reserved_at_0 : 8;
	U32 pbl_mode : 2;
	U32 lr : 1;
	U32 lw : 1;
	U32 rr : 1;
	U32 rw : 1;
	U32 a : 1;
	U32 reserved_at_2 : 9;
	U32 access_mode : 5;
	U32 reserved_at_3 : 1;
	U32 free : 1;
	U32 reserved_at_4 : 1;

	U32 mkey_7_0 : 8;
	U32 reserved_at_5 : 24;

	U32 reserved_at_6;

	U32 pd : 24;
	U32 reserved_at_7 : 7;
	U32 length64 : 1;

	U64 start_addr;

	U64 len;

	U32 reserved_at_8;

	U64 reserved_at_9;

	U64 pbl_index;

	U32 translations_octword_size;

	U32 log_page_size : 5;
	U32 reserved_at_10 : 27;

	U32 reserved_at_11;
};
#pragma pack(0)

#define PBL_ENTRY_NUM			   (0x80000000)
#define SHCA_CONTEXT_QPN_START	   (2)
#define SHCA_ACK_PAGE_NUM		   (512)
#define SHCA_QPC_SOFT_REGION_LENTH (192)
#define SHCA_OTHER_CONTEXT_LENTH   (64)
#define SHCA_TMO_FPT_PAGE_NUM      (2)

#define SHCA_ICM_QPC_BASE_ADDR		   (0x0ull)
#define SHCA_ICM_CQC_BASE_ADDR		   (0x8000000ull)
#define SHCA_ICM_SRQC_BASE_ADDR		   (0xA000000ull)
#define SHCA_ICM_MPT_BASE_ADDR		   (0x2A000000ull)
#define SHCA_ICM_RESP_BASE_ADDR		   (0x6A000000ull)
#define SHCA_ICM_IRBK_BASE_ADDR		   (0xEA000000ull)
#define SHCA_ICM_SSNT_BASE_ADDR		   (0x16A000000ull)
#define SHCA_ICM_ACK_TIMEOUT_BASE_ADDR_NO_CACHELINE (0x1AA000000ull)
#define SHCA_ICM_ACK_TIMEOUT_BASE_ADDR_CACHELINE (0x1EA000000ull)

#define SHCA_ICM_QPC_SIZE                (512ull)
#define SHCA_ICM_CQC_SIZE                (64ull)
#define SHCA_ICM_SRQC_SIZE               (64ull)
#define SHCA_ICM_MPT_SIZE                (64ull)
#define SHCA_ICM_TYPE_RESPC_SIZE		 (8192ull)
#define SHCA_ICM_TYPE_IRBKC_SIZE		 (8192ull)
#define SHCA_ICM_TYPE_SSNTC_NO_CACHELNINE_SIZE		 (4096ull)
#define SHCA_ICM_TYPE_SSNTC_CACHELNINE_SIZE		 (8192ull)
#define SHCA_ICM_TYPE_ACK_TIMEOOUTC_SIZE (16)

enum shca_icm_app_mod {
	SHCA_ICM_APP_MOD_GENERAL,
	SHCA_ICM_APP_MOD_HPC,
	SHCA_ICM_APP_MOD_ALL_FLASH,
};

enum shca_icm_context_type {
	SHCA_ICM_CONTEXT_FIRST = 1,
	SHCA_ICM_CONTEXT_SECOND,
};

enum shca_icm_pbl_type {
	SHCA_ICM_PBL_FIRST = 1,
	SHCA_ICM_PBL_SECOND,
	SHCA_ICM_PBL_THIRD,
	SHCA_ICM_PBL_HYBRID_MODE,
	SHCA_ICM_PBL_ERR_TYPE = 0xFF,
};

enum shca_context_type {
	SHCA_CONTEXT_TYPE_QP,
	SHCA_CONTEXT_TYPE_CQ,
	SHCA_CONTEXT_TYPE_SRQ,
	SHCA_CONTEXT_TYPE_MR,
	SHCA_CONTEXT_TYPE_CEQ,
	SHCA_CONTEXT_TYPE_AEQ,
	SHCA_CONTEXT_TYPE_RESP,
	SHCA_CONTEXT_TYPE_IRBK,
	SHCA_CONTEXT_TYPE_SSNT,
	SHCA_CONTEXT_TYPE_ACK_TIMEOOUT,
	SHCA_CONTEXT_TYPE_MAX,
};
#endif
