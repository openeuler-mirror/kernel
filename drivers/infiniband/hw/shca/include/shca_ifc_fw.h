/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_ifc_fw.h
 * @author   zhuguangchuan
 * @date     2023.5.25
 * @brief    驱动与固件的交互协议的结构体和宏定义，包括：各个cmd_layout结构体、
 *           各个cmd的结构体，命令Opcode宏等；
 * @note     创建文件
 */

#ifndef __SHCA_IFC_FW_H__
#define __SHCA_IFC_FW_H__

#include "shca_types.h"
#include "shca_ib_dump_types.h"

#define SHCA_CMD_DATA_BLOCK_SIZE 512
#define SHCA_PCI_CMD_XPORT 7
#define SHCA_LITTLE_ENDIAN_FLAG                              (0x0)
#define SHCA_BIG_ENDIAN_FLAG                                 (0x1)

#define CMD_IF_REV 128

enum shca_context_ops {
	SHCA_CONTEXT_CREATE = 0,
	SHCA_CONTEXT_MODIFY,
	SHCA_CONTEXT_DESTROY,
	SHCA_CONTEXT_READ,
	SHCA_CONTEXT_CMD_MAX,
};

enum ShcaFwFiniteStateMachine {
	SHCA_FW_FSM_ERR_STAT = 0L,
	SHCA_FW_FSM_UNINITIAL,
	SHCA_FW_FSM_WAIT,
	SHCA_FW_FSM_READY,
	SHCA_FW_FSM_OPERATION,
	SHCA_FW_FSM_MAX,
};

struct shca_fw_dump_conn_eq_rep_msg {
	BOOL end_flag;
	U32 session;
	U32 package_idx;
	U32 package_sum_size;
};

struct shca_fw_dump_dma_addr_msg {
	U64 dump_dma_addr;
	U32 dump_dma_size;
};

struct shca_cmd_layout {
	U8		type;
	U8		rsvd0[3];
	U32		in_len;
	U64		in_data_ptr;
	U32		in_header[4];
	U32		out_header[4];
	U64		out_data_ptr;
	U32		out_len;
	U8		token;
	U8		sig;
	U8		index;
	U8		status_own;
};

struct shca_cmd_prot_block {
	U8		data[SHCA_CMD_DATA_BLOCK_SIZE];
	U8		rsvd0[48];
	U64		next;
	U32		block_num;
	U8		rsvd1;
	U8		token;

	U8		ctrl_sig;
	U8		sig;
};

enum {
	CMD_OWNER_SW		= 0x0,
	CMD_OWNER_HW		= 0x1,
	CMD_STATUS_SUCCESS	= 0,
};

struct shca_cmd_in_header {
	U16 opcode;
	U16 uid;
	U8 reserved0;
	U8 level;
	U16 op_mod;
	U64 trace_id;
};

struct shca_cmd_out_header {
	U8 status;
	U8 reserved[3];
	U32 syndrome;
	U32 reserved1[2];
};

struct shca_cmd_mailbox {
	void *buf;
	U64	dma;
	struct shca_cmd_mailbox *next;
};

enum {
	SHCA_CMD_OP_QUERY_HCA_CAP                 = 0x0001,
	SHCA_CMD_OP_QUERY_ADAPTER                 = 0x0002,
	SHCA_CMD_OP_INIT_HCA                      = 0x0003,
	SHCA_CMD_OP_TEARDOWN_HCA                  = 0x0004,
	SHCA_CMD_OP_ENABLE_HCA                    = 0x0005,
	SHCA_CMD_OP_DISABLE_HCA                   = 0x0006,
	SHCA_CMD_OP_QUERY_PAGES                   = 0x0007,
	SHCA_CMD_OP_MANAGE_PAGES                  = 0x0008,
	SHCA_CMD_OP_SET_HCA_CAP                   = 0x0009,
	SHCA_CMD_OP_SET_DRIVER_VERSION            = 0x000A,
	SHCA_CMD_OP_WRITE_FPT                     = 0x000B,
	SHCA_CMD_OP_READ_FPT                      = 0x000C,
	SHCA_CMD_OP_CREATE_CTX                    = 0x000D,
	SHCA_CMD_OP_READ_CTX                      = 0x000E,
	SHCA_CMD_OP_DESTROY_CTX                   = 0x000F,
	SHCA_CMD_OP_GEN_EQE                       = 0x0010,
	SHCA_CMD_OP_CONFIG_INT_MODERATION         = 0x0011,
	SHCA_CMD_OP_ACCESS_REG                    = 0x0012,
	SHCA_CMD_OP_ATTACH_TO_MCG                 = 0x0013,
	SHCA_CMD_OP_DETACH_FROM_MCG               = 0x0014,
	SHCA_CMD_OP_MAD_IFC                       = 0x0015,
	SHCA_CMD_OP_DUMP_LOG                      = 0x0016,
	SHCA_CMD_OP_UPDATE_FW                     = 0x0017,
	SHCA_CMD_OP_IOCTL_CLI                     = 0x0018,
	SHCA_CMD_OP_FW_CORE_DUMP                  = 0x0019,
	SHCA_CMD_OP_FW_LOG_DUMP                   = 0x001A,
	SHCA_CMD_OP_CMD_CONCURRENT_TEST           = 0X001B,
	SHCA_CMD_OP_MODIFY_CTX                    = 0x001C,
	SHCA_CMD_OP_IBDUMP                        = 0x001D,
	SHCA_CMD_OP_QUERY_HCA_CFG                 = 0x001E,
	SHCA_CMD_OP_REWRITE                       = 0x001F,
	SHCA_CMD_OP_QUERY_HW_COUNTERS             = 0x0020,
	SHCA_CMD_OP_PCIE_SCOPE_FOM                = 0x0021,
	SHCA_CMD_OP_MAX
};

enum {
	SHCA_CMD_DELIVERY_STAT_OK				= 0x0,
	SHCA_CMD_DELIVERY_STAT_SIGNAT_ERR		= 0x1,
	SHCA_CMD_DELIVERY_STAT_TOK_ERR			= 0x2,
	SHCA_CMD_DELIVERY_STAT_BAD_BLK_NUM_ERR	= 0x3,
	SHCA_CMD_DELIVERY_STAT_OUT_PTR_ALIGN_ERR	= 0x4,
	SHCA_CMD_DELIVERY_STAT_IN_PTR_ALIGN_ERR	= 0x5,
	SHCA_CMD_DELIVERY_STAT_FW_ERR			= 0x6,
	SHCA_CMD_DELIVERY_STAT_IN_LENGTH_ERR	= 0x7,
	SHCA_CMD_DELIVERY_STAT_OUT_LENGTH_ERR	= 0x8,
	SHCA_CMD_DELIVERY_STAT_RES_FLD_NOT_CLR_ERR	= 0x9,
	SHCA_CMD_DELIVERY_STAT_CMD_DESCR_ERR	= 0xa,
	SHCA_CMD_DELIVERY_STAT_CQDMA_ERR		= 0xb,
	SHCA_CMD_DELIVERY_STAT_CMD_MAX_ERR
};

enum {
	SHCA_CMD_STAT_OK			= 0x0,
	SHCA_CMD_STAT_INT_ERR			= 0x1,
	SHCA_CMD_STAT_BAD_OP_ERR		= 0x2,
	SHCA_CMD_STAT_BAD_PARAM_ERR		= 0x3,
	SHCA_CMD_STAT_BAD_SYS_STATE_ERR		= 0x4,
	SHCA_CMD_STAT_BAD_RES_ERR		= 0x5,
	SHCA_CMD_STAT_RES_BUSY			= 0x6,
	SHCA_CMD_STAT_LIM_ERR			= 0x8,
	SHCA_CMD_STAT_BAD_RES_STATE_ERR		= 0x9,
	SHCA_CMD_STAT_IX_ERR			= 0xa,
	SHCA_CMD_STAT_NO_RES_ERR		= 0xb,
	SHCA_CMD_STAT_BAD_INP_LEN_ERR		= 0xc,
	SHCA_CMD_STAT_BAD_OUTP_LEN_ERR		= 0xd,
	SHCA_CMD_STAT_BAD_QP_STATE_ERR		= 0xe,
	SHCA_CMD_STAT_BAD_PKT_ERR		= 0xf,
	SHCA_CMD_STAT_BAD_SIZE_OUTS_CQES_ERR	= 0x10,
	SHCA_CMD_STAT_FPT_INIT_DONE_TIMEOUT	= 0x11,
	SHCA_CMD_STAT_ICM_CQDMA_ERR			= 0x12,
	SHCA_CMD_STAT_ICM_CMD_BUFFER_ALLOC_ERR	= 0x13,
	SHCA_CMD_STAT_ICM_INVALID_OPCODE_ERR	= 0x14,
	SHCA_CMD_STAT_DB_REG_DONE_TIMEOUT		= 0x15,
	SHCA_CMD_STAT_CTRL_REG_DONE_TIMEOUT	= 0x16,
	SHCA_CMD_STAT_MPT_NOT_SUPPORT_READ		= 0x17,
	SHCA_CMD_STAT_EQN_BOUND				= 0x18,
	SHCA_CMD_STAT_OPCODE_INVALIED			= 0x19,
	SHCA_CMD_STAT_CTX_OPERATE_BEFORE_MASK	= 0x1a,
	SHCA_CMD_STAT_ICM_PADDR_ERR			= 0x1b,
	SHCA_CMD_STAT_QP_STATE_ERR				= 0x1c,
	SHCA_CMD_STAT_CTRL_RSV_STATE_ERR		= 0X1d,
	SHCA_CMD_STAT_CONTEXT_CQDMA_READ_ERR	= 0x1e,
	SHCA_CMD_STAT_CONTEXT_CQDMA_WRITE_ERR	= 0x1f,
	SHCA_CMD_STAT_CONTEXT_GDMA_ERR			= 0x20,
	SHCA_CMD_STAT_CQ_IS_FLUSHING = 0x21,
	SHCA_CMD_STAT_CQ_INVALID = 0x22,
	SHCA_CMD_STAT_CONTEXT_REG_DONE_SWRESET = 0x23,
	SHCA_CMD_STAT_MAX_ERR
};

__maybe_unused static inline const S8 *drv_core_deliv_status_to_str(U8 status)
{
	STATIC const S8 *drv_core_delivery_err_str[] = {
		[SHCA_CMD_DELIVERY_STAT_OK]		= "no errors",
		[SHCA_CMD_DELIVERY_STAT_SIGNAT_ERR] = "signature error",
		[SHCA_CMD_DELIVERY_STAT_TOK_ERR]	= "token error",
		[SHCA_CMD_DELIVERY_STAT_BAD_BLK_NUM_ERR] = "bad block number",
		[SHCA_CMD_DELIVERY_STAT_OUT_PTR_ALIGN_ERR] = "output pointer not aligned to block size",
		[SHCA_CMD_DELIVERY_STAT_IN_PTR_ALIGN_ERR] = "input pointer not aligned to block size",
		[SHCA_CMD_DELIVERY_STAT_FW_ERR] = "firmware internal error",
		[SHCA_CMD_DELIVERY_STAT_IN_LENGTH_ERR] = "command input length error",
		[SHCA_CMD_DELIVERY_STAT_OUT_LENGTH_ERR] = "command output length error",
		[SHCA_CMD_DELIVERY_STAT_RES_FLD_NOT_CLR_ERR] = "reserved fields not cleared",
		[SHCA_CMD_DELIVERY_STAT_CMD_DESCR_ERR] = "bad command descriptor type",
		[SHCA_CMD_DELIVERY_STAT_CQDMA_ERR]     = "cqdma error",
		[SHCA_CMD_DELIVERY_STAT_CMD_MAX_ERR] = "unknown status code"
	};
	status = status > SHCA_CMD_DELIVERY_STAT_CMD_MAX_ERR ? SHCA_CMD_DELIVERY_STAT_CMD_MAX_ERR : status;
	return drv_core_delivery_err_str[status];
}

__maybe_unused static inline const S8 *drv_core_cmd_status_str(U8 status)
{
	STATIC const S8 *drv_core_status_str[] = {
		[SHCA_CMD_STAT_OK] = "OK",
		[SHCA_CMD_STAT_INT_ERR] = "internal error",
		[SHCA_CMD_STAT_BAD_OP_ERR] = "bad operation",
		[SHCA_CMD_STAT_BAD_PARAM_ERR] = "bad parameter",
		[SHCA_CMD_STAT_BAD_SYS_STATE_ERR] = "bad system state",
		[SHCA_CMD_STAT_BAD_RES_ERR] = "bad resource",
		[SHCA_CMD_STAT_RES_BUSY] = "resource busy",
		[SHCA_CMD_STAT_LIM_ERR] = "limits exceeded",
		[SHCA_CMD_STAT_BAD_RES_STATE_ERR] = "bad resource state",
		[SHCA_CMD_STAT_IX_ERR] = "bad index",
		[SHCA_CMD_STAT_NO_RES_ERR] = "no resources",
		[SHCA_CMD_STAT_BAD_INP_LEN_ERR] = "bad input length",
		[SHCA_CMD_STAT_BAD_OUTP_LEN_ERR] = "bad output length",
		[SHCA_CMD_STAT_BAD_QP_STATE_ERR] = "bad QP state",
		[SHCA_CMD_STAT_BAD_PKT_ERR] = "bad packet (discarded)",
		[SHCA_CMD_STAT_BAD_SIZE_OUTS_CQES_ERR] = "bad size too many outstanding CQEs",
		[SHCA_CMD_STAT_FPT_INIT_DONE_TIMEOUT]		= "fpt init get done timeout",
		[SHCA_CMD_STAT_ICM_CQDMA_ERR]				= "icm cqdma err",
		[SHCA_CMD_STAT_ICM_CMD_BUFFER_ALLOC_ERR]	= "icm cmd alloc buffer err",
		[SHCA_CMD_STAT_ICM_INVALID_OPCODE_ERR]	= "icm cmd receive invalid opcode",
		[SHCA_CMD_STAT_DB_REG_DONE_TIMEOUT]		= "context db reg get done timemout",
		[SHCA_CMD_STAT_CTRL_REG_DONE_TIMEOUT]		= "context ctrl reg get done timeout",
		[SHCA_CMD_STAT_MPT_NOT_SUPPORT_READ]		= "mpt not support read err",
		[SHCA_CMD_STAT_EQN_BOUND]					= "eqn bound err",
		[SHCA_CMD_STAT_OPCODE_INVALIED]			= "opcode invalied err",
		[SHCA_CMD_STAT_CTX_OPERATE_BEFORE_MASK]	= "ctx operate before mask effect err",
		[SHCA_CMD_STAT_ICM_PADDR_ERR]				= "icm paddr err",
		[SHCA_CMD_STAT_QP_STATE_ERR]				= "qp state err",
		[SHCA_CMD_STAT_CTRL_RSV_STATE_ERR]			= "contxt ctrl reg rsv err",
		[SHCA_CMD_STAT_CONTEXT_CQDMA_READ_ERR]		= "context cqdma read err",
		[SHCA_CMD_STAT_CONTEXT_CQDMA_WRITE_ERR]	= "context cqdma write err",
		[SHCA_CMD_STAT_CONTEXT_GDMA_ERR]			= "context gdma err",
		[SHCA_CMD_STAT_CQ_IS_FLUSHING] = "CQ creation failed due to an undrained CQ FIFO",
		[SHCA_CMD_STAT_CQ_INVALID] = "CQ creation failed, the CQN can no longer be used",
		[SHCA_CMD_STAT_CONTEXT_REG_DONE_SWRESET] = "db reg get done err, because of swresetting",
		[SHCA_CMD_STAT_MAX_ERR] = "unknown status"
	};
	status = status > SHCA_CMD_STAT_MAX_ERR ? SHCA_CMD_STAT_MAX_ERR : status;
	return drv_core_status_str[status];
}

enum {
	SHCA_CMD_CLI_OK              = 0x0,
	SHCA_CMD_CLI_FAILED          = -1,
};

enum {
	SHCA_REG_QPTS            = 0x4002,
	SHCA_REG_QETCR		 = 0x4005,
	SHCA_REG_QTCT		 = 0x400a,
	SHCA_REG_QPDPM           = 0x4013,
	SHCA_REG_QCAM            = 0x4019,
	SHCA_REG_DCBX_PARAM      = 0x4020,
	SHCA_REG_DCBX_APP        = 0x4021,
	SHCA_REG_FPGA_CAP	 = 0x4022,
	SHCA_REG_FPGA_CTRL	 = 0x4023,
	SHCA_REG_FPGA_ACCESS_REG = 0x4024,
	SHCA_REG_CORE_DUMP	 = 0x402e,
	SHCA_REG_PCAP		 = 0x5001,
	SHCA_REG_PMTU		 = 0x5003,
	SHCA_REG_PTYS		 = 0x5004,
	SHCA_REG_PAOS		 = 0x5006,
	SHCA_REG_PFCC            = 0x5007,
	SHCA_REG_PPCNT		 = 0x5008,
	SHCA_REG_PPTB            = 0x500b,
	SHCA_REG_PBMC            = 0x500c,
	SHCA_REG_PMAOS		 = 0x5012,
	SHCA_REG_PUDE		 = 0x5009,
	SHCA_REG_PMPE		 = 0x5010,
	SHCA_REG_PELC		 = 0x500e,
	SHCA_REG_PVLC		 = 0x500f,
	SHCA_REG_PCMR		 = 0x5041,
	SHCA_REG_PDDR		 = 0x5031,
	SHCA_REG_PMLP		 = 0x5002,
	SHCA_REG_PPLM		 = 0x5023,
	SHCA_REG_PCAM		 = 0x507f,
	SHCA_REG_NODE_DESC	 = 0x6001,
	SHCA_REG_HOST_ENDIANNESS = 0x7004,
	SHCA_REG_MCIA		 = 0x9014,
	SHCA_REG_MFRL		 = 0x9028,
	SHCA_REG_MLCR		 = 0x902b,
	SHCA_REG_MTRC_CAP	 = 0x9040,
	SHCA_REG_MTRC_CONF	 = 0x9041,
	SHCA_REG_MTRC_STDB	 = 0x9042,
	SHCA_REG_MTRC_CTRL	 = 0x9043,
	SHCA_REG_MPEIN		 = 0x9050,
	SHCA_REG_MPCNT		 = 0x9051,
	SHCA_REG_MTPPS		 = 0x9053,
	SHCA_REG_MTPPSE		 = 0x9054,
	SHCA_REG_MTUTC		 = 0x9055,
	SHCA_REG_MPEGC		 = 0x9056,
	SHCA_REG_MCQS		 = 0x9060,
	SHCA_REG_MCQI		 = 0x9061,
	SHCA_REG_MCC		 = 0x9062,
	SHCA_REG_MCDA		 = 0x9063,
	SHCA_REG_MCAM		 = 0x907f,
	SHCA_REG_MIRC		 = 0x9162,
	SHCA_REG_SBCAM		 = 0xB01F,
	SHCA_REG_RESOURCE_DUMP   = 0xC000,
	SHCA_REG_TRUST_LEVEL     = 0xC007,
	SHCA_REG_DTOR            = 0xC00E,
};

#define SHCA_CMD_OP_UNKNOWN_CODE "unknown command opcode"

__maybe_unused static const S8 *shca_drv_core_command_str(S32 command)
{
	S8 *str = NULL;
#define SHCA_COMMAND_STR_CASE(__cmd) case SHCA_CMD_OP_ ## __cmd: str = #__cmd; break

	switch (command) {
		SHCA_COMMAND_STR_CASE(QUERY_HCA_CAP);
		SHCA_COMMAND_STR_CASE(QUERY_ADAPTER);
		SHCA_COMMAND_STR_CASE(INIT_HCA);
		SHCA_COMMAND_STR_CASE(TEARDOWN_HCA);
		SHCA_COMMAND_STR_CASE(ENABLE_HCA);
		SHCA_COMMAND_STR_CASE(DISABLE_HCA);
		SHCA_COMMAND_STR_CASE(QUERY_PAGES);
		SHCA_COMMAND_STR_CASE(MANAGE_PAGES);
		SHCA_COMMAND_STR_CASE(SET_HCA_CAP);
		SHCA_COMMAND_STR_CASE(SET_DRIVER_VERSION);
		SHCA_COMMAND_STR_CASE(WRITE_FPT);
		SHCA_COMMAND_STR_CASE(READ_FPT);
		SHCA_COMMAND_STR_CASE(CREATE_CTX);
		SHCA_COMMAND_STR_CASE(READ_CTX);
		SHCA_COMMAND_STR_CASE(DESTROY_CTX);
		SHCA_COMMAND_STR_CASE(GEN_EQE);
		SHCA_COMMAND_STR_CASE(CONFIG_INT_MODERATION);
		SHCA_COMMAND_STR_CASE(ACCESS_REG);
		SHCA_COMMAND_STR_CASE(ATTACH_TO_MCG);
		SHCA_COMMAND_STR_CASE(DETACH_FROM_MCG);
		SHCA_COMMAND_STR_CASE(MAD_IFC);
		SHCA_COMMAND_STR_CASE(DUMP_LOG);
		SHCA_COMMAND_STR_CASE(UPDATE_FW);
		SHCA_COMMAND_STR_CASE(IOCTL_CLI);
		SHCA_COMMAND_STR_CASE(CMD_CONCURRENT_TEST);
		SHCA_COMMAND_STR_CASE(FW_CORE_DUMP);
		SHCA_COMMAND_STR_CASE(FW_LOG_DUMP);
		SHCA_COMMAND_STR_CASE(MODIFY_CTX);
		SHCA_COMMAND_STR_CASE(IBDUMP);
		SHCA_COMMAND_STR_CASE(QUERY_HCA_CFG);
		SHCA_COMMAND_STR_CASE(REWRITE);
		SHCA_COMMAND_STR_CASE(QUERY_HW_COUNTERS);
		SHCA_COMMAND_STR_CASE(PCIE_SCOPE_FOM);
	default:
		str = SHCA_CMD_OP_UNKNOWN_CODE;
		break;
	}
	return str;
}

enum drv_core_cap_mode {
	SHCA_CAP_OPMOD_GET_CUR,
	SHCA_CAP_OPMOD_GET_MAX
};

enum drv_core_teardown_mode {
	SHCA_CMD_OP_MODE_NORMAL_TEARDOWN = 0,
	SHCA_CMD_OP_MODE_FAST_TEARDOWN = 1,
};

enum drv_core_cap_type {
	SHCA_CAP_GENERAL = 0,
	SHCA_CAP_DEBUG,
	SHCA_CAP_ATOMIC,

	SHCA_CAP_NUM
};

#define SHCA_CAP_GEN(dev, field)	\
	dev->caps[SHCA_CAP_GENERAL]->cap_cur.cap_general.field

#define SHCA_CAP_GEN_SET(dev, field, value) dev->caps[SHCA_CAP_GENERAL]->cap_cur.cap_general.field = value

#define SHCA_CAP_ATO(dev, field)	\
	dev->caps[SHCA_CAP_ATOMIC]->cap_cur.cap_atomic.field

#define SHCA_CAP_ATO_SET(dev, field, value) dev->caps[SHCA_CAP_ATOMIC]->cap_cur.cap_atomic.field = value

enum {
	SHCA_HEALTH_SYNDR_FW_ERR		= 0x1,
	SHCA_HEALTH_SYNDR_IRISC_ERR		= 0x7,
	SHCA_HEALTH_SYNDR_HW_UNRECOVERABLE_ERR	= 0x8,
	SHCA_HEALTH_SYNDR_CRC_ERR		= 0x9,
	SHCA_HEALTH_SYNDR_FETCH_PCI_ERR		= 0xa,
	SHCA_HEALTH_SYNDR_HW_FTL_ERR		= 0xb,
	SHCA_HEALTH_SYNDR_ASYNC_EQ_OVERRUN_ERR	= 0xc,
	SHCA_HEALTH_SYNDR_EQ_ERR		= 0xd,
	SHCA_HEALTH_SYNDR_EQ_INV		= 0xe,
	SHCA_HEALTH_SYNDR_FFSER_ERR		= 0xf,
	SHCA_HEALTH_SYNDR_HIGH_TEMP		= 0x10
};

static inline const S8 *drv_core_health_synd_str(U8 synd)
{
	switch (synd) {
	case SHCA_HEALTH_SYNDR_FW_ERR:
		return "firmware internal error";
	case SHCA_HEALTH_SYNDR_IRISC_ERR:
		return "irisc not responding";
	case SHCA_HEALTH_SYNDR_HW_UNRECOVERABLE_ERR:
		return "unrecoverable hardware error";
	case SHCA_HEALTH_SYNDR_CRC_ERR:
		return "firmware CRC error";
	case SHCA_HEALTH_SYNDR_FETCH_PCI_ERR:
		return "ICM fetch PCI error";
	case SHCA_HEALTH_SYNDR_HW_FTL_ERR:
		return "HW fatal error\n";
	case SHCA_HEALTH_SYNDR_ASYNC_EQ_OVERRUN_ERR:
		return "async EQ buffer overrun";
	case SHCA_HEALTH_SYNDR_EQ_ERR:
		return "EQ error";
	case SHCA_HEALTH_SYNDR_EQ_INV:
		return "Invalid EQ referenced";
	case SHCA_HEALTH_SYNDR_FFSER_ERR:
		return "FFSER error";
	case SHCA_HEALTH_SYNDR_HIGH_TEMP:
		return "High temperature";
	default:
		return "unrecognized error";
	}
}

enum {
	SHCA_FW_DUMP_SUBTYPE_FIRST = 0x1,
	SHCA_FW_DUMP_SUBTYPE_CONN = 0x2,
	SHCA_FW_DUMP_SUBTYPE_CONN_STOP = 0x3,
};

static inline const S8 *drv_core_fw_dump_subtype_str(U8 type)
{
	switch (type) {
	case SHCA_FW_DUMP_SUBTYPE_FIRST:
		return "first dump";
	case SHCA_FW_DUMP_SUBTYPE_CONN:
		return "connect dump";
	case SHCA_FW_DUMP_SUBTYPE_CONN_STOP:
		return "stop dump";
	default:
		return "error type";
	}
}

enum {
	SHCA_GENERAL_SUBTYPE_DELAY_DROP_TIMEOUT = 0x1,
	SHCA_GENERAL_SUBTYPE_PCI_POWER_CHANGE_EVENT = 0x5,
	SHCA_GENERAL_SUBTYPE_FW_LIVE_PATCH_EVENT = 0x7,
	SHCA_GENERAL_SUBTYPE_PCI_SYNC_FOR_FW_UPDATE_EVENT = 0x8,
};

enum {
	SHCA_PORT_CHANGE_SUBTYPE_DOWN		= 1,
	SHCA_PORT_CHANGE_SUBTYPE_ACTIVE		= 4,
	SHCA_PORT_CHANGE_SUBTYPE_INITIALIZED	= 5,
	SHCA_PORT_CHANGE_SUBTYPE_LID		= 6,
	SHCA_PORT_CHANGE_SUBTYPE_PKEY		= 7,
	SHCA_PORT_CHANGE_SUBTYPE_GUID		= 8,
	SHCA_PORT_CHANGE_SUBTYPE_CLIENT_REREG	= 9,
	SHCA_PORT_CHANGE_SUBTYPE_SM_LID		= 10,
	SHCA_PORT_CHANGE_SUBTYPE_TRAP		= 11,
	SHCA_PORT_CHANGE_SUBTYPE_PREFIX		= 12,
	SHCA_PORT_CHANGE_SUBTYPE_SYS_GUID	= 13,
};

enum {
	SHCA_TRAP_SUBTYPE_SEND,
	SHCA_TRAP_SUBTYPE_REPRESS,
};

#define SHCA_ASYNC_IO_EVENT_MASK ((1ull << SHCA_EVENT_TYPE_COMM_EST)	| \
				(1ull << SHCA_EVENT_TYPE_CQ_ERR)				| \
				(1ull << SHCA_EVENT_TYPE_WQ_CATAS_ERROR)		| \
				(1ull << SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR)	| \
				(1ull << SHCA_EVENT_TYPE_WQ_ACCESS_ERROR)		| \
				(1ull << SHCA_EVENT_TYPE_LAST_WQE)				| \
				(1ull << SHCA_EVENT_TYPE_SRQ_RQ_LIMIT)			| \
				(1ull << SHCA_EVENT_TYPE_DB_CONGESTION)			| \
				(1ull << SHCA_EVENT_TYPE_LOAD_QPC_ERR)			| \
				(1ull << SHCA_EVENT_TYPE_QPC_CFG_ERR)			| \
				(1ull << SHCA_EVENT_TYPE_DMA_WQE_READ_ERR)		| \
				(1ull << SHCA_EVENT_TYPE_RESPCACHE_READ_ERR)	| \
				(1ull << SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR)		| \
				(1ull << SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR)		| \
				(1ull << SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR))

#define SHCA_ASYNC_IO_PF1_EVENT_MASK (1ull << SHCA_EVENT_TYPE_LAST_WQE)

enum {
	SHCA_SOC_TEMP_WARN_SUBTYPE_WARN     = 0X0,
	SHCA_SOC_TEMP_WARN_SUBTYPE_WARN_OFF = 0X1,
	SHCA_SOC_TEMP_WARN_SUBTYPE_ERR      = 0X2,
};

enum drv_core_events_type {
	SHCA_EVENT_TYPE_ANY				= 0,
	SHCA_EVENT_TYPE_COMP				= 0,
	SHCA_EVENT_TYPE_COMM_EST			= 0x2,
	SHCA_EVENT_TYPE_CQ_ERR				= 0x4,
	SHCA_EVENT_TYPE_WQ_CATAS_ERROR		= 0x5,
	SHCA_EVENT_TYPE_CMD				= 0xa,
	SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR	= 0x10,
	SHCA_EVENT_TYPE_WQ_ACCESS_ERROR	= 0x11,
	SHCA_EVENT_TYPE_LAST_WQE			= 0x13,
	SHCA_EVENT_TYPE_SRQ_RQ_LIMIT		= 0x14,
	SHCA_EVENT_TYPE_DB_CONGESTION		= 0x1a,

	SHCA_EVENT_TYPE_LOAD_QPC_ERR		= 0x31,
	SHCA_EVENT_TYPE_QPC_CFG_ERR		= 0x32,
	SHCA_EVENT_TYPE_DMA_WQE_READ_ERR	= 0x33,
	SHCA_EVENT_TYPE_RESPCACHE_READ_ERR	= 0x34,
	SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR	= 0x35,
	SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR	= 0x36,
	SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR	= 0x37,
	SHCA_EVENT_TYPE_PORT_CHANGE		= 0x40,
	SHCA_EVENT_TYPE_TEMP_WARN,
	SHCA_EVENT_TYPE_GENERAL,
	SHCA_EVENT_TYPE_FW_CORE_DUMP,
	SHCA_EVENT_TYPE_FW_LOG_DUMP,
	SHCA_EVENT_TYPE_SYSTEM_ERROR,
	SHCA_EVENT_TYPE_MONITOR_HW,
	SHCA_EVENT_TYPE_MONITOR_SW,
	SHCA_EVENT_TYPE_TRAP,

	SHCA_EVENT_TYPE_PORT_MODULE,
	SHCA_EVENT_TYPE_INTERNAL_ERR,
	SHCA_EVENT_TYPE_GPIO,
	SHCA_EVENT_TYPE_STALL,
	SHCA_EVENT_TYPE_PAGE_REQ,
	SHCA_EVENT_TYPE_SWRESET,

	SHCA_EVENT_TYPE_MAX,
};

static inline const S8 *drv_core_eqe_type_str(U8 type)
{
	switch (type) {
	case SHCA_EVENT_TYPE_COMP:
		return "SHCA_EVENT_TYPE_COMP";
	case SHCA_EVENT_TYPE_COMM_EST:
		return "SHCA_EVENT_TYPE_COMM_EST";
	case SHCA_EVENT_TYPE_CQ_ERR:
		return "SHCA_EVENT_TYPE_CQ_ERR";
	case SHCA_EVENT_TYPE_WQ_CATAS_ERROR:
		return "SHCA_EVENT_TYPE_WQ_CATAS_ERROR";
	case SHCA_EVENT_TYPE_CMD:
		return "SHCA_EVENT_TYPE_CMD";
	case SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR:
		return "SHCA_EVENT_TYPE_WQ_INVAL_REQ_ERROR";
	case SHCA_EVENT_TYPE_WQ_ACCESS_ERROR:
		return "SHCA_EVENT_TYPE_WQ_ACCESS_ERROR";
	case SHCA_EVENT_TYPE_LAST_WQE:
		return "SHCA_EVENT_TYPE_LAST_WQE";
	case SHCA_EVENT_TYPE_SRQ_RQ_LIMIT:
		return "SHCA_EVENT_TYPE_SRQ_RQ_LIMIT";
	case SHCA_EVENT_TYPE_DB_CONGESTION:
		return "SHCA_EVENT_TYPE_DB_CONGESTION";
	case SHCA_EVENT_TYPE_LOAD_QPC_ERR:
		return "SHCA_EVENT_TYPE_LOAD_QPC_ERR";
	case SHCA_EVENT_TYPE_QPC_CFG_ERR:
		return "SHCA_EVENT_TYPE_QPC_CFG_ERR";
	case SHCA_EVENT_TYPE_DMA_WQE_READ_ERR:
		return "SHCA_EVENT_TYPE_DMA_WQE_READ_ERR";
	case SHCA_EVENT_TYPE_RESPCACHE_READ_ERR:
		return "SHCA_EVENT_TYPE_RESPCACHE_READ_ERR";
	case SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR:
		return "SHCA_EVENT_TYPE_SQ_WQE_INFO_ERR";
	case SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR:
		return "SHCA_EVENT_TYPE_SQ_RETRY_INFO_ERR";
	case SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR:
		return "SHCA_EVENT_TYPE_LOAD_CONTEXT_ERR";
	case SHCA_EVENT_TYPE_PORT_CHANGE:
		return "SHCA_EVENT_TYPE_PORT_CHANGE";
	case SHCA_EVENT_TYPE_PORT_MODULE:
		return "SHCA_EVENT_TYPE_PORT_MODULE";
	case SHCA_EVENT_TYPE_TEMP_WARN:
		return "SHCA_EVENT_TYPE_TEMP_WARN";
	case SHCA_EVENT_TYPE_FW_CORE_DUMP:
		return "SHCA_EVENT_TYPE_FW_CORE_DUMP";
	case SHCA_EVENT_TYPE_FW_LOG_DUMP:
		return "SHCA_EVENT_TYPE_FW_LOG_DUMP";
	case SHCA_EVENT_TYPE_SYSTEM_ERROR:
		return "SHCA_EVENT_TYPE_SYSTEM_ERROR";
	case SHCA_EVENT_TYPE_STALL:
		return "SHCA_EVENT_TYPE_STALL";
	case SHCA_EVENT_TYPE_MONITOR_HW:
		return "SHCA_EVENT_TYPE_MONITOR_HW";
	case SHCA_EVENT_TYPE_MONITOR_SW:
		return "SHCA_EVENT_TYPE_MONITOR_SW";
	case SHCA_EVENT_TYPE_PAGE_REQ:
		return "SHCA_EVENT_TYPE_PAGE_REQ";
	case SHCA_EVENT_TYPE_TRAP:
		return "SHCA_EVENT_TYPE_TRAP";
	case SHCA_EVENT_TYPE_INTERNAL_ERR:
		return "SHCA_EVENT_TYPE_INTERNAL_ERR";
	case SHCA_EVENT_TYPE_GENERAL:
		return "SHCA_EVENT_TYPE_GENERAL";
	case SHCA_EVENT_TYPE_GPIO:
		return "SHCA_EVENT_TYPE_GPIO";
	default:
		return "Unrecognized event";
	}
}

enum shca_eq_type {
	SHCA_EQ_TYPE_CMD,
	SHCA_EQ_TYPE_IO,
	SHCA_EQ_TYPE_IO_PF1,
	SHCA_EQ_TYPE_MGT,
	SHCA_EQ_TYPE_COMP,
};

static inline const S8 *drv_core_eq_type_str(U8 type)
{
	switch (type) {
	case SHCA_EQ_TYPE_MGT:
		return "SHCA_EQ_TYPE_MGT";
	case SHCA_EQ_TYPE_CMD:
		return "SHCA_EQ_TYPE_CMD";
	case SHCA_EQ_TYPE_IO:
		return "SHCA_EQ_TYPE_IO";
	case SHCA_EQ_TYPE_IO_PF1:
		return "SHCA_EQ_TYPE_IO_PF1";
	case SHCA_EQ_TYPE_COMP:
		return "SHCA_EQ_TYPE_COMP";
	default:
		return "Unrecognized eq type";
	}
}

struct drv_core_eq_cmd_info {
	enum shca_eq_type type;
	U32 eqn;
};

struct shca_drv_core_eq_create {
	struct shca_cmd_in_header head;
	struct drv_core_eq_cmd_info data;
};

#define shca_drv_core_eq_destroy shca_drv_core_eq_create

enum {
	SHCA_GEN_EQE_TYPE_MGT,
	SHCA_GEN_EQE_TYPE_MGT_BYPASS,
};

struct drv_core_gen_eqe_cmd_info {
	S32 type;
};

struct shca_drv_core_eqe_gen {
	struct shca_cmd_in_header head;
	struct drv_core_gen_eqe_cmd_info data;
};

#pragma pack(1)
struct drv_core_eqe_qp_srq {
	U32	rsv[5];
	U32	timestamp;

	U32	type : 8;
	U32	qp_srq_n : 24;
};

struct drv_core_eqe_cq_err {
	U32	rsv[5];
	U32	timestamp;

	U32	syndrome : 8;
	U32	cqn : 24;
};

struct drv_core_eqe_cmd {
	U32	rsv[5];
	U32	timestamp;
	U32	cmd_done_id;
};

struct drv_core_eqe_fwb_congestion {
	U32	rsv[5];
	U32	timestamp;

	U32	congestion_level : 8;
	U32	congestion_type : 24;
};

struct drv_core_eqe_qpc_err {
	U32	rsv[5];
	U32	timestamp;

	U32	type : 8;
	U32	qpn : 24;
};

struct drv_core_eqe_comp {
	U32	rsv[5];
	U32	timestamp;

	U32	rsv1 : 8;
	U32	cqn : 24;
};

struct drv_core_eqe_port_state {
	U8	reserved0[8];
	U8	port;
};

struct drv_core_eqe_gpio {
	U32	reserved0[2];
	U64	gpio_event;
};

#define SYNC_RST_STATE_MASK		0xf
enum sync_rst_state_type {
	SHCA_SYNC_RST_STATE_RESET_REQUEST	= 0x0,
	SHCA_SYNC_RST_STATE_RESET_NOW		= 0x1,
	SHCA_SYNC_RST_STATE_RESET_ABORT		= 0x2,
};

enum sync_rst_func_type {
	SHCA_SYNC_RST_TYPE_SWRESET			= 0x0,
	SHCA_SYNC_RST_TYPE_GLOBAL_RESET		= 0x1,
	SHCA_SYNC_RST_TYPE_MAX,
};

struct drv_core_eqe_sync_fw_update {
	U8 reserved_at_0[2];
	U8 sync_rst_type;
	U8 sync_rst_state;
};

struct drv_core_eqe_temp_warning {
	U32 threshold_temp;
	S32 current_temp;
};

struct drv_core_eqe_port_module {
	U8	reserved_at_0;
	U8	module;
	U8	reserved_at_2;
	U8	module_status;
	U8	reserved_at_4[2];
	U8	error_type;
};

#define SHCA_HEALTH_MONITOR_STATUS_MAX 5
struct drv_core_eqe_health_monitor {
	U32 err_code;
	U32 reg_cnt;
	U32 reg_status[SHCA_HEALTH_MONITOR_STATUS_MAX];
};

struct drv_core_eqe_qp_port_inv {
	U32	qpn : 24;
	U32	rsv : 8;
};

struct drv_core_eqe_dump_conn {
	BOOL    end_flag;
	U32	session;
	U32	package_idx;
	U32	package_size;
};

struct drv_core_eqe_reach_limit_rate {
	U32	qpn : 24;
	U32	rsv : 8;
};

union ev_data {
	U32 pad[7];
	struct drv_core_eqe_qp_srq qp_srq;
	struct drv_core_eqe_cq_err cq_err;
	struct drv_core_eqe_cmd cmd;
	struct drv_core_eqe_fwb_congestion fwb_congestion;
	struct drv_core_eqe_qpc_err qpc_err;
	struct drv_core_eqe_comp comp;

	struct drv_core_eqe_port_state port_state;
	struct drv_core_eqe_gpio gpio;
	struct drv_core_eqe_sync_fw_update sync_fw_update;
	struct drv_core_eqe_temp_warning temp_warn;
	struct drv_core_eqe_port_module port_module;
	struct drv_core_eqe_health_monitor health_monitor;
	struct drv_core_eqe_dump_conn dump_conn;
	struct drv_core_eqe_qp_port_inv port_inv;
	struct drv_core_eqe_reach_limit_rate reach_limit_rate;
};

struct shca_drv_core_eqe {
	U8 sub_type;
	U8 intr;
	U8 type;
	U8 rsv1;
	U32 rsv2[7];
	union ev_data data;
	U32 owner : 1;
	U32 rsv3 : 31;
};
#pragma pack()

enum shca_wq_access_mode {
	SHCA_WQ_ACCESS_MODE_CONTINUOUS_ADDR = 0,
	SHCA_WQ_ACCESS_MODE_CONTINUOUS_PBL = 1,
};

enum shca_qp_state {
	SHCA_QP_STATE_RST	= 0x0,
	SHCA_QP_STATE_INIT	= 0x1,
	SHCA_QP_STATE_RTR	= 0x2,
	SHCA_QP_STATE_RTS	= 0x3,
	SHCA_QP_STATE_RSV	= 0x4,
	SHCA_QP_STATE_SQE	= 0x5,
	SHCA_QP_STATE_ERR	= 0x6,
	SHCA_QP_NUM_STATE,
};

enum {
	SHCA_NON_ZERO_RQ	= 0x0,
	SHCA_SRQ_RQ			= 0x1,
	SHCA_ZERO_LEN_RQ	= 0x3
};

enum {
	SHCA_LOG_MSG_MAX_8 = 8,
	SHCA_LOG_MSG_MAX_12 = 12,
};

enum shca_qp_type {
	SHCA_QP_ST_RC               = 0x0,
	SHCA_QP_ST_UD               = 0x2,
	SHCA_QP_ST_QP0              = 0x7,
	SHCA_QP_ST_QP1              = 0x8,
	SHCA_QP_ST_MAX
};

enum {
	SHCA_IB_MTU_256  = 256,
	SHCA_IB_MTU_512  = 512,
	SHCA_IB_MTU_1024 = 1024,
	SHCA_IB_MTU_2048 = 2048,
	SHCA_IB_MTU_4096 = 4096,
};

enum {
	SHCA_SEND_WQE_DS	= 16,
	SHCA_SEND_WQE_BB	= 64,
	SHCA_RECV_WQE_BB	= 256,
};

#pragma pack(1)
struct shca_ifc_qpc {
	U32		rsv0:15;
	U32		pf_id:1;
	U32		qp_type:8;
	U32		rsv1:4;
	U32		qp_state:4;
	U32		pd:24;
	U32		ack_mode:1;
	U32		rsv2:5;
	U32		block_lb_mc:1;
	U32		rsv3:1;
	U32		rsv4:11;
	U32		log_sq_size:4;
	U32		rsv5:1;
	U32		log_rq_stride:3;
	U32		log_rq_size:4;
	U32		rsv6:1;
	U32		log_msg_max:5;
	U32		PMTU:3;
	U32		rq_lwm:16;
	U32		rsv7:16;
	U32		tph_st:8;
	U32		payload_wr_th:1;
	U32		payload_wr_ph:2;
	U32		payload_rd_th:1;
	U32		payload_rd_ph:2;
	U32		wqe_rd_th:1;
	U32		wqe_rd_ph:2;
	U32		rqe_rd_th:1;
	U32		rqe_rd_ph:2;
	U32		wq_signature:1;
	U32		rsv8:11;
	U32		remote_qpn:24;
	U32		log_page_size:5;
	U32		rsv9:3;
	U32		pkey_index:16;
	U32		rsv10:15;
	U32		fl:1;
	U32		DLID:17;
	U32		mlid:7;
	U32		rsv11:8;
	U32		rsv12:8;
	U32		stat_rate:4;
	U32		log_rtm:4;
	U32		src_addr_index:8;
	U32		rsv13:3;
	U32		ack_timeout:5;
	U32		local_qpn:24;
	U32		rsv40:8;
	U32		rsv14[4];
	U32		rsv16:5;
	U32		cur_retry_count:3;
	U32		cur_rnr_retry:3;
	U32		rsv17:2;
	U32		rnr_retry_num:3;
	U32		tmo_retry_num:3;
	U32		rsv18:2;
	U32		log_sra_max:4;
	U32		rsv19:3;
	U32		log_ack_req_freq:4;
	U32		rsv20:16;
	U32		lport_num:8;
	U32		sl:4;
	U32		vl:4;
	U32		rsv22[4];
	U32		page_offset:13;
	U32		rsv24:8;
	U32		log_rra_max:4;
	U32		rsv25:7;
	U32		send_start_psn:24;
	U32		min_rnr_nak:5;
	U32		rsv26:3;
	U32		rsv27;
	U32		cqn_rcv:24;
	U32		rsv28:8;
	U64		dbr_addr;
	U32		q_key;
	U32		srqn:24;
	U32		rq_type:3;
	U32		rsv29:5;
	U32		cqn_snd:24;
	U32		rsv30:8;
	U32		rsv31[7];
	U32		rsv32:30;
	U32		comm_set:1;
	U32		mirror_qp:1;
	U32		rcv_start_psn:24;
	U32		rsv33:8;
	U32		rsv34[4];
	U64		pbl_pointer;
	U32		rsv35:2;
	U32		wq_access_mode:1;
	U32		rsv36:29;

	U32		qpc_ud_sqer2rts_flag:1;
	U32		rsv_hw0:31;
	U32		qp_destroy_flag:1;
	U32		qp_rst_flag:1;
	U32		rx_cnp_flag:1;
	U32		rx_nak_flag:1;
	U32		rx_ack_retry_flag:1;
	U32		nak_record:1;
	U32		ack_type:2;
	U32		ack_psn:24;
	U32		ack_syndrome:8;
	U32		ack_msn:24;
	U64		resp_pa_l;
	U64		resp_pa_h;
	U32		resp_pa_vld:1;
	U32		rx_resp_wr_ptr_out:8;
	U32		rsv39:4;
	U32		rx_resp_retry_wr_ptr_out:8;
	U32		rx_resp_rd_flag:1;
	U32		rx_resp_ptr_out_lock:8;
	U32		boundary_done:1;
	U32			last_cqe_flag_n:1;
	U32		rsv_hw1:24;
	U32		rx_resp_retry_wr_cnt:8;
	U32		rsv_hw2:2;
	U32		fake_write_soft_flag:1;
	U32		newest_credit:5;
	U32		rx_resp_newest_psn:24;
	U32		rmsn:24;
	U32		rsv_hw3:4;
	U32		rx_tgt_qp_state:4;
	U32		rsv_hw4;
	U32		wqe_destroy_ack_flag:1;
	U32		wqe_reset_ack_flag:1;
	U32		wqe_destroy_ack_sended:1;
	U32		wqe_reset_ack_sended:1;
	U32		rsv_hw5:28;
	U32		hw_sq_wqebb_counter:16;
	U32		sw_sq_wqebb_counter:16;
	U64		wqe_page_pa1;
	U64		wqe_page_pa2;
	U32		pal_start_wqe_index_l:16;
	U32		wqe_page_pa_vld:2;
	U32		send_start_psn_syned:1;
	U32		wqe_rx_sqretry:1;
	U32		wqe_tx_eng_retry:1;
	U32		wqe_ack_req_send:1;
	U32		wqe_irbk_sge_cnt:4;
	U32		wqe_send_bk_vld:1;
	U32		wqe_send_sge_addr:4;
	U32		rsv_hw6:1;
	U32		wqe_ssn_send:24;
	U32		wqe_irbk_wr_pointer:8;
	U32		wqe_next_send_psn:24;
	U32		sq_wqe_err_aeq_sended:1;
	U32		sq_dma_err_aeq_sended:1;
	U32		log_rqe_err:1;
	U32		log_page_err:1;
	U32		rsv_hw7:4;
	U32		wqe_send_offset;
	U32		wqe_left_length;
	U32		wqe_total_length;
	U32		wqe_ssn_nocredit_cnt:24;
	U32		wqe_credit_check_en:1;
	U32		wqe_outsdanding_check_en:1;
	U32		wqe_ssn_check_en:1;
	U32		wqe_psn_check_en:1;
	U32		wqe_nop_check_en:1;
	U32		wqe_fence_check_en:1;
	U32		nak_retry_wqe_flush_en:1;
	U32		rsv_hw8:1;
	U64		rsv_hw9;
	U32		wqe_resp_retry_cnt:8;
	U32		wqe_resp_retry_rd_ptr:8;
	U32		wqe_resp_normal_rd_ptr:8;
	U32		wqe_resp_ack_retry:1;
	U32		wqe_resp_nak_retry_flag:1;
	U32		wqe_resp_bk_valid:1;
	U32		wqe_cnp_flag:1;
	U32		wqe_rxi_cnp_flag:1;
	U32		rsv_hw10:3;
	U32		wqe_resp_newest_psn:24;
	U32		resp_read_err_aeq_sended:1;
	U32		rsv_hw11:7;
	U32		wqe_resp_dma_offset;
	U32		wqe_resp_bk_psn:24;
	U32		rsv_hw12:8;
	U64		read_resp_bk_vaddr;
	U32		qp_init_rtr2rts_flag:1;
	U32		tx_retrying_flag:1;
	U32		tx_retry_end_psn:24;
	U32		tx_sent_req_wqe_flag:1;
	U32		tx_syn_sch2rxi_flag:1;
	U32		tx_cqe_wqe_ds:4;
	U32		ssnt_pa2_4_16bit:16;
	U32		rsv_hw13:8;
	U32		add_timeout_stamp_h_7:7;
	U32		ssnt_pa_vld:1;
	U32		ssnt_pa1_32bit;
	U32		ssnt_pa1_20bit:20;
	U32		ssnt_pa2_1_12bit:12;
	U32		irbk_pa1_32bit;
	U32		irbk_pa1_20bit:20;
	U32		irbk_pa2_2_12bit:12;
	U32		irbk_pa2_32bit;
	U32		irbk_pa2_20bit:20;
	U32		ssnt_pa2_3_12bit:12;
	U32		tx2ssnt_wr_outptr:8;
	U32		tx_newest_unack_psn:24;
	U32		tx_newest_ackreq_psn:8;
	U32		tx_sent_req_ssn_h8:24;
	U32		tx_oldest_unack_psn:24;
	U32		tx2irbk_wr_outptr:8;
	U32		tx_timeout_stamp_32;
	U32		ok_req_psn:24;
	U32		syndrom:8;
	U32		retry_wqe_index:16;
	U32		flush_wait_ack_finish:1;
	U32		tx_eng_flush_retry_flag:1;
	U32		qp_err_flag:1;
	U32		cur_rnr_retry_cnt:3;
	U32		cur_tmo_retry_cnt:3;
	U32		tx_eng_retry_flag:1;
	U32		debug_rnr_retry_cnt:5;
	U32		tx_ud_sqer2rts_flag:1;
	U32		tx_debug_cqe_wr_id:16;
	U32		tx_sent_req_ssn_l16:16;
	U32		tx_rsp_err_flag:1;
	U32		tx_qp_rst_destroy_flag:1;
	U32		qp_lst_req_nop_flag:1;
	U32		irbk_pa_vld:1;
	U32		npsn:24;
	U32		tx_qp_state:4;
	U64		rsv_hw16;
	U32		rx_irbk_rd_ptr_out:8;
	U32		rx_irbk_sge_ssn:24;
	U64		rx_irbk_sge_va;
	U32		rx_irbk_sge_va_lkey;
	U32		rx_irbk_sge_va_length;
	U32		rx_irbk_sge_spsn:24;
	U32		rx_irbk_sge_last:1;
	U32		rx_irbk_sge_vld:1;
	U32		rx_irbk_sge_spsn_vld:1;
	U32		opcode_req:5;
	U32		epsn:24;
	U32		rtr_first_pkt:1;
	U32		fake_write_flag:1;
	U32		rxi_retry_flag:1;
	U32		rx_irbk_sge_opcode:5;
	U64		req_sge_va;
	U32		req_sge_key;
	U32		req_sge_len;
	U32		req_sge_num:5;
	U32		read_atomic_retry_flag:1;
	U32		upsn_synced:1;
	U32		rsv_hw17:17;
	U32		opcode_resp:5;
	U32		rq_page_pa_vld:2;
	U32		rq_page_pa_sel:1;
	U64		rq_page_pa_l;
	U64		rq_page_pa_h;
	U32		sw_rq_counter:16;
	U32		hw_rq_counter:16;
	U32		byte_count_i;
	U32		byte_count_t;
	U32		rdma_wr_len;
	U32		rx_resp_cnt:8;
	U32		u_psn:24;
	U32		rsv_hw18;
	U32		rsv_hw19:9;
	U32		rxi_destroy_flag:1;
	U32		rxi_irbk_wr_outptr:8;
	U32		rxi_cqe_syndom:8;
	U32		rxi_reset_flag:1;
	U32		rxi_cnp_flag:1;
	U32		rx_ini_qp_state:4;
	U32		resp_msn:24;
	U32		credit:5;
	U32		rsv_hw21:3;
	U32		ack_time_stamp;
	U32		rxi_complete_wqe_wrid:16;
	U32		rxi_complete_wqe_ce:1;
	U32		rxi_cqe_wqe_ds:3;
	U32		rsv_hw22:10;
	U32		ssnt_bp_flag:1;
	U32		unack_wqe_ce:1;
	U32		unack_wqe_ssn:24;
	U32		unack_wqe_opcode:8;
	U32		unack_wqe_start_psn:24;
	U32		ssnt_out_rd_ptr:8;
	U32		rsv_hw23:13;
	U32		rxi_req_retry_cnt:1;
	U32		rxi_req_rnr_retry_flag:1;
	U32		rxi_retry_ack:1;
	U32		unack_wqe_wrid:16;
	U32		sq_oldest_unacked_psn:24;
	U32		rxi_resp_rnr_nak_tmr:5;
	U32		read_atomic_retry_cnt:1;
	U32		rxi_qp_state_err_flag:1;
	U32		rxi_retrying_flag:1;
	U32		unack_wqe_length;
	U32		rsv_hw24;
};
#pragma pack(0)

enum shca_fw_dump_cmd_type {
	FW_DUMP_CMD_TYPE_OPEN_SW                  = 0x1,
	FW_DUMP_CMD_TYPE_CLOSE_SW                 = 0x2,
	FW_DUMP_CMD_TYPE_GET_SW_STAT              = 0x3,
	FW_DUMP_CMD_TYPE_DMA_ADDR_SET             = 0x4,
	FW_DUMP_CMD_TYPE_FIRST_EQ_REP_START       = 0x5,
	FW_DUMP_CMD_TYPE_FIRST_EQ_REP_START_STOP  = 0x6,
	FW_DUMP_CMD_TYPE_CONN_EQ_REP              = 0x7,
	FW_DUMP_CMD_TYPE_DUMP_REQ                 = 0x8,
	FW_DUMP_CMD_TYPE_ERR_REP                  = 0x9,
	FW_DUMP_CMD_TYPE_CONN_STOP                = 0xa,
	FW_DUMP_CMD_TYPE_MAX
};

enum shca_fw_dump_cmd_return_state {
	FW_DUMP_CMD_RET_STAT_SUCCESS            = 0x0,
	FW_DUMP_CMD_RET_STAT_FAIL               = 0x1,
	FW_DUMP_CMD_RET_STAT_SW_OPEN            = 0x2,
	FW_DUMP_CMD_RET_STAT_SW_CLOSE           = 0x3,
	FW_DUMP_CMD_RET_STAT_DUMP_REQ_NO_COER   = 0x4,
	FW_DUMP_CMD_RET_STAT_DUMP_REQ_SW_CLOSE  = 0x5,
	FW_DUMP_CMD_RET_STAT_DUMP_REQ_DUMPING   = 0x6,
	FW_DUMP_CMD_RET_STAT_DMA_ADDR_INVALUDE  = 0x7,
	FW_DUMP_CMD_RET_STAT_DUMP_TIMEOUT       = 0x8,
	FW_DUMP_CMD_RET_STAT_MAX
};

enum shca_fw_cfg_query_return_state {
	FW_CFG_QUERY_RET_STAT_SUCCESS           = 0x0,
	FW_CFG_QUERY_RET_STAT_NO_DATA           = 0x1,
	FW_CFG_QUERY_RET_STAT_MAX
};

enum shca_fw_cfg_partid {
	FW_CFG_NVDATA_ID = 0,
	FW_CFG_MFG_ID,
	FW_CFG_USER_ID,
};

static inline const char *dump_cmd_ret_to_str(U8 cmd_stat)
{
	const char *cmd2str;

	switch (cmd_stat) {
	case FW_DUMP_CMD_RET_STAT_SUCCESS:
		cmd2str = "success";
		break;
	case FW_DUMP_CMD_RET_STAT_FAIL:
		cmd2str = "fail";
		break;
	case FW_DUMP_CMD_RET_STAT_SW_OPEN:
		cmd2str = "switch open";
		break;
	case FW_DUMP_CMD_RET_STAT_SW_CLOSE:
		cmd2str = "switch close";
		break;
	case FW_DUMP_CMD_RET_STAT_DUMP_REQ_NO_COER:
		cmd2str = "no core file";
		break;
	case FW_DUMP_CMD_RET_STAT_DUMP_REQ_SW_CLOSE:
		cmd2str = "dump switch close";
		break;
	case FW_DUMP_CMD_RET_STAT_DUMP_REQ_DUMPING:
		cmd2str = "dump running";
		break;
	case FW_DUMP_CMD_RET_STAT_DUMP_TIMEOUT:
		cmd2str = "dump timeout";
		break;
	default:
		cmd2str = "unknown";
		break;
	}

	return cmd2str;
}

static inline const char *dump_cmd_to_str(U8 dump_type)
{
	const char *cmd2str;

	switch (dump_type) {
	case FW_DUMP_CMD_TYPE_OPEN_SW:
		cmd2str = "switch open";
		break;
	case FW_DUMP_CMD_TYPE_CLOSE_SW:
		cmd2str = "switch close";
		break;
	case FW_DUMP_CMD_TYPE_GET_SW_STAT:
		cmd2str = "switch get";
		break;
	case FW_DUMP_CMD_TYPE_DMA_ADDR_SET:
		cmd2str = "dma set";
		break;
	case FW_DUMP_CMD_TYPE_FIRST_EQ_REP_START:
		cmd2str = "first start";
		break;
	case FW_DUMP_CMD_TYPE_FIRST_EQ_REP_START_STOP:
		cmd2str = "first stop";
		break;
	case FW_DUMP_CMD_TYPE_CONN_EQ_REP:
		cmd2str = "conn rep";
		break;
	case FW_DUMP_CMD_TYPE_DUMP_REQ:
		cmd2str = "dump req";
		break;
	case FW_DUMP_CMD_TYPE_ERR_REP:
		cmd2str = "err rep";
		break;
	case FW_DUMP_CMD_TYPE_CONN_STOP:
		cmd2str = "conn stop";
		break;
	default:
		cmd2str = "unknown";
		break;
	}

	return cmd2str;
}

struct shca_ifc_db_cfg {
	U32 qp_state  : 4;
	U32 qp_type   : 8;
	U32 qp_vld    : 1;
	U32 vl_vld    : 1;
	U32 pf_id     : 1;
	U32 sl        : 4;
	U32 port      : 2;
	U32 stat_rate : 4;
	U32 rsv       : 7;
};

enum shca_qp_state_transition {
	SHCA_QP_STATE_RST2INIT = 0,
	SHCA_QP_STATE_INIT2RTR = 1,
	SHCA_QP_STATE_RTR2RTS = 2,
	SHCA_QP_STATE_2RST = 3,
	SHCA_QP_STATE_SQE2RTS = 4,
	SHCA_QP_STATE_OTHERS = 6,
	SHCA_QP_STATE_2ERR = 7,
	SHCA_QP_STATE_MAX,
};

struct shca_ifc_qp_write_ctx {
	U32 qp_state_trans;
	struct shca_ifc_db_cfg db_cfg;
	U8 rsv[24];
	struct shca_ifc_qpc qpc;
};

struct shca_ifc_create_qp_in {
	struct shca_ifc_qp_write_ctx write_ctx;
	U64 pbl_entry_cnt;
	U64 pbl_index;
	U64 *pbl;
};

struct shca_ifc_modify_qp_in {
	struct shca_ifc_qp_write_ctx write_ctx;
};

struct shca_ifc_rewrite_qpc_in {
	struct shca_ifc_qp_write_ctx write_ctx;
};

struct shca_ifc_rewrite_qpc_out {
	struct shca_ifc_qpc qpc;
};

#define MAD_CMD_SIZE 512
enum mad_cmd_sub_op {
	SHCA_CMD_MAD_SUB_OP_PKT_PROCESS,
	SHCA_CMD_MAD_SUB_OP_QUERY_PORT,
	SHCA_CMD_MAD_SUB_OP_MODIFY_PORT,
	SHCA_CMD_MAD_SUB_OP_QUERY_NODE,
	SHCA_CMD_MAD_SUB_OP_QUERY_NODE_DESC,
	SHCA_CMD_MAD_SUB_OP_MODIFY_NODE_DESC,
	SHCA_CMD_MAD_SUB_OP_QUERY_PKEY,
	SHCA_CMD_MAD_SUB_OP_QUERY_TRAP,
	SHCA_CMD_MAD_SUB_OP_QUERY_GID,
	SHCA_CMD_MAD_SUB_OP_END,
};

#define SHCA_CMD_MAD_SUB_OP_UNKNOWN_CODE "unknown mad command opmode"

__maybe_unused static const S8 *shca_drv_mad_opmod_str(S32 opmode)
{
	S8 *str = NULL;
#define SHCA_MAD_OPMODE_STR_CASE(__cmd) case SHCA_CMD_MAD_SUB_OP_ ## __cmd: str = #__cmd; break

	switch (opmode) {
		SHCA_MAD_OPMODE_STR_CASE(PKT_PROCESS);
		SHCA_MAD_OPMODE_STR_CASE(QUERY_PORT);
		SHCA_MAD_OPMODE_STR_CASE(MODIFY_PORT);
		SHCA_MAD_OPMODE_STR_CASE(QUERY_NODE);
		SHCA_MAD_OPMODE_STR_CASE(QUERY_NODE_DESC);
		SHCA_MAD_OPMODE_STR_CASE(MODIFY_NODE_DESC);
		SHCA_MAD_OPMODE_STR_CASE(QUERY_PKEY);
		SHCA_MAD_OPMODE_STR_CASE(QUERY_TRAP);
		SHCA_MAD_OPMODE_STR_CASE(QUERY_GID);
	default:
		str = SHCA_CMD_MAD_SUB_OP_UNKNOWN_CODE;
		break;
	}
	return str;
}

struct shca_mad_cmd_in {
	struct shca_cmd_in_header in_header;
	U8 data[MAD_CMD_SIZE];
};

struct shca_mad_cmd_out {
	struct shca_cmd_out_header out_header;
	U8 data[MAD_CMD_SIZE];
};

struct query_gid_info {
	U32 gid_block;
};

#define SHCA_IB_GID_BLOCK_SIZE 64
struct query_gid_attr {
	U64 gid_arr[SHCA_IB_GID_BLOCK_SIZE];
};

struct modify_port_info {
	U32 port_cap_mask;
};

struct query_port_info {
};

enum {
	SHCA_PORT_STATE_DOWN   = 1,
	SHCA_PORT_STATE_INIT   = 2,
	SHCA_PORT_STATE_ARM    = 3,
	SHCA_PORT_STATE_ACTIVE = 4,
};

struct query_port_attr {
	U64 subnet_prefix;
	U8 port_state;
	U8 mtu_cap;
	U8 active_mtu;
	U8 guid_cap;
	U32 cap_mask;
	U16 bad_pkey_cntr;
	U16 qkey_viol_cntr;
	U32 sm_lid;
	U32 lid;
	U8 lmc;
	U8 vl_cap;
	U8 sm_sl;
	U8 subnet_timeout;
	U8 active_width;
	U8 active_speed;
	U8 phys_state;
	U16 cap_mask2;
	U32 pkey_cap;
};

struct query_node_attr {
	U64 image_guid;
	U64 node_guid;
	U32 vendor_id;
	U16 partition_cap;
	U16 resv;
};

#define SHCA_IB_NODE_DESC_MAX 64
struct modify_node_desc {
	U8 node_desc[SHCA_IB_NODE_DESC_MAX];
};

struct query_node_desc {
	U8 node_desc[SHCA_IB_NODE_DESC_MAX];
};

struct query_pkey_info {
	U32 pkey_block;
};

#define SHCA_IB_PKEY_BLOCK_SIZE 128
struct query_pkey_attr {
	U16 pkey_table[SHCA_IB_PKEY_BLOCK_SIZE];
};

enum shca_trap_num {
	SHCA_TRAP_NUM_129,
	SHCA_TRAP_NUM_130,
	SHCA_TRAP_NUM_144,
	SHCA_TRAP_NUM_145,
	SHCA_TRAP_NUM_256,
	SHCA_TRAP_NUM_257,
	SHCA_TRAP_NUM_258,
	SHCA_TRAP_NUM_300,
	SHCA_TRAP_NUM_MAX,
};

struct shca_trap_eq_info {
	U32 port_num;
	enum shca_trap_num trap_num;
	U64 trid;
	U32 subnetTimeOut;
};

struct query_trap_info {
	enum shca_trap_num trap_num;
};

union mad_eq_data {
	U32 pad[7];
	U32 lid;
	U32 sm_lid;
	U64 prefix;
	U32 port_state;
	U64 sysGuid;
};


enum shca_cmd_ibdump_sub_op {
	SHCA_CMD_IBDUMP_SUB_OP_DISABLE,
};

struct shca_ifc_ibdump_in {
	struct shca_cmd_in_header in_header;
	struct ShcaIbdumpCtl ctrl;
};

struct shca_ifc_ibdump_out {
	struct shca_cmd_out_header out_header;
	struct ShcaIbdumpCtl ctrl;
};

#define SHCA_GID_U8_CNT (128 / 8)

struct shca_ifc_attach_to_mcg {
	U32 port:2;
	U32 rsv1:6;
	U32 qpn:24;
	U32 is_bcast;
	U8 multicast_gid[SHCA_GID_U8_CNT];
};

struct shca_ifc_attach_to_mcg_in {
	struct shca_cmd_in_header in_header;
	struct shca_ifc_attach_to_mcg attach_to_mcg;
};

struct shca_ifc_attach_to_mcg_out {
	struct shca_cmd_out_header out_header;
};

struct shca_ifc_detach_from_mcg {
	U32 port:2;
	U32 rsv1:6;
	U32 qpn:24;
	U32 is_bcast;
	U8 multicast_gid[SHCA_GID_U8_CNT];
};

struct shca_ifc_detach_from_mcg_in {
	struct shca_cmd_in_header in_header;
	struct shca_ifc_detach_from_mcg detach_from_mcg;
};

struct shca_ifc_detach_from_mcg_out {
	struct shca_cmd_out_header out_header;
};

#define SHCA_CONTEXT_WRITE_FIRSET_MODE_FLAG (0xFF)
#define SHCA_CONTEXT_WRITE_SECOND_MODE_FLAG (0xFD)
#define SHCA_PBL_WRITE_FLAG				(0xFE)

struct shca_ifc_fpt_write_in {
	struct shca_cmd_in_header  in_header;
	U32    flag;
	U32    fpt_index;
	U64    fpt_entry[];
};

struct shca_ifc_fpt_write_out {
	struct shca_cmd_out_header  out_header;
};

struct shca_ifc_ctx_create_and_modify_in {
	struct shca_cmd_in_header  in_header;
	U32 type             : 3;
	U32 opcode           : 2;
	U32 num              : 24;
	U32 qp_modify_state  : 3;
	struct shca_ifc_db_cfg db_cfg;
	U8 rsv[24];
	U8  ctx[];
};

struct shca_ifc_ctx_create_and_modify_out {
	struct shca_cmd_out_header  out_header;
};

struct shca_ifc_ctx_read_in {
	struct shca_cmd_in_header  in_header;
	U32 type            : 3;
	U32 opcode          : 2;
	U32 num             : 24;
	U32 qp_modify_state : 3;
};

struct shca_ifc_ctx_read_out {
	struct shca_cmd_out_header  out_header;
	U8 ctx[];
};

struct shca_ifc_ctx_destroy_in {
	struct shca_cmd_in_header  in_header;
	U32 type            : 3;
	U32 opcode          : 2;
	U32 num             : 24;
	U32 qp_modify_state : 3;
};

struct shca_ifc_ctx_destroy_out {
	struct shca_cmd_out_header  out_header;
};

struct shca_ifc_ctx_rewrite_in {
	struct shca_cmd_in_header  in_header;
	U32 type             : 3;
	U32 opcode           : 2;
	U32 num              : 24;
	U32 qp_modify_state  : 3;
	struct shca_ifc_db_cfg db_cfg;
	U8 rsv[24];
	U8  ctx[];
};

struct shca_ifc_ctx_rewrite_out {
	struct shca_cmd_out_header  out_header;
	U8 ctx[];
};

struct shca_ifc_cmd_concurrent_in {
	struct shca_cmd_in_header in_header;
	U8 in_num;
};

struct shca_ifc_cmd_concurrent_out {
	struct shca_cmd_out_header out_header;
	U8 out_num;
};

struct shca_ifc_fw_dump_in {
	struct shca_cmd_in_header  in_header;
	U32 dump_msg[];
};

struct shca_ifc_fw_dump_out {
	struct shca_cmd_out_header  out_header;
	U8 state;
	U8 rsvd0[3];
};

enum shca_teardown_result {
	SHCA_TEARDOWN_HCA_OUT_FORCE_STATE_SUCCESS = 0x0,
	SHCA_TEARDOWN_HCA_OUT_FORCE_STATE_FAIL = 0x1,
};

struct shca_ifc_teardown_hca_out {
	struct shca_cmd_out_header out_header;
	U8 state;
	U8 rsvd0[7];
};

struct shca_ifc_teardown_hca_in {
	struct shca_cmd_in_header in_header;
	U16 profile;
	U16 rsvd0[3];
};

struct shca_init_hca_in_data {
	U64 time_stamp_ms;
	U8 endianness;
	U8 rsvd0[39];
};

struct shca_ifc_init_hca_out {
	struct shca_cmd_out_header out_header;
};

struct shca_ifc_init_hca_in {
	struct shca_cmd_in_header in_header;
	struct shca_init_hca_in_data hca_in_data;
};

struct shca_ifc_fw_cfg_ids {
	U32 part_id;
	U32 tlv_id;
};
struct shca_ifc_fw_cfg_query_in {
	struct shca_cmd_in_header  in_header;
	struct shca_ifc_fw_cfg_ids fw_cfg_ids;
};

struct shca_ifc_fw_cfg_query_out {
	struct shca_cmd_out_header  out_header;
	U32 cfg_data[];
};

struct shca_hw_counters {
	U32 tx_db_sq_db_cnt;
	U32 tx_db_bf_status_drop_num;
	U32 tx_db_wqe_size_err_cnt;
	U32 tx_wqe_proc_reset_doorbell_cnt;
	U32 tx_wqe_proc_des_doorbell_cnt;
	U32 reset_destroy_overlap_cnt;
	U32 rdma_rx_active_packs;
	U32 rdma_rx_link_packs;
	U32 rdma_rx_proc_packs;
	union {
		U32 val;
		struct {
			U32 rdma_rx_processing_pkt : 10;
			U32 rsv : 22;
		} reg;
	} rdma_rx_cxt_dfx;
	U32 rdma_rx_abnormal;
	U32 resp_dp_err_cnt;
	union {
		U32 val;
		struct {
			U32 resp_mirror_err_cnt : 8;
			U32 resp_load_qpc_invld_cnt : 8;
			U32 resp_load_qpc_icm_err_cnt : 8;
			U32 resp_load_qpc_dma_err_cnt : 8;
		} reg;
	} resp_err_cnt1;
	union {
		U32 val;
		struct {
			U32 resp_aeth_err_cnt : 8;
			U32 resp_qp_type_err_cnt : 8;
			U32 resp_qp_state_err_cnt : 8;
			U32 resp_lid_err_cnt : 8;
		} reg;
	} resp_err_cnt2;
	U32 resp_pkey_err;
	U32 resp_opseq_err;
	U32 resp_len_err;
	U32 resp_rxi_retrying_err;
	U32 resp_unexpected_resp_err;
	U32 resp_ack_psn_err;
	union {
		U32 val;
		struct {
			U32 resp_local_protection_err_cnt : 8;
			U32 resp_local_ecc_err_cnt : 8;
			U32 resp_dma_err_cnt : 8;
			U32 resp_local_length_err_cnt : 8;
		} reg;
	} resp_err_cnt3;
	union {
		U32 val;
		struct {
			U32 resp_bad_response_cnt : 8;
			U32 resp_irbk_read_err_cnt : 8;
			U32 resp_irbk_not_ready_cnt : 8;
			U32 resp_local_access_err_cnt : 8;
		} reg;
	} resp_err_cnt4;
	U32 resp_irbk_unexpected;
	U32 resp_irbk_psn_mismatch;
	U32 psn_nak_cnt;
	U32 rnr_nak_cnt;
	U32 rxi_cqe_cnt;
	U32 mcast_err_cnt;
	U32 req_dp_err_cnt;
	union {
		U32 val;
		struct {
			U32 qp0_load_srqc_dma_err_cnt : 8;
			U32 qp0_load_qpc_invld_cnt : 8;
			U32 qp0_load_qpc_icm_err_cnt : 8;
			U32 qp0_load_qpc_dma_err_cnt : 8;
		} reg;
	} qp0_err_cnt1;
	union {
		U32 val;
		struct {
			U32 qp0_qp_type_err_cnt : 8;
			U32 qp0_qp_state_err_cnt : 8;
			U32 qp0_mirror_err_cnt : 8;
			U32 qp0_load_srqc_icm_err_cnt : 8;
		} reg;
	} qp0_err_cnt2;
	union {
		U32 val;
		struct {
			U32 qp0_srq_err_cnt : 8;
			U32 qp0_local_length_err_cnt : 8;
			U32 qp0_length_err_cnt : 8;
			U32 qp0_opcode_err_cnt : 8;
		} reg;
	} qp0_err_cnt3;
	union {
		U32 val;
		struct {
			U32 qp0_local_access_err_cnt : 8;
			U32 qp0_local_protection_err_cnt : 8;
			U32 qp0_local_ecc_err_cnt : 8;
			U32 qp0_dma_err_cnt : 8;
		} reg;
	} qp0_err_cnt4;
	U32 qp0_rnr_pkt;
	union {
		U32 val;
		struct {
			U32 qp1_load_srqc_dma_err_cnt : 8;
			U32 qp1_load_qpc_invld_cnt : 8;
			U32 qp1_load_qpc_icm_err_cnt : 8;
			U32 qp1_load_qpc_dma_err_cnt : 8;
		} reg;
	} qp1_err_cnt1;
	union {
		U32 val;
		struct {
			U32 qp1_qp_type_err_cnt : 8;
			U32 qp1_qp_state_err_cnt : 8;
			U32 qp1_mirror_err_cnt : 8;
			U32 qp1_load_srqc_icm_err_cnt : 8;
		} reg;
	} qp1_err_cnt2;
	union {
		U32 val;
		struct {
			U32 qp1_qkey_err_cnt : 16;
			U32 qp1_pkey_err_cnt : 16;
		} reg;
	} qp1_err_cnt3;
	union {
		U32 val;
		struct {
			U32 qp1_srq_err_cnt : 8;
			U32 qp1_local_length_err_cnt : 8;
			U32 qp1_length_err_cnt : 8;
			U32 qp1_opcode_err_cnt : 8;
		} reg;
	} qp1_err_cnt4;
	union {
		U32 val;
		struct {
			U32 qp1_local_access_err_cnt : 8;
			U32 qp1_local_protection_err_cnt : 8;
			U32 qp1_local_ecc_err_cnt : 8;
			U32 qp1_dma_err_cnt : 8;
		} reg;
	} qp1_err_cnt5;
	U32 qp1_rnr_cnt;
	union {
		U32 val;
		struct {
			U32 rc_load_srqc_dma_err_cnt : 8;
			U32 rc_load_qpc_invld_cnt : 8;
			U32 rc_load_qpc_icm_err_cnt : 8;
			U32 rc_load_qpc_dma_err_cnt : 8;
		} reg;
	} rc_err_cnt1;
	union {
		U32 val;
		struct {
			U32 rc_qp_state_err_cnt : 8;
			U32 rc_lid_err_cnt : 8;
			U32 rc_mirror_err_cnt : 8;
			U32 rc_load_srqc_icm_err_cnt : 8;
		} reg;
	} rc_err_cnt2;
	union {
		U32 val;
		struct {
			U32 rc_opseq_err_cnt : 8;
			U32 rc_opcode_err_cnt : 8;
			U32 rc_pkey_err_cnt : 8;
			U32 rc_qp_type_err_cnt : 8;
		} reg;
	} rc_err_cnt3;
	U32 rc_psn_err_pkt;
	union {
		U32 val;
		struct {
			U32 rc_local_length_err_cnt : 8;
			U32 rc_length_err_cnt : 8;
			U32 rc_misaligned_atomic_cnt : 8;
			U32 rc_osd_err_cnt : 8;
		} reg;
	} rc_err_cnt4;
	union {
		U32 val;
		struct {
			U32 rc_local_protection_err_cnt : 8;
			U32 rc_local_ecc_err_cnt : 8;
			U32 rc_dma_err_cnt : 8;
			U32 rc_srq_err_cnt : 8;
		} reg;
	} rc_err_cnt5;
	union {
		U32 val;
		struct {
			U32 rsv : 24;
			U32 rc_local_access_err_cnt : 8;
		} reg;
	} rc_err_cnt6;
	U32 rc_rnr_pkt;
	union {
		U32 val;
		struct {
			U32 ud_load_srqc_dma_err_cnt : 8;
			U32 ud_load_qpc_invld_cnt : 8;
			U32 ud_load_qpc_icm_err_cnt : 8;
			U32 ud_load_qpc_dma_err_cnt : 8;
		} reg;
	} ud_err_cnt1;
	union {
		U32 val;
		struct {
			U32 ud_qp_type_err_cnt : 8;
			U32 ud_qp_state_err_cnt : 8;
			U32 ud_mirror_err_cnt : 8;
			U32 ud_load_srqc_icm_err_cnt : 8;
		} reg;
	} ud_err_cnt2;
	union {
		U32 val;
		struct {
			U32 ud_qkey_err_cnt : 16;
			U32 ud_pkey_err_cnt : 16;
		} reg;
	} ud_err_cnt3;
	union {
		U32 val;
		struct {
			U32 ud_srq_err_cnt : 8;
			U32 ud_local_length_err_cnt : 8;
			U32 ud_length_err_cnt : 8;
			U32 ud_opcode_err_cnt : 8;
		} reg;
	} ud_err_cnt4;
	union {
		U32 val;
		struct {
			U32 ud_local_access_err_cnt : 8;
			U32 ud_local_protection_err_cnt : 8;
			U32 ud_local_ecc_err_cnt : 8;
			U32 ud_dma_err_cnt : 8;
		} reg;
	} ud_err_cnt5;
	U32 ud_rnr_pkt;
	U32 rxt_cqe_cnt;
	U32 rxt_aeqe_cnt;
	U32 rxt_dest_nop_cqe_cnt;
	U32 rxt_reset_nop_cqe_cnt;
	U32 pkt_send_ctrl_cqeq_cnt;
	U32 tx_aqe_cnt;
	U32 vl0_req_err;
	U32 vl0_resp_err;
	U32 vl1_req_err;
	U32 vl1_resp_err;
	U32 vl2_req_err;
	U32 vl2_resp_err;
	U32 vl3_req_err;
	U32 vl3_resp_err;
	U32 vl15_req_err;
	U32 vl15_resp_err;
	U32 tx_destroy_req_cnt;
	U32 tx_reset_req_cnt;
	U32 tx_destroy_cqe_cnt;
	U32 tx_reset_cqe_cnt;
	U32 tx_mcast_cnt;
	U32 ud_vl_err_cnt;
	U32 ud_vl15_err_cnt;
	U32 rc_vl15_err_cnt;
	U32 rcnt_cep_overflow_cqe;
	U32 rcnt_cep_drop_cqe;
	U32 rcnt_cep_drop_eqe;
	U32 rcnt_cep_drop_head;
	U32 rcnt_cep_host_db;
	U32 rcnt_cep_rxt_srq_last_cqe;
	union {
		U32 val;
		struct {
			U32 rsv : 16;
			U32 rx_va2pa_err : 8;
			U32 tx_va2pa_err : 8;
		} reg;
	} va2pa_err_cnt;
	union {
		U32 val;
		struct {
			U32 tx_vapa_key_err : 4;
			U32 tx_vapa_vld_bit_err : 4;
			U32 tx_vapa_addr_err : 4;
			U32 tx_vapa_pd_err : 4;
			U32 rsv2 : 16;
		} reg;
	} tx_vapa_err;
	union {
		U32 val;
		struct {
			U32 rx_vapa_key_err : 4;
			U32 rx_vapa_vld_bit_err : 4;
			U32 rx_vapa_addr_err : 4;
			U32 rx_vapa_pd_err : 4;
			U32 rsv3 : 16;
		} reg;
	} rx_vapa_err;
	U32 ctx_fpt_err;
	U32 pbl_fpt_err;
	union {
		U32 val;
		struct {
			U32 cqc_create_on_chip_cnt : 8;
			U32 rsv : 24;
		} reg;
	} cqc_create_chk;
};

struct shca_ifc_hw_counters_query_in {
	struct shca_cmd_in_header  in_header;
};

struct shca_ifc_hw_counters_query_out {
	struct shca_cmd_out_header  out_header;
	struct shca_hw_counters hw_counters;
};

#endif
