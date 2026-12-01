/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_POLL_H__
#define __SHCA_DRV_IB_POLL_H__

#include <asm/barrier.h>
#include "shca_types.h"
#include "shca_drv_ib_doorbell.h"
#include "shca_drv_cq.h"
#include "shca_drv_ib.h"
#include <rdma/ib_verbs.h>

#define SHCA_CQ_POLL_BUDGET_NO_LIMIT	(-1)
#define SHCA_CQ_ARM_SN_SHIFT			(28)
#define SHCA_CQ_ARM_CMD_SHIFT			(24)
#define SHCA_CQ_CI_MASK					(0xffffff)

#ifndef __maybe_unused
#define __maybe_unused __attribute__((unused))
#endif

enum shca_cqe_opcode {
	SHCA_CQE_REQ             = 0,
	SHCA_CQE_RESP_WR_IMM     = 1,
	SHCA_CQE_RESP_SEND       = 2,
	SHCA_CQE_RESP_SEND_IMM   = 3,
	SHCA_CQE_RESP_MIRROR     = 4,
	SHCA_CQE_RESIZE_CQ       = 5,
	SHCA_CQE_SIG_ERR         = 12,
	SHCA_CQE_REQ_ERR         = 13,
	SHCA_CQE_RESP_ERR        = 14,
	SHCA_CQE_INVALID         = 15,
};

enum shca_cqe_err_code {
	SHCA_CQE_SYNDROME_LOCAL_LENGTH_ERR           = 0x01,
	SHCA_CQE_SYNDROME_LOCAL_QP_OP_ERR            = 0x02,
	SHCA_CQE_SYNDROME_LOCAL_PROT_ERR             = 0x04,
	SHCA_CQE_SYNDROME_WR_FLUSH_ERR               = 0x05,
	SHCA_CQE_SYNDROME_MW_BIND_ERR                = 0x06,
	SHCA_CQE_SYNDROME_BAD_RESP_ERR               = 0x10,
	SHCA_CQE_SYNDROME_LOCAL_ACCESS_ERR           = 0x11,
	SHCA_CQE_SYNDROME_REMOTE_INVAL_REQ_ERR       = 0x12,
	SHCA_CQE_SYNDROME_REMOTE_ACCESS_ERR          = 0x13,
	SHCA_CQE_SYNDROME_REMOTE_OP_ERR              = 0x14,
	SHCA_CQE_SYNDROME_TRANSPORT_RETRY_EXC_ERR    = 0x15,
	SHCA_CQE_SYNDROME_RNR_RETRY_EXC_ERR          = 0x16,
	SHCA_CQE_SYNDROME_SRQ_LAST_WQE               = 0x20,
	SHCA_CQE_SYNDROME_RQ_LAST_WQE                = 0x21,
	SHCA_CQE_SYNDROME_REMOTE_ABORTED_ERR         = 0x22,
};

enum shca_cq_db_req_type {
	SHCA_CQ_DB_REQ_NOTIFY_ALL  = 0,
	SHCA_CQ_DB_REQ_NOTIFY_SOL  = 1 << SHCA_CQ_ARM_CMD_SHIFT,
};

struct shca_cqe64 {
	U8      reserved0[16];
	union {
		U32 lmc_path_bits;
		struct {
			U32 ml_path:7;
			U32 reserved10:25;
		};
	};
	union {
		U32 source_lid;
		struct {
			U32	slid:17;
			U32	reserved1:15;
		};
	};
	union {
		U32	fl_grh_sl_rqpn;
		struct {
			U32	rqpn:24;
			U32	sl:4;
			U32 grh:2;
			U32	fl:1;
			U32	reserved2:1;
		};
	};
	U8		reserved3[4];
	union {
		U32	srq_num;
		struct {
			U32	srqn:24;
			U32	reserved4:8;
		};
	};
	union {
		U32 immediate;
		U32 pkey;
	};
	U8      reserved5[4];
	U32     byte_cnt;
	U32     timestamp;
	U8      syndrome;
	U8      reserved6[3];
	union {
		U32     wqe_opcode_qpn_dctn;
		struct {
			U32 qpn_dctn:24;
			U32 wqe_opcode:8;
		};
	};
	union {
		U8	op_se_own;
		struct {
			U8	owner:1;
			U8	se:1;
			U8	reserved7:2;
			U8	opcode:4;
		};
	};
	U8      reserved8;
	U16     wqe_counter;
};

struct shca_err_cqe {
	U8	reserved0[32];
	union {
		U32	srq_num;
		struct {
			U32	srqn:24;
			U32	reserved1:8;
		};
	};
	U8	reserved2[16];
	U8	syndrome;
	U8  reserved3[3];
	union {
		U32     wqe_opcode_qpn_dctn;
		struct {
			U32 qpn_dctn:24;
			U32 wqe_opcode:8;
		};
	};
	union {
		U8	op_se_own;
		struct {
			U8	owner:1;
			U8	se:1;
			U8	reserved4:2;
			U8	opcode:4;
		};
	};
	U8	reserved5;
	U16	wqe_counter;
};

static inline void shca_drv_ib_cq_notify(struct shca_drv_core_cq *cq, U32 cmd,
				   void __iomem *uar_page,
				   U32 cons_index)
{
	U32 doorbell[2];
	U32 sn;
	U32 ci;

	sn = cq->arm_sn & SHCA_CQ_ARM_SN_MASK;
	ci = cons_index & SHCA_CQ_CI_MASK;
	*cq->arm_db = sn << SHCA_CQ_ARM_SN_SHIFT | cmd | ci;
	drv_core_debug_cq_record_sn(cq, 1);

	wmb();

	doorbell[0] = *cq->arm_db;
	doorbell[1] = cq->cqn;

	shca_drv_ib_write64(doorbell, uar_page + SHCA_CQ_DOORBELL);
}

void shca_ib_generate_wc(struct ib_cq *ibcq, struct drv_ib_wc *soft_wc);

S32 drv_ib_poll_has_cqe(struct shca_ib_cq *cq);

static inline const char *shca_drv_ib_cqe_opcode_str(enum shca_cqe_opcode status)
{
	const char *opcode_str;
	static const char *const cqe_opcode_str[] = {
		[SHCA_CQE_REQ]                  = "REQ",
		[SHCA_CQE_RESP_WR_IMM]          = "RESP_WR_IMM",
		[SHCA_CQE_RESP_SEND]            = "RESP_SEND",
		[SHCA_CQE_RESP_SEND_IMM]        = "RESP_SEND_IMM",
		[SHCA_CQE_RESP_MIRROR]          = "RESP_MIRROR",
		[SHCA_CQE_RESIZE_CQ]            = "RESIZE_CQ",
		[SHCA_CQE_SIG_ERR]              = "SIG_ERR",
		[SHCA_CQE_REQ_ERR]              = "REQ_ERR",
		[SHCA_CQE_RESP_ERR]             = "RESP_ERR",
		[SHCA_CQE_INVALID]              = "INVALID",
	};

	if (status < SHCA_CQE_REQ || status > SHCA_CQE_INVALID) {
		opcode_str = "unknown";
		goto end;
	}

	opcode_str = cqe_opcode_str[status];

end:
	return opcode_str;
}

static inline const char *shca_drv_ib_cqe_errcode_str(enum shca_cqe_err_code status)
{
	const char *errcode_str;
	static const char *const cqe_syndrome_errcode_str[] = {
		[SHCA_CQE_SYNDROME_LOCAL_LENGTH_ERR]        = "LOCAL_LENGTH_ERR",
		[SHCA_CQE_SYNDROME_LOCAL_QP_OP_ERR]         = "LOCAL_QP_OP_ER",
		[SHCA_CQE_SYNDROME_LOCAL_PROT_ERR]          = "LOCAL_PROT_ERR",
		[SHCA_CQE_SYNDROME_WR_FLUSH_ERR]            = "WR_FLUSH_ERR",
		[SHCA_CQE_SYNDROME_MW_BIND_ERR]             = "MW_BIND_ERR none",
		[SHCA_CQE_SYNDROME_BAD_RESP_ERR]            = "BAD_RESP_ERR",
		[SHCA_CQE_SYNDROME_LOCAL_ACCESS_ERR]        = "LOCAL_ACCESS_ERR",
		[SHCA_CQE_SYNDROME_REMOTE_INVAL_REQ_ERR]    = "REMOTE_INVAL_REQ_ERR",
		[SHCA_CQE_SYNDROME_REMOTE_ACCESS_ERR]       = "REMOTE_ACCESS_ERR",
		[SHCA_CQE_SYNDROME_REMOTE_OP_ERR]           = "REMOTE_OP_ERR",
		[SHCA_CQE_SYNDROME_TRANSPORT_RETRY_EXC_ERR] = "TRANSPORT_RETRY_EXC_ERR",
		[SHCA_CQE_SYNDROME_RNR_RETRY_EXC_ERR]       = "RNR_RETRY_EXC_ERR",
		[SHCA_CQE_SYNDROME_REMOTE_ABORTED_ERR]      = "REMOTE_ABORTED_ERR",
	};

	if (status < SHCA_CQE_SYNDROME_LOCAL_LENGTH_ERR || status > SHCA_CQE_SYNDROME_REMOTE_ABORTED_ERR) {
		errcode_str = "unknown";
		goto end;
	}

	errcode_str = cqe_syndrome_errcode_str[status];

end:
	return errcode_str;
}

#endif
