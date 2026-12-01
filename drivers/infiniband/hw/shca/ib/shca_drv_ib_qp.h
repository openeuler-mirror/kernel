/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_QP_H__
#define __SHCA_DRV_IB_QP_H__

#include <rdma/ib_verbs.h>
#include "shca_drv_ib.h"

#include "shca_driver.h"
#include "cmr/shca_ib_abi.h"
#include "shca_types.h"

#define SHCA_SKIP_QPN_HIGH_BIT (24)
#define RQ_LOG_STRIDE_SIZE_4   (4)
#define SHCA_QPN_MASK		   (0xffffff)

#define SHCA_IB_QPN_0	   (0)
#define SHCA_IB_QPN_1	   (1)
#define SHCA_IB_QPN_INVAL  (0xffffff)
#define SHCA_IB_SRQN_INVAL (0xffffff)

#define WQE_SIZE_MAX (256)

#define IB_QP_INVALID_RD_ATOMIC (256)

enum {
	DRV_IB_QPC_TH = 1,
};

struct shca_create_qp_params {
	struct ib_udata *udata;
	size_t inlen;
	size_t outlen;
	size_t ucmd_size;
	void *ucmd;
	struct ib_qp_init_attr *attr;
	struct shca_ib_create_qp_resp resp;
};

enum {
	SHCA_CMD_OP_CREATE_QP,
	SHCA_CMD_OP_RST2INIT_QP,
	SHCA_CMD_OP_INIT2RTR_QP,
	SHCA_CMD_OP_RTR2RTS_QP,
	SHCA_CMD_OP_RTS2RTS_QP,
	SHCA_CMD_OP_2ERR_QP,
	SHCA_CMD_OP_2RST_QP,
	SHCA_CMD_OP_INIT2INIT_QP,
	SHCA_CMD_OP_SQERR2RTS_QP,
	SHCA_CMD_OP_INTER_MAX,
};

enum {
	SHCA_WQE_CTRL_CQ_UPDATE = 1 << 3,
	SHCA_WQE_CTRL_SOLICITED = 1 << 1,
};

enum {
	SHCA_IB_INVALID_UAR_INDEX = BIT(31),
	SHCA_IB_INVALID_BFREG	  = BIT(31),
};

enum {
	SHCA_PATH_FLAG_FL	   = 1 << 0,
	SHCA_PATH_FLAG_FREE_AR = 1 << 1,
	SHCA_PATH_FLAG_COUNTER = 1 << 2,
};

enum {
	SHCA_RCV_DBR = 0,
	SHCA_SND_DBR = 1,
};

enum shca_ib_rate_tag {
	SHCA_IB_RATE_TAG_0	= 0,
	SHCA_IB_RATE_TAG_1	= 1,
	SHCA_IB_RATE_TAG_2	= 2,
	SHCA_IB_RATE_TAG_3	= 3,
	SHCA_IB_RATE_TAG_4	= 4,
	SHCA_IB_RATE_TAG_5	= 5,
	SHCA_IB_RATE_TAG_6	= 6,
	SHCA_IB_RATE_TAG_7	= 7,
	SHCA_IB_RATE_TAG_8	= 8,
	SHCA_IB_RATE_TAG_9	= 9,
	SHCA_IB_RATE_TAG_10 = 10,
	SHCA_IB_RATE_TAG_11 = 11,
	SHCA_IB_RATE_TAG_12 = 12,
	SHCA_IB_RATE_RSV1	= 13,
	SHCA_IB_RATE_RSV2	= 14,
	SHCA_IB_RATE_RSV3	= 15,
};

#define SHCA_STAT_RATE_OFFSET (12)

enum {
	SHCA_IB_ACK_REQ_FREQ = 4,
};

#define SHCA_IB_COMMON_RQ_LWM (128)

enum {
	SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_0 = 0,
	SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_1 = 1,
	SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_10  = 10,
	SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_11  = 11,
	SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_14  = 14,
	SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_15 = 15,
	SHCA_IB_QPC_ACK_TIMEOUT_FW_CFG_27 = 27,
};

enum {
	SHCA_IB_LOG_RTM_FW_CFG_0 = 0,
	SHCA_IB_LOG_RTM_FW_CFG_1 = 1,
	SHCA_IB_LOG_RTM_FW_CFG_2 = 2,
};

enum shca_wqe_send_payload_type {
	SHCA_WQE_SEND_NORMAL = 0,
	SHCA_WQE_SEND_INLINE = 1,
};

enum {
	SHCA_SMI_QP0 = 0,
	SHCA_GSI_QP1 = 1,
};

struct shca_wqe_ctrl_seg {
	union {
		U32 idx_opcode;
		struct {
			U32 opcode : 8;
			U32 wqe_index : 16;
			U32 bf_flag : 1;
			U32 reserved0 : 7;
		};
	};
	union {
		U32 qpn_ds;
		struct {
			U32 ds : 6;
			U32 reserved1 : 2;
			U32 qpn : 24;
		};
	};
	union {
		U8 fm_ce_se;
		struct {
			U8 reserved2 : 1;
			U8 se : 1;
			U8 reserved3 : 1;
			U8 ce : 1;
			U8 reserved4 : 1;
			U8 fm : 3;
		};
	};
	U8 reserved5[2];
	U8 signature;
	U32 imm;
};

struct shca_wqe_datagram_seg {
	struct shca_wqe_av av;
};

struct shca_wqe_raddr_seg {
	U64 raddr;
	U32 rkey;
	U32 reserved;
};

struct shca_wqe_data_seg {
	union {
		U32 byte_count;
		struct {
			U32 data_len : 31;
			U32 send_type : 1;
		};
	};
	U32 lkey;
	U64 addr;
};

struct shca_wqe_inline_seg {
	union {
		U32 byte_count;
		struct {
			U32 data_len : 31;
			U32 send_type : 1;
		};
	};
	U32 data[];
};

struct shca_wqe_atomic_seg {
	U64 swap_add;
	U64 compare;
};

#define DRV_IB_KVFREE(ptr)                                                                                        \
	do {                                                                                                          \
		if (ptr) {                                                                                                \
			kvfree(ptr);                                                                                          \
			ptr = NULL;                                                                                           \
		}                                                                                                         \
	} while (0)

struct shca_ib_qp_event_work {
	struct shca_ib_dev *dev;
	struct shca_core_qp *core_qp;
	U32 type;
	struct work_struct work;
};

CONST S8 *drv_ib_qp_type2str(enum ib_qp_type qp_type);

CONST S8 *drv_ib_qp_state2str(enum ib_qp_state state);

VOID drv_ib_qp_debugfs_init(struct shca_core_dev *dev);

VOID drv_ib_qp_debugfs_cleanup(struct shca_core_dev *dev);

S32 drv_ib_debug_qp_add(enum drv_core_dbg_rsc_type type, struct shca_core_dev *dev, VOID *data);

VOID drv_ib_debug_qp_delete(struct shca_core_dev *dev, VOID *data);

S32 drv_ib_debug_tx_qp_add(struct shca_core_dev *dev, struct shca_ib_gsi_qp *gsi, U16 qp_index);

VOID drv_ib_debug_tx_qp_delete(struct shca_core_dev *dev);

S32 shca_ib_qp_init_table(struct shca_ib_dev *dev);

VOID shca_ib_qp_cleanup_table(struct shca_ib_dev *dev);

#endif
