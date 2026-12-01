/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_POST_H__
#define __SHCA_DRV_IB_POST_H__

#include "shca_types.h"
#include "shca_drv_ib_qp.h"
#include "shca_drv_ib.h"

#define DRV_IB_INVALID_LKEY	(0xffffffff)

#ifndef __maybe_unused
#define __maybe_unused __attribute__((unused))
#endif

enum drv_ib_wqe_opcode {
	SHCA_OPCODE_RDMA_WRITE           = 0x00,
	SHCA_OPCODE_RDMA_WRITE_IMM       = 0x01,
	SHCA_OPCODE_SEND                 = 0x02,
	SHCA_OPCODE_SEND_IMM             = 0x03,
	SHCA_OPCODE_RDMA_READ            = 0x04,
	SHCA_OPCODE_ATOMIC_CS            = 0x05,
	SHCA_OPCODE_ATOMIC_FA            = 0x06,
	SHCA_OPCODE_NOP                  = 0x07,
	SHCA_OPCODE_LOCAL_INV            = 0x08,
	SHCA_OPCODE_REG_MR               = 0x09,
	SHCA_OPCODE_SEND_WITH_INV        = 0x0a,
};

void *shca_drv_ib_get_wqe(struct shca_ib_srq *srq, S32 n);

S32 shca_ib_post_send(struct ib_qp *ibqp, const struct ib_send_wr *wr,
			  const struct ib_send_wr **bad_wr, BOOL drain);
S32 shca_ib_post_recv(struct ib_qp *ibqp, const struct ib_recv_wr *wr,
			  const struct ib_recv_wr **bad_wr, BOOL drain);

static inline S32 shca_ib_post_send_nodrain(struct ib_qp *ibqp,
						const struct ib_send_wr *wr,
						const struct ib_send_wr **bad_wr)
{
	return shca_ib_post_send(ibqp, wr, bad_wr, SHCA_FALSE);
}

static inline S32 shca_ib_post_send_drain(struct ib_qp *ibqp,
					  const struct ib_send_wr *wr,
					  const struct ib_send_wr **bad_wr)
{
	return shca_ib_post_send(ibqp, wr, bad_wr, SHCA_TRUE);
}

static inline S32 shca_ib_post_recv_nodrain(struct ib_qp *ibqp,
						const struct ib_recv_wr *wr,
						const struct ib_recv_wr **bad_wr)
{
	return shca_ib_post_recv(ibqp, wr, bad_wr, SHCA_FALSE);
}

static inline S32 shca_ib_post_recv_drain(struct ib_qp *ibqp,
					  const struct ib_recv_wr *wr,
					  const struct ib_recv_wr **bad_wr)
{
	return shca_ib_post_recv(ibqp, wr, bad_wr, SHCA_TRUE);
}

static inline const char *shca_ib_opcode_type_str(enum drv_ib_wqe_opcode status)
{
	const char *type_str;
	static const char *const shca_opcode_str[] = {
		[SHCA_OPCODE_NOP]               = "NOP",
		[SHCA_OPCODE_RDMA_WRITE]        = "RDMA_WRITE",
		[SHCA_OPCODE_RDMA_WRITE_IMM]    = "RDMA_WRITE_IMM",
		[SHCA_OPCODE_SEND]              = "SEND",
		[SHCA_OPCODE_SEND_IMM]          = "SEND_IMM",
		[SHCA_OPCODE_RDMA_READ]         = "RDMA_READ",
		[SHCA_OPCODE_ATOMIC_CS]         = "ATOMIC_CS",
		[SHCA_OPCODE_ATOMIC_FA]         = "ATOMIC_FA",
		[SHCA_OPCODE_LOCAL_INV]         = "LOCAL_INV",
		[SHCA_OPCODE_REG_MR]            = "REG_MR",
		[SHCA_OPCODE_SEND_WITH_INV]     = "SEND_WITH_INV",
	};

	if (status < SHCA_OPCODE_RDMA_WRITE || status > SHCA_OPCODE_NOP) {
		type_str = "unknown";
		goto end;
	}

	type_str = shca_opcode_str[status];

end:
	return type_str;
}

#endif
