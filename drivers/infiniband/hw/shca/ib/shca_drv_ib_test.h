/* SPDX-License-Identifier: GPL-2.0-only */

#ifdef SHCA_SUPPORT_KIB_TEST
#ifndef __SHCA_DRV_IB_TEST_CASE_H__
#define __SHCA_DRV_IB_TEST_CASE_H__
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/cdev.h>
#include <linux/slab.h>
#include <asm/uaccess.h>
#include <linux/module.h>
#include <linux/kthread.h>
#include <linux/cdev.h>
#include <rdma/ib_verbs.h>
#include <rdma/ib_sa.h>
#include "shca_drv_ib.h"
#include "shca_define.h"

typedef void (*test_func)(struct shca_test_case_info *dev);

S32 shca_drv_ib_test_init(struct shca_ib_dev *ibdev);

void shca_drv_ib_test_uninit(struct shca_ib_dev *ibdev);

struct shca_test_case_info *shca_drv_ib_in_test_case_get(
									struct shca_test_case_info *base);

enum rdma_test_type {
	SRN_TEST_NORMAL		= 0,
	SRN_TEST_POST_LIST	= 1,
	SRN_TEST_MUTI_QP	= 2,
	SRN_TEST_SGE		= 3,
};

extern S32 g_get_cqe;
extern S32 g_get_scqe;
extern S32 g_post_wqe;

struct rdma_recv_buf {
	U64 buf;
	U32 rkey;
	U32 size;
};

struct rdma_qe {
	struct ib_cqe  cqe;
	void *data;
	U64			  dma;

	struct list_head send_qe_list;
	struct list_head recv_qe_list;

	BOOL tmp;

	void *recv_qe;
	S32 opcode;
};

struct rdma_post_list {
	struct rdma_qe *send_qe;
	struct rdma_qe *recv_qe;

	S32 list_num;
	S32 length;
};

struct rdma_test_normal {
	struct rdma_qe host_qe;
	struct rdma_qe target_qe;
};

struct rdma_test_sge {
	struct ib_sge *sge;
	S32 max_sge;
	S32 len;

	struct rdma_qe *send_qe;
	struct rdma_qe *recv_qe;

	struct rdma_qe remote_qe;
	struct ib_sge *recv_sge;
};

struct rdma_test_device {
	struct ib_pd *pd;
	struct ib_device *device;
	struct ib_cq *cq;
	struct ib_cq *scq;
	struct ib_qp *qp;
	S32 port_num;
	struct ib_ah *ah;
	struct list_head device_list;

	struct rdma_qe recv_ring;
	struct rdma_qe send_ring;

	struct rdma_test_normal normal;

	struct rdma_test_sge test_sge;
	struct ib_sge *sge;
	S32 max_segs;

	S32 buf_length;
	S32 qp_nums;

	struct rdma_post_list post_list;

	struct rdma_muti_qp_test *muti_qp;
	S32 muti_qp_num;

	enum rdma_test_type test_type;

	struct work_struct cq_work;
	struct work_struct scq_work;

	struct completion done;
	BOOL is_complete;
};

struct rdma_muti_qp_test {
	struct rdma_test_device *dev;

	struct ib_qp *qp;
	struct ib_ah *ah;

	struct rdma_qe *send_qe;
	struct rdma_qe *recv_qe;

	S32 length;
	S32 packet_num;

	struct list_head send_packet_list;
	struct list_head recv_packet_list;

	spinlock_t	qe_lock;
};

enum rdma_wr_id_type {
	WC_ID_SEND			= 1 << 0,
	WC_ID_RECV			= 1 << 1,
	WC_ID_RDMA_WRITE	= 1 << 2,
	WC_ID_RDMA_READ		= 1 << 3,
	WC_ID_RDMA_WRITE_IMM = 1 << 4,
};

enum rdma_test_opcode {
	IB_TEST_SEND		= 0,
	IB_TEST_RDMA_WRITE	= 1,
	IB_TEST_RDMA_READ	= 2,
};

S32 ib_test_create_pd(void);

S32 ib_test_create_cq(S32 cq_depth);

S32 ib_test_free_cq(void);

S32 ib_test_free_qp(void);

S32 ib_test_modify_qp_rst2rts(U32 dlid);

S32 ib_test_wqe_sges(S32 loop, S32 max_sge, S32 opcode, S32 op);

S32 ib_test_data_buf(S32 length);

void ib_test_free_data_buf(void);

S32 ib_test_create_qp(S32 depth, S32 max_sge, S32 qp_type, S32 same_cq);

S32 ib_test_create_ah(void);

S32 ib_test_sge_post_recv(void);

S32 ib_test_char_write(S32 opcode, S32 op, S32 wr_opcode);

S32 ib_test_alloc_map_sge(S32 num_seg, S32 len, S32 opcode);

void ib_test_free_map_sge(void);

void ib_test_remove_device(struct ib_device *device, void *client_data);

S32 ib_test_init_device(struct ib_device *device);

#endif
#endif
