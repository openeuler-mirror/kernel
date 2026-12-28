/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_H__
#define __SHCA_DRV_IB_H__

#include <rdma/ib_verbs.h>
#include <rdma/ib_umem.h>
#include <rdma/ib_mad.h>
#include <rdma/uverbs_ioctl.h>
#include <linux/sched.h>
#include <linux/kernel.h>
#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_cq.h"
#include "shca_drv_ib_srq.h"
#include "shca_drv_traceid.h"
#include <linux/xarray.h>
#include <linux/timer.h>
#include <linux/rwlock_types.h>
#ifdef SHCA_HAVE_RDMA_ITER_H
#include <rdma/iter.h>
#endif
#define STAGE_CREATE(_stage, _init, _cleanup) .stage[_stage] = {.init = _init, .cleanup = _cleanup}

#define SHCA_IB_DEFAULT_UIDX 0xffffff

#define SHCA_IB_QPT_HW_GSI IB_QPT_RESERVED2

#define SHCA_IB_CREATE_GSI_TX_QP IB_QP_CREATE_RESERVED_START
#define SHCA_IB_QP_FLAG_SIGNATURE (IB_QP_CREATE_RESERVED_START << 1)

#define SHCA_MAX_CQ_PERIOD	(0xFFF)
#define SHCA_MAX_CQ_COUNT	(0xFFFF)
#define SHCA_CQ_CEM_OPEN_PERIOD_MIN		(2)
#define SHCA_CQ_CEM_OPEN_COUNT_MIN		(2)
#define SHCA_CQ_CEM_CLOSE_PERIOD_MAX	(1)
#define SHCA_CQ_CEM_CLOSE_COUNT_MAX		(1)

#define SHCA_CQE_SIZE		(64)

#define DRV_PGSZ_WIDTH_MIN	(0)
#define DRV_PGSZ_WIDTH_MAX	(5)
#define DRV_PGSZ_WIDTH_DEFAULT	(5)
#define SHCA_CTX_BUF_PAGE_SHIFT_MAX (21)
#define SHCA_CQ_BUF_PA_PAGE_SHIFT_MAX (30)

#define SHCA_CTX_BUF_PAGE_SIZE_MAX (1ull << SHCA_CTX_BUF_PAGE_SHIFT_MAX)
#define SHCA_CQ_BUF_PA_PAGE_SIZE_MAX (1ull << SHCA_CQ_BUF_PA_PAGE_SHIFT_MAX)

#define SHCA_DRV_SEND_OPTION_DEFAULT     (0)
#define SHCA_DRV_SEND_OPTION_INV_ENABLE  (1)
#define SHCA_DRV_SEND_OPTION_BOTH        (2)
#define SHCA_DRV_MKEY_SPEC_DEFAULT       (24)

enum shca_ib_stages {
	SHCA_IB_STAGE_INIT,
	SHCA_IB_STAGE_DEBUGFS,
	SHCA_IB_STAGE_CAPPS,
	SHCA_IB_STAGE_QP,
	SHCA_IB_STAGE_SRQ,
	SHCA_IB_STAGE_RESOURCES,
	SHCA_IB_STAGE_CONG_DEBUGFS,
	SHCA_IB_STAGE_UAR,
	SHCA_IB_STAGE_FWBREG,
	SHCA_IB_STAGE_PRE_IB_REG_UMR,
	SHCA_IB_STAGE_IB_COUNTERS,
	SHCA_IB_STAGE_IB_REG,
	SHCA_IB_STAGE_NOTIFIER,
	SHCA_IB_STAGE_TRAP,
	SHCA_IB_STAGE_POST_IB_REG_UMR,
	SHCA_IB_STAGE_ATTR_FILE_CREATE,
	SHCA_IB_STAGE_RESTRACK,
	SHCA_IB_STAGE_TTL_SYSFS,
	SHCA_IB_STAGE_TC_SYSFS,
	SHCA_IB_STAGE_INJECT,
	SHCA_IB_STAGE_MAX,
};

enum shca_ib_mmap_type {
	SHCA_IB_MMAP_TYPE_UAR_WC = 1,
	SHCA_IB_MMAP_TYPE_UAR_NC = 2,
};

enum {
	SHCA_ATOMIC_OPS_CMP_SWAP  = 1 << 0,
	SHCA_ATOMIC_OPS_FETCH_ADD = 1 << 1,
};

enum {
	SHCA_ATOMIC_SIZE_QP_8BYTES = 1 << 3,
};

struct shca_ib_wc_stats {
	U64 wqe_count;
	U64 cqe_count_req;
	U64 cqe_count_resp;
};

enum shca_ib_io_debug {
	SHCA_IB_IO_DEBUG_ON_QP0_QP1	= 1 << 0,
	SHCA_IB_IO_DEBUG_ON_QP_ALL	= 1 << 1,
	SHCA_IB_IO_DEBUG_ON_SRQ_SORT = 1 << 2,
};

struct shca_core_qp {
	struct shca_core_rsc_common common;

	VOID(*event)(struct shca_core_qp *, S32);
	U32 qpn;
	S32 pid;
	U8 pbl_flag;
	U64 pbl_index;
	U64 pbl_count;
	struct shca_ifc_qpc qpc;
	struct shca_rsc_debug *dbg;
	struct shca_ib_wc_stats wc_stats;
};

struct shca_ib_port {
	rwlock_t lock;

	U8 port_state;

	U32 local_lid;
	U32 sm_lid;

	U32 pkey_cap;
	U16 *pkey_tbl;

	U32 gid_cap;
	U64 *gid_tbl;

	U64 prefix;
};

struct shca_ib_pd {
	struct ib_pd ibpd;
	U32 pdn;
};

#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
struct shca_fwb_info {
	U32 uar_total_num;
	U32 uar_exist_num;
	U32 *uar_indexs;
};
#endif

struct shca_ib_ucontext {
	struct ib_ucontext ibucontext;
	struct list_head db_page_list;
	struct mutex db_page_mutex;
#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
	struct shca_fwb_info fwb_info;
#endif
};

struct shca_wqe_av {
	union {
		struct {
			U32 qkey;
			U32 reserved;
		} qkey;
		U64 dc_key;
	} key;
	union {
		U32 dqp_dct;
		struct {
			U32 dst_qp_dct : 24;
			U32 reserved0 : 8;
		};
	};
	U8 reserved1[2];
	union {
		U8 fl_mlid;
		struct {
			U8 mlid : 7;
			U8 fl : 1;
		};
	};
	union {
		U8 state_rate_sl;
		struct {
			U8 sl : 4;
			U8 state_rate : 4;
		};
	};
	union {
		U32 remote_lid;
		struct {
			U32 rlid : 17;
			U32 reserved2 : 15;
		};
	};
	U8 reserved3[4];
	U8 hop_limit;
	U8 tclass;
	U8 reserved4[2];
	union {
		U32 grh_gid;
		struct {
			U32 reserved5 : 20;
			U32 src_addr_index : 8;
			U32 reserved6 : 2;
			U32 grh : 1;
			U32 reserved7 : 1;
		};
	};
	U8 rgid[16];
};

struct shca_ib_ah {
	struct ib_ah ibah;
	struct shca_wqe_av av;
};

struct shca_ib_port_resources {
	struct shca_ib_gsi_qp *gsi;
	struct work_struct pkey_change_work;
};

struct shca_ib_resources {
	struct ib_cq *cq;
	struct ib_pd *pd;
	struct ib_srq *srq;
	struct shca_ib_port_resources ports[SHCA_NUM_OF_PORT];
};

struct shca_ib_qp_table {
	struct notifier_block nb;
	spinlock_t lock;
	struct radix_tree_root tree;
};
struct cache_order {
	struct kobject kobj;
	S32 order;
	S32 index;
	struct shca_ib_dev *dev;
};

struct shca_cache_ent {
	struct xarray mkeys;
	U64 stored;
	U64 reserved;
	U32 order;
	U32 access_mode;
	U32 pbl_entry_cnt;
	U32 in_use;
	U32 limit;
	U32 miss;
	U8 disabled : 1;
	U8 fill_to_high_water : 1;
	U8 reserved1 : 6;
	U8 reserved2[3];

	struct shca_ib_dev *dev;
	struct delayed_work dwork;
	struct cache_order co;
};

struct shca_mkey_cache {
	struct workqueue_struct *wq;
	struct shca_cache_ent ent[MAX_MKEY_CACHE_ENTRIES];
	U64 last_add;
	S32 rel_timeout;
	U32 rel_imm;
};

struct shca_port_caps {
	BOOL has_smi;
	U8 ext_port_cap;
};

#ifdef SHCA_SUPPORT_KIB_TEST
struct shca_test_case_info;
#endif

struct shca_ib_dev {
	struct ib_device ib_dev;
	struct shca_core_dev *core_dev;
	S32 num_ports;
	U8 ib_active : 1;
	U8 wc_support : 1;
	U8 sys_err_times : 6;
	U8 fill_delay;
	U16 pkey_table_len;
	struct timer_list delay_timer;

	CONST struct shca_ib_profile *profile;
	struct shca_ib_port *port;
	struct shca_sq_fwb_reg fwb_reg;
	struct mutex cap_mask_mutex;
	struct mutex slow_path_mutex;
	struct shca_mkey_cache cache;
	atomic_t mkey_var;
	struct shca_srq_table srq_table;
	struct list_head qp_list;
	spinlock_t reset_flow_resource_lock;
	struct notifier_block dev_events;
	struct shca_ib_resources dev_rsc;
	struct shca_ib_qp_table qp_table;
	struct workqueue_struct *qp_event_proc_wq;
	struct kobject mr_cache;
	struct shca_port_caps port_caps[SHCA_NUM_OF_PORT];
#ifdef SHCA_SUPPORT_KIB_TEST
	struct work_struct test_work;
	struct dentry *test_dbgfs;
	struct shca_test_case_info *test_priv;
#endif
	struct mutex trap_mutex;
	struct trap_device *trap_dev;
};

#ifdef SHCA_SUPPORT_KIB_TEST
struct shca_test_case_info {
	U16 index;
	U16 in_test;
	struct completion free;
	struct shca_ib_dev *ibdev;
};
#endif

struct shca_ib_stage {
	S32 (*init)(struct shca_ib_dev *dev);

	VOID(*cleanup)(struct shca_ib_dev *dev);
};

struct shca_ib_profile {
	struct shca_ib_stage stage[SHCA_IB_STAGE_MAX];
};

#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
struct shca_user_mmap_entry {
	struct rdma_user_mmap_entry rdma_entry;
	U8 mmap_flag;
	U64 address;
	U32 page_idx;
};
#endif

struct shca_ib_event_work {
	struct work_struct work;
	struct shca_ib_dev *dev;
	BOOL is_slave;
	U32 event;
	VOID *param;
};

enum {
	SHCA_CAP_PORT_TYPE_IB = 0x0,
};

struct shca_ib_ubuffer {
	struct ib_umem *umem;
	S32 buf_size;
	U64 buf_addr;
};

struct shca_ib_qp_base {
	struct shca_ib_qp *container_ibqp;
	struct shca_core_qp qp;
	struct shca_ib_ubuffer ubuffer;
};

struct shca_ib_qp_trans {
	struct shca_ib_qp_base base;
};

#define SHCA_GSI_TX_QP_NUM_MAX (128)
struct shca_ib_gsi_qp {
	struct ib_qp *rx_qp;
	U32 port_num;
	struct ib_qp_cap cap;
	struct ib_cq *cq;
	struct shca_ib_gsi_wr *outstanding_wrs;
	U32 outstanding_pi;
	U32 outstanding_ci;
	S32 num_qps;
	spinlock_t lock;
	struct ib_qp **tx_qps;
	U32 dbg_tx_qp[SHCA_GSI_TX_QP_NUM_MAX];
};

struct wr_list {
	U16 original_opcode;
	U16 converted_opcode;
	U16 next;
};

struct shca_ib_wq {
	struct shca_frag_buf_ctrl fbc;
	U64 *wrid;
	U32 *wr_data;
	struct wr_list *w_list;
	U32 *wqe_head;
	spinlock_t lock;
	S32 wqe_cnt;
	S32 max_post;
	S32 max_gs;
	S32 offset;
	S32 wqe_shift;
	U32 head;
	U32 tail;
	U16 cur_post;
	U16 last_poll;
	VOID *cur_edge;
};

struct shca_ib_fwb {
	S32 buf_size;
	U32 offset;
	struct shca_sq_fwb_reg *fwb_reg;
};

struct shca_ib_qp {
	struct ib_qp ibqp;
	union {
		struct shca_ib_qp_trans trans_qp;
		struct shca_ib_gsi_qp gsi;
	};
	U8 sq_signal_bits;
	U8 next_fence;
	U8 has_rq;
	U8 rq_type;
	U32 flags;
	U32 port;
	S32 max_inline_data;
	U32 flags_en;
	enum ib_qp_type type;
	enum ib_qp_state state;
	BOOL enable_sniffer;
	struct shca_frag_buf buf;
	struct drv_ib_db db;
	struct shca_ib_wq rq;
	struct shca_ib_wq sq;
	struct mutex mutex;
	struct shca_ib_fwb fwb;
	struct list_head qps_list;
	struct list_head cq_recv_list;
	struct list_head cq_send_list;
};

struct drv_ib_cq_buf {
	struct shca_frag_buf_ctrl fbc;
	struct shca_frag_buf frag_buf;
	struct ib_umem *umem;
	U32 cqe_size;
	U32 nent;
};

enum shca_ib_cq_pr_flags {
	SHCA_IB_CQ_PR_FLAGS_REAL_TIME_TS = 1 << 1,
};

struct shca_ib_srq_wc_data {
	BOOL used;
	U32 cqn;
	struct ib_wc wc_entry;
};

struct shca_ib_srq_wc_buf {
	U16 next;
	U16 cached_last_index;
	U32 cached_wc;
	struct shca_ib_srq_wc_data *wc;
};

struct shca_ib_srq {
	struct ib_srq ibsrq;
	struct shca_core_srq core_srq;
	struct shca_frag_buf buf;
	struct drv_ib_db db;
	struct shca_frag_buf_ctrl fbc;
	U64 *wrid;
	spinlock_t lock;
	S32 head;
	S32 tail;
	U16 cur;
	struct ib_umem *umem;
	struct mutex mutex;
	size_t srq_buf_size;
	U64 pbl_index;
	U64 srq_buf_page_num;
	U64 srq_buf_page_size;
	U32 is_sup_huge_page;
	BOOL cqn_vld;
	U32 cqn;
	struct shca_ib_srq_wc_buf wc_buf;
};

struct shca_ib_cq {
	struct ib_cq ibcq;
	struct shca_drv_core_cq scq;
	struct drv_ib_cq_buf buf;
	struct drv_ib_db db;
	spinlock_t lock;
	U32 cqe_size;
	struct list_head list_send_qp;
	struct list_head list_recv_qp;
	U32 create_flags;
	struct list_head wc_list;
	enum ib_cq_notify_flags notify_flags;
	struct work_struct notify_work;
	U16 private_flags;
#ifdef SHCA_SUPPORT_POLLING_CQE
	struct timer_list timer;
#endif
	struct shca_ib_srq *cur_srq;
};

struct drv_ib_wc {
	struct ib_wc wc;
	struct list_head list;
	atomic_t in_use;
};

struct shca_ib_mkey {
	U32 key;
	struct shca_cache_ent *cache_ent;
};

struct shca_ib_mr {
	struct ib_mr ibmr;
	struct shca_ib_mkey mmkey;
	struct ib_umem *umem;
	U32 page_shift;
	S32 access_flags;
	U64 pbl_entry_cnt;
	struct shca_rsc_debug *dbg;
	struct shca_icm_mpt mpt;
	U32 pbl_idx;
};

struct cache_attribute {
	struct attribute attr;
	ssize_t (*show)(struct shca_ib_dev *dev, S8 *buf);
	ssize_t (*store)(struct shca_ib_dev *dev, CONST S8 *buf, size_t count);
};

struct order_attribute {
	struct attribute attr;
	ssize_t (*show)(struct cache_order *co, struct order_attribute *oa, S8 *buf);
	ssize_t (*store)(struct cache_order *co, struct order_attribute *oa, CONST S8 *buf, size_t count);
};
extern S32 g_shca_ib_pgsz_width;
extern S32 g_shca_ib_send_option_mode;

static inline struct shca_ib_cq *to_sibcq(struct shca_drv_core_cq *scq)
{
	return container_of(scq, struct shca_ib_cq, scq);
}

static inline struct shca_ib_cq *to_scq(struct ib_cq *ibcq)
{
	return container_of(ibcq, struct shca_ib_cq, ibcq);
}

static inline struct shca_ib_srq *to_sib_srq(struct shca_core_srq *core_srq)
{
	return container_of(core_srq, struct shca_ib_srq, core_srq);
}

S32 shca_drv_ib_db_map_user(struct shca_ib_ucontext *ctx,
#if defined(HAVE_IB_UMEM_GET_PEER_WITH_IB_UDATA) || defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA) || \
defined(HAVE_IB_UMEM_GET_WITH_IB_UDATA_WITH_DMASYNC)
									struct ib_udata *udata,
#endif
									ULong virt, struct drv_ib_db *db);

VOID shca_drv_ib_db_unmap_user(struct shca_ib_ucontext *ctx, struct drv_ib_db *db);

S32 shca_drv_ib_db_alloc(struct shca_core_dev *dev, struct drv_ib_db *db);

VOID shca_drv_ib_db_free(struct shca_core_dev *dev, struct drv_ib_db *db);

#if defined(HAVE_DEVICE_OPS_CREATE_CQ_HAS_PARAM_IBCQ)
S32 shca_ib_create_cq(struct ib_cq *ibcq, const struct ib_cq_init_attr *attr,
#if defined(HAVE_DEVICE_OPS_CREATE_CQ_HAS_ATTRS)
					struct uverbs_attr_bundle *attrs);
#else
					struct ib_udata *udata);
#endif
#else
struct ib_cq *shca_ib_create_cq(struct ib_device *ibdev, const struct ib_cq_init_attr *attr,
									struct ib_ucontext *ibucontext, struct ib_udata *udata);
#endif

#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DESTORY_CQ_RETURN_INT
S32 shca_ib_destroy_cq(struct ib_cq *cq_in, struct ib_udata *udata);
#else
VOID shca_ib_destroy_cq(struct ib_cq *cq_in, struct ib_udata *udata);
#endif
#else
S32 shca_ib_destroy_cq(struct ib_cq *cq);
#endif

S32 shca_ib_modify_cq(struct ib_cq *cq, U16 cq_count, U16 cq_period);

static inline struct shca_ib_srq *to_srq(struct ib_srq *ibsrq)
{
	return container_of(ibsrq, struct shca_ib_srq, ibsrq);
}

static inline struct shca_ib_ucontext *to_sucontext(struct ib_ucontext *ibucontext)
{
	return container_of(ibucontext, struct shca_ib_ucontext, ibucontext);
}

#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
static inline struct shca_user_mmap_entry *to_mmap(struct rdma_user_mmap_entry *rdma_entry)
{
	return container_of(rdma_entry, struct shca_user_mmap_entry, rdma_entry);
}
#endif

static inline struct shca_ib_dev *to_dev(struct ib_device *ibdev)
{
	return container_of(ibdev, struct shca_ib_dev, ib_dev);
}

static inline struct shca_ib_dev *get_dev_by_nb(struct notifier_block *nb)
{
	return container_of(nb, struct shca_ib_dev, dev_events);
}
static inline struct shca_ib_qp *to_qp(struct ib_qp *ibqp)
{
	return container_of(ibqp, struct shca_ib_qp, ibqp);
}

#ifdef HAVE_DEVICE_OPS_ALLOC_UCONTEXT_HAS_PARA_UCTX
S32 shca_ib_alloc_ucontext(struct ib_ucontext *uctx, struct ib_udata *udata);
#else
struct ib_ucontext *shca_ib_alloc_ucontext(struct ib_device *ibdev,
						  struct ib_udata *udata);
#endif
#ifdef HAVE_IB_DEALLOC_UCONTEXT_RETURN_INT
S32 shca_ib_dealloc_ucontext(struct ib_ucontext *ibuctx);
#else
VOID shca_ib_dealloc_ucontext(struct ib_ucontext *ibuctx);
#endif

S32 shca_ib_query_device(struct ib_device *ibdev, struct ib_device_attr *props, struct ib_udata *uhw);

static inline struct shca_ib_pd *to_spd(struct ib_pd *ibpd)
{
	return container_of(ibpd, struct shca_ib_pd, ibpd);
}

static inline struct shca_ib_ah *to_sah(struct ib_ah *ibah)
{
	return container_of(ibah, struct shca_ib_ah, ibah);
}

static inline struct shca_ib_mr *to_smr(struct ib_mr *ibmr)
{
	return container_of(ibmr, struct shca_ib_mr, ibmr);
}

static inline U32 shca_get_mkey(U32 mkey)
{
	return mkey >> 8;
}

static inline U32 shca_get_inv_mkey(U32 mkey)
{
	return (mkey & 0x7FFFFFFF) >> 8;
}

static inline U32 shca_idx_to_mkey(U32 mkey_idx)
{
	return mkey_idx << 8;
}

#if defined(HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_IBAH)
#ifdef HAVE_DEVICE_OPS_CREATE_AH_HAS_PARAM_FLAGS
S32 shca_ib_create_ah(struct ib_ah *ibah, struct rdma_ah_attr *ah_attr, U32 flags, struct ib_udata *udata);
#else
S32 shca_ib_create_ah(struct ib_ah *ibah, struct rdma_ah_init_attr *init_attr, struct ib_udata *udata);
#endif

#ifdef HAVE_DEVICE_OPS_DESTORY_AH_RETURN_INT
static inline S32 shca_ib_destroy_ah(struct ib_ah *ah, U32 flags)
{
	(VOID) ah;
	(VOID) flags;
	return 0;
}
#else
static inline void shca_ib_destroy_ah(struct ib_ah *ah, U32 flags)
{
	(VOID) ah;
	(VOID) flags;
}
#endif

#else
struct ib_ah *shca_ib_create_ah(struct ib_pd *pd, struct rdma_ah_attr *ah_attr, struct ib_udata *udata);
int shca_ib_destroy_ah(struct ib_ah *ah);
#endif

S32 shca_ib_query_ah(struct ib_ah *ibah, struct rdma_ah_attr *ah_attr);

S32 shca_drv_ib_mkey_cache_init(struct shca_ib_dev *dev);

VOID shca_drv_ib_mkey_cache_cleanup(struct shca_ib_dev *dev);

#ifdef HAVE_DEVICE_OPS_ALLOC_PD_HAS_PARAM_IBPD
S32 shca_ib_alloc_pd(struct ib_pd *ibpd, struct ib_udata *udata);
#else
struct ib_pd *shca_ib_alloc_pd(struct ib_device *ibdev,
					struct ib_ucontext *context, struct ib_udata *udata);
#endif

#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DEALLOC_PD_RETURN_INT
S32 shca_ib_dealloc_pd(struct ib_pd *pd, struct ib_udata *udata);
#else
void shca_ib_dealloc_pd(struct ib_pd *pd, struct ib_udata *udata);
#endif
#else
S32 shca_ib_dealloc_pd(struct ib_pd *pd);
#endif

static inline struct shca_ib_qp *to_sib_qp(struct shca_core_qp *qp)
{
	return container_of(qp, struct shca_ib_qp_base, qp)->container_ibqp;
}

static inline struct shca_ib_cq *to_sib_cq(struct ib_cq *ibcq)
{
	return container_of(ibcq, struct shca_ib_cq, ibcq);
}

VOID drv_ib_cq_clean(struct shca_ib_cq *cq, U32 rsn, struct shca_ib_srq *srq);

VOID shca_ib_cq_clean(struct shca_ib_cq *cq, U32 qpn, struct shca_ib_srq *srq);

#ifdef HAVE_DEVICE_OPS_CREATE_SRQ_HAS_PARAM_IBSRQ
S32 shca_ib_create_srq(struct ib_srq *ib_srq, struct ib_srq_init_attr *srq_init_attr, struct ib_udata *udata);
#else
struct ib_srq *shca_ib_create_srq(struct ib_pd *pd,
				  struct ib_srq_init_attr *init_attr,
				  struct ib_udata *udata);

#endif

#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_HAS_PARAM_UDATA
#ifdef HAVE_DEVICE_OPS_DESTORY_SRQ_RETURN_INT
S32 shca_ib_destroy_srq(struct ib_srq *ib_srq, struct ib_udata *udata);
#else
VOID shca_ib_destroy_srq(struct ib_srq *ib_srq, struct ib_udata *udata);
#endif
#else
S32 shca_ib_destroy_srq(struct ib_srq *ib_srq);
#endif

S32 shca_ib_query_srq(struct ib_srq *ib_srq, struct ib_srq_attr *srq_attr);

S32 shca_ib_modify_srq(struct ib_srq *ib_srq, struct ib_srq_attr *attr, enum ib_srq_attr_mask attr_mask,
					   struct ib_udata *udata);

#if (defined SHCA_SUPPORT_OFED) || (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)) \
	|| (defined SHCA_HAVE_SG_APPEND_TABLE)
VOID drv_ib_calculate_pbl(struct ib_umem *umem, size_t page_sz, U64 *pbl);
#endif

#ifdef HAVE_DEVICE_OPS_ALLOC_MR_HAS_PARAM_UDATA
struct ib_mr *shca_ib_alloc_mr(struct ib_pd *pd, enum ib_mr_type mr_type,
										U32 max_num_sg, struct ib_udata *udata);
#else
struct ib_mr *shca_ib_alloc_mr(struct ib_pd *pd, enum ib_mr_type mr_type,
										U32 max_num_sg);
#endif

S32 shca_ib_map_mr_sg(struct ib_mr *ibmr, struct scatterlist *sgl, S32 sg_nents,
							U32 *sg_offset);

struct ib_mr *shca_ib_reg_user_mr(struct ib_pd *pd, U64 start, U64 length, U64 iova, S32 access_flags,
								  struct ib_udata *udata);

S32 drv_ib_srq_event_notifier(struct notifier_block *nb, ULong type, VOID *data);
struct ib_mr *shca_ib_get_dma_mr(struct ib_pd *pd, S32 acc);

#ifdef HAVE_DEVICE_OPS_DEREG_MR_HAS_PARAM_UDATA
S32 shca_ib_dereg_mr(struct ib_mr *ibmr, struct ib_udata *udata);
#else
S32 shca_ib_dereg_mr(struct ib_mr *ibmr);
#endif

extern S32 g_shca_ib_qpc_force_PA_enable;

static inline void *shca_drv_ib_frag_buf_get_wqe(struct shca_frag_buf_ctrl *fbc, U32 idx)
{
	void *p;

	if (g_shca_ib_qpc_force_PA_enable)
		p = shca_drv_core_frag_buf_get_wqe_PA(fbc, idx);
	else
		p = shca_drv_core_frag_buf_get_wqe(fbc, idx);
	return p;
}

static inline VOID *shca_drv_ib_get_sq_edge(struct shca_ib_wq *sq, U32 idx)
{
	VOID *fragment_end;

	fragment_end = shca_drv_ib_frag_buf_get_wqe(&sq->fbc, shca_frag_buf_get_idx_last_contig_stride(&sq->fbc, idx));

	return fragment_end + SHCA_SEND_WQE_BB;
}

VOID *shca_drv_ib_get_cqe(struct shca_ib_cq *cq, S32 n);

VOID *drv_ib_get_sw_cqe(struct shca_ib_cq *cq, S32 n);

static inline VOID shca_drv_ib_free_srq_wqe(struct shca_ib_srq *srq)
{
	spin_lock(&srq->lock);
	srq->tail++;
	spin_unlock(&srq->lock);
}

VOID shca_ib_drain_rq(struct ib_qp *qp);

VOID shca_ib_drain_sq(struct ib_qp *qp);

S32 shca_ib_poll_cq(struct ib_cq *ibcq, S32 num_entries, struct ib_wc *wc);

S32 shca_ib_post_srq_recv(struct ib_srq *ibsrq, const struct ib_recv_wr *wr, const struct ib_recv_wr **bad_wr);

S32 shca_ib_nofity_cq(struct ib_cq *ibcq, enum ib_cq_notify_flags flags);

static inline ULong log_page_size_2_bitmap(U32 log_pgsz_bits, U32 pgsz_shift, U32 pgsz_shift_max)
{
	U32 largest_pg_shift = min_t(
		ULong, (1ULL << log_pgsz_bits) - 1 + pgsz_shift, BITS_PER_LONG - 1);

	largest_pg_shift = min_t(U32, pgsz_shift_max, largest_pg_shift);

	pgsz_shift = max_t(U32, SHCA_ADAPTER_PAGE_SHIFT, pgsz_shift);

	return GENMASK(largest_pg_shift, pgsz_shift);
}

static inline U32 shca_get_pgsz_width(void)
{
	U32 pgsz_width = g_shca_ib_pgsz_width;

	if (pgsz_width > DRV_PGSZ_WIDTH_MAX)
		pgsz_width = DRV_PGSZ_WIDTH_DEFAULT;
	return pgsz_width;
}

static inline U32 shca_get_send_option_mode(void)
{
	U32 send_option_mode = g_shca_ib_send_option_mode;

	if (send_option_mode > SHCA_DRV_SEND_OPTION_BOTH)
		send_option_mode = SHCA_DRV_SEND_OPTION_DEFAULT;
	return send_option_mode;
}

#define shca_umem_find_best_pgsz(umem, pgsz_shift, pgsz_shift_max, iova)	\
			ib_umem_find_best_pgsz(umem, log_page_size_2_bitmap(\
				shca_get_pgsz_width(), pgsz_shift, pgsz_shift_max), iova)

#if defined(HAVE_CREATE_QP_HAS_PARAM_IBQP)
S32 shca_ib_create_qp(struct ib_qp *ibqp, struct ib_qp_init_attr *attr, struct ib_udata *udata);
#else
struct ib_qp *shca_ib_create_qp(struct ib_pd *pd, struct ib_qp_init_attr *attr, struct ib_udata *udata);
#endif
S32 shca_ib_modify_qp(struct ib_qp *ibqp, struct ib_qp_attr *attr, S32 attr_mask, struct ib_udata *udata);
S32 shca_ib_query_qp(struct ib_qp *ibqp, struct ib_qp_attr *qp_attr, S32 qp_attr_mask,
					 struct ib_qp_init_attr *qp_init_attr);
#ifdef HAVE_DEVICE_OPS_DESTORY_QP_HAS_PARAM_UDATA
S32 shca_ib_destroy_qp(struct ib_qp *qp, struct ib_udata *udata);
#else
S32 shca_ib_destroy_qp(struct ib_qp *qp);
#endif

static inline BOOL drv_ib_is_qp1(enum ib_qp_type qp_type)
{
	return qp_type == SHCA_IB_QPT_HW_GSI || qp_type == IB_QPT_GSI;
}

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_drv_ib_process_mad(struct ib_device *ibdev, S32 mad_flags,
							U32 port_num, CONST struct ib_wc *in_wc,
							CONST struct ib_grh *in_grh,
							CONST struct ib_mad *in, struct ib_mad *out,
							size_t *out_mad_size, U16 *out_mad_pkey_index);
#else
#ifdef HAVE_DEVICE_OPS_PROCESS_MAD_HAS_IN_MAD_SIZE
S32 shca_drv_ib_process_mad(struct ib_device *ibdev, S32 mad_flags,
							U8 port_num, const struct ib_wc *in_wc,
							const struct ib_grh *in_grh,
							const struct ib_mad_hdr *in_hdr, size_t in_mad_size, struct ib_mad_hdr *out_hdr,
							size_t *out_mad_size, U16 *out_mad_pkey_index);

#else
S32 shca_drv_ib_process_mad(struct ib_device *ibdev, S32 mad_flags,
							U8 port_num, const struct ib_wc *in_wc,
							const struct ib_grh *in_grh,
							const struct ib_mad *in, struct ib_mad *out,
							size_t *out_mad_size, U16 *out_mad_pkey_index);
#endif
#endif

S32 shca_drv_ib_query_mad_ifc_system_image_guid(struct ib_device *ibdev,
												__be64 *sys_image_guid);

S32 shca_drv_ib_query_mad_ifc_max_pkeys(struct ib_device *ibdev,
										U16 *max_pkeys);

S32 shca_drv_ib_query_mad_ifc_vendor_id(struct ib_device *ibdev,
										U32 *vendor_id);

S32 shca_drv_ib_query_mad_ifc_node_desc(struct shca_ib_dev *dev, S8 *node_desc);

S32 shca_ib_modify_device(struct ib_device *ibdev, int mask,
						  struct ib_device_modify *props);

S32 shca_drv_ib_query_mad_ifc_node_guid(struct shca_ib_dev *dev,
										__be64 *node_guid);

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_get_port_immutable(struct ib_device *ibdev, U32 port_num,
							   struct ib_port_immutable *immutable);
#else
S32 shca_ib_get_port_immutable(struct ib_device *ibdev, U8 port_num,
							   struct ib_port_immutable *immutable);
#endif

S32 shca_ib_update_port_pkey_table(struct shca_ib_dev *shca_dev, U32 port_num);

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_query_pkey(struct ib_device *ibdev, U32 port, U16 index, U16 *pkey);
#else
S32 shca_ib_query_pkey(struct ib_device *ibdev, U8 port, U16 index, U16 *pkey);
#endif

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_query_gid(struct ib_device *ibdev, U32 port, S32 index,
					  union ib_gid *gid);
#else
S32 shca_ib_query_gid(struct ib_device *ibdev, U8 port, S32 index,
					  union ib_gid *gid);
#endif

S32 shca_ib_update_port_gid_table(struct shca_ib_dev *shca_dev, U32 port_num);

S32 shca_ib_update_port_prefix(struct shca_ib_dev *shca_dev, U32 port_num);

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_query_port(struct ib_device *ibdev, U32 port,
					   struct ib_port_attr *props);
#else
S32 shca_ib_query_port(struct ib_device *ibdev, U8 port,
					   struct ib_port_attr *props);
#endif

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
int shca_ib_modify_port(struct ib_device *device, U32 port_num,
						int port_modify_mask,
						struct ib_port_modify *port_modify);
#else
int shca_ib_modify_port(struct ib_device *device, U8 port_num,
						int port_modify_mask,
						struct ib_port_modify *port_modify);
#endif

S32 shca_ib_port_mad_attr_init(struct shca_ib_dev *shca_dev, U32 port_num,
				struct shca_ib_port *port);
void shca_ib_port_mad_attr_clean(struct shca_ib_port *port);
S32 shca_drv_ib_ibdump_qp_disable(struct shca_ib_dev *dev, U32 port_num,
								  U32 qp_num);

S32 shca_ib_trap_init(struct shca_ib_dev *shca_dev);

void shca_ib_trap_cleanup(struct shca_ib_dev *shca_dev);

VOID shca_ib_trap_event_handle(struct shca_ib_dev *shca_dev,
							   struct shca_drv_core_eqe *eqe);

VOID shca_ib_trap_repress_handle(struct shca_ib_dev *shca_dev, U32 port_num,
								 const void *in_mad);

S32 shca_ib_query_trap(struct shca_ib_dev *shca_dev, U32 port_num, S32 trap_num,
					   U8 *out, U32 len);

S32 shca_ib_mcg_attach(struct ib_qp *ibqp, union ib_gid *gid, u16 lid);

S32 shca_ib_mcg_detach(struct ib_qp *ibqp, union ib_gid *gid, u16 lid);

VOID drv_ib_cmr_trace_id_gen(void);

VOID drv_ib_cmr_trace_id_clear(void);

S32 drv_ib_debug_mr_add(struct shca_core_dev *dev, struct shca_ib_mr *mr);

S32 drv_ib_mr_debugfs_init(struct shca_core_dev *dev);

VOID drv_ib_mr_debugfs_cleanup(struct shca_core_dev *dev);

VOID drv_ib_debug_mr_remove(struct shca_core_dev *dev, struct shca_ib_mr *mr);

S32 drv_ib_srq_debugfs_init(struct shca_core_dev *dev);

VOID drv_ib_srq_debugfs_clean(struct shca_core_dev *dev);

VOID drv_ib_srq_debugfs_add(struct shca_core_dev *dev, struct shca_core_srq *srq);

VOID drv_ib_srq_debugfs_delete(struct shca_core_dev *dev, struct shca_core_srq *srq);

#ifdef SHCA_SUPPORT_DEBUG
VOID drv_ib_debug_log_debugfs_init(struct shca_core_dev *dev);

VOID drv_ib_io_debug_log_debugfs_cleanup(struct shca_core_dev *dev);

static inline S32 drv_ib_get_io_debug_log_enable(struct shca_core_dev *dev)
{
	return dev->priv.io_debug_log_enable;
}

static inline void drv_ib_set_io_debug_log_enable(struct shca_core_dev *dev, U32 io_debug_log_enable)
{
	dev->priv.io_debug_log_enable = io_debug_log_enable;
}

static inline void drv_ib_set_cmr_debug_log_enable(struct shca_core_dev *dev, U32 cmr_debug_log_enable)
{
	dev->priv.cmr_debug_log_enable = cmr_debug_log_enable;
}

static inline void drv_ib_umem_dump(struct shca_core_dev *dev, struct ib_umem *umem)
{
	struct scatterlist *sg;
	U32 i = 0;
	struct page *page;
	U64 phy_addr;

	if (dev->priv.cmr_debug_log_enable == 1) {
		CMR_LOG_DEBUG(DEV_BDF(dev),
					  "umem->address %#lx, length %#x\n", umem->address, (U32)umem->length);
#ifdef HAVE_FOR_EACH_SGTABLE_DMA_SG
#ifdef SHCA_HAVE_SG_APPEND_TABLE
		CMR_LOG_DEBUG(DEV_BDF(dev), "umem->sgt_append.sgt.nents = %u\n", umem->sgt_append.sgt.nents);
		for_each_sgtable_dma_sg(&umem->sgt_append.sgt, sg, i) {
#else
		CMR_LOG_DEBUG(DEV_BDF(dev), "sg_head.nents = %u\n", umem->sg_head.nents);
		for_each_sgtable_dma_sg(&umem->sg_head, sg, i) {
#endif
#else
		CMR_LOG_DEBUG(DEV_BDF(dev), "sg_head.nents = %u\n", umem->sg_head.nents);
		for_each_sg(umem->sg_head.sgl, sg, umem->sg_head.nents, i) {
#endif
			if (sg) {
				page = sg_page(sg);
				if (page) {
					phy_addr = page_to_phys(page);
					CMR_LOG_DEBUG(DEV_BDF(dev),
								  "i = %d dma_addr %#llx, phy_addr %#llx\n", i, (U64)sg_dma_address(sg), phy_addr);
				} else {
					CMR_LOG_DEBUG(DEV_BDF(dev), "i = %d page is NULL\n", i);
					break;
				}

			} else {
				CMR_LOG_DEBUG(DEV_BDF(dev), "i = %d sg is NULL\n", i);
				break;
			}
		}

	}
}

#endif

void shca_drv_ib_test_uninit(struct shca_ib_dev *dev);

VOID shca_ib_gsi_pkey_change(struct shca_ib_gsi_qp *gsi);

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
	&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
void drv_ib_cont_pages(struct ib_umem *umem, u64 addr,
			unsigned long max_page_shift,
			int *shift, int *ncont);

void shca_ib_populate_pas(struct shca_ib_dev *dev, struct ib_umem *umem,
			  int page_shift, __be64 *pas);
#endif

S32 shca_ib_reg_mr_wr_handle(struct ib_mr *ibmr);

#endif
