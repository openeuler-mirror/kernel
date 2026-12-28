/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @autour	wangtt
 * @date	2023.04.11
 * @brief
 * @file	shca_driver.h
 * @note	新增文件
 *
 */

#ifndef __SHCA_DRIVER_H__
#define __SHCA_DRIVER_H__

#include <linux/kernel.h>
#include <linux/completion.h>
#include <linux/pci.h>
#include <linux/irq.h>
#include <linux/spinlock_types.h>
#include <linux/semaphore.h>
#include <linux/radix-tree.h>
#include <linux/workqueue.h>
#include <linux/mempool.h>
#include <linux/interrupt.h>
#include <linux/idr.h>
#include <linux/mutex.h>
#include <net/devlink.h>
#include <linux/refcount.h>
#include <linux/notifier.h>
#include <linux/kref.h>
#include <linux/timer.h>
#include <linux/rwsem.h>
#include <linux/iommu.h>
#include <linux/hugetlb.h>
#include <linux/debugfs.h>
#include <rdma/ib_umem.h>

#include "shca_compat.h"
#include "shca_types.h"
#include "shca_ifc_hw.h"
#include "shca_ifc_fw.h"
#include "shca_csv_cfg.h"
#include "shca_csv_nvdata.h"
#include "shca_drv_inject.h"
#include "shca_auxiliary_bus.h"

#define SHCA_ADEV_NAME			 "shca_core"
#define SHCA_CORE_DRIVER_VERSION "1.0.0"

#define SHCA_DRV_SUCCESS (0)
#define SHCA_DRV_FAILED	 (1)

#define SHCA_MAX_PORTS			  4
#define SHCA_BOARD_ID_LEN		  64
#define SHCA_MAX_NAME_LEN		  16
#define SHCA_MAX_IOCTL_CMDS		  3
#define SHCA_CONTEXT_FPT_NUM	  (4096)
#define SHCA_PBL_FPT_NUM		  (8192)
#define SHCA_PBL_INDEX2ADDR_SHIFT (3)

#define SHCA_MAX_AEQ_NUMBER (8)
#define SHCA_MAX_CEQ_NUMBER (128)

#define SHCA_OFFSET_8 (8)
#define SHCA_OFFSET_16 (16)
#define SHCA_OFFSET_24 (24)
#define SHCA_OFFSET_32 (32)

#define OFFSET_TPH_CONTROL              (8)
#define OFFSET_TPH_CAPABILITY            (4)

#define OFFSET_TPHENABLE_IN_TPH_CONTROL (8)
#define TPH_GET_CPU()   raw_smp_processor_id()

#define SHCA_INVALID_CQN (0xffffffff)
#define SHCA_CQN_MASK	 (0xFFFFFF)

#ifndef PAGE_SHIFT
#define PAGE_SHIFT (12)
#endif

#define SHCA_KERNEL_TPH_EN_DEFAULT (1)

enum {
	PH_BI_DIRECTIONAL    = 0x0,
	PH_DXDX              = 0x1,
	PH_DWHR              = 0x2,
	PH_HWDR              = 0x2,
};

enum {
	MODE_NO_ST               = 0x0,
	MODE_INTERRUPT_VECTOR    = 0x1,
	MODE_DEVICE_SPECIFIC     = 0x2,
};

enum {
	SHCA_FUNC_ID_0,
	SHCA_FUNC_ID_1,
};

enum shca_device_state {
	SHCA_DEVICE_STATE_UNINITIALIZED,
	SHCA_DEVICE_STATE_UP,
	SHCA_DEVICE_STATE_INTERNAL_ERROR,
};

enum shca_interface_state {
	SHCA_INTERFACE_STATE_UP			   = 0x1,
	SHCA_INTERFACE_STATE_TEARDOWN	   = 0x2,
	SHCA_INTERFACE_STATE_BREAK_FW_INIT = 0x4,
};

enum shca_pci_status {
	SHCA_PCI_STATUS_DISABLED,
	SHCA_PCI_STATUS_ENABLED,
};

enum {
	SHCA_PRIV_FLAGS_DISABLE_IB_ADEV	 = 1 << 0,
	SHCA_PRIV_FLAGS_DISABLE_ALL_ADEV = 1 << 1,
	SHCA_PRIV_FLAGS_DETACH			 = 1 << 2,
};

enum {
	MKEY_CACHE_LAST_STD_ENTRY = 20,
	MAX_MKEY_CACHE_ENTRIES,
};

enum {
	SHCA_PROF_MASK_QP_SIZE	= (U64)1 << 0,
	SHCA_PROF_MASK_MR_CACHE = (U64)1 << 1,
};

enum {
	SHCA_CMD_WQ_MAX_NAME = 32,
};

#define SHCA_MAX_COMMANDS 32
#define SHCA_MAX_HIGH_LEVEL_COMMANDS 4
#define SHCA_MAX_NORMAL_LEVEL_COMMANDS ((SHCA_MAX_COMMANDS) - (SHCA_MAX_HIGH_LEVEL_COMMANDS))
#define NORMAL_LEVEL_CMD  0
#define HIGH_LEVEL_CMD    1

enum {
	SHCA_TRIGGERED_CMD_COMP = (U64)1 << SHCA_MAX_COMMANDS,
};

#define SHCA_MAX_COMMANDS_EQE (4096)

enum shca_cmdif_state {
	SHCA_CMDIF_STATE_DOWN,
	SHCA_CMDIF_STATE_UP,
};

enum {
	SHCA_EVENT_QUEUE_TYPE_QP  = 0,
	SHCA_EVENT_QUEUE_TYPE_RQ  = 1,
	SHCA_EVENT_QUEUE_TYPE_SQ  = 2,
};

enum shca_res_type {
	SHCA_RES_QP	  = SHCA_EVENT_QUEUE_TYPE_QP,
	SHCA_RES_RQ	  = SHCA_EVENT_QUEUE_TYPE_RQ,
	SHCA_RES_SQ	  = SHCA_EVENT_QUEUE_TYPE_SQ,
	SHCA_RES_SRQ  = 3,
	SHCA_RES_XSRQ = 4,
	SHCA_RES_XRQ  = 5,
};

enum shca_core_drv_stage {
	CORE_DRV_STAGE_INITLIZE = 0,
	CORE_DRV_STAGE_RUNNING,
	CORE_DRV_STAGE_PROBING,
	CORE_DRV_STAGE_REMOVING,
	CORE_DRV_STAGE_SHUTDOWN,
	CORE_DRV_STAGE_SUSPEND,
	CORE_DRV_STAGE_RESUME,
};

struct shca_core_rsc_common {
	enum shca_res_type res_type;
	refcount_t refcount;
	struct completion free;
};

struct shca_cmd_msg {
	struct list_head list;
	struct cmd_msg_cache *parent;
	U32 len;
	union {
		struct shca_cmd_in_header in_header;
		struct shca_cmd_out_header out_header;
	} cmd_head;
	struct shca_cmd_mailbox *next;
};

struct shca_cmd_debug {
	struct dentry *dbg_root;
	void *in_msg;
	void *out_msg;
	U32 status;
	U16 inlen;
	U16 outlen;
};

extern struct dentry *shca_debugfs_root;

struct cmd_msg_cache {
	spinlock_t lock;
	struct list_head head;
	U32 max_inbox_size;
	U32 num_ent;
	struct kobject kobj;
	U32 miss;
	U32 total_commands;
	U32 free;
	struct shca_core_dev *dev;
};

enum {
	SHCA_NUM_COMMAND_CACHES = 5,
};

__attribute__((
	unused)) static U32 cmd_cache_ent_size[SHCA_NUM_COMMAND_CACHES] = {
	16 + SHCA_CMD_DATA_BLOCK_SIZE,		 16 + SHCA_CMD_DATA_BLOCK_SIZE * 2,
	16 + SHCA_CMD_DATA_BLOCK_SIZE * 16,	 16 + SHCA_CMD_DATA_BLOCK_SIZE * 256,
	16 + SHCA_CMD_DATA_BLOCK_SIZE * 512,
};

enum shca_comp_t {
	SHCA_CMD_COMP_TYPE_EVENT,
	SHCA_CMD_COMP_TYPE_POLLING,
	SHCA_CMD_COMP_TYPE_TIMTOUT,
	SHCA_CMD_COMP_TYPE_FLUSH,
};

enum { CMD_MODE_POLLING, CMD_MODE_IRQ };

enum {
	CMD_ALLOWED_OPCODE_ALL,
};

struct shca_op_cmd_stats {
	U64 sum;
	S64 max_duration;
	U64 run_times;
	U64 failed_num;
	U64 failed_mbox_status_num;
	U32 last_failed_errno;
	U32 last_failed_syndrome;
	U8 last_failed_mbox_status;
	U8 pad[7];
	struct dentry *root;
	spinlock_t lock;
};

struct drv_core_nb {
	struct notifier_block nb;
	U8 event_type;
};

#define shca_nb_cof(ptr, type, member)                                         \
	(container_of(container_of(ptr, struct drv_core_nb, nb), type, member))

#define SHCA_EVENT_NB_INIT(name, handler, event)                               \
	do {                                                                       \
		(name)->nb.notifier_call = handler;                                    \
		(name)->event_type		 = SHCA_EVENT_TYPE_##event;                    \
	} while (0)


struct shca_cmd {
	struct drv_core_nb nb;

	enum shca_cmdif_state state;

	void *cmd_alloc_buf;
	dma_addr_t alloc_dma;
	S32 alloc_size;
	void *cmd_buf;
	dma_addr_t dma;
	unsigned long bitmask;
	U16 cmdif_rev;
	U16 cmdq_depth;
	U16 cmd_width;
	U16 max_reg_cmds;
	struct shca_cmd_work_ent *ent_arr[SHCA_MAX_COMMANDS];

	struct semaphore sem;
	struct semaphore high_level_sem;

	spinlock_t alloc_lock;

	spinlock_t token_lock;
	U8 token;

	S8 wq_name[SHCA_CMD_WQ_MAX_NAME];
	struct workqueue_struct *wq;

	S32 mode;
	U16 allowed_opcode;

	struct dma_pool *pool;
	struct cmd_msg_cache cache[SHCA_NUM_COMMAND_CACHES];

	struct shca_cmd_debug dbg;
	struct kobject *kobj;
	atomic_t real_miss;
	BOOL checksum_disabled;
	struct shca_op_cmd_stats
		stats[SHCA_CMD_OP_MAX];
};

enum {
	SHCA_CMD_ENT_STATE_PENDING_COMP,
	SHCA_CMD_ENT_STATE_PENDING_IRQ,
};

typedef void (*shca_cmd_cb_fn_t)(S32 status, void *context);

struct shca_cmd_work_ent {
	unsigned long
		state;
	struct shca_cmd_msg *in;
	struct shca_cmd_msg *out;
	void *uout;
	shca_cmd_cb_fn_t callback;
	struct delayed_work cb_timeout_work;
	void *context;
	struct completion handling;
	struct completion done;
	struct shca_cmd *cmd;
	struct work_struct work;
	struct shca_cmd_layout *lay;
	U64 start_time;
	U64 end_time;
	S32 uout_size;
	S32 ret;
	BOOL high_level;
	BOOL high_level_channel;
	BOOL polling;
	S32 idx;
	U8 status;
	U8 token;
	U16 opcode;
	refcount_t refcnt;
};

struct shca_mr_cache {
	S32 limit;
};

struct shca_profile {
	U64 mask;
	U8 log_max_qp;
	struct shca_mr_cache mr_cache[MAX_MKEY_CACHE_ENTRIES];
};

struct shca_core_health {
	struct health_buffer __iomem *health;
	U32 __iomem *health_counter;
	U32 __iomem *drv_heartbeat;
	struct timer_list timer;
	struct timer_list drv_heartbeat_timer;
	U32 prev;
	S32 miss_counter;
	U8 synd;
	U8 rsvd[3];
	S32 fatal_error;
	spinlock_t wq_lock;
	struct workqueue_struct *wq;
	ULong flag;
	struct work_struct fatal_err_work;
	struct work_struct err_work;
};

struct reg_s {
	S32 err_bit_pos[32];
};

#define HW_MONITOR_REG_NUM	28
#define HW_MONITOR_REG_NAME_LEN	96
struct shca_hw_monitor {
	struct shca_core_dev *dev;
	struct dentry *hw_monitor_debugfs;
	struct reg_s reg[HW_MONITOR_REG_NUM];
	struct drv_core_nb nb;
	struct timer_list hw_monitor_timer;
	char current_reg_name_set[HW_MONITOR_REG_NAME_LEN];
	S32 log_online;
};

struct shca_uar_page {
	void __iomem *map;
	BOOL wc;
	U32 index;
	struct list_head list;
	U32 fwb_reg_num;
	U32 reg_avail;
	ULong *reg_bitmap;
	struct kref ref_count;
	struct shca_core_dev *core_dev;
};

struct shca_fwb_reg_head {
	struct mutex lock;
	struct list_head list;
};

struct shca_fwb_reg_data {
	struct shca_fwb_reg_head reg_head;
	struct shca_fwb_reg_head wc_head;
};

struct shca_sq_fwb_reg {
	void __iomem *map;
	struct shca_uar_page *uar_page;
	BOOL wc;
	U32 index;
	U32 offset;
};

#define SHCA_CAP_LENGTH 0x200
union shca_cap_union {
	struct shca_cap_general cap_general;
	struct shca_cap_atomic cap_atomic;

	U32 rsvd[SHCA_CAP_LENGTH];
};
struct shca_cap {
	union {
		U32 cur[SHCA_CAP_LENGTH];
		union shca_cap_union cap_cur;
	};
	union {
		U32 max[SHCA_CAP_LENGTH];
		union shca_cap_union cap_max;
	};
};

struct shca_adev {
	struct auxiliary_device adev;
	struct shca_core_dev *core_dev;
	BOOL exist;
	const char *suffix;
};

struct shca_rate_limit {
	U32 rate;
	U32 max_burst_sz;
	U16 typical_pkt_sz;
};

struct shca_buf_ctx {
	void *buf;
	dma_addr_t map;
};

struct shca_frag_buf {
	struct shca_buf_ctx *frags;
	S32 npages;
	S32 size;
	U8 page_shift;
	U8 rsv[7];
};

struct shca_frag_buf_ctrl {
	struct shca_buf_ctx *frags;
	U32 sz_m1;
	U16 frag_sz_m1;
	U16 strides_offset;
	U8 log_sz;
	U8 log_stride;
	U8 log_frag_strides;
	U8 is_sq;
	U32 sq_offset;
};

struct drv_ib_db_pgdir;
struct drv_ib_user_db_page;

struct drv_ib_db {
	S32 *db;
	union {
		struct drv_ib_db_pgdir *pgdir;
		struct drv_ib_user_db_page *user_page;
	};
	dma_addr_t dma;
	S32 index;
	U32 rsv;
};

#define SHCA_CORE_INVALID_BIT (0XFFFFFFFF)

struct shca_context_bitmap {
	U32 last;
	U32 max;
	struct mutex bitmap_mutex;
	ULong *table;
};

struct shca_pbl_buddy {
	ULong **bits;
	U32 *num_free;
	S32 max_order;
	spinlock_t buddy_lock;
};

#define SHCA_NUM_OF_PAGES_FOR_PA_MODE (1)

enum {
	SHCA_PBL_MODE_TYPE_PA = 0,
	SHCA_PBL_MODE_TYPE_PBL1,
	SHCA_PBL_MODE_TYPE_PBL2,
	SHCA_PBL_MODE_TYPE_PBL3,
	SHCA_PBL_MODE_TYPE_MAX,
};

struct shca_icm_info {
	enum shca_icm_context_type context_page_mode;
	enum shca_icm_pbl_type pbl_page_mode;
};

struct shca_icm_debug {
	struct dentry *dbg_root;
	U64 icm_page_num;
	U64 icm_pages_num;
	U32 qp_num;
	U32 mr_num;
	U32 cq_num;
	U32 srq_num;
	U32 fpt_index;
	U32 component_num;
	U64 paddr;
	U64 pbl_index;
};

struct shca_icm_page_info {
	struct shca_icm_info icm_info;

	dma_addr_t context_fpt_paddr_image
		[SHCA_CONTEXT_FPT_NUM];
	U64 *context_fpt_vaddr_image
		[SHCA_CONTEXT_FPT_NUM];
	dma_addr_t pbl_fpt_paddr_image[SHCA_PBL_FPT_NUM];
	U64 *pbl_fpt_vaddr_image[SHCA_PBL_FPT_NUM];
	U64 *ctx_page_vaddr;
	U64 *pbl_page_vaddr;
	U32 pbl_fpt_index_last;
	U32 pbl_spt_index_last;
	U32 ctx_fpt_index_last;
	U32 ctx_spt_index_last;
	struct shca_icm_debug icm_dbg;
};

struct shca_inject_status {
	struct shca_core_dev *dev;
	char *inject_name;
	S32 inject_status;
	S32 resv;
};

struct shca_fw_reset {
	struct shca_core_dev *dev;
	struct drv_core_nb nb;
	struct workqueue_struct *wq;
	struct work_struct swreset_work;
	struct work_struct global_reset_work;
	ULong reset_flags;
#ifdef SHCA_SUPPORT_INJECT
	struct shca_inject_status
		inject_setup;
	struct shca_inject_status
		inject_teardown;
	struct shca_inject_status
		inject_sw_reset_timeout;
	struct shca_inject_status
		inject_global_reset_timeout;
#endif
	ULong sync_rst_type_bits;
	S32 ret;
};

enum {
	SHCA_FW_RESET_FLAGS_DROP_NEW_REQUESTS,
};

enum cmr_rsc_cnt_type {
	CMR_RSC_CNT_TYPE_QP_USER = 0,
	CMR_RSC_CNT_TYPE_QP,
	CMR_RSC_CNT_TYPE_SRQ_USER,
	CMR_RSC_CNT_TYPE_SRQ,
	CMR_RSC_CNT_TYPE_CQ_USER,
	CMR_RSC_CNT_TYPE_CQ,
	CMR_RSC_CNT_TYPE_MR_USER,
	CMR_RSC_CNT_TYPE_MR,
	CMR_RSC_CNT_TYPE_MR_DMA,
	CMR_RSC_CNT_TYPE_UAR,
	CMR_RSC_CNT_TYPE_DBR_USER,
	CMR_RSC_CNT_TYPE_DBR,
	CMR_RSC_CNT_TYPE_EQ,
	CMR_RSC_CNT_TYPE_PD_USER,
	CMR_RSC_CNT_TYPE_PD,
	CMR_RSC_CNT_TYPE_MAX,
};

enum cmr_rsc_cnt_opt_type {
	CMR_RSC_CNT_OPT_TYPE_ADD = 0,
	CMR_RSC_CNT_OPT_TYPE_DEL,
	CMR_RSC_CNT_OPT_TYPE_REF_ADD,
	CMR_RSC_CNT_OPT_TYPE_REF_DEL,
};

#define CMR_RSC_USER_SIZE_QP  (696)
#define CMR_RSC_USER_SIZE_SRQ (328)
#define CMR_RSC_USER_SIZE_CQ  (432)
#define CMR_RSC_USER_SIZE_AH  (80)
#define CMR_RSC_USER_SIZE_UAR (384)
#define CMR_RSC_USER_SIZE_PD  (24)
#define CMR_RSC_USER_SIZE_MR  (64)
#define CMR_RSC_USER_SIZE_DBR (4192)

#define CMR_RSC_CNT_BUF_LEN 8192

struct shca_rsc_cnt_info {
	U64 count;
	U64 manage_size;
	U64 buf_size;
	U64 pbl_count;
};

struct huge_page_ops {
	ULong cnt;
	U32 index;
	U32 hugepage_size;
	BOOL hugetlbfs_enable;
	struct mutex huge_page_mutex;
	struct file *hg_file;
	struct file *(*hugetlb_file_setup)(const char *name, size_t size,
			vm_flags_t acctflag, struct user_struct **user,
			int creat_flags, int page_size_log);
};

enum shca_debug_rsc_full_type {
	SHCA_DEBUG_RSC_FULL_TYPE_QP = 0,
	SHCA_DEBUG_RSC_FULL_TYPE_CQ,
	SHCA_DEBUG_RSC_FULL_TYPE_SRQ,
	SHCA_DEBUG_RSC_FULL_TYPE_MR,
	SHCA_DEBUG_RSC_FULL_TYPE_MAX,
};

#define SHCA_TIME_BUFF_SIZE (32)

struct shca_debug_rsc_full {
	U32 rsc_full_cnt;
	S8 full_time_last[SHCA_TIME_BUFF_SIZE];
};

struct shca_core_priv {
	struct shca_drv_core_irq_pool *irq_pool;
	struct drv_core_eq_table *eq_table;

	struct workqueue_struct *page_wq;
	struct drv_core_nb page_nb;
	struct list_head page_free_list;
	atomic_t reg_pages;
	S32 fw_pages;
	S32 host_pf_pages;
	struct shca_context_bitmap pd_bitmap;
	struct shca_context_bitmap uar_bitmap;
	struct shca_core_health health;
	struct shca_hw_monitor hw_monitor;
	struct shca_context_bitmap qp_bitmap;
	struct shca_context_bitmap mr_bitmap;
	struct shca_context_bitmap cq_bitmap;
	struct shca_context_bitmap srq_bitmap;
	struct shca_context_bitmap ceq_bitmap;
	struct shca_context_bitmap aeq_bitmap;
	struct mutex num_mutex;
	struct mutex pbl_mutex;
	struct mutex pbl_set_mutex;
	struct shca_pbl_buddy pbl_buddy;
	struct shca_icm_page_info icm_page_info;

	struct shca_adev *adev_rdma;

	struct drv_core_events *events;
	struct shca_fw_reset *fw_reset;
	struct shca_uar_page *uar;
	struct shca_fwb_reg_data fwb_regs;
	struct dentry *qp_debugfs;
	struct dentry *gsi_tx_qp_debugfs;
	struct dentry *srq_debugfs;
	struct dentry *eq_debugfs;
	struct dentry *cq_debugfs;
	struct dentry *mr_debugfs;
	struct dentry *io_debug_log_debugfs;
	struct dentry *cmr_debug_log_debugfs;
	S32	io_debug_log_enable;
	S32	cmr_debug_log_enable;
	struct dentry *reset_debugfs;
	struct dentry *cmdif_debugfs;
	struct dentry *reg_debugfs;
	struct dentry *dbg_root;
	struct list_head traps;
	struct mutex alloc_mutex;
	struct mutex pgdir_mutex;
	struct list_head pgdir_list;
	S32 numa_node;
	S32 adev_idx;
	S32 flags;
	cpumask_var_t available_cpus;
	struct shca_cmd_debug dbg;
#ifdef SHCA_SUPPORT_INJECT
	struct shca_inject_mem inject_mem;
	struct shca_inject_debug inject_dbg;
#endif
	struct shca_rsc_cnt_info rsc_cnt_info[CMR_RSC_CNT_TYPE_MAX];
	struct shca_debug_rsc_full rsc_full_record[SHCA_DEBUG_RSC_FULL_TYPE_MAX];
	struct mutex rsc_cnt_mutex;
	S8 rsc_cnt_out_buf[CMR_RSC_CNT_BUF_LEN];
	struct	huge_page_ops hpo;
	spinlock_t mr_destroy_lock;
	BOOL cache_line_cfg;
	atomic_t cq_exception_cnt;
	BOOL ctx_region_mode;
	BOOL pbl_region_mode;
};

#ifdef SHCA_SUPPORT_DEBUG
#define DEV_BDF(core_dev) (core_dev->bdf)
#else
#define DEV_BDF(core_dev) (core_dev->dev)
#endif
struct shca_core_dev {
	struct list_head list_item;
	struct device *dev;
	struct pci_dev *pdev;
	struct mutex pci_status_mutex;
	enum shca_pci_status pci_status;
	U8 board_id[SHCA_BOARD_ID_LEN];
	struct shca_cmd cmd;
	struct shca_cap *caps[SHCA_CAP_NUM];
	struct drv_core_timeouts *timeouts;
	U64 sys_image_guid;
	struct shca_pci_bar_reg __iomem *pci_bar_reg;
	phys_addr_t bar_addr;
	enum shca_device_state state;
	struct mutex ifc_state_mutex;
	struct semaphore ioctl_sem;
	struct rw_semaphore
		internal_error_sem;
	ULong ifc_state;
	struct shca_core_priv priv;
	struct shca_profile profile;
	struct drv_core_fw_dump *fw_dump;
	union feature_support_reg feature_support;
	S32 recovery_ctrl;
	enum shca_core_drv_stage drv_stage;
	atomic_t refcnt;
	U8 rev_id;
	U8 resv[7];
	S8 bdf[16];
	BOOL ido_enable;
	BOOL set_iommu_dte;
	BOOL ceqe_mode;
};

enum drv_core_dbg_rsc_type {
	SHCA_DBG_RSC_QP,
	SHCA_DBG_RSC_EQ,
	SHCA_DBG_RSC_CQ,
	SHCA_DBG_RSC_MR,
	SHCA_DBG_RSC_SRQ,
	SHCA_DBG_RSC_MAX,
};

enum {
	SHCA_ALIGN_16  = 16,
	SHCA_ALIGN_256 = 256,
};

#define DRV_IB_BUF_ALIGN(val, align) \
	((val) = ((val) + (align) - 1) & ~((align) - 1))

#define SHCA_DEBUG_READ_BUF_LEN		 (4096)
typedef s32 (*shca_drv_core_debugfs_read)(struct shca_core_dev *dev, void *data,
										  s32 index, char *out_buf);

struct shca_cmr_debugfs_handle {
	shca_drv_core_debugfs_read read_func;
};

struct drv_core_field_desc {
	S32 index;
};

struct shca_rsc_debug {
	struct shca_core_dev *dev;
	void *object;
	enum drv_core_dbg_rsc_type type;
	struct dentry *root;
	struct shca_cmr_debugfs_handle func_tab;
	struct drv_core_field_desc fields[];
};

static inline S32 shca_core_mp_enabled(struct shca_core_dev *dev)
{
	(void)dev;
	return 0;
}

void drv_core_cmd_use_events(struct shca_core_dev *dev);
void drv_core_cmd_use_polling(struct shca_core_dev *dev);
void drv_core_cmd_allowed_opcode(struct shca_core_dev *dev, U16 opcode);

struct shca_async_ctx {
	struct shca_core_dev *dev;
	atomic_t num_inflight;
	struct completion inflight_done;
};

struct shca_async_work;

typedef void (*shca_async_cb_fn_t)(S32 status, struct shca_async_work *context);

struct shca_async_work {
	struct shca_async_ctx *ctx;
	shca_async_cb_fn_t user_callback;
	U16 opcode;
	U16 op_mod;
	void *out;
};

struct shca_drv_core_chrdev {
	struct class *chrdev_class;
	struct device *chrdev_dev;
	unsigned int chrdev_major_no;
	const char *name;
	struct file_operations chrdev_fops;
};

void shca_drv_core_cmd_init_async_ctx(struct shca_core_dev *dev,
									  struct shca_async_ctx *ctx);
void shca_drv_core_cmd_cleanup_async_ctx(struct shca_async_ctx *ctx);
S32 shca_drv_core_cmd_exec_cb(struct shca_async_ctx *ctx, void *in, S32 in_size,
							  void *out, S32 out_size,
							  shca_async_cb_fn_t callback,
							  struct shca_async_work *work);
void shca_drv_core_cmd_out_err(struct shca_core_dev *dev, U16 opcode,
							   U16 op_mod, void *out);
S32 shca_drv_core_cmd_exec_nocheck(struct shca_core_dev *dev, void *in,
								   S32 in_size, void *out, S32 out_size);
S32 shca_drv_core_cmd_result_check(struct shca_core_dev *dev, S32 err, void *in,
								   void *out);
S32 shca_drv_core_cmd_exec(struct shca_core_dev *dev, void *in, S32 in_size,
						   void *out, S32 out_size);
S32 shca_drv_core_cmd_exec_polling(struct shca_core_dev *dev, void *in,
								   S32 in_size, void *out, S32 out_size);
S32 drv_core_notifier_call_chain(struct drv_core_events *events, U32 event,
								 void *data);

#define SHCA_STRUCT_SIZE_BYTES(typ) (sizeof(struct shca_ifc_##typ))
#define SHCA_STRUCT_SIZE_DWORD(typ) (sizeof(struct shca_ifc_##typ) / 4)

#define shca_drv_core_cmd_exec_inout(dev, ifc_cmd, in, out)                    \
	({                                                                         \
		shca_drv_core_cmd_exec(dev, in, SHCA_STRUCT_SIZE_BYTES(ifc_cmd##_in),  \
							   out, SHCA_STRUCT_SIZE_BYTES(ifc_cmd##_out));    \
	})

#define shca_drv_core_cmd_exec_in(dev, ifc_cmd, in)                            \
	({                                                                         \
		U32 _out[SHCA_STRUCT_SIZE_DWORD(ifc_cmd##_out)] = { };                 \
		shca_drv_core_cmd_exec_inout(dev, ifc_cmd, in, _out);                  \
	})

const char *shca_drv_core_command_str(s32 command);

S32 shca_drv_core_access_reg(struct shca_core_dev *dev, void *data_in,
							 S32 size_in, void *data_out, S32 size_out,
							 U16 reg_num, S32 write);

enum {
	SHCA_DRIVER_STATUS_ABORTED = 0xfe,
	SHCA_DRIVER_SYND		   = 0xbadd00de,
};

void shca_drv_register_debugfs(void);

void shca_drv_unregister_debugfs(void);

struct dentry *shca_drv_debugfs_get_dev_root(struct shca_core_dev *dev);

#define DEBUGFS_ROOT_DIR "shca"
static inline struct dentry *shca_debugfs_create_dir(const char *name, struct dentry *parent)
{
	if (IS_ERR_OR_NULL(parent) && strncmp(name, DEBUGFS_ROOT_DIR, 4))
		return ERR_PTR(-ENOMEM);
	else
		return debugfs_create_dir(name, parent);
}

static inline struct dentry *shca_debugfs_create_file(const char *name, umode_t mode,
					struct dentry *parent, void *data,
					const struct file_operations *fops)
{
	if (IS_ERR_OR_NULL(parent))
		return ERR_PTR(-ENOMEM);
	else
		return debugfs_create_file(name, mode, parent, data, fops);
}

static inline struct device *drv_core_dma_dev(struct shca_core_dev *dev)
{
	return &dev->pdev->dev;
}


VOID drv_core_eq_synchronize_cmd_irq(struct shca_core_dev *dev);

static inline void shca_drv_core_init_fbc_offset(struct shca_buf_ctx *frags,
												 U8 log_stride, U8 log_sz,
												 U16 strides_offset,
												 struct shca_frag_buf_ctrl *fbc)
{
	fbc->frags		= frags;
	fbc->log_stride = log_stride;
	fbc->log_sz		= log_sz;
	fbc->sz_m1 = (1 << fbc->log_sz) - 1;
	fbc->log_frag_strides = PAGE_SHIFT - fbc->log_stride;
	fbc->frag_sz_m1		  = (1 << fbc->log_frag_strides) - 1;
	fbc->strides_offset	  = strides_offset;
}

static inline void
shca_drv_core_init_fbc_offset_PA(struct shca_buf_ctx *frags, U8 log_stride,
								 U8 log_sz, U16 strides_offset,
								 struct shca_frag_buf_ctrl *fbc, U8 pg_shift)
{
	fbc->frags		= frags;
	fbc->log_stride = log_stride;
	fbc->log_sz		= log_sz;
	fbc->sz_m1 = (1 << fbc->log_sz) - 1;
	fbc->log_frag_strides = pg_shift - fbc->log_stride;
	fbc->frag_sz_m1		  = (1 << fbc->log_frag_strides) - 1;
	fbc->strides_offset	  = strides_offset;
}

static inline void shca_drv_core_init_fbc(struct shca_buf_ctx *frags,
										  U8 log_stride, U8 log_sz,
										  struct shca_frag_buf_ctrl *fbc)
{
	shca_drv_core_init_fbc_offset(frags, log_stride, log_sz, 0, fbc);
}

static inline void shca_drv_core_init_fbc_PA(struct shca_buf_ctx *frags,
											 U8 log_stride, U8 log_sz,
											 struct shca_frag_buf_ctrl *fbc,
											 S32 pg_num)
{
	shca_drv_core_init_fbc_offset_PA(frags, log_stride, log_sz, 0, fbc, pg_num);
}

void *shca_drv_core_dma_zalloc_coherent_node(struct shca_core_dev *dev,
											 size_t size,
											 dma_addr_t *dma_handle, S32 node);

static inline U32
shca_frag_buf_get_idx_last_contig_stride(struct shca_frag_buf_ctrl *fbc,
										 U32 idx)
{
	U32 last_frag_stride_idx = (idx + fbc->strides_offset) | fbc->frag_sz_m1;

	return min_t(U32, last_frag_stride_idx - fbc->strides_offset, fbc->sz_m1);
}

static inline void *
shca_drv_core_frag_buf_get_wqe(struct shca_frag_buf_ctrl *fbc, U32 idx)
{
	U32 frag;

	idx += fbc->strides_offset;

	frag = idx >> fbc->log_frag_strides;

	return fbc->frags[frag].buf + ((fbc->frag_sz_m1 & idx) << fbc->log_stride);
}

static inline void *
shca_drv_core_frag_buf_get_wqe_PA(struct shca_frag_buf_ctrl *fbc, U32 idx)
{
	idx += fbc->strides_offset;

	if (fbc->is_sq) {
		return fbc->frags->buf + fbc->sq_offset +
			   ((fbc->frag_sz_m1 & idx) << fbc->log_stride);
	} else
		return fbc->frags->buf + ((fbc->frag_sz_m1 & idx) << fbc->log_stride);
}

void shca_drv_core_fill_page_frag_array(struct shca_frag_buf *buf, U64 *pbl);

S32 shca_drv_core_frag_buf_alloc_node(struct shca_core_dev *dev, S32 size,
									  struct shca_frag_buf *buf, S32 node);

S32 shca_drv_core_frag_buf_alloc_node_PA(struct shca_core_dev *dev, S32 size,
										 struct shca_frag_buf *buf, S32 node);

void shca_drv_core_frag_buf_free(struct shca_core_dev *dev,
								 struct shca_frag_buf *buf);

static inline U32 get_wq_byte_sz(U8 log_sz, U8 log_stride)
{
	return ((U32)1 << log_sz) << log_stride;
}

S32 shca_drv_core_vector2eqn(struct shca_core_dev *dev, S32 vector, S32 *eqn,
							 U8 pf_id);

S32 shca_drv_core_notifier_register(struct shca_core_dev *dev,
									struct notifier_block *nb);

S32 shca_drv_core_notifier_unregister(struct shca_core_dev *dev,
									  struct notifier_block *nb);

struct shca_rsc_debug *drv_core_add_res_tree(struct shca_core_dev *dev,
											 enum drv_core_dbg_rsc_type type,
											 struct dentry *root,
											 shca_drv_core_debugfs_read rfunc,
											 S32 rsn, S8 **field, S32 nfile,
											 void *data);

void drv_core_rm_res_tree(struct shca_rsc_debug *dbg);

extern struct dentry *shca_debugfs_root;

void shca_drv_core_fw_reset_push_eqe(struct shca_core_dev *dev, U8 reset_type);

void drv_core_rsc_cnt_debugfs_init(struct shca_core_dev *dev);

void drv_core_cmr_rsc_cnt_info_set(struct shca_core_dev *dev,
								   enum cmr_rsc_cnt_type rsc_type,
								   enum cmr_rsc_cnt_opt_type opt_type,
								   U32 manage_size, U32 buf_size,
								   U32 pbl_count);

void drv_core_rsc_full_add(struct shca_core_dev *dev,
							enum shca_debug_rsc_full_type rsc_type);

void drv_core_tph_control_register_init(struct shca_core_dev *dev);

BOOL shca_drv_core_is_tph_enable(struct shca_core_dev *dev, BOOL is_user_enable, U32 *st_mode);

static inline enum shca_device_state shca_drv_core_get_dev_state(struct shca_core_dev *dev)
{
	return dev->state;
}

S32 drv_core_query_fw_mkey_spec(struct shca_core_dev *dev, U8 *mkey_spec);

#endif
