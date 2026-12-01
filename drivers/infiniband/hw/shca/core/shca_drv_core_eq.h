/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_EQ_H__
#define __SHCA_DRV_CORE_EQ_H__

#include <linux/kref.h>
#include <linux/notifier.h>
#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_cq.h"
#if defined(SHCA_HAVE_IRQ_POLL_H)
#include <linux/irq_poll.h>
#else
#include <linux/blk-iopoll.h>
#endif

#define SHCA_EQE_SIZE	   (sizeof(struct shca_drv_core_eqe))

#define SHCA_DB_ARM_ADDR_OFFSET (2)
#define SHCA_DB_CI_MASK			(0xFFFFFF)
#define SHCA_DB_EQN_OFFSET		(24)

#define SHCA_EQ_ENABLE_MASK	  (0x0)
#define SHCA_EQ_UNENABLE_MASK (0xFFFFFFFF)
#define SHCA_EQN_SHIFT		  (8)
#define SHCA_EQN_MASK		  (0xFF)
#define SHCA_EQN_RESET		  (0xFF)
#define SHCA_MGT_EQN_RESET		  (0)
#define SHCA_EQN_REG_ADDR_PF1_OFFSET	(0x800)

enum {
	SHCA_EQE_OWNER_INIT_VAL = 0x1,
};

enum {
	SHCA_EQ_DOORBEL_OFFSET = 0x40,
};

enum {
	SHCA_EQ_POLLING_BUDGET = 128,
};

enum {
	ASYNC_EQ_IRQ_HANDLER = 0,
	ASYNC_EQ_RECOVER	 = 1,
};

#define shca_nb_cof(ptr, type, member)                                         \
	(container_of(container_of(ptr, struct drv_core_nb, nb), type, member))

#define SHCA_NB_INIT(name, handler, event)                                     \
	do {                                                                       \
		(name)->nb.notifier_call = handler;                                    \
		(name)->event_type		 = SHCA_EVENT_TYPE_##event;                    \
	} while (0)

struct drv_core_eq_tasklet {
	struct list_head list;
	struct list_head process_list;
	struct tasklet_struct task;
	spinlock_t lock;
};

struct drv_core_cq_table {
	spinlock_t lock;
	struct radix_tree_root tree;
};

struct drv_core_eq {
	struct shca_frag_buf_ctrl fbc;
	struct shca_frag_buf frag_buf;
	struct shca_core_dev *dev;
	struct drv_core_cq_table cq_table;
	S32 __iomem *doorbell;
	U32 bind_cq_cnt;
	U64 pbl_index;
	U64 pbl_count;
	U32 cons_index;
	U32 vecidx;
	U32 irqn;
	U8 eqn;
	struct shca_drv_core_irq *irq;
#if defined(SHCA_HAVE_IRQ_POLL_H)
#if IS_ENABLED(CONFIG_IRQ_POLL)
	struct irq_poll		iop;
#endif
#else
	struct blk_iopoll       iop;
#endif
	U64 get_eqe_cnt;
	struct shca_rsc_debug *dbg;
	struct drv_core_soft_eqc seqc;
#ifdef SHCA_SUPPORT_POLLING_EQE
	struct timer_list timer;
#endif
	enum shca_eq_type type;
};

#ifdef SHCA_SUPPORT_POLLING_EQE
struct drv_core_eq_poll_info {
	struct drv_core_eq core;
	struct notifier_block irq_nb;
};
#endif

struct drv_core_eq_async {
	struct drv_core_eq core;
	struct notifier_block irq_nb;
	spinlock_t lock;
};

struct drv_core_eq_comp {
	struct drv_core_eq core;
	struct notifier_block irq_nb;
	struct drv_core_eq_tasklet tasklet_ctx;
	struct list_head list;
};

struct drv_core_eq_param {
	enum shca_eq_type type;
	struct shca_drv_core_irq *irq;
	U32 nent;
	U64 mask[4];
	U32 pf_id;
};

struct drv_core_eq_maching {
	U64 addr;
	U32 eqn;
};

struct drv_core_eq_table {
	struct list_head comp_eqs_list;

	struct drv_core_eq_async aeq[SHCA_EQ_TYPE_COMP];
	struct atomic_notifier_head nh[SHCA_EVENT_TYPE_MAX];

	struct drv_core_nb cq_err_nb;

	struct mutex lock;
	S32 num_comp_eqs;
	S32 num_async_eqs;
	struct shca_drv_core_irq **comp_irqs;
	struct shca_drv_core_irq **ctrl_irq;
};

static inline U32 drv_core_eq_get_size(struct drv_core_eq *eq)
{
	return eq->fbc.sz_m1 + 1;
}

static inline struct shca_drv_core_eqe *drv_core_get_eqe(struct drv_core_eq *eq,
														 U32 entry)
{
	return shca_drv_core_frag_buf_get_wqe(&eq->fbc, entry);
}

static inline struct shca_drv_core_eqe *
drv_core_next_eqe_sw(struct drv_core_eq *eq)
{
	struct shca_drv_core_eqe *eqe =
		drv_core_get_eqe(eq, eq->cons_index & eq->fbc.sz_m1);
	return (eqe->owner ^ (eq->cons_index >> eq->fbc.log_sz)) & 1 ? NULL : eqe;
}

static inline void drv_core_eq_update_ci(struct drv_core_eq *eq, S32 arm)
{
	S32 __iomem *addr = eq->doorbell + (arm ? 0 : SHCA_DB_ARM_ADDR_OFFSET);
	U32 val =
		(eq->cons_index & SHCA_DB_CI_MASK) | (eq->eqn << SHCA_DB_EQN_OFFSET);
	__raw_writel((__force U32)(val), addr);
	mb();
}

S32 drv_core_eq_table_init(struct shca_core_dev *dev);

void drv_core_eq_table_cleanup(struct shca_core_dev *dev);

S32 drv_core_eq_table_create(struct shca_core_dev *dev);

void drv_core_eq_table_destroy(struct shca_core_dev *dev);

S32 drv_core_eq_add_cq(struct drv_core_eq *eq, struct shca_drv_core_cq *cq);

void drv_core_eq_del_cq(struct drv_core_eq *eq, struct shca_drv_core_cq *cq);

struct drv_core_eq_comp *drv_core_eqn2comp_eq(struct shca_core_dev *dev,
											  U8 eqn);

struct drv_core_eq *drv_core_get_async_io_eq(struct shca_core_dev *dev);

#if defined(SHCA_HAVE_TASKLET_SETUP)
void drv_core_cq_tasklet_cb(struct tasklet_struct *t);
#else
void drv_core_cq_tasklet_cb(ULong data);
#endif

void drv_core_cmd_eq_recycle(struct shca_core_dev *dev);

void drv_core_eq_synchronize_async_irq(struct shca_core_dev *dev);

void drv_core_eq_synchronize_cmd_irq(struct shca_core_dev *dev);

S32 drv_core_debug_eq_add(struct shca_core_dev *dev, struct drv_core_eq *eq);

void drv_core_debug_eq_remove(struct shca_core_dev *dev,
							  struct drv_core_eq *eq);

void drv_core_eq_debugfs_init(struct shca_core_dev *dev);

void drv_core_eq_debugfs_cleanup(struct shca_core_dev *dev);

enum drv_core_eq_overflow_type {
	EQ_OVERFLOW_TYPE_CLOSE	= 0,
	EQ_OVERFLOW_TYPE_AEQ,
	EQ_OVERFLOW_TYPE_CEQ,
};

VOID shca_drv_core_eq_overflow_type_set(S32 type);

U32 drv_core_eq_poll_irq_disabled(struct drv_core_eq_comp *eq);

S32 shca_drv_core_eq_notifier_register(struct shca_core_dev *dev,
									   struct drv_core_nb *nb);

S32 shca_drv_core_eq_notifier_unregister(struct shca_core_dev *dev,
										 struct drv_core_nb *nb);

S32 drv_core_gen_eqe_cmd(struct shca_core_dev *dev, S32 type);

void drv_core_eq_free_irqs(struct shca_core_dev *dev);

U64 drv_core_async_io_events_mask_get(struct shca_core_dev *dev);

U64 drv_core_async_io_pf1_events_mask_get(struct shca_core_dev *dev);

#endif
