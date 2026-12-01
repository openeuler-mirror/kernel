/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_IRQ_H__
#define __SHCA_DRV_CORE_IRQ_H__

#include <linux/xarray.h>
#include "shca_types.h"
#include "shca_drv_core_types.h"
#include "shca_driver.h"
#include "shca_ifc_hw.h"
#include "shca_ifc_fw.h"

#define SHCA_MAX_IRQ_NAME                  (32)
#define SHCA_IRQ_AEQ_SINGLE                (1)
#define SHCA_EQ_REFS_PER_IRQ               (2)
#define SHCA_IRQ_VEC_LEAST_NUM             (1)
#define SHCA_MAX_IRQ_IDX_CHARS             (4)
#define SHCA_IRQ_AEQ_CEQ_COMBINED          (1)
#define SHCA_DRV_CORE_AEQ_DATADUMP_IRQ_NUM (8)
#define SHCA_MAX_POOL_NAME   (SHCA_MAX_IRQ_NAME - SHCA_MAX_IRQ_IDX_CHARS)
#define SHCA_FUNC_ID_BALANCE_FACTOR        (2)

struct shca_drv_core_irq_pool {
	char name[SHCA_MAX_POOL_NAME];
	struct xa_limit xa_num_irqs;
	struct xarray irqs;
	struct mutex lock;
	struct shca_core_dev *dev;
	U16 ceq_irq_num;
	U16 aeq_irq_num;
};

struct shca_drv_core_irq {
	struct atomic_notifier_head nh;
	cpumask_var_t mask;
	char name[SHCA_MAX_IRQ_NAME];
	struct shca_drv_core_irq_pool *pool;
	S32 refcount;
	U32 index;
	S32 irqn;
	U8 pf_id;
};

irqreturn_t drv_core_irq_handler(int irq, void *nh);
VOID drv_core_ceq_aeq_irq_num_alloc(struct shca_drv_core_irq_pool *pool, U32 useful_irq_num);
U16 drv_core_get_ceq_irq_num(struct shca_core_dev *dev);
U16 drv_core_get_aeq_irq_num(struct shca_core_dev *dev);
S32 drv_core_ctrl_irq_request(struct shca_core_dev *dev, struct shca_drv_core_irq **irqs);
S32 drv_core_irqs_vectors_request(struct shca_core_dev *dev, U16 *cpus, U16 nirqs,
	struct shca_drv_core_irq **irqs);
void drv_core_irq_vectors_release(struct shca_drv_core_irq **irqs, int nirqs);
U32 drv_core_irq_get_index(struct shca_drv_core_irq *irq);
struct shca_drv_core_irq *drv_core_irq_request(struct shca_core_dev *dev, U16 vecidx,
	const struct cpumask *affinity);
BOOL drv_core_irq_put(struct shca_drv_core_irq *irq);
S32 drv_core_irqs_create_init(struct shca_core_dev *dev);
void drv_core_irqs_init_destory(struct shca_core_dev *dev);
S32 drv_core_irq_attach_nb(struct shca_drv_core_irq *irq,
	struct notifier_block *nb);
S32 drv_core_irq_datach_nb(struct shca_drv_core_irq *irq,
	struct notifier_block *nb);
void drv_core_ctrl_irq_release(struct shca_drv_core_irq **irqs, int nirqs);
#endif
