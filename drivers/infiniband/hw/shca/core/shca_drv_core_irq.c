// SPDX-License-Identifier: GPL-2.0-only

#include <linux/interrupt.h>
#include <linux/notifier.h>
#include <linux/bug.h>
#include <linux/err.h>
#include "shca_drv_core_irq.h"
#include "shca_drv_log.h"

irqreturn_t drv_core_irq_handler(int irq, void *nh)
{
	(void)irq;
	atomic_notifier_call_chain(nh, 0, NULL);
	return IRQ_HANDLED;
}

STATIC INLINE struct shca_drv_core_irq_pool *drv_core_ctrl_irq_get_pool(struct shca_core_dev *dev)
{
	return dev->priv.irq_pool;
}

STATIC INLINE void drv_core_irq_release(struct shca_drv_core_irq *irq)
{
	struct shca_drv_core_irq_pool *pool = irq->pool;

	xa_erase(&pool->irqs, irq->index);
	#if defined(SHCA_HAVE_IRQ_UPDATE_AFFINITY_HINT)
	irq_update_affinity_hint(irq->irqn, NULL);
	#else
	irq_set_affinity_hint(irq->irqn, NULL);
	#endif
	free_cpumask_var(irq->mask);
	free_irq(irq->irqn, &irq->nh);
	kfree(irq);
}

STATIC INLINE void drv_core_irq_pool_free(struct shca_drv_core_irq_pool *pool)
{
	ULong index;
	struct shca_drv_core_irq *irq = NULL;

	xa_for_each(&pool->irqs, index, irq) {
		drv_core_irq_release(irq);
	}
	xa_destroy(&pool->irqs);
	mutex_destroy(&pool->lock);
	kvfree(pool);
}

STATIC INLINE BOOL drv_core_irq_get_locked(struct shca_drv_core_irq *irq)
{
	lockdep_assert_held(&irq->pool->lock);
	if (WARN_ON_ONCE(!irq->refcount))
		return SHCA_FALSE;
	irq->refcount++;

	return SHCA_TRUE;
}

STATIC INLINE BOOL drv_core_irq_get(struct shca_drv_core_irq *irq)
{
	BOOL get_irq_locked;

	mutex_lock(&irq->pool->lock);
	get_irq_locked = drv_core_irq_get_locked(irq);
	mutex_unlock(&irq->pool->lock);

	return get_irq_locked;
}

STATIC struct shca_drv_core_irq_pool *
drv_core_irq_pool_alloc(struct shca_core_dev *dev, S32 start, S32 size, char *name)
{
	struct shca_drv_core_irq_pool *pool = kvzalloc(sizeof(*pool), GFP_KERNEL);

	if (unlikely(pool == NULL))
		goto end;

	pool->dev = dev;

	drv_core_ceq_aeq_irq_num_alloc(pool, size);

	mutex_init(&pool->lock);
	xa_init_flags(&pool->irqs, XA_FLAGS_ALLOC);
	pool->xa_num_irqs.min = start;
	pool->xa_num_irqs.max = start + size - 1;
	if (name)
		snprintf(pool->name, SHCA_MAX_POOL_NAME, "%s", name);
	LOG_DEV_DEBUG(DEV_BDF(pool->dev), "pool->name = %s, pool->size = %d, pool->start = %d\n",
		name, size, start);

end:
	return pool;
}

STATIC INLINE S32 drv_core_irq_pool_init(struct shca_core_dev *dev, U32 useful_vecs)
{
	S32 ret = 0;

	dev->priv.irq_pool = drv_core_irq_pool_alloc(dev, 0, useful_vecs, NULL);
	if (unlikely(!dev->priv.irq_pool)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc irq pool failed\n");
		ret = -ENOMEM;
	}

	return ret;
}

BOOL drv_core_irq_put(struct shca_drv_core_irq *irq)
{
	S32 ret = SHCA_FALSE;
	struct shca_drv_core_irq_pool *pool = irq->pool;

	mutex_lock(&pool->lock);
	irq->refcount--;
	if (!irq->refcount) {
		LOG_DEV_DEBUG(DEV_BDF(pool->dev), "irq put refcount = 0\n");
		drv_core_irq_release(irq);
		ret = SHCA_TRUE;
	}
	mutex_unlock(&pool->lock);

	return ret;
}

U32 drv_core_irq_get_index(struct shca_drv_core_irq *irq)
{
	return irq->index;
}

S32 drv_core_irq_attach_nb(struct shca_drv_core_irq *irq,
	struct notifier_block *nb)
{
	S32 ret;

	ret = drv_core_irq_get(irq);
	if (!ret) {
		LOG_DEV_ERROR(NULL, "get irq locked failed\n");
		return -ENOENT;
	}

	ret = atomic_notifier_chain_register(&irq->nh, nb);
	if (ret) {
		LOG_DEV_ERROR(NULL, "register notifier chain failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		drv_core_irq_put(irq);
	}

	return ret;
}

S32 drv_core_irq_datach_nb(struct shca_drv_core_irq *irq,
	struct notifier_block *nb)
{
	S32 ret = 0;

	ret = atomic_notifier_chain_unregister(&irq->nh, nb);
	drv_core_irq_put(irq);
	return ret;
}

VOID drv_core_ceq_aeq_irq_num_alloc(struct shca_drv_core_irq_pool *pool, U32 useful_irq_num)
{
	U32 num_eqs = 0;
	U32 ceq_num = 0;
	U32 aeq_irq_num = 0;
	U32 irq_num = useful_irq_num;

	num_eqs = SHCA_CAP_GEN(pool->dev, num_eqs);
	ceq_num = num_eqs - SHCA_DRV_CORE_AEQ_DATADUMP_IRQ_NUM;

	ceq_num = min_t(int, SHCA_CAP_GEN(pool->dev, num_ports) * num_online_cpus(), ceq_num);
	if (ceq_num >= irq_num) {
		ceq_num = irq_num - SHCA_IRQ_AEQ_SINGLE;
		aeq_irq_num = SHCA_IRQ_AEQ_SINGLE;
		if (ceq_num == 0) {
			ceq_num = SHCA_IRQ_AEQ_CEQ_COMBINED;
			aeq_irq_num = SHCA_IRQ_AEQ_CEQ_COMBINED;
		}
	} else {
		aeq_irq_num = irq_num - ceq_num;
		if (unlikely(aeq_irq_num > SHCA_DRV_CORE_AEQ_DATADUMP_IRQ_NUM))
			aeq_irq_num = SHCA_DRV_CORE_AEQ_DATADUMP_IRQ_NUM;
	}

	pool->ceq_irq_num = ceq_num;
	pool->aeq_irq_num = aeq_irq_num;
	LOG_DEV_INFO(DEV_BDF(pool->dev), "aeq irq num = %d, ceq irq num = %d\n", aeq_irq_num, ceq_num);
}

U16 drv_core_get_ceq_irq_num(struct shca_core_dev *dev)
{
	struct shca_drv_core_irq_pool *pool = drv_core_ctrl_irq_get_pool(dev);

	return pool->ceq_irq_num;
}

U16 drv_core_get_aeq_irq_num(struct shca_core_dev *dev)
{
	struct shca_drv_core_irq_pool *pool = drv_core_ctrl_irq_get_pool(dev);

	return pool->aeq_irq_num;
}

S32 drv_core_irqs_create_init(struct shca_core_dev *dev)
{
	S32 ret;
	S32 num_eqs;
	S32 eqs_vecs;
	S32 num_ports = 0;

	num_eqs = SHCA_CAP_GEN(dev, num_eqs);
	num_ports = SHCA_CAP_GEN(dev, num_ports);
	if (unlikely((num_eqs <= SHCA_DRV_CORE_AEQ_DATADUMP_IRQ_NUM) || (!num_ports))) {
		LOG_DEV_ERROR(DEV_BDF(dev), "get max eq num %d or port num %d failed\n", num_eqs, num_ports);
		ret = -EPERM;
		goto end;
	}
	LOG_DEV_DEBUG(DEV_BDF(dev), "get max eq num %d or port num %d ok\n", num_eqs, num_ports);

	eqs_vecs = num_ports * num_online_cpus() + SHCA_DRV_CORE_AEQ_DATADUMP_IRQ_NUM;
	eqs_vecs = min_t(int, eqs_vecs, num_eqs);

	eqs_vecs = pci_alloc_irq_vectors(dev->pdev, SHCA_IRQ_VEC_LEAST_NUM, eqs_vecs, PCI_IRQ_MSIX);
	if (unlikely(eqs_vecs < 0)) {
		ret = eqs_vecs;
		LOG_DEV_ERROR(DEV_BDF(dev), "pci alloc irq vectors failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}
	LOG_DEV_INFO(DEV_BDF(dev), "pci alloc irq vectors = %d\n", eqs_vecs);

	ret = drv_core_irq_pool_init(dev, eqs_vecs);
	if (unlikely(ret)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "irq pools init failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		pci_free_irq_vectors(dev->pdev);
	}

end:
	return ret;
}

STATIC void irq_set_name(struct shca_core_dev *dev, struct shca_drv_core_irq_pool *pool, char *name, U32 vecidx)
{
	U32 aeq_irq_num = drv_core_get_aeq_irq_num(dev);

	if (!pool->xa_num_irqs.max) {
		snprintf(name, SHCA_MAX_IRQ_NAME, "shca_combined%d", vecidx);
		goto end;
	}

	if ((vecidx > pool->xa_num_irqs.max - aeq_irq_num) && (vecidx <= pool->xa_num_irqs.max)) {
		snprintf(name, SHCA_MAX_IRQ_NAME, "shca_aeq%d", vecidx);
		goto end;
	}

	snprintf(name, SHCA_MAX_IRQ_NAME, "shca_ceq%d", vecidx);
end:
	return;
}

struct shca_drv_core_irq *drv_core_irq_alloc(struct shca_drv_core_irq_pool *pool, S32 i,
	const struct cpumask *affinity)
{
	S32 ret;
	char name[SHCA_MAX_IRQ_NAME];
	struct shca_drv_core_irq *irq = NULL;
	struct shca_core_dev *dev = pool->dev;

	irq = kzalloc(sizeof(*irq), GFP_KERNEL);
	if (!irq)
		return ERR_PTR(-ENOMEM);

	irq->irqn = pci_irq_vector(dev->pdev, i);
	irq_set_name(dev, pool, name, i);

	ATOMIC_INIT_NOTIFIER_HEAD(&irq->nh);
	snprintf(irq->name, SHCA_MAX_IRQ_NAME, "%s@pci:%s",
		name, pci_name(dev->pdev));

	ret = request_irq(irq->irqn, drv_core_irq_handler, 0, irq->name,
		&irq->nh);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "request irq failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_req_irq;
	}

	if (!zalloc_cpumask_var(&irq->mask, GFP_KERNEL)) {
		LOG_DEV_WARN(DEV_BDF(dev), "zalloc_cpumask_var failed\n");
			ret = -ENOMEM;
		goto err_cpumask;
	}

	if (affinity) {
		cpumask_copy(irq->mask, affinity);
#if defined(SHCA_HAVE_IRQ_UPDATE_AFFINITY_HINT)
		irq_set_affinity_and_hint(irq->irqn, irq->mask);
#else
		irq_set_affinity_hint(irq->irqn, irq->mask);
#endif
	}

	irq->pool = pool;
	irq->refcount = 1;
	irq->index = i;

	ret = xa_err(xa_store(&pool->irqs, irq->index, irq, GFP_KERNEL));
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc xa entry for irq(%u) failed, errno:%d(%pe)\n",
			irq->index, ret, ERR_PTR(ret));
		goto err_xa;
	}

	return irq;

err_xa:
#if defined(SHCA_HAVE_IRQ_UPDATE_AFFINITY_HINT)
	irq_update_affinity_hint(irq->irqn, NULL);
#else
	irq_set_affinity_hint(irq->irqn, NULL);
#endif
	free_cpumask_var(irq->mask);
err_cpumask:
	free_irq(irq->irqn, &irq->nh);
err_req_irq:
	kfree(irq);
	return ERR_PTR(ret);
}

STATIC void drv_core_irqs_release(struct shca_drv_core_irq **irqs, int nirqs)
{
	S32 i;

	for (i = 0; i < nirqs; i++) {
		synchronize_irq(irqs[i]->irqn);
		drv_core_irq_put(irqs[i]);
	}
}

void drv_core_irq_vectors_release(struct shca_drv_core_irq **irqs, int nirqs)
{
	drv_core_irqs_release(irqs, nirqs);
}

void drv_core_ctrl_irq_release(struct shca_drv_core_irq **irqs, int nirqs)
{
	drv_core_irqs_release(irqs, nirqs);
}

STATIC struct shca_drv_core_irq *
drv_core_irq_pool_vector_request(struct shca_drv_core_irq_pool *pool, S32 vecidx,
	const struct cpumask *affinity)
{
	struct shca_drv_core_irq *irq = NULL;

	mutex_lock(&pool->lock);
	irq = xa_load(&pool->irqs, vecidx);
	if (irq) {
		drv_core_irq_get_locked(irq);
		goto unlock;
	}
	irq = drv_core_irq_alloc(pool, vecidx, affinity);

unlock:
	mutex_unlock(&pool->lock);
	return irq;
}

struct shca_drv_core_irq *drv_core_irq_request(struct shca_core_dev *dev, U16 vecidx,
	const struct cpumask *affinity)
{
	struct shca_drv_core_irq *irq;
	struct shca_drv_core_irq_pool *pool;

	pool = dev->priv.irq_pool;
	irq = drv_core_irq_pool_vector_request(pool, vecidx, affinity);
	if (IS_ERR(irq))
		return irq;

	LOG_DEV_DEBUG(DEV_BDF(dev), "irq %u mapped to cpu 0x%lx, %u EQs on this irq\n", irq->irqn,
		*cpumask_bits(affinity), irq->refcount / SHCA_EQ_REFS_PER_IRQ);

	return irq;
}

S32 drv_core_irqs_vectors_request(struct shca_core_dev *dev, U16 *cpus, U16 nirqs,
	struct shca_drv_core_irq **irqs)
{
	U16 i = 0;
	cpumask_var_t req_mask;
	struct shca_drv_core_irq *irq = NULL;

	if (!zalloc_cpumask_var(&req_mask, GFP_KERNEL))
		return -ENOMEM;

	for (i = 0; i < nirqs; i++) {
		cpumask_set_cpu(cpus[i], req_mask);
		irq = drv_core_irq_request(dev, i, req_mask);
		if (IS_ERR(irq))
			break;
		cpumask_clear(req_mask);

		if (dev->ido_enable == SHCA_TRUE) {
			if (i < nirqs/SHCA_FUNC_ID_BALANCE_FACTOR)
				irq->pf_id = SHCA_FUNC_ID_0;
			else
				irq->pf_id = SHCA_FUNC_ID_1;
		} else
			irq->pf_id = SHCA_FUNC_ID_0;

		LOG_DEV_DEBUG(DEV_BDF(dev), "ceq irq->pf_id  = %d\n", irq->pf_id);
		irqs[i] = irq;
	}

	free_cpumask_var(req_mask);
	return i ? i : PTR_ERR(irq);
}

S32 drv_core_ctrl_irq_request(struct shca_core_dev *dev, struct shca_drv_core_irq **irqs)
{
	U32 i;
	U32 aeq_irq_num;
	U32 useful_aeq_irq_num = 0;
	cpumask_var_t req_mask;
	struct shca_drv_core_irq *irq = NULL;
	struct shca_drv_core_irq_pool *pool = drv_core_ctrl_irq_get_pool(dev);
	S32 xa_irq_max_num = pool->xa_num_irqs.max;

	if (!zalloc_cpumask_var(&req_mask, GFP_KERNEL))
		return -ENOMEM;
	cpumask_copy(req_mask, cpu_online_mask);

	if (!xa_irq_max_num) {
		cpumask_clear(req_mask);
		cpumask_set_cpu(cpumask_first(cpu_online_mask), req_mask);
		irq = drv_core_irq_pool_vector_request(pool, 0, req_mask);
		if (IS_ERR(irq)) {
			goto end;
		} else {
			irq->pf_id = SHCA_FUNC_ID_0;
			irqs[0] = irq;
			useful_aeq_irq_num = SHCA_IRQ_AEQ_CEQ_COMBINED;
			goto end;

		}
	}

	aeq_irq_num = drv_core_get_aeq_irq_num(dev);
	for (i = 0; i < aeq_irq_num; i++) {
		irq = drv_core_irq_pool_vector_request(pool,
			xa_irq_max_num - i, req_mask);
		if (IS_ERR(irq))
			break;
		irq->pf_id = SHCA_FUNC_ID_0;
		irqs[i] = irq;
	}
	useful_aeq_irq_num = i;
end:
	LOG_DEV_DEBUG(DEV_BDF(dev), "aeq irq alloc num = %d\n", useful_aeq_irq_num);
	free_cpumask_var(req_mask);
	return useful_aeq_irq_num ? useful_aeq_irq_num : PTR_ERR(irq);
}

void drv_core_irqs_init_destory(struct shca_core_dev *dev)
{
	struct shca_drv_core_irq_pool *pool = dev->priv.irq_pool;

	drv_core_irq_pool_free(pool);
	pci_free_irq_vectors(dev->pdev);
}
