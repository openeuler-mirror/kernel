// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Description: OBMM memory backend attach/detach/put lifetime glue.
 */

#include <linux/bug.h>
#include <linux/err.h>
#include <linux/lockdep.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/slab.h>

#include "obmm_backend.h"
#include "obmm_resource.h"
#include "obmm_shm_dev.h"	/* obmm_shm_dev_put for obmm_region_publish */

/* Attach @be to its shell: the fallible MEMID leaf insertion for import
 * backends runs first, so a failed attach changes no reference or state.
 */
int obmm_backend_attach(struct obmm_region *reg, struct obmm_backend *be)
{
	lockdep_assert_held(&reg->state_mutex);

	if (WARN_ON_ONCE(rcu_access_pointer(reg->backend) || be->shell))
		return -EINVAL;

	if (WARN_ON_ONCE(be->mem_size != reg->mem_size))
		return -EINVAL;

	if (be->type == OBMM_BACKEND_IMPORT) {
		struct obmm_import_backend *imp = obmm_backend_to_import(be);
		struct resource *memdev_res;
		int ret;

		if (imp->memdev_res) {
			ret = restore_memdev_resource(imp->ubmem_res, imp->memdev_res);
		} else {
			memdev_res = setup_memdev_resource(imp->ubmem_res, imp->pa,
						   be->mem_size, reg->regionid);
			if (IS_ERR(memdev_res))
				return PTR_ERR(memdev_res);
			imp->memdev_res = memdev_res;
			ret = 0;
		}
		if (ret) {
			pr_err("memid=%d: failed to restore memdev resource: %pe\n",
			       reg->regionid, ERR_PTR(ret));
			return ret;
		}
	}

	be->shell = reg;
	be->regionid = reg->regionid;
	refcount_inc(&be->refcnt);
	reg->promised_cap |= be->mem_cap;
	rcu_assign_pointer(reg->backend, be);

	return 0;
}

/*
 * Detach @reg's backend and return it alive through its existence reference.
 * The backend-owned MEMID leaf is sheltered, not freed. A failed shelter leaves
 * the backend, shell, pointer and attachment reference untouched.
 */
struct obmm_backend *obmm_backend_detach(struct obmm_region *reg, int *errp)
{
	struct obmm_backend *be = rcu_dereference_protected(reg->backend,
							   lockdep_is_held(&reg->state_mutex));

	lockdep_assert_held(&reg->state_mutex);

	if (errp)
		*errp = 0;

	if (WARN_ON_ONCE(!be))
		return NULL;

	if (be->type == OBMM_BACKEND_IMPORT) {
		struct obmm_import_backend *imp = obmm_backend_to_import(be);
		int ret;

		ret = shelter_memdev_resource(imp->ubmem_res, imp->memdev_res);
		if (ret) {
			pr_err("memid=%d: failed to shelter memdev resource: %pe; keeping the backend attached\n",
			       reg->regionid, ERR_PTR(ret));
			if (errp)
				*errp = ret;
			return NULL;
		}
	}

	be->shell = NULL;
	rcu_assign_pointer(reg->backend, NULL);
	refcount_dec(&be->refcnt);
	return be;
}

/* Lockless covers_pa/sysfs readers may hold @be; drain them, then run the
 * per-type destroy. The caller keeps ownership until the result is known.
 */
static int __obmm_backend_destroy(struct obmm_backend *be)
{
	int ret;

	WARN_ON_ONCE(be->shell);

	synchronize_rcu();

	ret = be->ops->destroy(be);
	if (ret)
		pr_err("backend type=%d destroy failed, ret=%pe.\n",
		       be->type, ERR_PTR(ret));

	return ret;
}

/* Final release: the vendor copy lives in the export backends, not in the
 * per-type destroy, because a failed destroy leaks the backend.
 */
static void obmm_backend_free(struct obmm_backend *be)
{
	struct obmm_export_common *exp;

	if (be->type != OBMM_BACKEND_IMPORT) {
		if (be->type == OBMM_BACKEND_EXPORT_POOLED)
			exp = &obmm_backend_to_export_pool(be)->exp;
		else
			exp = &obmm_backend_to_export_user(be)->exp;
		kfree(exp->vendor_info);
	}

	kfree(be);
}

/* Final put: free only after a successful destroy. A failed destroy is
 * terminal for this operation; the backend object and its resources are
 * deliberately left leaked rather than retried.
 */
static int obmm_backend_destroy(struct obmm_backend *be)
{
	int ret = __obmm_backend_destroy(be);

	if (!ret) {
		obmm_backend_free(be);
		return 0;
	}
	/* Only obmm_region_release_backend() owns a shell that can re-attach
	 * after the first import rollback. Final-put callers have no region, so do not
	 * leak a retryable errno that nobody can act on.
	 */
	if (ret == -EAGAIN)
		ret = -ENOTRECOVERABLE;
	return ret;
}

int obmm_backend_put(struct obmm_backend *be)
{
	if (refcount_dec_and_test(&be->refcnt))
		return obmm_backend_destroy(be);

	return 0;
}

/* Attach under state_mutex; on failure drop the existence reference. A failed
 * destroy during that unwind is leaked by obmm_backend_put().
 */
static int obmm_backend_attach_or_put(struct obmm_region *reg,
				      struct obmm_backend *be, const char *kind)
{
	int ret, rollback_ret;

	mutex_lock(&reg->state_mutex);
	ret = obmm_backend_attach(reg, be);
	mutex_unlock(&reg->state_mutex);
	if (ret) {
		pr_err("Failed to attach %s backend: ret=%pe\n", kind, ERR_PTR(ret));
		rollback_ret = obmm_backend_put(be);
		if (rollback_ret)
			ret = rollback_ret;
	}

	return ret;
}

/* Register the inactive shell first, then attach and activate. If attach
 * fails, the shell has never been visible to try_get_obmm_region() and can be
 * unpublished without a fallible detach.
 */
int obmm_region_publish(struct obmm_region *reg, struct obmm_backend *be,
			const char *kind)
{
	int ret;

	ret = register_obmm_region(reg);
	if (ret) {
		int put_ret;

		pr_err("Failed to create %s device. ret=%pe\n", kind, ERR_PTR(ret));
		put_ret = obmm_backend_put(be);
		if (put_ret)
			pr_err("%s backend cleanup after publish failure failed: %pe; leaked\n",
			       kind, ERR_PTR(put_ret));
		goto out_unwind;
	}

	ret = obmm_backend_attach_or_put(reg, be, kind);
	if (ret) {
		deregister_obmm_region(reg);
		goto out_unwind;
	}

	activate_obmm_region(reg);
	return 0;

out_unwind:
	uninit_obmm_region(reg);
	obmm_shm_dev_put(reg);
	return ret;
}

/*
 * Abortable unimport/unexport release. Detach failure keeps the backend
 * attached for a user retry. A clean remote-NUMA remove failure restores
 * MEMID and returns -EAGAIN for re-attach. Later destroy failures are terminal
 * and leak the detached backend without a second rollback.
 */
int obmm_region_release_backend(struct obmm_region *reg)
{
	struct obmm_backend *be;
	int detach_err, ret, rollback_ret;

	mutex_lock(&reg->state_mutex);
	be = obmm_backend_detach(reg, &detach_err);
	mutex_unlock(&reg->state_mutex);

	if (detach_err)
		return detach_err;
	if (!be)
		return -EINVAL;

	ret = __obmm_backend_destroy(be);
	if (!ret) {
		obmm_backend_free(be);
		return 0;
	}

	/* The first rollback (clean remote-NUMA remove failure) is retryable:
	 * restore the sheltered MEMID and re-attach. Later failures are terminal.
	 */
	if (ret == -EAGAIN && be->type == OBMM_BACKEND_IMPORT) {
		mutex_lock(&reg->state_mutex);
		rollback_ret = obmm_backend_attach(reg, be);
		mutex_unlock(&reg->state_mutex);
		if (!rollback_ret)
			return ret;
		pr_err("mem_id=%d: failed to restore import backend: %pe; leaked\n",
		       reg->regionid, ERR_PTR(rollback_ret));
		return -ENOTRECOVERABLE;
	}
	return ret;
}
