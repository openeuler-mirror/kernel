// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.
 *
 * Description: uburma device ops file
 * Author: Qian Guoxin
 * Create: 2021-08-04
 * Note:
 * History: 2021-08-04: Create file
 */

#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/module.h>

#include "ub/urma/ubcore_types.h"
#include "ub/urma/ubcore_uapi.h"

#include "uburma_log.h"
#include "uburma_types.h"
#include "uburma_uobj.h"
#include "uburma_cmd.h"
#include "uburma_mmap.h"
#include "uburma_file_ops.h"
#include "uburma_event.h"

/*
 * Clean up uobjs and ucontext synchronously in the caller's context.
 * Extracted from uburma_mmu_release() so that the delayed-free handoff can
 * reuse it as the sync fallback. Behavior is identical to the original
 * in-line logic.
 */
static void uburma_mmu_release_sync(struct uburma_file *file)
{
	struct uburma_device *ubu_dev = file->ubu_dev;
	struct ubcore_ucontext *ucontext = NULL;
	struct ubcore_device *ubc_dev;
	int srcu_idx;

	uburma_log_debug_rl("Start mmu release uobjs and ucontext\n");
	if (!ubu_dev) {
		uburma_log_err_rl("ubu dev is null.\n");
		return;
	}

	srcu_idx = srcu_read_lock(&ubu_dev->ubc_dev_srcu);
	ubc_dev = srcu_dereference(ubu_dev->ubc_dev, &ubu_dev->ubc_dev_srcu);

	down_write(&file->ucontext_rwsem);
	ucontext = file->ucontext;
	uburma_cleanup_uobjs(file, UBURMA_REMOVE_CLOSE);
	if (ucontext) {
		uburma_log_info_rl("Start ubcore free ucontext.\n");
		if (ubc_dev) {
			file->ucontext = NULL;
			uburma_put_ucontext_jfae(ucontext);
			ubcore_free_ucontext(ubc_dev, ucontext);
		}
	}
	up_write(&file->ucontext_rwsem);
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
	uburma_log_debug_rl("Release uobjs and ucontext\n");
}

/* Mark all FD uobjs as owned by the async file cleanup, so that a later
 * fd release only drops its fops ref instead of running the normal
 * release path. Caller must hold ucontext_rwsem write lock, which blocks
 * new uobj creation while the marking is in progress. */
static void uburma_mark_uobjs_async_owned(struct uburma_file *file)
{
	struct uburma_uobj *uobj;

	mutex_lock(&file->uobjects_lock);
	list_for_each_entry(uobj, &file->uobjects, list) {
		if (uobj_type_is_fd(uobj))
			atomic_set(&uobj->async_owned, 1);
	}
	mutex_unlock(&file->uobjects_lock);
}

/* Lazily create the per-device cleanup workqueue. Caller must hold
 * ubu_dev->cleanup_lock. Once created, the wq is kept for the whole
 * device lifetime and only destroyed on device remove. */
static int uburma_cleanup_wq_get_locked(struct uburma_device *ubu_dev)
{
	if (ubu_dev->cleanup_wq)
		return 0;

	ubu_dev->cleanup_wq =
		alloc_workqueue("uburma_cleanup_%u",
				WQ_UNBOUND | WQ_MEM_RECLAIM,
				uburma_cleanup_wq_max_active(), ubu_dev->devnum);
	if (!ubu_dev->cleanup_wq) {
		uburma_log_err_rl("failed to allocate cleanup wq, devnum: %u.\n",
			       ubu_dev->devnum);
		return -ENOMEM;
	}

	return 0;
}

/* Switch the file to RELEASING and mark the uobj cleanup ownership in one
 * ucontext_rwsem write critical section. Only the first caller for a file
 * with a live ucontext succeeds. */
static bool uburma_try_release_locked(struct uburma_file *file,
				      struct ubcore_ucontext **ucontext)
{
	down_write(&file->ucontext_rwsem);
	if (atomic_read(&file->release_state) != UBURMA_RELEASE_NONE ||
	    !file->ucontext) {
		up_write(&file->ucontext_rwsem);
		return false;
	}

	*ucontext = file->ucontext;
	atomic_set(&file->release_state, UBURMA_RELEASE_RELEASING);
	uburma_mark_uobjs_async_owned(file);
	up_write(&file->ucontext_rwsem);
	return true;
}

/* Synchronous cleanup of uobjs + ucontext, shared by the async worker and
 * by the sync fallback of the failed async handoff. The ucontext is not
 * held by ucontext_rwsem during the (slow) batch destroy; RELEASING keeps
 * new ioctls and close-side cleanups out, and the rwsem-protected pointer
 * swap is the second-layer guard against a double free. */
static void uburma_cleanup_context_sync(struct uburma_file *file,
					struct ubcore_device *ubc_dev,
					struct ubcore_ucontext *ucontext)
{
	uburma_cleanup_uobjs(file, UBURMA_REMOVE_CLOSE);

	down_write(&file->ucontext_rwsem);
	if (WARN_ON(file->ucontext != ucontext)) {
		/* Another path already freed this ucontext. */
		up_write(&file->ucontext_rwsem);
		return;
	}
	file->ucontext = NULL;
	up_write(&file->ucontext_rwsem);

	uburma_put_ucontext_jfae(ucontext);
	ubcore_free_ucontext(ubc_dev, ucontext);
	atomic_set(&file->release_state, UBURMA_RELEASE_DONE);
}

static void uburma_cleanup_work(struct work_struct *work)
{
	struct uburma_file *file =
		container_of(work, struct uburma_file, cleanup_work);
	struct uburma_device *ubu_dev = file->ubu_dev;
	struct ubcore_device *ubc_dev;
	struct ubcore_ucontext *ucontext;
	int srcu_idx;

	srcu_idx = srcu_read_lock(&ubu_dev->ubc_dev_srcu);
	ubc_dev = srcu_dereference(ubu_dev->ubc_dev,
				   &ubu_dev->ubc_dev_srcu);
	if (!ubc_dev) {
		uburma_log_err_rl("ubcore device is gone during cleanup.\n");
		goto out;
	}

	down_write(&file->ucontext_rwsem);
	ucontext = file->ucontext;
	up_write(&file->ucontext_rwsem);

	if (ucontext)
		uburma_cleanup_context_sync(file, ubc_dev, ucontext);

out:
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
	/* Pairs with the ref taken in uburma_mmu_release() before handoff. */
	kref_put(&file->ref, uburma_release_file);
}

/* Try to hand the ucontext cleanup off to the device cleanup workqueue.
 * Must run in the exiting process context (current->files still valid).
 * Return 0 when queued: the caller must not touch the ucontext anymore,
 * the queued work is the sole owner of the cleanup.
 * *uctx is NULL unless the claim was done before the failure: then it
 * carries the claimed ucontext and the caller must run the sync
 * fallback on it without re-claiming. */
static int uburma_queue_async_cleanup(struct uburma_file *file,
				      struct ubcore_ucontext **uctx)
{
	struct uburma_device *ubu_dev = file->ubu_dev;
	struct ubcore_ucontext *ucontext;
	int ret;

	*uctx = NULL;

	mutex_lock(&ubu_dev->cleanup_lock);
	if (ubu_dev->cleanup_stopping) {
		mutex_unlock(&ubu_dev->cleanup_lock);
		return -ESHUTDOWN;
	}
	if (!ubu_dev->invalidate_supported) {
		mutex_unlock(&ubu_dev->cleanup_lock);
		uburma_log_warn_rl("no invalidate_ucontext, sync fallback\n");
		return -EOPNOTSUPP;
	}

	ret = uburma_cleanup_wq_get_locked(ubu_dev);
	if (ret != 0)
		goto out_unlock;

	if (!uburma_try_release_locked(file, &ucontext)) {
		ret = -EALREADY;
		goto out_unlock;
	}

	/* The claim is done: if we fail below, the caller must run the sync
	 * fallback on this ucontext without re-claiming. */
	*uctx = ucontext;

	/*
	 * Invalidate the process TID synchronously before the final handoff,
	 * still in the exit thread where current->files is valid. On failure
	 * the caller falls back to synchronous cleanup through the ucontext
	 * it got from uburma_try_release_locked().
	 */
	ret = ubcore_invalidate_ucontext(ucontext);
	if (ret != 0)
		goto out_unlock;

	if (!queue_work(ubu_dev->cleanup_wq, &file->cleanup_work)) {
		/*
		 * The work is already pending or running and owns the
		 * cleanup; never run a synchronous cleanup on top of it.
		 */
		uburma_log_warn_rl("cleanup work already pending, file: %p.\n",
				   file);
		ret = -EALREADY;
		goto out_unlock;
	}

	atomic_set(&ubu_dev->async_used, 1);

out_unlock:
	mutex_unlock(&ubu_dev->cleanup_lock);
	return ret;
}

/*
 * This function can be called by two paths:
 * 1. Process exit -> exit_mmap -> mmu_notifier_release -> mn_hlist_release -> (ops->release)
 * 2. mmu_notifier_unregister -> (ops->release)
 *
 * These paths may execute concurrently.
 * If mmu_notifier_register is used to register a notifier,
 * it must ensure mmu_notifier_unregister is called under concurrent
 * scenarios to prevent mm_struct leaks.
 *
 * Path 2 is identified through ub_mn->unregistering and must not start
 * another cleanup: the caller (file release) has already cleaned up.
 *
 * On path 1 with ubres_delay_free enabled, the uobjs and ucontext cleanup
 * is handed off to the per-device cleanup workqueue after a successful
 * TID invalidation; any failure falls back to the synchronous cleanup,
 * guarded by the same RELEASING claim as the handoff itself.
 */
static void uburma_mmu_release(struct mmu_notifier *mn, struct mm_struct *mm)
{
	struct uburma_mn *ub_mn = container_of(mn, struct uburma_mn, mn);
	struct uburma_file *file =
		container_of(ub_mn, struct uburma_file, ub_mn);
	struct uburma_device *ubu_dev;
	struct ubcore_device *ubc_dev;
	struct ubcore_ucontext *ucontext = NULL;
	int srcu_idx;
	int ret;

	if (ub_mn->mm != mm || !ub_mn->mm) {
		uburma_log_debug_rl("mm already released.\n");
		return;
	}
	/* Don't set ub_mn->mm=NULL to ensure mmu_notifier_unregister gets called */

	if (READ_ONCE(ub_mn->unregistering)) {
		uburma_log_debug_rl("mmu notifier is unregistering.\n");
		return;
	}

	if (!uburma_is_delay_free_enabled())
		goto sync_path;

	ubu_dev = file->ubu_dev;
	if (!ubu_dev) {
		uburma_log_err_rl("ubu dev is null.\n");
		return;
	}

	/* The extra ref is transferred to the queued cleanup work on
	 * success, otherwise it is dropped before returning. */
	if (!kref_get_unless_zero(&file->ref))
		return;

	srcu_idx = srcu_read_lock(&ubu_dev->ubc_dev_srcu);
	ubc_dev = srcu_dereference(ubu_dev->ubc_dev,
				   &ubu_dev->ubc_dev_srcu);
	if (!ubc_dev) {
		uburma_log_err_rl("ubcore device is gone before async handoff.\n");
		goto out_put;
	}

	ret = uburma_queue_async_cleanup(file, &ucontext);
	if (ret == 0) {
		srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
		uburma_log_info_rl("ucontext queued for async cleanup.\n");
		return;
	}

	if (ret != -EALREADY && ret != -ESHUTDOWN) {
		if (ret != -EOPNOTSUPP)
			uburma_log_err_rl(
				"fall back to synchronous cleanup, ret: %d.\n", ret);
		if (!ucontext) {
			/* The handoff failed before the claim (no
				* invalidate support / workqueue alloc failure):
				* claim here so RELEASING and the async_owned marks
				* keep concurrent ioctls and fd releases out of
				* the unlocked cleanup below; false means a
				* concurrent close owns the cleanup. */
			if (!uburma_try_release_locked(file, &ucontext))
				goto out_put;
		}
		uburma_cleanup_context_sync(file, ubc_dev, ucontext);
	}

out_put:
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
	kref_put(&file->ref, uburma_release_file);
	return;

sync_path:
	uburma_mmu_release_sync(file);
}

static const struct mmu_notifier_ops uburma_mm_notifier_ops = {
	.release = uburma_mmu_release,
};

void uburma_unregister_mmu(struct uburma_file *file)
{
	struct uburma_mn *ub_mn = &file->ub_mn;
	struct mm_struct *mm = ub_mn->mm;

	/* Must be set before unregister: mmu_notifier_unregister() may
	 * synchronously invoke ->release, which must skip cleanup then. */
	WRITE_ONCE(ub_mn->unregistering, true);
	mmu_notifier_unregister(&ub_mn->mn, mm);
	ub_mn->mm = NULL;
}

int uburma_register_mmu(struct uburma_file *file)
{
	struct uburma_mn *ub_mn = &file->ub_mn;
	int ret = 0;

	ub_mn->mm = current->mm;
	ub_mn->mn.ops = &uburma_mm_notifier_ops;
	ret = mmu_notifier_register(&ub_mn->mn, current->mm);
	if (ret) {
		ub_mn->mm = NULL;
		return ret;
	}

	return 0;
}

int uburma_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct uburma_file *file = filp->private_data;
	struct uburma_device *ubu_dev;
	struct ubcore_device *ubc_dev;
	struct uburma_umap_priv *priv;
	int srcu_idx;
	int ret;

	if (!file || !file->ubu_dev) {
		uburma_log_debug_rl("can not find uburma file or device.\n");
		return -EINVAL;
	}

	ubu_dev = file->ubu_dev;
	uburma_cmd_inc(ubu_dev);

	srcu_idx = srcu_read_lock(&ubu_dev->ubc_dev_srcu);
	ubc_dev = srcu_dereference(ubu_dev->ubc_dev, &ubu_dev->ubc_dev_srcu);
	if (!ubc_dev || !ubc_dev->ops || !ubc_dev->ops->mmap) {
		uburma_log_debug_rl("can not find ubcore device.\n");
		ret = -ENODEV;
		goto out;
	}

	/*
	 * We hold mmap_lock here. Teardown can take mmap_lock while holding
	 * ucontext_rwsem for write, so do not wait for the context lock.
	 */
	if (!down_read_trylock(&file->ucontext_rwsem)) {
		ret = -EAGAIN;
		goto out;
	}

	if (!file->ucontext ||
	    atomic_read(&file->release_state) != UBURMA_RELEASE_NONE ||
	    vma->vm_mm != READ_ONCE(file->ub_mn.mm)) {
		uburma_log_debug_rl("ucontext unavailable or mmap from a different mm.\n");
		ret = -EINVAL;
		goto out_unlock_ucontext;
	}

	vma->vm_ops = uburma_get_umap_ops();
	ret = ubc_dev->ops->mmap(file->ucontext, vma);
	if (ret != 0)
		goto out_unlock_ucontext;

	if (!down_read_trylock(&file->cleanup_rwsem)) {
		ret = -EAGAIN;
		goto out_unlock_ucontext;
	}
	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv) {
		ret = -ENOMEM;
		goto unlock_read;
	}
	uburma_umap_priv_init(priv, vma);

unlock_read:
	up_read(&file->cleanup_rwsem);
out_unlock_ucontext:
	up_read(&file->ucontext_rwsem);
out:
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
	uburma_cmd_dec(ubu_dev);
	return ret;
}

void uburma_release_file(struct kref *ref)
{
	struct uburma_file *file = container_of(ref, struct uburma_file, ref);

	/* Use the module reference recorded at open time. ubc_dev may already
	 * have been cleared by uburma_remove_device(), in which case reading it
	 * here would otherwise leak the reference (e.g. for devices whose ops
	 * do not implement disassociate_ucontext).
	 */
	if (file->ops_owner)
		module_put(file->ops_owner);

	uburma_unregister_mmu(file);
	if (atomic_dec_and_test(&file->ubu_dev->refcnt))
		complete(&file->ubu_dev->comp);

	kobject_put(&file->ubu_dev->kobj);
	if (file->fault_page)
		__free_pages(file->fault_page, 0);
	mutex_destroy(&file->umap_mutex);
	kfree(file);
}

int uburma_open(struct inode *inode, struct file *filp)
{
	struct uburma_device *ubu_dev;
	struct ubcore_device *ubc_dev;
	struct uburma_file *file;
	struct module *ops_owner = NULL;
	int srcu_idx;
	int ret;

	ubu_dev = container_of(inode->i_cdev, struct uburma_device, cdev);
	if (!atomic_inc_not_zero(&ubu_dev->refcnt)) {
		uburma_log_err_rl("device was not ready.\n");
		return -ENXIO;
	}

	srcu_idx = srcu_read_lock(&ubu_dev->ubc_dev_srcu);
	ubc_dev = srcu_dereference(ubu_dev->ubc_dev, &ubu_dev->ubc_dev_srcu);
	if (!ubc_dev) {
		ret = -EIO;
		uburma_log_err_rl("can not find ubcore device.\n");
		goto err;
	}

	if (!ubc_dev->ops->disassociate_ucontext &&
	    ubc_dev->ops->owner) {
		ops_owner = ubc_dev->ops->owner;
		if (!try_module_get(ops_owner)) {
			ret = -ENODEV;
			goto err;
		}
	}

	file = kzalloc(sizeof(struct uburma_file), GFP_KERNEL);
	if (!file) {
		ret = -ENOMEM;
		uburma_log_err_rl("can not alloc memory.\n");
		if (ops_owner)
			module_put(ops_owner);
		goto err;
	}

	file->ubu_dev = ubu_dev;
	file->ucontext = NULL;
	file->ops_owner = ops_owner;
	kref_init(&file->ref);
	init_rwsem(&file->ucontext_rwsem);
	uburma_init_uobj_context(file);
	mutex_init(&file->umap_mutex);
	INIT_LIST_HEAD(&file->umaps_list);
	atomic_set(&file->release_state, UBURMA_RELEASE_NONE);
	INIT_WORK(&file->cleanup_work, uburma_cleanup_work);
	filp->private_data = file;
	ret = uburma_register_mmu(file);
	if (ret != 0) {
		uburma_log_err_rl("fail to register mmu ret:%u\n", ret);
		if (file->ops_owner)
			module_put(file->ops_owner);
		kfree(file);
		goto err;
	}

	kobject_get(&ubu_dev->kobj); // Increase reference count for file.

	/* uburma_file_list holds an independent reference,
		released by close/remove after unlink. */
	kref_get(&file->ref);
	mutex_lock(&ubu_dev->uburma_file_list_mutex);
	list_add_tail(&file->list, &ubu_dev->uburma_file_list);
	mutex_unlock(&ubu_dev->uburma_file_list_mutex);
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);

	return nonseekable_open(inode, filp);

err:
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
	if (atomic_dec_and_test(&ubu_dev->refcnt))
		complete(&ubu_dev->comp);
	return ret;
}

int uburma_close(struct inode *inode, struct file *filp)
{
	struct uburma_file *file = filp->private_data;
	struct uburma_device *ubu_dev = file->ubu_dev;
	struct ubcore_ucontext *ucontext = NULL;
	struct ubcore_device *ubc_dev;
	bool put_list_ref = false;
	int srcu_idx;

	if (!ubu_dev) {
		uburma_log_err_rl("ubu dev is null.\n");
		return -EINVAL;
	}

	srcu_idx = srcu_read_lock(&ubu_dev->ubc_dev_srcu);
	ubc_dev = srcu_dereference(ubu_dev->ubc_dev, &ubu_dev->ubc_dev_srcu);
	if (!ubc_dev) {
		srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
		uburma_log_info_rl("ubcore device release in another proccess.\n");
		/* ubc_dev is gone, remove owns list cleanup; pair with kref_init(). */
		kref_put(&file->ref, uburma_release_file);
		return 0;
	}

	mutex_lock(&ubu_dev->uburma_file_list_mutex);
	if (!list_empty_careful(&file->list)) {
		list_del_init(&file->list);
		put_list_ref = true;
	}
	mutex_unlock(&ubu_dev->uburma_file_list_mutex);

	/* Fast path: the release state is monotonic (NONE -> RELEASING ->
	 * DONE), so RELEASING/DONE read here is final. RELEASING means a
	 * queued async cleanup work owns the uobjs/ucontext cleanup; DONE
	 * means already cleaned. In both cases close must neither wait for
	 * the work nor clean up again; it only drops its own refs (the work
	 * drops the ref it was handed by mmu_release).
	 * NONE must be re-checked under ucontext_rwsem: the async handoff
	 * claims the cleanup by switching the state inside that write lock. */
	if (atomic_read(&file->release_state) != UBURMA_RELEASE_NONE)
		goto skip_sync_cleanup;

	down_write(&file->ucontext_rwsem);
	if (atomic_read(&file->release_state) == UBURMA_RELEASE_NONE) {
		ucontext = file->ucontext;
		uburma_cleanup_uobjs(file, UBURMA_REMOVE_CLOSE);
		if (ucontext) {
			uburma_log_info_rl("Start ubcore free ucontext.\n");
			file->ucontext = NULL;
			uburma_put_ucontext_jfae(ucontext);
			ubcore_free_ucontext(ubc_dev, ucontext);
		}
		atomic_set(&file->release_state, UBURMA_RELEASE_DONE);
	}
	up_write(&file->ucontext_rwsem);

skip_sync_cleanup:

	uburma_log_debug_rl("device: %s close.\n", ubc_dev->dev_name);
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);

	/* Release the list reference taken over by the current 'close'
		after it is removed from 'uburma_file_list' */
	if (put_list_ref)
		kref_put(&file->ref, uburma_release_file);
	/* Release the base reference held by the VFS open file. */
	kref_put(&file->ref, uburma_release_file);

	return 0;
}
