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

/*
 * This function can be called by two paths:
 * 1. Process exit -> exit_mmap -> mmu_notifier_release -> mn_hlist_release -> (ops->release)
 * 2. mmu_notifier_unregister -> (ops->release)
 *
 * These paths may execute concurrently.
 * If mmu_notifier_register is used to register a notifier,
 * it must ensure mmu_notifier_unregister is called under concurrent
 * scenarios to prevent mm_struct leaks
 */
static void uburma_mmu_release(struct mmu_notifier *mn, struct mm_struct *mm)
{
	struct uburma_mn *ub_mn = container_of(mn, struct uburma_mn, mn);
	struct uburma_file *file =
		container_of(ub_mn, struct uburma_file, ub_mn);
	struct uburma_device *ubu_dev = file->ubu_dev;
	struct ubcore_ucontext *ucontext = NULL;
	struct ubcore_device *ubc_dev;
	int srcu_idx;

	uburma_log_debug_rl("Start mmu release uobjs and ucontext\n");
	if (ub_mn->mm != mm || !ub_mn->mm) {
		uburma_log_debug_rl("mm already released.\n");
		return;
	}
	/* Don't set ub_mn->mm=NULL to ensure mmu_notifier_unregister gets called */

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
			ubcore_free_ucontext(ubc_dev, ucontext);
		}
	}
	up_write(&file->ucontext_rwsem);
	srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
	uburma_log_debug_rl("Release uobjs and ucontext\n");
}

static const struct mmu_notifier_ops uburma_mm_notifier_ops = {
	.release = uburma_mmu_release,
};

void uburma_unregister_mmu(struct uburma_file *file)
{
	struct uburma_mn *ub_mn = &file->ub_mn;
	struct mm_struct *mm = ub_mn->mm;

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

	if (!file || !file->ucontext || !file->ubu_dev) {
		uburma_log_debug_rl("can not find ucontext.\n");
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

	vma->vm_ops = uburma_get_umap_ops();
	ret = ubc_dev->ops->mmap(file->ucontext, vma);
	if (ret != 0)
		goto out;

	if (!down_read_trylock(&file->cleanup_rwsem))
		goto out;
	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv) {
		ret = -ENOMEM;
		goto unlock_read;
	}
	uburma_umap_priv_init(priv, vma);

unlock_read:
	up_read(&file->cleanup_rwsem);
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
		uburma_log_info_rl("ubcore device release in another proccess.\n");
		srcu_read_unlock(&ubu_dev->ubc_dev_srcu, srcu_idx);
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

	down_write(&file->ucontext_rwsem);
	ucontext = file->ucontext;
	uburma_cleanup_uobjs(file, UBURMA_REMOVE_CLOSE);
	if (ucontext) {
		uburma_log_info_rl("Start ubcore free ucontext.\n");
		file->ucontext = NULL;
		ubcore_free_ucontext(ubc_dev, ucontext);
	}
	up_write(&file->ucontext_rwsem);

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
