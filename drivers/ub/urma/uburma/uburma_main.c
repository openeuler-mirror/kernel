// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.
 *
 * Description: uburma kernel module
 * Author: Qian Guoxin
 * Create: 2021-08-03
 * Note:
 * History: 2021-08-03: Create file
 */

#include <linux/module.h>
#include <linux/limits.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/kernel.h>
#include <linux/inet.h>
#include <linux/netdevice.h>
#include <linux/version.h>
#include <linux/huge_mm.h>

#include "ub/urma/ubcore_types.h"
#include "ub/urma/ubcore_uapi.h"

#include "uburma_log.h"
#include "uburma_types.h"
#include "uburma_file_ops.h"
#include "uburma_uobj.h"
#include "uburma_cmd.h"
#include "uburma_mmap.h"
#include "uburma_event.h"
#include "uburma_devnum.h"

#define UBURMA_LOG_FILE_PERMISSION (0644)
#define UBURMA_IRQ_HANDLE_THRESHOLD (0644)

module_param(g_uburma_log_level, uint, UBURMA_LOG_FILE_PERMISSION);
MODULE_PARM_DESC(g_uburma_log_level, " 3: ERR, 4: WARNING, 6: INFO, 7: DEBUG");

static bool ubres_delay_free __read_mostly;

module_param(ubres_delay_free, bool, UBURMA_LOG_FILE_PERMISSION);
MODULE_PARM_DESC(ubres_delay_free,
		 "Enable asynchronous UB resource release on process exit");

bool uburma_is_delay_free_enabled(void)
{
	return READ_ONCE(ubres_delay_free);
}

#define UBURMA_CLEANUP_WQ_MAX_ACTIVE 64
#define UBURMA_MODULE_PARAM_RO_PERMISSION (0444)

static uint ubres_cleanup_max_active = UBURMA_CLEANUP_WQ_MAX_ACTIVE;

static int uburma_cleanup_max_active_set(const char *val,
					const struct kernel_param *kp)
{
	unsigned int num;
	int ret;

	ret = kstrtouint(val, 0, &num);
	if (ret != 0)
		return ret;
	if (num == 0 || num > WQ_MAX_ACTIVE)
		return -EINVAL;

	return param_set_uint(val, kp);
}

static const struct kernel_param_ops uburma_cleanup_max_active_ops = {
	.set = uburma_cleanup_max_active_set,
	.get = param_get_uint,
};

module_param_cb(ubres_cleanup_max_active, &uburma_cleanup_max_active_ops,
		&ubres_cleanup_max_active, UBURMA_MODULE_PARAM_RO_PERMISSION);
MODULE_PARM_DESC(ubres_cleanup_max_active,
		 "max_active of the per-device async cleanup workqueue (1-512, default: 64)");

int uburma_cleanup_wq_max_active(void)
{
	return READ_ONCE(ubres_cleanup_max_active);
}

static int uburma_ratelimit_burst_set(const char *val,
				      const struct kernel_param *kp)
{
	unsigned int num;
	int ret;

	/* param_set_uint_minmax() is introduced in v5.14; fall back to the
	 * generic param_set_uint() with a manual range check so we stay
	 * compatible with older kernels. burst is later stored into an int
	 * field of ratelimit_state, so cap the uint to S32_MAX to keep the
	 * int conversion non-negative.
	 */
	ret = kstrtouint(val, 0, &num);
	if (ret != 0)
		return ret;
	if (num > S32_MAX)
		return -EINVAL;

	return param_set_uint(val, kp);
}

static const struct kernel_param_ops uburma_ratelimit_burst_ops = {
	.set = uburma_ratelimit_burst_set,
	.get = param_get_uint,
};

module_param_cb(uburma_ratelimit_burst, &uburma_ratelimit_burst_ops,
		&uburma_ratelimit_burst, UBURMA_LOG_FILE_PERMISSION);
MODULE_PARM_DESC(uburma_ratelimit_burst, "ratelimit burst for _rl logs (default: 2)");
module_param(uburma_irq_handle_threshold, uint, UBURMA_IRQ_HANDLE_THRESHOLD);
MODULE_PARM_DESC(uburma_irq_handle_threshold, "IRQ handle threshold in ns (default 5000)");
module_param(uburma_irq_handle_threshold_enable, uint, UBURMA_IRQ_HANDLE_THRESHOLD);
MODULE_PARM_DESC(uburma_irq_handle_threshold_enable, "Enable IRQ handle threshold. 0: disable, 1: enable(default)");

#define UBURMA_MODULE_NAME "uburma"
#define UBURMA_DEVNODE_MODE (0666)

static atomic_t
	g_dev_cnt; /* When cnt becomes 0, it will wake up dev_flush_comp */
static struct completion g_dev_flush_comp;

static char *uburma_devnode(const struct device *dev, umode_t *mode)

{
	if (mode)
		*mode = UBURMA_DEVNODE_MODE;

	return kasprintf(GFP_KERNEL, "uburma/%s", dev_name(dev));
}

static struct class g_uburma_class = {
	.name = UBURMA_MODULE_NAME,
	.devnode = uburma_devnode,
};

static const struct file_operations g_uburma_fops = {
	.owner = THIS_MODULE,
	.mmap = uburma_mmap,
	.open = uburma_open,
	.release = uburma_close,
	.llseek = no_llseek,
	.unlocked_ioctl = uburma_ioctl,
	.compat_ioctl = uburma_ioctl,
	.get_unmapped_area = thp_get_unmapped_area,
};

static int uburma_add_device(struct ubcore_device *ubc_dev);
static void uburma_remove_device(struct ubcore_device *ubc_dev,
				 void *client_ctx);
static void uburma_stop_device(struct ubcore_device *ubc_dev, void *client_ctx);
static struct ubcore_client g_urma_client = {
	.list_node = LIST_HEAD_INIT(g_urma_client.list_node),
	.client_name = "urma",
	.add = uburma_add_device,
	.remove = uburma_remove_device,
	.stop = uburma_stop_device,
};

static void uburma_release_dev(struct kobject *kobj)
{
	struct uburma_device *ubu_dev =
		container_of(kobj, struct uburma_device, kobj);

	cleanup_srcu_struct(&ubu_dev->ubc_dev_srcu);
	kfree(ubu_dev);
}

static const struct kobj_type uburma_dev_ktype = {
	.release = uburma_release_dev,
};

static int uburma_device_create(struct uburma_device *ubu_dev,
				struct ubcore_device *ubc_dev)
{
	/* create /sys/class/uburma/<ubc_dev->dev_name> */
	ubu_dev->dev = device_create(&g_uburma_class, ubc_dev->dev.parent,
				     ubu_dev->cdev.dev, ubu_dev, "%s",
				     ubc_dev->dev_name);
	if (IS_ERR(ubu_dev->dev)) {
		uburma_log_err_rl("device create failed, device:%s.\n",
			       ubc_dev->dev_name);
		return -ENOMEM;
	}

	return 0;
}

static void uburma_device_destroy(struct uburma_device *ubu_dev)
{
	device_destroy(&g_uburma_class, ubu_dev->cdev.dev);
	ubu_dev->dev = NULL;
}

static int uburma_cdev_create(struct uburma_device *ubu_dev,
			      struct ubcore_device *ubc_dev)
{
	dev_t base;
	int ret;

	ret = uburma_devnum_alloc(ubc_dev, &base);
	if (ret != 0) {
		uburma_log_err_rl("failed to allocate device number, ret:%d.\n",
			       ret);
		return ret;
	}
	ubu_dev->devnum = MINOR(base);

	cdev_init(&ubu_dev->cdev, NULL);
	ubu_dev->cdev.owner = THIS_MODULE;
	ubu_dev->cdev.ops = &g_uburma_fops;
	ubu_dev->cdev.kobj.parent = &ubu_dev->kobj;
	(void)kobject_set_name(&ubu_dev->cdev.kobj, "%s", ubc_dev->dev_name);

	/* create /dev/uburma/<ubc_dev->dev_name> */
	if (cdev_add(&ubu_dev->cdev, base, 1))
		goto free_bit;

	if (uburma_device_create(ubu_dev, ubc_dev) != 0) {
		uburma_log_err_rl("device create failed, device:%s.\n",
			       ubc_dev->dev_name);
		goto del_cdev;
	}

	return 0;

del_cdev:
	cdev_del(&ubu_dev->cdev);
free_bit:
	uburma_devnum_free(ubu_dev->devnum);
	return -EPERM;
}

static int uburma_add_device(struct ubcore_device *ubc_dev)
{
	struct uburma_device *ubu_dev;
	int ret;

	uburma_log_info_rl("uburma add dev:%s\n", ubc_dev->dev_name);

	ubu_dev = kzalloc(sizeof(struct uburma_device), GFP_KERNEL);
	if (!ubu_dev)
		return -ENOMEM;

	uburma_uobj_batch_del_enable(ubc_dev->ops,
				     ubu_dev->batch_attr.enable_batch_class,
				     &ubu_dev->batch_attr.is_batch);
	ret = init_srcu_struct(&ubu_dev->ubc_dev_srcu);
	if (ret != 0) {
		kfree(ubu_dev);
		return -EPERM;
	}

	atomic_set(&ubu_dev->refcnt, 1);
	init_completion(&ubu_dev->comp);

	/* cmd cnt and completion for ioctl and mmap cmds */
	atomic_set(&ubu_dev->cmdcnt, 1);
	init_completion(&ubu_dev->cmddone);

	kobject_init(&ubu_dev->kobj, &uburma_dev_ktype);
	mutex_init(&ubu_dev->uburma_file_list_mutex);
	INIT_LIST_HEAD(&ubu_dev->uburma_file_list);

	/* delayed-free (async release) state, see async_release_ub.md section 6.5 */
	mutex_init(&ubu_dev->cleanup_lock);
	ubu_dev->cleanup_stopping = false;
	ubu_dev->cleanup_wq = NULL;
	atomic_set(&ubu_dev->async_used, 0);
	ubu_dev->invalidate_supported =
		ubc_dev->ops != NULL && ubc_dev->ops->invalidate_ucontext != NULL;

	rcu_assign_pointer(ubu_dev->ubc_dev, ubc_dev);

	if (uburma_cdev_create(ubu_dev, ubc_dev) != 0) {
		uburma_log_err_rl("can not create cdev.\n");
		goto err;
	}

	ubcore_set_client_ctx_data(ubc_dev, &g_urma_client, ubu_dev);
	atomic_inc(&g_dev_cnt);
	uburma_log_info_rl("uburma finish add dev:%s\n", ubc_dev->dev_name);
	return 0;

err:
	if (atomic_dec_and_test(&ubu_dev->refcnt))
		complete(&ubu_dev->comp);

	wait_for_completion(&ubu_dev->comp);
	mutex_destroy(&ubu_dev->uburma_file_list_mutex);
	mutex_destroy(&ubu_dev->cleanup_lock);
	kfree(ubu_dev);
	return -EPERM;
}

/* Stop accepting new async cleanup handoffs and drain the pending ones.
 * Must be called from the device stop/remove paths BEFORE ubc_dev is
 * cleared, so that every queued uburma_cleanup_work() observes a live
 * ubc_dev and can free its ucontext. Idempotent, safe to call from both
 * stop and remove. */
static void uburma_cleanup_gate_device(struct uburma_device *ubu_dev)
{
	struct workqueue_struct *wq;

	mutex_lock(&ubu_dev->cleanup_lock);
	ubu_dev->cleanup_stopping = true;
	wq = ubu_dev->cleanup_wq;
	mutex_unlock(&ubu_dev->cleanup_lock);

	/* Drain outside cleanup_lock: once cleanup_stopping is set no new
	 * work can be queued (both checks happen under the lock), and the
	 * drain may wait for slow device-side batch destructions. */
	if (wq)
		drain_workqueue(wq);
}

static void uburma_free_ucontext(struct uburma_device *ubu_dev,
				 struct ubcore_device *ubc_dev)
{
	struct uburma_file *file;

	uburma_log_debug_rl("Start uburma free ucontext.\n");
	/* Gate and drain async cleanups before clearing ubc_dev below. */
	uburma_cleanup_gate_device(ubu_dev);
	rcu_assign_pointer(ubu_dev->ubc_dev, NULL);
	synchronize_srcu(&ubu_dev->ubc_dev_srcu);

	uburma_log_debug_rl("Rcu synchronize finish.\n");
	mutex_lock(&ubu_dev->uburma_file_list_mutex);
	while (list_empty(&ubu_dev->uburma_file_list) == false) {
		struct ubcore_ucontext *ucontext;

		file = list_first_entry(&ubu_dev->uburma_file_list,
					struct uburma_file, list);
		list_del_init(&file->list);
		mutex_unlock(&ubu_dev->uburma_file_list_mutex);

		down_write(&file->ucontext_rwsem);
		uburma_cleanup_uobjs(file, UBURMA_REMOVE_DRIVER_REMOVE);
		ucontext = file->ucontext;
		file->ucontext = NULL;
		if (ucontext) {
			if (ubc_dev->ops->disassociate_ucontext)
				ubc_dev->ops->disassociate_ucontext(ucontext);

			uburma_log_info_rl("Start ubcore free ucontext.\n");
			uburma_put_ucontext_jfae(ucontext);
			ubcore_free_ucontext(ubc_dev, ucontext);
		}

		up_write(&file->ucontext_rwsem);
		(void)kref_put(&file->ref, uburma_release_file);

		mutex_lock(&ubu_dev->uburma_file_list_mutex);
	}
	mutex_unlock(&ubu_dev->uburma_file_list_mutex);
	mutex_destroy(&ubu_dev->uburma_file_list_mutex);

	/* Remove tail: all async works were gated and drained above, no new
	 * one can appear (device is going away). Destroy the wq before the
	 * uburma_device itself is freed. */
	if (ubu_dev->cleanup_wq) {
		destroy_workqueue(ubu_dev->cleanup_wq);
		ubu_dev->cleanup_wq = NULL;
	}
	mutex_destroy(&ubu_dev->cleanup_lock);
}

static void uburma_remove_device(struct ubcore_device *ubc_dev,
				 void *client_ctx)
{
	struct uburma_device *ubu_dev = client_ctx;

	if (!ubu_dev)
		return;

	uburma_device_destroy(ubu_dev);
	cdev_del(&ubu_dev->cdev);
	uburma_devnum_free(ubu_dev->devnum);

	uburma_free_ucontext(ubu_dev, ubc_dev);

	if (atomic_dec_and_test(&ubu_dev->refcnt))
		complete(&ubu_dev->comp);

	if (!ubc_dev->ops->disassociate_ucontext)
		wait_for_completion(&ubu_dev->comp);

	/* do not wait_for_completion(&ubu_dev->comp) */
	uburma_cmd_flush(ubu_dev);
	kobject_put(&ubu_dev->kobj);

	if (atomic_dec_and_test(&g_dev_cnt))
		complete(&g_dev_flush_comp);

	uburma_log_info_rl("uburma finish rmv dev:%s\n", ubc_dev->dev_name);
}

/* The driver needs to stay and resolve the memory mapping first, */
/* and then release the jetty resources. */
static void uburma_stop_device(struct ubcore_device *ubc_dev, void *client_ctx)
{
	struct uburma_device *ubu_dev = client_ctx;
	struct uburma_file *cur_file, *next_file;

	if (!ubu_dev)
		return;

	uburma_log_debug_rl("Start uburma stop device.\n");

	/* Gate and drain BEFORE clearing ubc_dev: every queued async cleanup
	 * work must run against a live ubc_dev. This must NOT be skipped by
	 * the list_empty check below: files handed off to async cleanup are
	 * still owned by their cleanup works, so an empty file list says
	 * nothing about pending works. */
	uburma_cleanup_gate_device(ubu_dev);

	if (list_empty(&ubu_dev->uburma_file_list))
		return;

	rcu_assign_pointer(ubu_dev->ubc_dev, NULL);
	synchronize_srcu(&ubu_dev->ubc_dev_srcu);
	uburma_log_debug_rl("Rcu synchronize finish.\n");

	mutex_lock(&ubu_dev->uburma_file_list_mutex);
	list_for_each_entry_safe(cur_file, next_file,
				 &ubu_dev->uburma_file_list, list) {
		mutex_unlock(&ubu_dev->uburma_file_list_mutex);
		down_write(&cur_file->ucontext_rwsem);
		uburma_unmap_vma_pages_on_stop(cur_file);
		up_write(&cur_file->ucontext_rwsem);
		mutex_lock(&ubu_dev->uburma_file_list_mutex);
	}
	mutex_unlock(&ubu_dev->uburma_file_list_mutex);
	uburma_log_info_rl("uburma finish stop dev:%s\n", ubc_dev->dev_name);
}

static void uburma_register_client(void)
{
	int ret;

	ret = ubcore_register_client(&g_urma_client);
	if (ret != 0)
		uburma_log_err_rl("register client failed, ret: %d.\n", ret);
	else
		uburma_log_info_rl("register client succeed.\n");
}

static void uburma_unregister_client(void)
{
	ubcore_unregister_client(&g_urma_client);
	uburma_log_info_rl("unregister client succeed.\n");
}

static int uburma_class_create(void)
{
	int ret;

	ret = uburma_devnum_init();
	if (ret != 0) {
		uburma_log_err_rl("couldn't register device number.\n");
		goto out;
	}

	/* create /sys/class/uburma */
	ret = class_register(&g_uburma_class);
	if (ret) {
		uburma_log_err_rl("couldn't create class %s.\n",
			       UBURMA_MODULE_NAME);
		goto out_chrdev;
	}

	return 0;
out_chrdev:
	uburma_devnum_exit();
out:
	return ret;
}

static void uburma_class_destroy(void)
{
	class_unregister(&g_uburma_class);
	uburma_devnum_exit();
}

static int __init uburma_init(void)
{
	int ret;

	ret = uburma_class_create();
	if (ret != 0) {
		uburma_log_err_rl("uburma dev create failed.\n");
		return ret;
	}

	atomic_set(&g_dev_cnt, 0);
	init_completion(&g_dev_flush_comp);

	uburma_register_client();

	uburma_log_info_rl("uburma module init success.\n");
	return 0;
}

static void __exit uburma_exit(void)
{
	uburma_unregister_client();

	// wait all uburma dev unregister
	if (atomic_read(&g_dev_cnt) > 0)
		wait_for_completion(&g_dev_flush_comp);

	uburma_class_destroy();
	uburma_log_info_rl("uburma module exits.\n");
}

module_init(uburma_init);
module_exit(uburma_exit);

MODULE_DESCRIPTION("Kernel module for urma client");
MODULE_AUTHOR("huawei");
MODULE_LICENSE("GPL");
