// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2022-2025. All rights reserved.
 *
 * Description: uburma event implementation
 * Author: Yan Fangfang
 * Create: 2022-07-28
 * Note:
 * History: 2022-07-28: create file
 */

#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/uaccess.h>
#include <linux/file.h>
#include <linux/anon_inodes.h>
#include <linux/poll.h>
#include <linux/ktime.h>

#include "ub/urma/ubcore_uapi.h"

#include "uburma_log.h"
#include "uburma_types.h"
#include "uburma_cmd.h"
#include "uburma_uobj.h"
#include "uburma_cmd_tlv.h"
#include "uburma_file_ops.h"

#include "uburma_event.h"

#define UBURMA_JFCE_DELETE_EVENT 0
#define UBURMA_RELEASE_EVENT_BATCH 1000

uint32_t uburma_irq_handle_threshold = 5000;
uint32_t uburma_irq_handle_threshold_enable = 1;
struct uburma_jfe_event {
	struct list_head node;
	uint32_t event_type; /* support async event */
	uint64_t event_data;
	struct list_head obj_node;
	uint32_t *counter;
	uburma_jfe_event_data_free_fn event_data_free_fn;
};

struct uburma_jfce_uobj *uburma_get_jfce_uobj(int fd, struct uburma_file *ufile)
{
	struct uburma_uobj *uobj;
	struct uburma_jfce_uobj *jfce;

	if (fd < 0)
		return ERR_PTR(-ENOENT);

	uobj = uobj_get_read(UOBJ_CLASS_JFCE, fd, ufile);
	if (IS_ERR_OR_NULL(uobj)) {
		uburma_log_err_rl("get jfce uobj fail with fd %d\n", fd);
		return (void *)uobj;
	}

	jfce = container_of(uobj, struct uburma_jfce_uobj, uobj);
	uobj_get(uobj); // To keep the event file until jfce destroy.
	uobj_put_read(uobj);
	return jfce;
}

bool uburma_write_event_with_free_fn(
	struct uburma_jfe *jfe, uint64_t event_data, uint32_t event_type,
	struct list_head *obj_event_list, uint32_t *counter,
	uburma_jfe_event_data_free_fn event_data_free_fn)
{
	struct uburma_jfe_event *event;
	unsigned long flags;

	event = kzalloc(sizeof(struct uburma_jfe_event), GFP_ATOMIC);
	if (!event) {
		if (event_data_free_fn)
			event_data_free_fn(event_data);
		return false;
	}

	event->event_data = event_data;
	event->event_type = event_type;
	event->counter = counter;
	event->event_data_free_fn = event_data_free_fn;
	INIT_LIST_HEAD(&event->node);
	INIT_LIST_HEAD(&event->obj_node);

	spin_lock_irqsave(&jfe->lock, flags);
	if (jfe->deleting) {
		spin_unlock_irqrestore(&jfe->lock, flags);
		kfree(event);
		if (event_data_free_fn)
			event_data_free_fn(event_data);
		return false;
	}
	list_add_tail(&event->node, &jfe->event_list);
	if (obj_event_list)
		list_add_tail(&event->obj_node, obj_event_list);
	spin_unlock_irqrestore(&jfe->lock, flags);

	if (jfe->async_queue)
		kill_fasync(&jfe->async_queue, SIGIO, POLL_IN);
	wake_up(&jfe->poll_wait);
	return true;
}

void uburma_write_event(struct uburma_jfe *jfe, uint64_t event_data,
			uint32_t event_type, struct list_head *obj_event_list,
			uint32_t *counter)
{
	(void)uburma_write_event_with_free_fn(jfe, event_data, event_type,
					      obj_event_list, counter, NULL);
}

void uburma_set_irq_handle_threshold(uint32_t threshold)
{
	uburma_irq_handle_threshold = threshold;
}

static void uburma_jfce_tasklet(unsigned long data)
{
	struct uburma_jfc_uobj *jfc_uobj = (struct uburma_jfc_uobj *)data;
	struct uburma_jfce_uobj *jfce;
	struct uburma_device *ubu_dev = NULL;
	u64 start_time, duration_ns;
	/*
	 * Read the cached urma_jfc/jfc_id instead of dereferencing
	 * jfc_uobj->uobj.object (struct ubcore_jfc *): the jfc may already be
	 * freed by destroy_jfc() during ubcore_delete_jfc() before this softirq
	 * runs, while jfc_uobj itself stays alive until tasklet_kill()+release
	 * below.
	 */
	if (IS_ERR_OR_NULL(jfc_uobj->jfce) ||
	    IS_ERR_OR_NULL(jfc_uobj->uobj.ufile))
		return;

	jfce = container_of(jfc_uobj->jfce, struct uburma_jfce_uobj, uobj);
	ubu_dev = jfc_uobj->uobj.ufile->ubu_dev;

	/*
	 * tasklet_hi_schedule() coalesces repeated scheduling while a tasklet is
	 * already in TASKLET_STATE_SCHED, so all CQE interrupts that arrive
	 * between two runs collapse into a single bottom-half invocation. We
	 * emit exactly one completion event per run as the coalesced result.
	 * This drops the previous 1:1 mapping between CQEs and user-visible
	 * comp_events_reported, trading exact accounting for a single tasklet
	 * run per burst instead of ceil(N/BATCH).
	 */
	start_time = ktime_get_ns();
	uburma_write_event(&jfce->jfe, jfc_uobj->urma_jfc, 0,
			   &jfc_uobj->comp_event_list,
			   &jfc_uobj->comp_events_reported);
	duration_ns = ktime_get_ns() - start_time;
	if (!IS_ERR_OR_NULL(ubu_dev) && uburma_irq_handle_threshold_enable &&
	    duration_ns > uburma_irq_handle_threshold)
		ubu_dev->irq_thresh_count_table[jfc_uobj->jfc_id]++;

	uburma_log_info_rl("Finish to write jfc event, jfc_id: %u.\n",
			jfc_uobj->jfc_id);
}

void uburma_jfce_tasklet_init(struct uburma_jfc_uobj *jfc_uobj)
{
	tasklet_init(&jfc_uobj->jfce_tasklet, uburma_jfce_tasklet,
		     (unsigned long)(uintptr_t)jfc_uobj);
}

void uburma_jfce_handler(struct ubcore_jfc *jfc)
{
	struct uburma_jfc_uobj *jfc_uobj;
	struct uburma_device *ubu_dev = NULL;

	if (!jfc)
		return;

	/*
	 * Top-half runs in hard-irq context: keep it minimal. Resolve the
	 * jfc_uobj from jfc_context and, if the jfce is still alive, schedule the
	 * bottom-half tasklet. The heavy work (kmalloc, list/lock, wake-up) is
	 * deferred to uburma_jfce_tasklet() in softirq context.
	 */
	rcu_read_lock();
	jfc_uobj = rcu_dereference(jfc->jfc_cfg.jfc_context);
	if (IS_ERR_OR_NULL(jfc_uobj) || IS_ERR_OR_NULL(jfc_uobj->jfce) ||
	    IS_ERR_OR_NULL(jfc_uobj->uobj.ufile))
		goto out;

	/*
	 * tasklet_hi_schedule() already coalesces repeated scheduling: a tasklet
	 * already scheduled (TASKLET_STATE_SCHED) is not re-queued until it has
	 * run once, so repeated interrupts only trigger one bottom-half run.
	 * No per-irq counter is maintained here; the bottom-half emits one
	 * coalesced completion event per run.
	 */
	tasklet_hi_schedule(&jfc_uobj->jfce_tasklet);

	ubu_dev = jfc_uobj->uobj.ufile->ubu_dev;
	if (!IS_ERR_OR_NULL(ubu_dev) && uburma_irq_handle_threshold_enable)
		ubu_dev->irq_total_count_table[jfc->id]++;
out:
	rcu_read_unlock();
}

void uburma_uninit_jfe(struct uburma_jfe *jfe)
{
	struct uburma_jfe_event *event, *tmp;

	spin_lock_irq(&jfe->lock);
	while (!list_empty(&jfe->event_list)) {
		uint32_t n = 0;

		list_for_each_entry_safe(event, tmp, &jfe->event_list, node) {
			if (event->counter)
				list_del(&event->obj_node);
			if (event->event_data_free_fn)
				(*(event->event_data_free_fn))(event->event_data);
			list_del(&event->node);
			kfree(event);
			if (++n >= UBURMA_RELEASE_EVENT_BATCH)
				break;
		}
		spin_unlock_irq(&jfe->lock);
		cond_resched();
		spin_lock_irq(&jfe->lock);
	}
	spin_unlock_irq(&jfe->lock);
}

static int uburma_delete_jfce(struct inode *inode, struct file *filp)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_file *ufile;

	if (!uobj)
		return 0;

	/* Delayed-free fast path: the file async cleanup owns the uobj
	 * removal, only drop the fops ref paired with alloc_commit. Must
	 * not dereference uobj->ufile, cleanup may be detaching it. */
	if (atomic_read(&uobj->async_owned)) {
		uobj_put(uobj);
		return 0;
	}

	ufile = uobj->ufile;
	if (!ufile) {
		/* cleanup done, only put fops ref paired with alloc_commit */
		uobj_put(uobj);
		return 0;
	}

	down_write(&ufile->ucontext_rwsem);
	/* Re-check under the write lock: uburma_try_release_locked() marks
	 * async_owned under this same lock, so if it flipped to true the
	 * async cleanup now owns the removal. */
	if (atomic_read(&uobj->async_owned)) {
		up_write(&ufile->ucontext_rwsem);
		uobj_put(uobj);
		return 0;
	}
	if (!uobj->ufile) {
		up_write(&ufile->ucontext_rwsem);
		uobj_put(uobj);
		return 0;
	}

	uobj_get(uobj);
	/* will call uburma_hot_unplug_jfce if clean up is not going on */
	uburma_close_uobj_fd(filp);
	uobj->ufile = NULL;
	uobj_put(uobj);
	up_write(&ufile->ucontext_rwsem);
	kref_put(&ufile->ref, uburma_release_file);

	return 0;
}

/* Read up to event_cnt events from jfe */
static uint32_t uburma_read_jfe_event(struct uburma_jfe *jfe,
				      uint32_t event_cnt,
				      struct list_head *event_list)
{
	struct list_head *p, *next;
	struct uburma_jfe_event *event;
	uint32_t cnt = 0;

	spin_lock_irq(&jfe->lock);

	list_for_each_safe(p, next, &jfe->event_list) {
		if (cnt == event_cnt)
			break;
		event = list_entry(p, struct uburma_jfe_event, node);
		if (event->counter) {
			++(*event->counter);
			list_del(&event->obj_node);
		}
		list_del(p);
		list_add_tail(p, event_list);
		cnt++;
	}
	spin_unlock_irq(&jfe->lock);
	return cnt;
}

static int uburma_wait_event_timeout(struct uburma_jfe *jfe,
				     unsigned long max_timeout,
				     uint32_t max_event_cnt,
				     uint32_t *event_cnt,
				     struct list_head *event_list)
{
	long timeout = (long)max_timeout;

	*event_cnt = 0;
	while (!jfe->deleting) {
		asm volatile("" : : : "memory");
		*event_cnt =
			uburma_read_jfe_event(jfe, max_event_cnt, event_list);
		/* Stop waiting once we have read at least one event */
		if (jfe->deleting)
			return -EIO;
		else if (*event_cnt > 0)
			break;
		/*
		 * 0 if the @condition evaluated to %false after the @timeout elapsed,
		 * 1 if the @condition evaluated to %true after the @timeout elapsed,
		 * the remaining jiffies (at least 1) if the @condition evaluated to true
		 * before the @timeout elapsed,
		 * or -%ERESTARTSYS if it was interrupted by a signal.
		 */
		timeout = wait_event_interruptible_timeout(
			jfe->poll_wait,
			(!list_empty(&jfe->event_list) || jfe->deleting),
			(timeout));
		if (timeout <= 0)
			return timeout;
	}

	return 0;
}

static int uburma_wait_event(struct uburma_jfe *jfe, bool nonblock,
			     uint32_t max_event_cnt, uint32_t *event_cnt,
			     struct list_head *event_list)
{
	int ret;

	*event_cnt = 0;
	spin_lock_irq(&jfe->lock);
	while (list_empty(&jfe->event_list)) {
		spin_unlock_irq(&jfe->lock);
		if (nonblock)
			return -EAGAIN;

		/* The function will return -ERESTARTSYS if it was interrupted by a
		 * signal and 0 if @condition evaluated to true.
		 */
		ret = wait_event_interruptible(jfe->poll_wait,
					       (!list_empty(&jfe->event_list) ||
						jfe->deleting));
		if (ret != 0)
			return ret;

		spin_lock_irq(&jfe->lock);
		if (list_empty(&jfe->event_list) && jfe->deleting) {
			spin_unlock_irq(&jfe->lock);
			return -EIO;
		}
	}
	spin_unlock_irq(&jfe->lock);
	*event_cnt = uburma_read_jfe_event(jfe, max_event_cnt, event_list);

	return 0;
}

static __poll_t uburma_jfe_poll(struct uburma_jfe *jfe, struct file *filp,
				struct poll_table_struct *wait)
{
	__poll_t flag = 0;

	poll_wait(filp, &jfe->poll_wait, wait);

	spin_lock_irq(&jfe->lock);
	if (!list_empty(&jfe->event_list))
		flag = EPOLLIN | EPOLLRDNORM;

	spin_unlock_irq(&jfe->lock);

	return flag;
}

static __poll_t uburma_jfce_poll(struct file *filp,
				 struct poll_table_struct *wait)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_jfce_uobj *jfce =
		container_of(uobj, struct uburma_jfce_uobj, uobj);

	return uburma_jfe_poll(&jfce->jfe, filp, wait);
}

static int uburma_jfce_wait(struct uburma_jfce_uobj *jfce, struct file *filp,
			    struct uburma_cmd_hdr *hdr)
{
	struct uburma_cmd_jfce_wait arg = { 0 };
	struct list_head event_list;
	struct uburma_jfe_event *event;
	uint32_t max_event_cnt;
	uint32_t i = 0;
	struct list_head *p, *next;
	int ret;

	ret = uburma_event_tlv_parse(hdr, &arg);
	if (ret != 0)
		return -EFAULT;

	/* urma lib ensures that max_event_cnt > 0 */
	max_event_cnt = (arg.in.max_event_cnt < MAX_JFCE_EVENT_CNT ?
				       arg.in.max_event_cnt :
				       MAX_JFCE_EVENT_CNT);
	INIT_LIST_HEAD(&event_list);
	if (arg.in.time_out <= 0) {
		ret = uburma_wait_event(
			&jfce->jfe,
			(filp->f_flags & O_NONBLOCK) | (arg.in.time_out == 0),
			max_event_cnt, &arg.out.event_cnt, &event_list);
	} else {
		ret = uburma_wait_event_timeout(
			&jfce->jfe, msecs_to_jiffies(arg.in.time_out),
			max_event_cnt, &arg.out.event_cnt, &event_list);
	}

	if (ret < 0) {
		/* Do not write a log when wait_event returns -EAGAIN */
		if (ret != -EAGAIN)
			uburma_log_err_rl("Failed to wait jfce event, ret: %d.\n", ret);
		return ret;
	}

	list_for_each_safe(p, next, &event_list) {
		event = list_entry(p, struct uburma_jfe_event, node);
		arg.out.event_data[i++] = event->event_data;
		list_del(p);
		kfree(event);
	}

	if (arg.out.event_cnt > 0 && uburma_event_tlv_append(hdr, &arg) != 0)
		return -EFAULT;

	return 0;
}

static long uburma_jfce_ioctl(struct file *filp, unsigned int cmd,
			      unsigned long arg)
{
	struct uburma_cmd_hdr hdr;
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_jfce_uobj *jfce =
		container_of(uobj, struct uburma_jfce_uobj, uobj);
	int ret;

	if (cmd == UBURMA_CMD_WAIT_JFC) {
		ret = (int)copy_from_user(&hdr, (struct uburma_cmd_hdr *)arg,
					  sizeof(struct uburma_cmd_hdr));
		if ((ret != 0) || (hdr.args_len > UBURMA_CMD_MAX_ARGS_SIZE) ||
		    (hdr.args_len == 0 || hdr.args_addr == 0 ||
		     hdr.command != UBURMA_EVENT_CMD_WAIT_JFCE)) {
			ret = -EINVAL;
		} else {
			ret = uburma_jfce_wait(jfce, filp, &hdr);
		}
	} else {
		ret = -ENOIOCTLCMD;
	}
	return (long)ret;
}

static int uburma_jfce_fasync(int fd, struct file *filp, int on)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_jfce_uobj *jfce =
		container_of(uobj, struct uburma_jfce_uobj, uobj);

	if (!uobj)
		return -EINVAL;
	return fasync_helper(fd, filp, on, &jfce->jfe.async_queue);
}

const struct file_operations uburma_jfce_fops = {
	.owner = THIS_MODULE,
	.poll = uburma_jfce_poll,
	.release = uburma_delete_jfce,
	.unlocked_ioctl = uburma_jfce_ioctl,
	.fasync = uburma_jfce_fasync,
};

void uburma_init_jfe(struct uburma_jfe *jfe)
{
	spin_lock_init(&jfe->lock);
	INIT_LIST_HEAD(&jfe->event_list);
	init_waitqueue_head(&jfe->poll_wait);
	jfe->async_queue = NULL;
}

static int uburma_delete_jfae(struct inode *inode, struct file *filp)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_jfae_uobj *jfae =
		container_of(uobj, struct uburma_jfae_uobj, uobj);
	struct uburma_file *ufile;

	if (!uobj || !jfae) {
		uburma_log_err_rl("jfae has been released.\n");
		return 0;
	}

	/* Delayed-free fast path: the file async cleanup owns the uobj
	 * removal, only drop the fops ref paired with alloc_commit. Must
	 * not dereference uobj->ufile, cleanup may be detaching it. */
	if (atomic_read(&uobj->async_owned)) {
		uobj_put(uobj);
		return 0;
	}

	ufile = uobj->ufile;
	if (!ufile) {
		/* cleanup done, only put fops ref paired with alloc_commit */
		uobj_put(uobj);
		return 0;
	}

	down_write(&ufile->ucontext_rwsem);
	/* Re-check under the write lock, see uburma_delete_jfce(). */
	if (atomic_read(&uobj->async_owned)) {
		up_write(&ufile->ucontext_rwsem);
		uobj_put(uobj);
		return 0;
	}
	if (!uobj->ufile) {
		up_write(&ufile->ucontext_rwsem);
		uobj_put(uobj);
		return 0;
	}
	uobj_get(uobj);
	/* call uburma_hot_unplug_jfae when cleanup is not going on */
	uburma_close_uobj_fd(filp);
	uobj->ufile = NULL;
	uobj_put(uobj);
	up_write(&ufile->ucontext_rwsem);
	kref_put(&ufile->ref, uburma_release_file);

	return 0;
}

static __poll_t uburma_jfae_poll(struct file *filp,
				 struct poll_table_struct *wait)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_jfae_uobj *jfae =
		container_of(uobj, struct uburma_jfae_uobj, uobj);

	return uburma_jfe_poll(&jfae->jfe, filp, wait);
}

static inline void
uburma_set_async_event(struct uburma_cmd_async_event *async_event,
		       const struct uburma_jfe_event *event)
{
	async_event->event_data = event->event_data;
	async_event->event_type = event->event_type;
}

static int uburma_get_async_event(struct uburma_jfae_uobj *jfae,
				  struct file *filp, struct uburma_cmd_hdr *hdr)
{
	struct uburma_cmd_async_event arg = { 0 };
	struct list_head event_list;
	struct uburma_jfe_event *event = NULL;
	uint32_t event_cnt;
	int ret;

	INIT_LIST_HEAD(&event_list);
	ret = uburma_wait_event(&jfae->jfe, filp->f_flags & O_NONBLOCK, 1,
				&event_cnt, &event_list);
	if (ret < 0)
		return ret;

	if (event_cnt == 0 || list_empty(&event_list))
		return -EIO;

	event = list_first_entry(&event_list, struct uburma_jfe_event, node);
	if (!event)
		return -EIO;

	uburma_set_async_event(&arg, event);
	list_del(&event->node);
	kfree(event);

	if (event_cnt > 0 && uburma_event_tlv_append(hdr, &arg) != 0)
		return -EFAULT;

	return 0;
}

static long uburma_jfae_ioctl(struct file *filp, unsigned int cmd,
			      unsigned long arg)
{
	struct uburma_cmd_hdr hdr;
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_jfae_uobj *jfae =
		container_of(uobj, struct uburma_jfae_uobj, uobj);
	int ret;

	if (cmd == UBURMA_CMD_GET_ASYNC_EVENT) {
		ret = (int)copy_from_user(&hdr, (struct uburma_cmd_hdr *)arg,
					  sizeof(struct uburma_cmd_hdr));
		if ((ret != 0) || (hdr.args_len > UBURMA_CMD_MAX_ARGS_SIZE) ||
		    (hdr.args_len == 0 || hdr.args_addr == 0 ||
		     hdr.command != UBURMA_EVENT_CMD_GET_ASYNC_EVENT)) {
			ret = -EINVAL;
		} else {
			ret = uburma_get_async_event(jfae, filp, &hdr);
		}
	} else {
		ret = -ENOIOCTLCMD;
	}

	return (long)ret;
}

static int uburma_jfae_fasync(int fd, struct file *filp, int on)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_jfae_uobj *jfae =
		container_of(uobj, struct uburma_jfae_uobj, uobj);

	if (!uobj)
		return -EINVAL;
	return fasync_helper(fd, filp, on, &jfae->jfe.async_queue);
}

const struct file_operations uburma_jfae_fops = {
	.owner = THIS_MODULE,
	.poll = uburma_jfae_poll,
	.release = uburma_delete_jfae,
	.unlocked_ioctl = uburma_jfae_ioctl,
	.fasync = uburma_jfae_fasync,
};

static void uburma_async_event_callback(struct ubcore_event *event,
					struct ubcore_event_handler *handler)
{
	struct uburma_jfae_uobj *jfae =
		container_of(handler, struct uburma_jfae_uobj, event_handler);
	struct uburma_jfe_event *ev;
	unsigned long flags;
	bool enqueued = false;

	if (WARN_ON(IS_ERR_OR_NULL(jfae)))
		return;

	/*
	 * Dispatched on the ubcore event workqueue (process context), so the
	 * wake_up below runs directly. event is freed once this returns, so
	 * capture port_id / event_type into ev now.
	 */
	ev = kzalloc(sizeof(struct uburma_jfe_event), GFP_ATOMIC);
	if (!ev)
		return;
	ev->event_data = event->element.port_id;
	ev->event_type = event->event_type;
	ev->counter = NULL;
	ev->event_data_free_fn = NULL;
	INIT_LIST_HEAD(&ev->node);
	INIT_LIST_HEAD(&ev->obj_node);

	spin_lock_irqsave(&jfae->jfe.lock, flags);
	if (!jfae->jfe.deleting) {
		list_add_tail(&ev->node, &jfae->jfe.event_list);
		enqueued = true;
	}
	spin_unlock_irqrestore(&jfae->jfe.lock, flags);

	if (!enqueued) {
		kfree(ev);
		return;
	}

	if (jfae->jfe.async_queue)
		kill_fasync(&jfae->jfe.async_queue, SIGIO, POLL_IN);
	wake_up_interruptible(&jfae->jfe.poll_wait);
}

static inline void
uburma_init_jfae_handler(struct ubcore_event_handler *handler)
{
	INIT_LIST_HEAD(&handler->node);
	handler->event_callback = uburma_async_event_callback;
}

void uburma_init_jfae(struct uburma_jfae_uobj *jfae,
		      struct ubcore_device *ubc_dev)
{
	uburma_init_jfe(&jfae->jfe);
	uburma_init_jfae_handler(&jfae->event_handler);
	ubcore_register_event_handler(ubc_dev, &jfae->event_handler);
	jfae->dev = ubc_dev;
}

void uburma_release_comp_event(struct uburma_jfce_uobj *jfce,
			       struct list_head *event_list)
{
	struct uburma_jfe *jfe = &jfce->jfe;
	struct uburma_jfe_event *event, *tmp;

	spin_lock_irq(&jfe->lock);
	while (!list_empty(event_list)) {
		uint32_t n = 0;

		list_for_each_entry_safe(event, tmp, event_list, obj_node) {
			list_del(&event->obj_node);
			list_del(&event->node);
			kfree(event);
			if (++n >= UBURMA_RELEASE_EVENT_BATCH)
				break;
		}
		spin_unlock_irq(&jfe->lock);
		cond_resched();
		spin_lock_irq(&jfe->lock);
	}
	spin_unlock_irq(&jfe->lock);
}

void uburma_release_async_event(struct uburma_file *ufile,
				struct list_head *event_list)
{
	struct uburma_jfae_uobj *jfae = ufile->ucontext->jfae;
	struct uburma_jfe *jfe = &jfae->jfe;
	struct uburma_jfe_event *event, *tmp;

	spin_lock_irq(&jfe->lock);
	while (!list_empty(event_list)) {
		uint32_t n = 0;

		list_for_each_entry_safe(event, tmp, event_list, obj_node) {
			list_del(&event->obj_node);
			list_del(&event->node);
			kfree(event);
			if (++n >= UBURMA_RELEASE_EVENT_BATCH)
				break;
		}
		spin_unlock_irq(&jfe->lock);
		cond_resched();
		spin_lock_irq(&jfe->lock);
	}
	spin_unlock_irq(&jfe->lock);
	uburma_put_jfae(ufile);
}

int uburma_get_jfae(struct uburma_file *ufile)
{
	struct uburma_jfae_uobj *jfae;

	if (!ufile->ucontext) {
		uburma_log_err_rl("ucontext is NULL");
		return -ENODEV;
	}

	jfae = READ_ONCE(ufile->ucontext->jfae);
	if (IS_ERR_OR_NULL(jfae)) {
		uburma_log_err_rl("Failed to get jfae");
		return -EINVAL;
	}

	if (READ_ONCE(jfae->jfe.deleting))
		return -ENODEV;

	uobj_get(&jfae->uobj);
	return 0;
}

void uburma_put_jfae(struct uburma_file *ufile)
{
	struct uburma_jfae_uobj *jfae;

	if (!ufile->ucontext)
		return;

	jfae = READ_ONCE(ufile->ucontext->jfae);
	if (IS_ERR_OR_NULL(jfae))
		return;

	uobj_put(&jfae->uobj);
}

void uburma_put_ucontext_jfae(struct ubcore_ucontext *ucontext)
{
	struct uburma_uobj *jfae;

	if (!ucontext)
		return;

	jfae = ucontext->jfae;
	ucontext->jfae = NULL;
	if (!IS_ERR_OR_NULL(jfae))
		uobj_put(jfae);
}

static void uburma_flush_notifier(struct uburma_uobj *uobj,
				  struct uburma_file *file)
{
	struct uburma_notifier_uobj *notifier =
		container_of(uobj, struct uburma_notifier_uobj, uobj);
	int incomplete_cnt;
	uint32_t event_cnt;
	struct uburma_jfe_event *event = NULL;
	struct list_head event_list;
	struct list_head *p, *next;
	struct uburma_notify_event *notify;

	INIT_LIST_HEAD(&event_list);
	while ((incomplete_cnt = atomic_read(&notifier->incomplete_cnt)) > 0) {
		if (notifier->jfe.deleting)
			break;

		event_cnt = uburma_read_jfe_event(&notifier->jfe,
						  (uint32_t)incomplete_cnt,
						  &event_list);
		if (event_cnt == 0) {
			wait_event(notifier->jfe.poll_wait,
				   (!list_empty(&notifier->jfe.event_list) ||
				    notifier->jfe.deleting ||
				    atomic_read(&notifier->incomplete_cnt) == 0));
			continue;
		}
		atomic_sub(event_cnt, &notifier->incomplete_cnt);
		list_for_each_safe(p, next, &event_list) {
			event = list_entry(p, struct uburma_jfe_event, node);
			notify = (struct uburma_notify_event *)(uintptr_t)
					 event->event_data;
			if (notify->notify.status == 0) {
				if (notify->notify.type ==
				    UBURMA_IMPORT_JETTY_NOTIFY)
					uburma_unimport_jetty(
						file, false,
						notify->tjetty_handle);
				else
					uburma_unbind_jetty(
						file, false,
						notify->jetty_handle,
						notify->tjetty_handle);
			}
			kfree((struct uburma_notify_event *)(uintptr_t)
				      event->event_data);
			list_del(p);
			kfree(event);
		}
	}
}

static int uburma_delete_notifier(struct inode *inode, struct file *filp)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_file *ufile;

	if (!uobj)
		return 0;

	/* Delayed-free fast path: the file async cleanup owns the uobj
	 * removal, only drop the fops ref paired with alloc_commit. Must
	 * not dereference uobj->ufile, cleanup may be detaching it. */
	if (atomic_read(&uobj->async_owned)) {
		uobj_put(uobj);
		return 0;
	}

	ufile = uobj->ufile;
	if (!ufile) {
		/* cleanup done, only put fops ref paired with alloc_commit */
		uobj_put(uobj);
		return 0;
	}

	down_write(&ufile->ucontext_rwsem);
	/* Re-check under the write lock, see uburma_delete_jfce(). */
	if (atomic_read(&uobj->async_owned)) {
		up_write(&ufile->ucontext_rwsem);
		uobj_put(uobj);
		return 0;
	}
	if (!uobj->ufile) {
		up_write(&ufile->ucontext_rwsem);
		uobj_put(uobj);
		return 0;
	}
	uobj_get(uobj);
	uburma_flush_notifier(uobj, ufile);

	/* call uburma_hot_unplug_notifier when cleanup is not going on */
	uburma_close_uobj_fd(filp);
	uobj->ufile = NULL;
	uobj_put(uobj);
	up_write(&ufile->ucontext_rwsem);
	kref_put(&ufile->ref, uburma_release_file);

	return 0;
}

static __poll_t uburma_notifier_poll(struct file *filp,
				     struct poll_table_struct *wait)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_notifier_uobj *notifier =
		container_of(uobj, struct uburma_notifier_uobj, uobj);

	return uburma_jfe_poll(&notifier->jfe, filp, wait);
}

static int uburma_wait_notify(struct uburma_notifier_uobj *notifier,
			      struct file *filp, struct uburma_cmd_hdr *hdr)
{
	struct uburma_cmd_wait_notify arg = { 0 };
	struct list_head event_list;
	struct uburma_jfe_event *event = NULL;
	uint32_t event_cnt, max_event_cnt;
	uint32_t i = 0;
	struct list_head *p, *next;
	int ret;

	ret = uburma_event_tlv_parse(hdr, &arg);
	if (ret != 0)
		return -EFAULT;

	max_event_cnt =
		(arg.in.cnt < MAX_NOTIFY_CNT ? arg.in.cnt : MAX_NOTIFY_CNT);
	INIT_LIST_HEAD(&event_list);
	if (arg.in.timeout <= 0) {
		ret = uburma_wait_event(&notifier->jfe,
					(filp->f_flags & O_NONBLOCK) |
						(arg.in.timeout == 0),
					max_event_cnt, &event_cnt, &event_list);
	} else {
		ret = uburma_wait_event_timeout(
			&notifier->jfe, msecs_to_jiffies(arg.in.timeout),
			max_event_cnt, &event_cnt, &event_list);
	}

	if (ret < 0 && ret != -EAGAIN) {
		uburma_log_err_rl("Failed to wait notify event");
		return ret;
	}

	arg.out.cnt = event_cnt;
	atomic_sub(event_cnt, &notifier->incomplete_cnt);
	list_for_each_safe(p, next, &event_list) {
		event = list_entry(p, struct uburma_jfe_event, node);
		arg.out.notify[i++] = ((struct uburma_notify_event *)(uintptr_t)
					       event->event_data)
					      ->notify;
		kfree((struct uburma_notify_event *)(uintptr_t)
			      event->event_data);
		list_del(p);
		kfree(event);
	}

	if (event_cnt > 0 && uburma_event_tlv_append(hdr, &arg) != 0)
		return -EFAULT;

	return 0;
}

static long uburma_notifier_ioctl(struct file *filp, unsigned int cmd,
				  unsigned long arg)
{
	struct uburma_cmd_hdr hdr;
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_notifier_uobj *notifier =
		container_of(uobj, struct uburma_notifier_uobj, uobj);
	int ret;

	if (cmd == UBURMA_CMD_WAIT_NOTIFY) {
		ret = (int)copy_from_user(&hdr, (struct uburma_cmd_hdr *)arg,
					  sizeof(struct uburma_cmd_hdr));
		if ((ret != 0) || (hdr.args_len > UBURMA_CMD_MAX_ARGS_SIZE) ||
		    (hdr.args_len == 0 || hdr.args_addr == 0 ||
		     hdr.command != UBURMA_EVENT_CMD_WAIT_NOTIFY)) {
			ret = -EINVAL;
		} else {
			ret = uburma_wait_notify(notifier, filp, &hdr);
		}
	} else {
		ret = -ENOIOCTLCMD;
	}

	return (long)ret;
}

static int uburma_notifier_fasync(int fd, struct file *filp, int on)
{
	struct uburma_uobj *uobj = filp->private_data;
	struct uburma_notifier_uobj *notifier =
		container_of(uobj, struct uburma_notifier_uobj, uobj);

	if (!uobj)
		return -EINVAL;
	return fasync_helper(fd, filp, on, &notifier->jfe.async_queue);
}

const struct file_operations uburma_notifier_fops = {
	.owner = THIS_MODULE,
	.poll = uburma_notifier_poll,
	.release = uburma_delete_notifier,
	.unlocked_ioctl = uburma_notifier_ioctl,
	.fasync = uburma_notifier_fasync,
};

struct uburma_notifier_uobj *uburma_get_notifier_uobj(int fd,
						      struct uburma_file *ufile)
{
	struct uburma_uobj *uobj;
	struct uburma_notifier_uobj *notifier;

	if (fd < 0)
		return ERR_PTR(-ENOENT);

	uobj = uobj_get_read(UOBJ_CLASS_NOTIFIER, fd, ufile);
	if (IS_ERR_OR_NULL(uobj)) {
		uburma_log_err_rl("get notifier uobj fail with fd %d\n", fd);
		return (void *)uobj;
	}
	/* Flush resolves pending handles in the notifier owner's IDR. */
	if (uobj->ufile != ufile) {
		uobj_put_read(uobj);
		return ERR_PTR(-EINVAL);
	}

	notifier = container_of(uobj, struct uburma_notifier_uobj, uobj);
	uobj_get(uobj); // To keep the event file until notifier destroy.
	uobj_put_read(uobj);
	return notifier;
}
