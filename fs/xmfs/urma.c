// SPDX-License-Identifier: GPL-2.0-only
#include "xmfs_i.h"

#include <linux/highmem.h>
#include <linux/uaccess.h>

#ifdef CONFIG_XMFS_FS_URMA

#include <ub/urma/ubcore_types.h>
#include <ub/urma/ubcore_uapi.h>
#include <ub/urma/ubcore_api.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/completion.h>
#include <linux/atomic.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/interrupt.h>
#include <linux/cacheflush.h>
#include <linux/highmem.h>

static struct ubcore_device *g_urma_dev[10];
static char g_dev_name[100];

enum xmfs_urma_status {
	URMA_ISSUING = 1,
	URMA_COMPLETE,
	URMA_ERROR,
};

struct wr_status {
	int magic;
	refcount_t refs;
	int ret;
	int ops;
	int slot;
	enum xmfs_urma_status status;
	struct completion done;
	/* Set for a posted read that must not sleep in the issuer. */
	void (*done_fn)(void *data, int err);
	void *done_data;
	struct ubcore_jfs_wr *wr;
};

#define XMFS_ACCESS_LOCAL_ONLY 0x1
#define XMFS_ACCESS_READ (0x1 << 1)
#define XMFS_ACCESS_WRITE (0x1 << 2)
#define XMFS_ACCESS_ATOMIC (0x1 << 3)

#define XMFS_DEPTH 1024
#define XMFS_POST_RETRY_CNT 100

static int xmfs_host_send(struct xmfs_sb_info *sbi, struct ubcore_cr *cr);
static int xmfs_host_recv(struct xmfs_sb_info *sbi, struct ubcore_cr *cr);

static void xmfs_wrs_get(struct wr_status *wrs)
{
	refcount_inc(&wrs->refs);
}

static void xmfs_wrs_put(struct wr_status **wrs)
{
	if (refcount_dec_and_test(&(*wrs)->refs)) {
		kfree(*wrs);
		*wrs = NULL;
	}
}

static int xmfs_add_udma_device(struct ubcore_device *ubc_dev)
{
	xmfs_info(NULL, "add device %p %s %p %p %d", ubc_dev, ubc_dev->dev_name,
		  ubc_dev->ops->register_seg, ubc_dev->ops->unregister_seg,
		  IS_ERR_OR_NULL(ubc_dev->eid_table.eid_entries));
	xmfs_info(NULL, "hooks check %p %p %p", ubc_dev->ops->import_jetty,
		  ubc_dev->ops->import_jetty_ex, ubc_dev->ops->import_seg);
	if (!ubc_dev) {
		xmfs_error(NULL,
			   "Param ubc_dev is null, add udma device fail.");
		return -EINVAL;
	}

	if (strcmp(ubc_dev->dev_name, g_dev_name) == 0) {
		xmfs_info(NULL, "find udma dev %s", ubc_dev->dev_name);
		g_urma_dev[0] = ubc_dev;
		xmfs_error(NULL, "--------->g_urma_dev set");
	}
	return 0;
}

static void xmfs_remove_udma_device(struct ubcore_device *ubc_dev,
				    void *client_ctx)
{
	xmfs_error(NULL, "ubma device removed %s, all in-flight ops will fail",
		   ubc_dev->dev_name);
}

static int xmfs_urma_pool_init(struct xmfs_urma_pool *pool, void *base,
			       size_t total_size, size_t slot_size)
{
	pool->base = base;
	pool->total_size = total_size;
	pool->slot_size = slot_size;

	if (slot_size == PAGE_SIZE)
		pool->nr_slots = total_size / slot_size;
	else
		pool->nr_slots = XMFS_DEPTH;
	pool->free_slots = pool->nr_slots;
	pool->bitmap = bitmap_zalloc(pool->nr_slots, GFP_KERNEL);
	if (!pool->bitmap)
		return -ENOMEM;
	xmfs_info(NULL, "pool init nr %d slot_size %ld total %ld",
		  pool->nr_slots, pool->slot_size, pool->total_size);
	spin_lock_init(&pool->lock);
	init_waitqueue_head(&pool->waitq);

	return 0;
}

static void xmfs_urma_pool_destroy(struct xmfs_urma_pool *pool)
{
	bitmap_free(pool->bitmap);
}

static void xmfs_urma_stop_one_poller(struct task_struct **poller)
{
	struct task_struct *t;

	if (!poller || !*poller || IS_ERR(*poller))
		return;
	t = *poller;
	*poller = NULL;
	kthread_stop(t);
}

void xmfs_urma_stop_pollers(struct xmfs_sb_info *sbi)
{
	int i;

	if (!sbi)
		return;
	for (i = 0; i < XMFS_POLLER_COUNT; i++)
		xmfs_urma_stop_one_poller(&sbi->urma_cfg.poller[i]);
	xmfs_urma_stop_one_poller(&sbi->urma_cfg.send_poller);
	xmfs_urma_stop_one_poller(&sbi->urma_cfg.recv_poller);
}

void xmfs_urma_unregister(struct xmfs_sb_info *sbi)
{
	if (!sbi)
		return;
	xmfs_urma_stop_pollers(sbi);
	for (int i = 0; i < XMFS_JETTY_COUNT; i++)
		if (sbi->urma_cfg.jetty[i])
			ubcore_delete_jetty(sbi->urma_cfg.jetty[i]);
	if (sbi->urma_cfg.jfr)
		ubcore_delete_jfr(sbi->urma_cfg.jfr);
	for (int i = 0; i < XMFS_POLLER_COUNT; i++) {
		if (sbi->urma_cfg.jfc[i])
			ubcore_delete_jfc(sbi->urma_cfg.jfc[i]);
	}
	if (sbi->urma_cfg.staging_seg)
		ubcore_unregister_seg(sbi->urma_cfg.staging_seg);
	if (sbi->urma_cfg.local_seg)
		ubcore_unregister_seg(sbi->urma_cfg.local_seg);
	if (sbi->urma_cfg.urma_local_va)
		vfree(sbi->urma_cfg.urma_local_va);
	if (sbi->urma_cfg.ubc_dev)
		ubcore_unregister_client(&sbi->urma_cfg.ubc_client);
	xmfs_urma_pool_destroy(&sbi->urma_cfg.pool);
	xmfs_urma_pool_destroy(&sbi->urma_cfg.send_pool);
	if (sbi->urma_cfg.send_jetty)
		ubcore_delete_jetty(sbi->urma_cfg.send_jetty);
	if (sbi->urma_cfg.send_jfr)
		ubcore_delete_jfr(sbi->urma_cfg.send_jfr);
	if (sbi->urma_cfg.send_jfc)
		ubcore_delete_jfc(sbi->urma_cfg.send_jfc);
	if (sbi->urma_cfg.recv_jfc)
		ubcore_delete_jfc(sbi->urma_cfg.recv_jfc);
	if (sbi->urma_cfg.send_seg)
		ubcore_unregister_seg(sbi->urma_cfg.send_seg);
	if (sbi->urma_cfg.recv_seg)
		ubcore_unregister_seg(sbi->urma_cfg.recv_seg);
	if (sbi->urma_cfg.recv_buf)
		vfree(sbi->urma_cfg.recv_buf);
	if (sbi->urma_cfg.send_buf)
		vfree(sbi->urma_cfg.send_buf);
	xa_destroy(&sbi->urma_cfg.grant_waits);
}

static void *urma_pool_acquire(struct xmfs_urma_pool *pool, u32 *slot)
{
	unsigned long flags;
	u32 idx;
	int ret;

	for (;;) {
		spin_lock_irqsave(&pool->lock, flags);

		idx = find_first_zero_bit(pool->bitmap, pool->nr_slots);

		if (idx < pool->nr_slots) {
			__set_bit(idx, pool->bitmap);
			pool->free_slots--;
			spin_unlock_irqrestore(&pool->lock, flags);

			if (slot)
				*slot = idx;
			return pool->base + idx * pool->slot_size;
		}

		spin_unlock_irqrestore(&pool->lock, flags);

		ret = wait_event_interruptible_timeout(pool->waitq,
						       READ_ONCE(pool->free_slots) >=
							       1,
						       msecs_to_jiffies(25000));
		if (ret <= 0)
			return NULL;
	}

	return NULL;
}

void *urma_pool_acquire_nslots(struct xmfs_urma_pool *pool, int nr, u32 *slots)
{
	unsigned long flags;
	unsigned long idx;
	int i;
	int ret;

	if (unlikely(nr <= 0 || nr > pool->nr_slots))
		return NULL;

	/*
	 * Callers treat return as contiguous nr*slot_size (get_meta one RDMA
	 * len=size; writers use base+p*PAGE_SIZE). Allocate a contiguous run.
	 */
	for (;;) {
		spin_lock_irqsave(&pool->lock, flags);

		if (pool->free_slots < nr)
			goto retry;

		idx = bitmap_find_next_zero_area(pool->bitmap, pool->nr_slots,
						 0, nr, 0);
		if (idx >= pool->nr_slots)
			goto retry;

		for (i = 0; i < nr; i++) {
			__set_bit(idx + i, pool->bitmap);
			slots[i] = idx + i;
		}
		pool->free_slots -= nr;

		spin_unlock_irqrestore(&pool->lock, flags);
		return pool->base + idx * pool->slot_size;

retry:
		spin_unlock_irqrestore(&pool->lock, flags);

		ret = wait_event_interruptible_timeout(
			pool->waitq, READ_ONCE(pool->free_slots) >= nr,
			msecs_to_jiffies(25000));
		if (ret <= 0)
			return NULL;
	}
}

void *urma_pool_acquire_nslots_nowait(struct xmfs_urma_pool *pool, int nr,
				      u32 *slots)
{
	unsigned long flags;
	unsigned long idx;
	int i;

	if (unlikely(nr <= 0 || nr > pool->nr_slots))
		return NULL;

	spin_lock_irqsave(&pool->lock, flags);
	if (pool->free_slots < nr)
		goto miss;
	idx = bitmap_find_next_zero_area(pool->bitmap, pool->nr_slots, 0, nr,
					 0);
	if (idx >= pool->nr_slots)
		goto miss;
	for (i = 0; i < nr; i++) {
		__set_bit(idx + i, pool->bitmap);
		slots[i] = idx + i;
	}
	pool->free_slots -= nr;
	spin_unlock_irqrestore(&pool->lock, flags);
	return pool->base + idx * pool->slot_size;

miss:
	spin_unlock_irqrestore(&pool->lock, flags);
	return NULL;
}

void urma_pool_release_nslots(struct xmfs_urma_pool *pool, int nr,
			      const u32 *slots)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&pool->lock, flags);

	for (i = 0; i < nr; i++) {
		WARN_ON(!test_bit(slots[i], pool->bitmap));
		__clear_bit(slots[i], pool->bitmap);
	}

	pool->free_slots += nr;

	spin_unlock_irqrestore(&pool->lock, flags);

	wake_up_all(&pool->waitq);
}

void urma_pool_release(struct xmfs_urma_pool *pool, u32 slot)
{
	unsigned long flags;

	if (WARN_ON(slot >= pool->nr_slots || slot < 0))
		return;

	spin_lock_irqsave(&pool->lock, flags);

	if (!test_bit(slot, pool->bitmap))
		xmfs_info(NULL, "err release find bit %d empty", slot);

	__clear_bit(slot, pool->bitmap);
	pool->free_slots++;
	spin_unlock_irqrestore(&pool->lock, flags);

	wake_up(&pool->waitq);
}

static void *xmfs_get_recv_buf(struct xmfs_sb_info *sbi, int idx)
{
	return (char *)sbi->urma_cfg.recv_buf +
	       idx * sizeof(struct xmfs_rw_msg);
}

static int xmfs_post_recv(struct xmfs_sb_info *sbi, int idx)
{
	struct ubcore_jfr_wr *bad_wr = NULL;
	struct ubcore_jfr_wr wr = {};
	struct ubcore_sge sge = {};
	int ret;

	sge.addr = (u64)xmfs_get_recv_buf(sbi, idx);
	sge.len = sizeof(struct xmfs_rw_msg);
	sge.tseg = sbi->urma_cfg.recv_seg;

	wr.src.sge = &sge;
	wr.src.num_sge = 1;
	wr.user_ctx = idx;
	wr.next = NULL;

	ret = ubcore_post_jetty_recv_wr(sbi->urma_cfg.send_jetty, &wr, &bad_wr);
	if (ret)
		xmfs_info(NULL, "err xmfs post recv buffer failed ret %d", ret);

	return ret;
}

static void xmfs_process_recv(struct xmfs_sb_info *sbi, struct ubcore_cr *cr)
{
	struct wr_status *wrs;

	if (cr->status != UBCORE_CR_SUCCESS) {
		xmfs_warning(sbi->sb,
			     "JFC receive completion failed: status %d opcode %d",
			     cr->status, cr->opcode);
		if (cr->status == UBCORE_CR_WR_FLUSH_ERR_DONE)
			return;
	}
	wrs = (struct wr_status *)(uintptr_t)cr->user_ctx;
	if (!virt_addr_valid(wrs)) {
		xmfs_info(NULL, "jfc callback got an invalid wrs %p", wrs);
		return;
	}
	if (!wrs || wrs->magic != XMFS_MAGIC) {
		xmfs_info(NULL,
			  "err cannot get a correct wrs during process recv %p",
			  wrs);
		return;
	}
	if (cr->status == UBCORE_CR_SUCCESS) {
		WRITE_ONCE(wrs->status, URMA_COMPLETE);
	} else {
		WRITE_ONCE(wrs->status, URMA_ERROR);
		wrs->ret = cr->status;
	}
	if (wrs->ops == XMFS_URMA_SEND)
		xmfs_info(NULL, "err slave send jfc callback");

	if (wrs->ops == XMFS_URMA_WRITE && wrs->slot != -1) {
		if (wrs->slot >= sbi->urma_cfg.pool.nr_slots || wrs->slot < 0)
			xmfs_info(NULL,
				  "err jfc process write got wrong slot %d %d",
				  wrs->slot, sbi->urma_cfg.pool.nr_slots);
		else
			urma_pool_release(&sbi->urma_cfg.pool, wrs->slot);
	}
	if (wrs->done_fn) {
		struct ubcore_jfs_wr *own = wrs->wr;
		int st = wrs->status == URMA_COMPLETE ? 0 : -EIO;

		wrs->done_fn(wrs->done_data, st);
		if (own) {
			kfree(own->rw.src.sge);
			kfree(own->rw.dst.sge);
			kfree(own);
		}
	}
	complete(&wrs->done);
	xmfs_wrs_put(&wrs);
}

static void __maybe_unused xmfs_jfc_callback(struct ubcore_jfc *jfc)
{
	struct ubcore_cr cr[8];

	if (!jfc)
		return;
	struct xmfs_sb_info *sbi = jfc->jfc_cfg.jfc_context;
	int ret, i;

	if (!jfc || !sbi || sbi->magic != XMFS_MAGIC)
		return;

	for (i = 0; i < XMFS_POLLER_COUNT; i++) {
		if (jfc == sbi->urma_cfg.jfc[i])
			break;
	}
	if (i == XMFS_POLLER_COUNT) {
		xmfs_error(NULL, "err foreign jfc cr, drop it");
		ubcore_rearm_jfc(jfc, false);
		return;
	}

	do {
		ret = ubcore_poll_jfc(jfc, 1, cr);
		if (ret < 0) {
			xmfs_info(NULL, "err jfc poll failed %d", ret);
			break;
		}

		for (i = 0; i < ret; i++)
			xmfs_process_recv(sbi, &cr[i]);
	} while (ret > 0 && jfc && sbi && sbi->magic == XMFS_MAGIC);

	ret = ubcore_rearm_jfc(jfc, false);
	if (ret < 0)
		xmfs_info(NULL, "err jfc rearm failed %d", ret);
}

static void xmfs_poller_backoff(unsigned int delay_us)
{
	ktime_t deadline;

	if (delay_us == 0) {
		cpu_relax();
		return;
	}
	if (delay_us < XMFS_POLLER_BACKOFF_SPIN_MAX) {
		deadline = ktime_add_us(ktime_get(), delay_us);
		while (ktime_before(ktime_get(), deadline))
			cpu_relax();
		return;
	}
	usleep_range(delay_us, delay_us + delay_us / 4);
}

static int xmfs_poller_loop(struct ubcore_jfc *jfc,
			    void (*handle)(struct xmfs_sb_info *sbi,
					   struct ubcore_cr *cr))
{
	struct xmfs_sb_info *sbi;
	unsigned int delay = 0;
	struct ubcore_cr cr;
	int ret;

	if (!jfc)
		return 0;
	sbi = jfc->jfc_cfg.jfc_context;

	while (!kthread_should_stop()) {
		if (!sbi || sbi->magic != XMFS_MAGIC) {
			/*
			 * Teardown clears magic before kthread_stop(); do not
			 * return early or kthread_stop() UAF on a dead task.
			 */
			schedule_timeout_interruptible(msecs_to_jiffies(10));
			continue;
		}
		ret = ubcore_poll_jfc(jfc, 1, &cr);
		if (ret > 0) {
			handle(sbi, &cr);
			delay = 0;
			continue;
		}
		if (ret < 0)
			xmfs_info(NULL, "err poller poll failed %d", ret);
		xmfs_poller_backoff(delay);
		if (delay == 0)
			delay = XMFS_POLLER_DELAY_MIN;
		else
			delay = min(delay * 2, (unsigned int)XMFS_POLLER_DELAY_MAX);
	}
	return 0;
}

static void xmfs_data_cr(struct xmfs_sb_info *sbi, struct ubcore_cr *cr)
{
	xmfs_process_recv(sbi, cr);
}

static int xmfs_data_poller_fn(void *data)
{
	return xmfs_poller_loop(data, xmfs_data_cr);
}

static void xmfs_send_cr(struct xmfs_sb_info *sbi, struct ubcore_cr *cr)
{
	xmfs_host_send(sbi, cr);
}

static void xmfs_recv_cr(struct xmfs_sb_info *sbi, struct ubcore_cr *cr)
{
	xmfs_host_recv(sbi, cr);
}

static int xmfs_send_poller_fn(void *data)
{
	return xmfs_poller_loop(data, xmfs_send_cr);
}

static int xmfs_recv_poller_fn(void *data)
{
	return xmfs_poller_loop(data, xmfs_recv_cr);
}

static int xmfs_host_send(struct xmfs_sb_info *sbi, struct ubcore_cr *cr)
{
	u32 idx;

	idx = (u32)cr->user_ctx;
	if (cr->status != UBCORE_CR_SUCCESS)
		xmfs_warning(sbi->sb,
			     "send completion failed: node %d status %d index %d",
			     sbi->id, cr->status, idx);
	if (cr->status == UBCORE_CR_WR_FLUSH_ERR_DONE)
		return 0;

	urma_pool_release(&sbi->urma_cfg.send_pool, idx);
	return 0;
}

/*
 * udma_k_set_sqe() loads tjetty->vtpn with the SQ spinlock held.
 * A NULL tjetty or vtpn oopses there and the lock is never dropped,
 * so every later post hard-lockups in udma_post_sq_wr.
 */
static struct ubcore_tjetty *xmfs_send_tjetty(struct xmfs_sb_info *sbi, int id)
{
	struct ubcore_tjetty *tjetty;

	if (!sbi || !sbi->urma_cfg.send_jetty || !sbi->urma_cfg.send_seg)
		return NULL;
	if (id < 0 || id >= XMFS_MAX_NODES)
		return NULL;
	tjetty = sbi->urma_cfg.send_tjettys[id];
	if (!tjetty || !tjetty->vtpn)
		return NULL;
	return tjetty;
}

static void xmfs_host_reply_worker(struct work_struct *work)
{
	struct xmfs_send_work *sw =
		container_of(work, struct xmfs_send_work, work);
	struct xmfs_rw_msg grant = sw->grant;
	struct xmfs_rw_msg *buf;
	struct xmfs_sb_info *sbi = sw->sbi;
	struct ubcore_jfs_wr *bad_send_wr = NULL;
	struct ubcore_jfs_wr send_wr = {};
	struct ubcore_sge sge = {};
	struct ubcore_tjetty *tjetty;
	int slot, ret;

	tjetty = xmfs_send_tjetty(sbi, grant.slave_id);
	if (!tjetty) {
		xmfs_error(sbi->sb,
			   "drop send reply: slave %d has no send tjetty",
			   grant.slave_id);
		kfree(sw);
		return;
	}

	buf = (struct xmfs_rw_msg *)urma_pool_acquire(&sbi->urma_cfg.send_pool,
						      &slot);
	if (!buf) {
		xmfs_info(NULL, "cannot get the buf during host process recv");
		kfree(sw);
		return;
	}
	memcpy(buf, &grant, sizeof(struct xmfs_rw_msg));

	sge.addr = (u64)buf;
	sge.len = sizeof(grant);
	sge.tseg = sbi->urma_cfg.send_seg;

	send_wr.opcode = UBCORE_OPC_SEND;
	send_wr.tjetty = tjetty;
	send_wr.send.src.sge = &sge;
	send_wr.send.src.num_sge = 1;
	send_wr.user_ctx = slot;
	send_wr.flag.value = 0;
	send_wr.flag.bs.complete_enable = 1;
	send_wr.next = NULL;

	ret = ubcore_post_jetty_send_wr(sbi->urma_cfg.send_jetty, &send_wr,
					&bad_send_wr);
	if (ret) {
		urma_pool_release(&sbi->urma_cfg.send_pool, slot);
		xmfs_info(NULL, "err host send post err %d", ret);
	}
	kfree(sw);
}

/*
 * A pure attribute touch-up (no ATTR_SIZE) is fire-and-forget on the
 * Slave side (see xmfs_slave_setattr()), so xmfs_host_handle_urma_request()
 * never populates a grant for it and no reply should be sent; a size
 * change does need one, to hand back the log slot it reserved.
 */
struct xmfs_recv_work {
	struct work_struct work;
	struct xmfs_sb_info *sbi;
	struct xmfs_rw_msg req;
};

static void xmfs_alloc_worker(struct work_struct *work)
{
	struct xmfs_send_work *sw;
	struct xmfs_recv_work *rw =
		container_of(work, struct xmfs_recv_work, work);
	struct xmfs_data_reserve_result dr = {};
	struct xmfs_rw_msg grant = {};
	int err;

	grant.request_id = rw->req.request_id;
	grant.slave_id = rw->req.slave_id;
	grant.ops = rw->req.ops;
	grant.target_node = rw->sbi->id;
	if (xmfs_quiesce_wait(rw->sbi)) {
		grant.type = MSG_RW_ERROR;
	} else {
		err = xmfs_reserve_local_data(rw->sbi, rw->req.data_pages, &dr);
		if (err) {
			grant.type = MSG_RW_ERROR;
		} else {
			grant.type = MSG_RW_ALLOC_GRANT;
			grant.extent_count = dr.extent_count;
			grant.allocated_pages = dr.allocated_pages;
			grant.remaining_pages = dr.remaining_pages;
			memcpy(grant.extents, dr.extents, sizeof(grant.extents));
		}
	}
	sw = kmalloc(sizeof(*sw), GFP_KERNEL);
	if (sw) {
		sw->grant = grant;
		sw->sbi = rw->sbi;
		INIT_WORK(&sw->work, xmfs_host_reply_worker);
		queue_work(rw->sbi->send_wq, &sw->work);
	}
	kfree(rw);
}

static void xmfs_peer_join_worker(struct work_struct *work)
{
	struct xmfs_recv_work *rw =
		container_of(work, struct xmfs_recv_work, work);
	struct mount_msg_info *mm;
	u32 node = rw->req.target_node;

	if (node >= XMFS_MAX_NODES)
		goto out;
	if (rw->sbi->mode == XMFS_SHARED_MEM_MODE) {
		mm = get_mnt_msg(rw->sbi);
		if (mm && mm->pubs[node].pool_va)
			xmfs_import_peer(rw->sbi, &mm->pubs[node]);
		put_mnt_msg(rw->sbi, mm);
		goto out;
	}
	mm = kmalloc(sizeof(*mm), GFP_KERNEL);
	if (mm && !get_mnt_msg_and_copy(rw->sbi, mm) &&
	    mm->pubs[node].pool_va)
		xmfs_import_peer(rw->sbi, &mm->pubs[node]);
	kfree(mm);
out:
	kfree(rw);
}

static bool xmfs_setattr_req_needs_reply(struct xmfs_rw_msg *req)
{
	struct iattr *attr = (struct iattr *)req->name;

	return req->ops == XMFS_SETATTR && (attr->ia_valid & ATTR_SIZE);
}

static int xmfs_host_recv(struct xmfs_sb_info *sbi, struct ubcore_cr *cr)
{
	struct xmfs_rw_msg *req;
	struct xmfs_rw_msg grant;
	struct xmfs_recv_work *rw;
	struct xmfs_send_work *sw;
	struct xmfs_grant_wait *gw;
	u32 idx;
	int slave_id;
	bool setattr_needs_reply;

	if (cr->status != UBCORE_CR_SUCCESS) {
		idx = (u32)cr->user_ctx;
		xmfs_warning(sbi->sb,
			     "receive completion failed: node %d status %d opcode %d index %d",
			     sbi->id, cr->status, cr->opcode, idx);
		xmfs_post_recv(sbi, idx);
		return -EINVAL;
	}

	idx = (u32)cr->user_ctx;
	if (idx >= XMFS_DEPTH || idx < 0) {
		xmfs_info(NULL, "err recv idx %d is not correct", idx);
		return -EINVAL;
	}
	req = (struct xmfs_rw_msg *)xmfs_get_recv_buf(sbi, idx);
	/*
	 * A spill reply (GRANT / ERROR) comes back with slave_id 0,
	 * because the host put its own id in the ALLOC_REQUEST. Host
	 * never imports send_tjettys[0]. Treating the reply as a new
	 * request posts a SEND at that NULL tjetty.
	 */
	if (req->type == MSG_RW_GRANT || req->type == MSG_RW_ALLOC_GRANT ||
	    req->type == MSG_RW_ERROR || req->type == MSG_RW_COMPLETE) {
		memcpy(&grant, req, sizeof(grant));
		xmfs_post_recv(sbi, idx);
		gw = xa_load(&sbi->urma_cfg.grant_waits, grant.request_id);
		if (gw) {
			memcpy(&gw->grant, &grant, sizeof(gw->grant));
			complete(&gw->done);
		} else {
			xmfs_error(NULL, "err cannot get the grant wait %ld",
				   grant.request_id);
		}
		return 0;
	}
	if (req->type == MSG_RW_ALLOC_REQUEST ||
	    req->type == MSG_PEER_JOIN) {
		rw = kmalloc(sizeof(*rw), GFP_ATOMIC);
		if (!rw) {
			xmfs_post_recv(sbi, idx);
			return 0;
		}
		rw->sbi = sbi;
		memcpy(&rw->req, req, sizeof(rw->req));
		xmfs_post_recv(sbi, idx);
		if (rw->req.type == MSG_RW_ALLOC_REQUEST)
			INIT_WORK(&rw->work, xmfs_alloc_worker);
		else
			INIT_WORK(&rw->work, xmfs_peer_join_worker);
		queue_work(sbi->send_wq, &rw->work);
		return 0;
	}

	if (sbi->id == 0) {
		slave_id = req->slave_id;
		sw = kmalloc(sizeof(*sw), GFP_ATOMIC);
		if (!sw) {
			xmfs_post_recv(sbi, idx);
			return 0;
		}
		/*
		 * Must capture this before xmfs_host_handle_urma_request()/
		 * xmfs_post_recv() run, since req's backing buffer is
		 * reused once posted.
		 */
		setattr_needs_reply = xmfs_setattr_req_needs_reply(req);

		xmfs_host_handle_urma_request(sbi, slave_id, req, &sw->grant);
		sw->sbi = sbi;
		xmfs_post_recv(sbi, idx);
		if (req->ops == XMFS_SETATTR && !setattr_needs_reply) {
			kfree(sw);
			return 0;
		}

		INIT_WORK(&sw->work, xmfs_host_reply_worker);
		queue_work(sbi->send_wq, &sw->work);
	} else {
		if (req->ops == XMFS_GC) {
			xmfs_info(NULL, "slave receive gc req %d", req->status);
			if (req->status == 1) {
				sbi->gc_ctl.gc_running = true;
			} else if (req->status == 0) {
				sbi->gc_ctl.gc_running = false;
				wake_up_all(&sbi->gc_ctl.wait);
			} else if (req->status == 2) {
				sbi->gc_ctl.need_replay = true;
			}
			xmfs_post_recv(sbi, idx);
			return 0;
		}

		memcpy(&grant, req, sizeof(struct xmfs_rw_msg));
		xmfs_post_recv(sbi, idx);
		gw = xa_load(&sbi->urma_cfg.grant_waits, grant.request_id);
		if (gw) {
			memcpy(&gw->grant, &grant, sizeof(struct xmfs_rw_msg));
			complete(&gw->done);
		} else {
			xmfs_error(NULL, "err cannot get the grant wait %ld",
				   grant.request_id);
		}
	}

	return 0;
}

static void __maybe_unused xmfs_send_jfc_callback(struct ubcore_jfc *jfc)
{
	struct ubcore_cr cr[8];

	if (!jfc)
		return;
	struct xmfs_sb_info *sbi = jfc->jfc_cfg.jfc_context;
	int ret, i;

	if (!jfc || !sbi || sbi->magic != XMFS_MAGIC)
		return;

	if (jfc != sbi->urma_cfg.recv_jfc && jfc != sbi->urma_cfg.send_jfc) {
		xmfs_error(NULL, "err foreign send jfc cr, drop it");
		ubcore_rearm_jfc(jfc, false);
		return;
	}

	do {
		ret = ubcore_poll_jfc(jfc, 1, cr);
		if (ret < 0) {
			xmfs_info(NULL, "err jfc send poll failed %d", ret);
			break;
		}

		for (i = 0; i < ret; i++)
			xmfs_host_send(sbi, &cr[i]);
	} while (ret > 0 && jfc && sbi && sbi->magic == XMFS_MAGIC);

	ret = ubcore_rearm_jfc(jfc, false);
	if (ret < 0)
		xmfs_info(NULL, "err jfc recv rearm failed %d", ret);
}

static void __maybe_unused xmfs_recv_jfc_callback(struct ubcore_jfc *jfc)
{
	struct ubcore_cr cr[8];

	if (!jfc)
		return;
	struct xmfs_sb_info *sbi = jfc->jfc_cfg.jfc_context;
	int ret, i;

	if (!jfc || !sbi || sbi->magic != XMFS_MAGIC)
		return;

	if (jfc != sbi->urma_cfg.recv_jfc && jfc != sbi->urma_cfg.send_jfc) {
		xmfs_error(NULL, "err foreign recv jfc cr, drop it");
		ubcore_rearm_jfc(jfc, false);
		return;
	}
	do {
		ret = ubcore_poll_jfc(jfc, 1, cr);
		if (ret < 0) {
			xmfs_info(NULL, "err jfc recv poll failed %d", ret);
			break;
		}

		for (i = 0; i < ret; i++)
			xmfs_host_recv(sbi, &cr[i]);
	} while (ret > 0 && jfc && sbi && sbi->magic == XMFS_MAGIC);

	ret = ubcore_rearm_jfc(jfc, false);
	if (ret < 0)
		xmfs_info(NULL, "err jfc recv rearm failed %d", ret);
}

static u32 xmfs_local_eid_index(struct xmfs_sb_info *sbi);
static bool xmfs_pick_eid(struct ubcore_eid_info *eid_info, u32 cnt,
			  u32 want_index, union ubcore_eid *out,
			  u32 *used_index);
static int xmfs_urma_get_tp(struct xmfs_sb_info *sbi,
			    const union ubcore_eid *local_eid,
			    u64 peer_subnet, u64 peer_iface,
			    struct ubcore_tp_info *tpid_info);

static int xmfs_register_send_recv(struct xmfs_sb_info *sbi,
				   struct xmfs_fs_context *ctx)
{
	struct ubcore_seg_cfg seg_cfg = { 0 };
	union ubcore_reg_seg_flag seg_flag = { 0 };
	struct ubcore_target_seg *seg;
	struct ubcore_jfc_cfg jfc_cfg = { 0 };
	struct ubcore_jfc *jfc;
	struct ubcore_jfr_cfg jfr_cfg = { 0 };
	struct ubcore_jfr *jfr;
	struct ubcore_jetty *jetty;
	struct ubcore_jetty_cfg jetty_cfg = { 0 };
	struct ubcore_eid_info *eid_info;
	union ubcore_eid pub_eid;
	int cnt = 0;

	seg_flag.bs.token_policy = 0;
	if (ctx->debug)
		seg_flag.bs.access = XMFS_ACCESS_READ | XMFS_ACCESS_WRITE |
				     XMFS_ACCESS_ATOMIC |
				     XMFS_ACCESS_LOCAL_ONLY;
	else
		seg_flag.bs.access = XMFS_ACCESS_READ | XMFS_ACCESS_WRITE |
				     XMFS_ACCESS_ATOMIC;
	seg_flag.bs.cacheable = UBCORE_NON_CACHEABLE;

	sbi->urma_cfg.recv_buf =
		vzalloc(PAGE_ALIGN(XMFS_DEPTH * sizeof(struct xmfs_rw_msg)));
	if (!sbi->urma_cfg.recv_buf)
		return -ENOMEM;

	seg_cfg.va = (u64)sbi->urma_cfg.recv_buf;
	seg_cfg.len = PAGE_ALIGN(XMFS_DEPTH * sizeof(struct xmfs_rw_msg));
	seg_cfg.flag = seg_flag;

	seg = ubcore_register_seg(sbi->urma_cfg.ubc_dev, &seg_cfg, NULL);
	if (IS_ERR_OR_NULL(seg)) {
		xmfs_error(NULL,
			   "ubcore_register_seg failed during register recv");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.recv_seg = seg;

	seg_flag.bs.token_policy = 0;
	seg_flag.bs.access = XMFS_ACCESS_LOCAL_ONLY;
	seg_flag.bs.cacheable = UBCORE_NON_CACHEABLE;

	sbi->urma_cfg.send_buf =
		vzalloc(PAGE_ALIGN(XMFS_DEPTH * sizeof(struct xmfs_rw_msg)));
	if (!sbi->urma_cfg.send_buf)
		return -ENOMEM;

	seg_cfg.va = (u64)sbi->urma_cfg.send_buf;
	seg_cfg.len = PAGE_ALIGN(XMFS_DEPTH * sizeof(struct xmfs_rw_msg));
	seg_cfg.flag = seg_flag;
	xmfs_urma_pool_init(&sbi->urma_cfg.send_pool, (void *)seg_cfg.va,
			    seg_cfg.len, sizeof(struct xmfs_rw_msg));

	seg = ubcore_register_seg(sbi->urma_cfg.ubc_dev, &seg_cfg, NULL);
	if (IS_ERR_OR_NULL(seg)) {
		xmfs_error(NULL,
			   "ubcore_register_seg failed during register send");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.send_seg = seg;

	jfc_cfg.depth = XMFS_DEPTH;
	jfc_cfg.jfc_context = sbi;
	jfc = ubcore_create_jfc(sbi->urma_cfg.ubc_dev, &jfc_cfg,
				NULL, NULL, NULL);
	if (IS_ERR_OR_NULL(jfc)) {
		xmfs_error(NULL,
			   "ubcore_create_jfc failed during register recv");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.recv_jfc = jfc;

	jfc = ubcore_create_jfc(sbi->urma_cfg.ubc_dev, &jfc_cfg,
				NULL, NULL, NULL);
	if (IS_ERR_OR_NULL(jfc)) {
		xmfs_error(NULL,
			   "ubcore_create_jfc failed during register send");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.send_jfc = jfc;

	jfr_cfg.depth = XMFS_DEPTH;
	jfr_cfg.trans_mode = UBCORE_TP_RM;
	jfr_cfg.min_rnr_timer = (u8)19U;
	jfr_cfg.max_sge = 1;
	jfr_cfg.jfc = sbi->urma_cfg.recv_jfc;
	jfr = ubcore_create_jfr(sbi->urma_cfg.ubc_dev, &jfr_cfg, NULL, NULL);
	if (IS_ERR_OR_NULL(jfr)) {
		xmfs_error(NULL,
			   "ubcore_create_jfr failed during register send");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.send_jfr = jfr;

	jetty_cfg.trans_mode = UBCORE_TP_RM;
	jetty_cfg.eid_index = xmfs_local_eid_index(sbi);
	jetty_cfg.max_send_sge = 1;
	jetty_cfg.max_recv_sge = 1;
	jetty_cfg.rnr_retry = 7;
	jetty_cfg.min_rnr_timer = 20U;
	jetty_cfg.err_timeout = 20;
	jetty_cfg.jfs_depth = XMFS_DEPTH;
	jetty_cfg.jfr_depth = XMFS_DEPTH;
	jetty_cfg.send_jfc = sbi->urma_cfg.send_jfc;
	jetty_cfg.recv_jfc = sbi->urma_cfg.recv_jfc;
	jetty_cfg.jfr = jfr;
	jetty_cfg.flag.bs.share_jfr = 1;
	jetty = ubcore_create_jetty(sbi->urma_cfg.ubc_dev, &jetty_cfg, NULL,
				    NULL);
	if (IS_ERR_OR_NULL(jetty)) {
		xmfs_error(NULL,
			   "ubcore_create_jetty failed during register send");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.send_jetty = jetty;

	eid_info = ubcore_get_eid_list(sbi->urma_cfg.ubc_dev, &cnt);
	if (!eid_info) {
		xmfs_error(NULL,
			   "ubcore_get_eid_list failed during register send");
		return -EOPNOTSUPP;
	}
	if (!xmfs_pick_eid(eid_info, cnt, jetty_cfg.eid_index, &pub_eid,
			   NULL)) {
		ubcore_free_eid_list(eid_info);
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.send_info.urma_eid_subnet_prefix =
		pub_eid.in6.subnet_prefix;
	sbi->urma_cfg.send_info.urma_eid_interface_id =
		pub_eid.in6.interface_id;

	sbi->urma_cfg.send_info.urma_send_va =
		(u64)(uintptr_t)sbi->urma_cfg.send_buf;
	sbi->urma_cfg.send_info.urma_recv_va =
		(u64)(uintptr_t)sbi->urma_cfg.recv_buf;
	sbi->urma_cfg.send_info.urma_jetty_id = jetty->jetty_id.id;
	sbi->urma_cfg.send_info.urma_send_token_id =
		sbi->urma_cfg.send_seg->seg.token_id;
	sbi->urma_cfg.send_info.urma_recv_token_id =
		sbi->urma_cfg.recv_seg->seg.token_id;
	xmfs_info(NULL, "send info %lld %lld %lld %lld %d %d %d",
		  sbi->urma_cfg.send_info.urma_send_va,
		  sbi->urma_cfg.send_info.urma_recv_va,
		  sbi->urma_cfg.send_info.urma_eid_subnet_prefix,
		  sbi->urma_cfg.send_info.urma_eid_interface_id,
		  sbi->urma_cfg.send_info.urma_jetty_id,
		  sbi->urma_cfg.send_info.urma_send_token_id,
		  sbi->urma_cfg.send_info.urma_recv_token_id);

	ubcore_free_eid_list(eid_info);

	for (int i = 0; i < XMFS_DEPTH; i++)
		xmfs_post_recv(sbi, i);

	sbi->urma_cfg.recv_poller =
		kthread_run(xmfs_recv_poller_fn, sbi->urma_cfg.recv_jfc,
			    "xmfs-recv-poll");
	if (IS_ERR(sbi->urma_cfg.recv_poller)) {
		xmfs_error(NULL, "start recv poller failed");
		sbi->urma_cfg.recv_poller = NULL;
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.send_poller =
		kthread_run(xmfs_send_poller_fn, sbi->urma_cfg.send_jfc,
			    "xmfs-send-poll");
	if (IS_ERR(sbi->urma_cfg.send_poller)) {
		xmfs_error(NULL, "start send poller failed");
		sbi->urma_cfg.send_poller = NULL;
		return -EOPNOTSUPP;
	}

	return 0;
}

/*
 * Multi-node: both Host and Slave bind jetties to the primary EID
 * (eid_index 0). The old host=0 / slave=1 split only made sense for
 * same-NIC dual-EID bring-up and breaks get_tp_list across machines.
 */
static u32 xmfs_local_eid_index(struct xmfs_sb_info *sbi)
{
	/* Reserved for a future mount option; multi-node always uses 0. */
	(void)sbi;
	return 0;
}

/*
 * Pick the eid_info entry for want_index; on miss, fall back to the first
 * list entry and report which index we actually got (so jetty cfg and
 * get_tp_list stay consistent).
 */
static bool xmfs_pick_eid(struct ubcore_eid_info *eid_info, u32 cnt,
			  u32 want_index, union ubcore_eid *out,
			  u32 *used_index)
{
	u32 i;

	if (!eid_info || !cnt || !out)
		return false;
	for (i = 0; i < cnt; i++) {
		if (eid_info[i].eid_index == want_index) {
			*out = eid_info[i].eid;
			if (used_index)
				*used_index = eid_info[i].eid_index;
			return true;
		}
	}
	*out = eid_info[0].eid;
	if (used_index)
		*used_index = eid_info[0].eid_index;
	xmfs_info(NULL,
		  "eid_index %u not in list (cnt=%u), falling back to [%u]=%u",
		  want_index, cnt, 0, eid_info[0].eid_index);
	return true;
}

static int xmfs_urma_get_tp(struct xmfs_sb_info *sbi,
			    const union ubcore_eid *local_eid,
			    u64 peer_subnet, u64 peer_iface,
			    struct ubcore_tp_info *tpid_info)
{
	struct ubcore_get_tp_cfg tp_flag = {};
	u32 tp_cnt = 1;
	int err;

	tp_flag.flag.bs.ctp = 1;
	tp_flag.trans_mode = UBCORE_TP_RM;
	tp_flag.local_eid = *local_eid;
	tp_flag.peer_eid = *local_eid;
	tp_flag.peer_eid.in6.subnet_prefix = peer_subnet;
	tp_flag.peer_eid.in6.interface_id = peer_iface;

	memset(tpid_info, 0, sizeof(*tpid_info));
	err = ubcore_get_tp_list(sbi->urma_cfg.ubc_dev, &tp_flag, &tp_cnt,
				 tpid_info, NULL);
	if (err)
		xmfs_info(NULL,
			  "get_tp_list ctp err=%d local=%llu:%llu peer=%llu:%llu",
			  err,
			  local_eid->in6.subnet_prefix,
			  local_eid->in6.interface_id,
			  peer_subnet, peer_iface);
	return err;
}

int xmfs_urma_register(struct xmfs_sb_info *sbi, struct xmfs_fs_context *ctx)
{
	struct ubcore_seg_cfg seg_cfg = { 0 };
	union ubcore_reg_seg_flag seg_flag = { 0 };
	struct ubcore_target_seg *seg;
	struct ubcore_jfc_cfg jfc_cfg = { 0 };
	struct ubcore_jfc *jfc;
	struct ubcore_jfr_cfg jfr_cfg = { 0 };
	struct ubcore_jfr *jfr;
	struct ubcore_jetty *jetty;
	struct ubcore_jetty_cfg jetty_cfg = { 0 };
	struct ubcore_eid_info *eid_info;
	union ubcore_eid pub_eid;
	u32 used_index = 0;
	int err, cnt = 0;

	xmfs_info(NULL, "ctx name %ld %s", strlen(ctx->dev_name),
		  ctx->dev_name);
	memcpy(g_dev_name, ctx->dev_name, strlen(ctx->dev_name));
	xmfs_info(NULL, "g dev name %s", g_dev_name);

	INIT_LIST_HEAD(&sbi->urma_cfg.ubc_client.list_node);
	sbi->urma_cfg.ubc_client.client_name = "xmfs_urma_client";
	sbi->urma_cfg.ubc_client.add = xmfs_add_udma_device;
	sbi->urma_cfg.ubc_client.remove = xmfs_remove_udma_device;
	xa_init(&sbi->urma_cfg.grant_waits);

	err = ubcore_register_client(&sbi->urma_cfg.ubc_client);
	if (err) {
		xmfs_error(NULL, "ubcore_register_client failed");
		return -EOPNOTSUPP;
	}
	xmfs_info(NULL, "register client done %d %d %d %d", XMFS_ACCESS_READ,
		  XMFS_ACCESS_WRITE, XMFS_ACCESS_ATOMIC,
		  XMFS_ACCESS_LOCAL_ONLY);

	seg_flag.bs.token_policy = 0;
	if (ctx->debug)
		seg_flag.bs.access = XMFS_ACCESS_READ | XMFS_ACCESS_WRITE |
				     XMFS_ACCESS_ATOMIC |
				     XMFS_ACCESS_LOCAL_ONLY;
	else
		seg_flag.bs.access = XMFS_ACCESS_READ | XMFS_ACCESS_WRITE |
				     XMFS_ACCESS_ATOMIC;
	seg_flag.bs.non_pin = 1;

	sbi->urma_cfg.urma_local_va = vzalloc(XMFS_URMA_STAGING_SIZE);
	if (!sbi->urma_cfg.urma_local_va) {
		xmfs_error(NULL, "vzalloc staging va failed");
		return -ENOMEM;
	}
	xmfs_urma_pool_init(&sbi->urma_cfg.pool, sbi->urma_cfg.urma_local_va,
			    XMFS_URMA_STAGING_SIZE, PAGE_SIZE);
	seg_cfg.va = (u64)(uintptr_t)sbi->urma_cfg.urma_local_va;
	seg_cfg.len = XMFS_URMA_STAGING_SIZE;
	seg_cfg.flag = seg_flag;
	sbi->urma_cfg.ubc_dev = g_urma_dev[0];
	seg = ubcore_register_seg(sbi->urma_cfg.ubc_dev, &seg_cfg, NULL);
	if (IS_ERR_OR_NULL(seg)) {
		xmfs_error(NULL, "ubcore_register_seg staging failed");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.staging_seg = seg;
	if (ctx->host && sbi->kaddr) {
		err = xmfs_urma_register_pool_seg(sbi);
		if (err)
			return err;
	}

	if (ctx->debug)
		jfc_cfg.depth = 2048;
	else
		jfc_cfg.depth = 524288;
	jfc_cfg.jfc_context = sbi;
	for (int i = 0; i < XMFS_POLLER_COUNT; i++) {
		jfc = ubcore_create_jfc(sbi->urma_cfg.ubc_dev, &jfc_cfg,
					NULL, NULL, NULL);
		if (IS_ERR_OR_NULL(jfc)) {
			xmfs_error(NULL, "ubcore_create_jfc failed");
			return -EOPNOTSUPP;
		}
		sbi->urma_cfg.jfc[i] = jfc;
	}
	jfc = sbi->urma_cfg.jfc[0];

	if (ctx->debug)
		jfr_cfg.depth = 2048;
	else
		jfr_cfg.depth = 16384;
	jfr_cfg.trans_mode = UBCORE_TP_RM;
	jfr_cfg.min_rnr_timer = (u8)19U;
	jfr_cfg.max_sge = 1;
	jfr_cfg.jfc = jfc;
	jfr = ubcore_create_jfr(sbi->urma_cfg.ubc_dev, &jfr_cfg, NULL, NULL);
	if (IS_ERR_OR_NULL(jfr)) {
		xmfs_error(NULL, "ubcore_create_jfr failed");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.jfr = jfr;

	jetty_cfg.trans_mode = UBCORE_TP_RM;
	jetty_cfg.eid_index = xmfs_local_eid_index(sbi);
	jetty_cfg.max_send_sge = 1;
	jetty_cfg.max_recv_sge = 1;
	jetty_cfg.rnr_retry = 7;
	jetty_cfg.min_rnr_timer = 20U;
	jetty_cfg.err_timeout = 20;
	if (ctx->debug)
		jetty_cfg.jfs_depth = 8192;
	else
		jetty_cfg.jfs_depth = 2048;
	jetty_cfg.jfr_depth = jfr_cfg.depth;
	jetty_cfg.jfr = jfr;
	jetty_cfg.flag.bs.share_jfr = 1;
	for (int i = 0; i < XMFS_JETTY_COUNT; i++) {
		jetty_cfg.send_jfc = sbi->urma_cfg.jfc[i % XMFS_POLLER_COUNT];
		jetty_cfg.recv_jfc = sbi->urma_cfg.jfc[i % XMFS_POLLER_COUNT];
		jetty = ubcore_create_jetty(sbi->urma_cfg.ubc_dev, &jetty_cfg,
					    NULL, NULL);
		if (IS_ERR_OR_NULL(jetty)) {
			xmfs_error(NULL, "ubcore_create_jetty failed");
			return -EOPNOTSUPP;
		}
		sbi->urma_cfg.jetty[i] = jetty;
	}

	eid_info = ubcore_get_eid_list(sbi->urma_cfg.ubc_dev, &cnt);
	if (!eid_info) {
		xmfs_error(NULL, "ubcore_get_eid_list failed");
		return -EOPNOTSUPP;
	}
	/*
	 * Publish the EID this node's jetties actually bind to.
	 * Blindly taking eid_info[0] can disagree with
	 * jetty_cfg.eid_index when the list is not sorted.
	 */
	if (!xmfs_pick_eid(eid_info, cnt, jetty_cfg.eid_index, &pub_eid,
			   &used_index)) {
		ubcore_free_eid_list(eid_info);
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.own_info.urma_remote_va = (u64)(uintptr_t)sbi->kaddr;
	sbi->urma_cfg.own_info.urma_eid_subnet_prefix =
		pub_eid.in6.subnet_prefix;
	sbi->urma_cfg.own_info.urma_eid_interface_id =
		pub_eid.in6.interface_id;
	if (used_index != jetty_cfg.eid_index)
		xmfs_info(NULL,
			  "published eid_index %u (jetty cfg asked %u)",
			  used_index, jetty_cfg.eid_index);
	sbi->urma_cfg.own_info.urma_jetty_id = jetty->jetty_id.id;
	if (sbi->urma_cfg.local_seg)
		sbi->urma_cfg.own_info.urma_token_id =
			sbi->urma_cfg.local_seg->seg.token_id;

	ubcore_free_eid_list(eid_info);

	xmfs_info(NULL, "register done");
	for (int i = 0; i < XMFS_POLLER_COUNT; i++) {
		sbi->urma_cfg.poller[i] =
			kthread_run(xmfs_data_poller_fn, sbi->urma_cfg.jfc[i],
				    "xmfs-data-poll%d", i);
		if (IS_ERR(sbi->urma_cfg.poller[i])) {
			xmfs_error(NULL, "start data poller failed");
			sbi->urma_cfg.poller[i] = NULL;
			return -EOPNOTSUPP;
		}
	}

	return xmfs_register_send_recv(sbi, ctx);
}

void xmfs_urma_unimport(struct xmfs_sb_info *sbi)
{
	if (!sbi)
		return;
	for (int i = 0; i < XMFS_MAX_NODES; i++) {
		int j;

		if (sbi->urma_cfg.send_tjettys[i])
			ubcore_unimport_jetty(sbi->urma_cfg.send_tjettys[i]);
		for (j = 0; j < XMFS_JETTY_COUNT; j++) {
			if (sbi->urma_cfg.data_tjettys[i][j])
				ubcore_unimport_jetty(
					sbi->urma_cfg.data_tjettys[i][j]);
		}
		if (sbi->urma_cfg.data_segs[i])
			ubcore_unimport_seg(sbi->urma_cfg.data_segs[i]);
	}
	if (sbi->urma_cfg.remote_seg &&
	    sbi->urma_cfg.remote_seg != sbi->urma_cfg.data_segs[0])
		ubcore_unimport_seg(sbi->urma_cfg.remote_seg);
}

static int xmfs_import_one_tjetty(struct xmfs_sb_info *sbi,
				  struct urma_info info,
				  struct ubcore_tjetty **dst)
{
	struct ubcore_tjetty_cfg cfg = { 0 };
	struct ubcore_active_tp_cfg active_tp_cfg = { 0 };
	struct ubcore_tp_info tpid_info = { 0 };
	struct ubcore_tjetty *tjetty;
	struct ubcore_eid_info *eid_info;
	union ubcore_eid local_eid;
	u32 local_eid_index = xmfs_local_eid_index(sbi);
	int err, cnt = 0;

	if (*dst) {
		ubcore_unimport_jetty(*dst);
		*dst = NULL;
	}
	eid_info = ubcore_get_eid_list(sbi->urma_cfg.ubc_dev, &cnt);
	if (!eid_info) {
		xmfs_error(NULL, "ubcore_get_eid_list failed");
		return -EOPNOTSUPP;
	}
	if (!xmfs_pick_eid(eid_info, cnt, local_eid_index, &local_eid,
			   &local_eid_index)) {
		ubcore_free_eid_list(eid_info);
		return -EOPNOTSUPP;
	}
	cfg.id.eid = local_eid;
	cfg.id.eid.in6.subnet_prefix = info.urma_eid_subnet_prefix;
	cfg.id.eid.in6.interface_id = info.urma_eid_interface_id;
	cfg.id.id = info.urma_jetty_id;
	cfg.trans_mode = UBCORE_TP_RM;
	cfg.tp_type = UBCORE_CTP;
	cfg.type = UBCORE_JETTY;
	cfg.eid_index = local_eid_index;
	err = xmfs_urma_get_tp(sbi, &local_eid, info.urma_eid_subnet_prefix,
			       info.urma_eid_interface_id, &tpid_info);
	if (err) {
		xmfs_error(NULL,
			   "ubcore_get_tp_list failed err=%d local=%llu:%llu peer=%llu:%llu",
			   err,
			   local_eid.in6.subnet_prefix,
			   local_eid.in6.interface_id,
			   info.urma_eid_subnet_prefix,
			   info.urma_eid_interface_id);
		if (!sbi->urma_cfg.ubc_dev->ops->import_jetty) {
			ubcore_free_eid_list(eid_info);
			return -EOPNOTSUPP;
		}
	}
	active_tp_cfg.tp_handle = tpid_info.tp_handle;
	if (sbi->urma_cfg.ubc_dev->ops->import_jetty)
		tjetty = ubcore_import_jetty(sbi->urma_cfg.ubc_dev, &cfg, NULL);
	else
		tjetty = ubcore_import_jetty_ex(sbi->urma_cfg.ubc_dev, &cfg,
						&active_tp_cfg, NULL);
	ubcore_free_eid_list(eid_info);
	if (IS_ERR_OR_NULL(tjetty)) {
		xmfs_error(NULL, "ubcore_import_jetty_ex failed.");
		return -EOPNOTSUPP;
	}
	*dst = tjetty;
	return 0;
}

int xmfs_import_jetty(struct xmfs_sb_info *sbi, struct urma_info info,
		      int index, bool is_send)
{
	struct ubcore_tjetty **dst;

	if (index < 0 || index >= XMFS_MAX_NODES)
		return -EINVAL;
	dst = is_send ? &sbi->urma_cfg.send_tjettys[index] :
			&sbi->urma_cfg.data_tjettys[index][0];
	return xmfs_import_one_tjetty(sbi, info, dst);
}

int xmfs_urma_register_pool_seg(struct xmfs_sb_info *sbi)
{
	struct ubcore_seg_cfg seg_cfg = { 0 };
	union ubcore_reg_seg_flag seg_flag = { 0 };
	struct ubcore_target_seg *seg;

	if (!sbi || !sbi->kaddr || !sbi->len)
		return -EINVAL;
	if (sbi->urma_cfg.local_seg)
		return 0;

	seg_flag.bs.token_policy = 0;
	if (sbi->debug)
		seg_flag.bs.access = XMFS_ACCESS_READ | XMFS_ACCESS_WRITE |
				     XMFS_ACCESS_ATOMIC |
				     XMFS_ACCESS_LOCAL_ONLY;
	else
		seg_flag.bs.access = XMFS_ACCESS_READ | XMFS_ACCESS_WRITE |
			     XMFS_ACCESS_ATOMIC;
	seg_flag.bs.non_pin = 1;
	seg_cfg.va = (u64)(uintptr_t)sbi->kaddr;
	seg_cfg.len = sbi->len;
	seg_cfg.flag = seg_flag;
	seg = ubcore_register_seg(sbi->urma_cfg.ubc_dev, &seg_cfg, NULL);
	if (IS_ERR_OR_NULL(seg)) {
		xmfs_error(NULL, "ubcore_register_seg pool failed");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.local_seg = seg;
	sbi->urma_cfg.own_info.urma_remote_va = (u64)(uintptr_t)sbi->kaddr;
	sbi->urma_cfg.own_info.urma_token_id = seg->seg.token_id;
	return 0;
}

void xmfs_fill_pool_pub(struct xmfs_sb_info *sbi, struct xmfs_pool_pub *pub)
{
	int i;

	if (!sbi || !pub)
		return;
	memset(pub, 0, sizeof(*pub));
	pub->node_id = sbi->id;
	pub->flags = XMFS_POOL_LOCAL;
	pub->pool_size = sbi->len;
	pub->pool_va = (u64)(uintptr_t)sbi->kaddr;
	if (sbi->urma_cfg.local_seg)
		pub->pool_token_id = sbi->urma_cfg.local_seg->seg.token_id;
	pub->header_table_offset = sbi->header_table_offset;
	pub->header_table_size = sbi->header_table_size;
	pub->data_area_offset = sbi->data_area_offset;
	pub->eid_subnet_prefix = sbi->urma_cfg.own_info.urma_eid_subnet_prefix;
	pub->eid_interface_id = sbi->urma_cfg.own_info.urma_eid_interface_id;
	for (i = 0; i < XMFS_JETTY_COUNT; i++) {
		if (sbi->urma_cfg.jetty[i])
			pub->data_jetty_ids[i] =
				sbi->urma_cfg.jetty[i]->jetty_id.id;
	}
	if (sbi->urma_cfg.send_jetty)
		pub->send_jetty_id = sbi->urma_cfg.send_jetty->jetty_id.id;
	pub->send_token_id = sbi->urma_cfg.send_info.urma_send_token_id;
	pub->recv_token_id = sbi->urma_cfg.send_info.urma_recv_token_id;
	pub->send_va = sbi->urma_cfg.send_info.urma_send_va;
	pub->recv_va = sbi->urma_cfg.send_info.urma_recv_va;
}

static int xmfs_import_pool_seg(struct xmfs_sb_info *sbi,
				const struct xmfs_pool_pub *pub)
{
	struct ubcore_target_seg_cfg seg_cfg = { 0 };
	struct ubcore_target_seg *tseg;
	struct ubcore_eid_info *eid_info;
	int cnt = 0;
	u32 peer = pub->node_id;

	eid_info = ubcore_get_eid_list(sbi->urma_cfg.ubc_dev, &cnt);
	if (!eid_info)
		return -EOPNOTSUPP;
	memcpy(&seg_cfg.seg.ubva.eid, &eid_info->eid, sizeof(union ubcore_eid));
	seg_cfg.seg.ubva.eid.in6.subnet_prefix = pub->eid_subnet_prefix;
	seg_cfg.seg.ubva.eid.in6.interface_id = pub->eid_interface_id;
	ubcore_free_eid_list(eid_info);
	seg_cfg.seg.ubva.va = pub->pool_va;
	seg_cfg.seg.len = pub->pool_size;
	seg_cfg.seg.token_id = pub->pool_token_id;
	tseg = ubcore_import_seg(sbi->urma_cfg.ubc_dev, &seg_cfg, NULL);
	if (IS_ERR_OR_NULL(tseg)) {
		xmfs_error(NULL, "ubcore_import_seg peer %u failed", peer);
		return -EOPNOTSUPP;
	}
	if (sbi->urma_cfg.data_segs[peer])
		ubcore_unimport_seg(sbi->urma_cfg.data_segs[peer]);
	sbi->urma_cfg.data_segs[peer] = tseg;
	sbi->urma_cfg.peer_va[peer] = pub->pool_va;
	if (!peer)
		sbi->urma_cfg.remote_seg = tseg;
	return 0;
}

int xmfs_import_peer(struct xmfs_sb_info *sbi, const struct xmfs_pool_pub *pub)
{
	struct urma_info info = {};
	int i, err;
	u32 peer;

	if (!sbi || !pub || !pub->pool_va)
		return -EINVAL;
	peer = pub->node_id;
	if (peer == (u32)sbi->id || peer >= XMFS_MAX_NODES)
		return 0;

	info.urma_eid_subnet_prefix = pub->eid_subnet_prefix;
	info.urma_eid_interface_id = pub->eid_interface_id;
	for (i = 0; i < XMFS_JETTY_COUNT; i++) {
		if (!pub->data_jetty_ids[i])
			continue;
		info.urma_jetty_id = pub->data_jetty_ids[i];
		err = xmfs_import_one_tjetty(sbi, info,
					     &sbi->urma_cfg.data_tjettys[peer][i]);
		if (err)
			return err;
	}
	info.urma_jetty_id = pub->send_jetty_id;
	err = xmfs_import_jetty(sbi, info, peer, true);
	if (err)
		return err;
	err = xmfs_import_pool_seg(sbi, pub);
	if (err)
		return err;

	sbi->members[peer].node_id = peer;
	sbi->members[peer].size = pub->pool_size;
	sbi->members[peer].data_area_offset = pub->data_area_offset;
	sbi->members[peer].header_table_offset = pub->header_table_offset;
	sbi->members[peer].header_table_size = pub->header_table_size;
	if (peer + 1 > sbi->nr_members)
		sbi->nr_members = peer + 1;

	/*
	 * Host owns node_free_pages[]. Until the first Slave UPDATE (or GC
	 * publish), the slot stays 0 and Host df treats the whole peer
	 * pool as used. Seed full capacity here — Host-local write only.
	 */
	if (sbi->id == 0 && pub->pool_size > pub->data_area_offset &&
	    sbi->trunk_size) {
		unsigned long trunks =
			(pub->pool_size - pub->data_area_offset) /
			sbi->trunk_size;
		unsigned long free_pages;

		if (trunks)
			trunks--;
		free_pages = trunks * XMFS_TRUNK_DATA_PAGES;
		sbi->peer_free_pages[peer] = free_pages;
		xmfs_host_set_node_free_pages(sbi, peer, free_pages);
	}
	return 0;
}

int xmfs_request_remote_alloc(struct xmfs_sb_info *sbi, u32 target,
			      unsigned long pages, struct xmfs_rw_msg *grant)
{
	struct xmfs_rw_msg req = {};
	struct xmfs_grant_wait gw;
	int err;

	if (sbi && sbi->mode == XMFS_SHARED_MEM_MODE)
		return xmfs_mbox_request_alloc(sbi, target, pages, grant);
	if (!sbi || !grant || !pages)
		return -EINVAL;
	if (!target || target == (u32)sbi->id || target >= XMFS_MAX_NODES)
		return -EINVAL;

	req.type = MSG_RW_ALLOC_REQUEST;
	req.ops = XMFS_UPDATE;
	req.data_pages = pages;
	req.slave_id = sbi->id;
	req.request_id = xmfs_next_request_id(sbi);
	init_completion(&gw.done);
	xa_store(&sbi->urma_cfg.grant_waits, req.request_id, &gw, GFP_KERNEL);
	err = xmfs_send_request(sbi, &req, &gw, target);
	if (err)
		return err;
	grant->extent_count = gw.grant.extent_count;
	grant->allocated_pages = gw.grant.allocated_pages;
	grant->remaining_pages = gw.grant.remaining_pages;
	grant->target_node = target;
	memcpy(grant->extents, gw.grant.extents, sizeof(grant->extents));
	return 0;
}

int xmfs_urma_import(struct xmfs_sb_info *sbi, struct xmfs_fs_context *ctx)
{
	struct ubcore_tjetty_cfg cfg = { 0 };
	struct ubcore_active_tp_cfg active_tp_cfg = { 0 };
	struct ubcore_tp_info tpid_info = { 0 };
	struct ubcore_target_seg_cfg seg_cfg = { 0 };
	struct ubcore_tjetty *tjetty;
	struct ubcore_target_seg *tseg;
	struct ubcore_eid_info *eid_info;
	union ubcore_eid local_eid;
	u32 local_eid_index = xmfs_local_eid_index(sbi);
	int err, cnt = 0;

	if (!ctx)
		return -EINVAL;
	if (!ctx->urma_eid_subnet_prefix && !ctx->urma_eid_interface_id) {
		xmfs_error(NULL,
			   "urma_import: missing Host eid (copy urma_eid_* from Host mount output; no spaces in options)");
		return -EINVAL;
	}
	xmfs_info(NULL, "start import");
	eid_info = ubcore_get_eid_list(sbi->urma_cfg.ubc_dev, &cnt);
	if (!eid_info) {
		xmfs_error(NULL, "ubcore_get_eid_list failed");
		return -EOPNOTSUPP;
	}
	for (int i = 0; i < cnt; i++) {
		xmfs_info(NULL, "eid[%d] index=%u %llu %llu", i,
			  eid_info[i].eid_index,
			  eid_info[i].eid.in6.subnet_prefix,
			  eid_info[i].eid.in6.interface_id);
	}
	if (!xmfs_pick_eid(eid_info, cnt, local_eid_index, &local_eid,
			   &local_eid_index)) {
		ubcore_free_eid_list(eid_info);
		return -EOPNOTSUPP;
	}
	xmfs_info(NULL,
		  "import peer eid %llu:%llu jetty=%u token=%u va=%llu; local[%u] %llu:%llu",
		  ctx->urma_eid_subnet_prefix, ctx->urma_eid_interface_id,
		  ctx->urma_jetty_id, ctx->urma_token_id, ctx->urma_va,
		  local_eid_index,
		  local_eid.in6.subnet_prefix, local_eid.in6.interface_id);

	cfg.id.eid = local_eid;
	cfg.id.eid.in6.subnet_prefix = ctx->urma_eid_subnet_prefix;
	cfg.id.eid.in6.interface_id = ctx->urma_eid_interface_id;
	cfg.id.id = ctx->urma_jetty_id;
	cfg.trans_mode = UBCORE_TP_RM;
	cfg.tp_type = UBCORE_CTP;
	cfg.type = UBCORE_JETTY;
	cfg.eid_index = local_eid_index;

	err = xmfs_urma_get_tp(sbi, &local_eid, ctx->urma_eid_subnet_prefix,
			       ctx->urma_eid_interface_id, &tpid_info);
	if (err) {
		xmfs_error(NULL,
			   "ubcore_get_tp_list failed err=%d local=%llu:%llu peer=%llu:%llu",
			   err,
			   local_eid.in6.subnet_prefix,
			   local_eid.in6.interface_id,
			   ctx->urma_eid_subnet_prefix,
			   ctx->urma_eid_interface_id);
		if (!sbi->urma_cfg.ubc_dev->ops->import_jetty) {
			ubcore_free_eid_list(eid_info);
			return -EOPNOTSUPP;
		}
	}
	xmfs_info(NULL, "get tp list done (err=%d)", err);
	active_tp_cfg.tp_handle = tpid_info.tp_handle;
	if (sbi->urma_cfg.ubc_dev->ops->import_jetty)
		tjetty = ubcore_import_jetty(sbi->urma_cfg.ubc_dev, &cfg, NULL);
	else
		tjetty = ubcore_import_jetty_ex(sbi->urma_cfg.ubc_dev, &cfg,
						&active_tp_cfg, NULL);
	if (IS_ERR_OR_NULL(tjetty)) {
		ubcore_free_eid_list(eid_info);
		xmfs_error(NULL, "ubcore_import_jetty_ex failed.");
		return -EOPNOTSUPP;
	}
	sbi->urma_cfg.data_tjettys[0][0] = tjetty;
	xmfs_info(NULL, "import jetty done");

	memcpy(&seg_cfg.seg.ubva.eid, &local_eid, sizeof(union ubcore_eid));
	seg_cfg.seg.ubva.eid.in6.subnet_prefix = ctx->urma_eid_subnet_prefix;
	seg_cfg.seg.ubva.eid.in6.interface_id = ctx->urma_eid_interface_id;
	ubcore_free_eid_list(eid_info);
	seg_cfg.seg.ubva.va = ctx->urma_va;
	seg_cfg.seg.len = sbi->len ? sbi->len : ctx->size;
	if (!seg_cfg.seg.len) {
		xmfs_error(NULL, "urma_import: missing pool size (size=)");
		return -EINVAL;
	}
	seg_cfg.seg.token_id = ctx->urma_token_id;
	tseg = ubcore_import_seg(sbi->urma_cfg.ubc_dev, &seg_cfg, NULL);
	if (IS_ERR_OR_NULL(tseg)) {
		xmfs_error(NULL, "ubcore_import_seg failed.");
		return -EOPNOTSUPP;
	}
	xmfs_info(NULL, "import seg done");
	sbi->urma_cfg.remote_seg = tseg;
	sbi->urma_cfg.data_segs[0] = tseg;
	sbi->urma_cfg.peer_va[0] = ctx->urma_va;

	return 0;
}

static u32 xmfs_urma_pick_jetty(struct xmfs_sb_info *sbi)
{
	return sbi->urma_cfg.jetty_rr++ % XMFS_JETTY_COUNT;
}

static struct ubcore_tjetty *xmfs_data_tjetty(struct xmfs_sb_info *sbi,
					      u32 node, u32 jetty_i)
{
	struct ubcore_tjetty *tjetty;

	if (node >= XMFS_MAX_NODES)
		return NULL;
	tjetty = sbi->urma_cfg.data_tjettys[node][jetty_i];
	/*
	 * Early mount only imports Host's single jetty into [node][0]
	 * (show_options publishes one id). Round-robin pick_jetty() can
	 * still land on 1..XMFS_JETTY_COUNT-1; posting with a NULL tjetty
	 * panics inside ubcore_post_jetty_send_wr.
	 */
	if (!tjetty)
		tjetty = sbi->urma_cfg.data_tjettys[node][0];
	return tjetty;
}

static struct ubcore_target_seg *xmfs_data_seg(struct xmfs_sb_info *sbi,
					       u32 node)
{
	if (node < XMFS_MAX_NODES && sbi->urma_cfg.data_segs[node])
		return sbi->urma_cfg.data_segs[node];
	return sbi->urma_cfg.remote_seg;
}

static u64 xmfs_peer_va(struct xmfs_sb_info *sbi, u32 node)
{
	if (node < XMFS_MAX_NODES && sbi->urma_cfg.peer_va[node])
		return sbi->urma_cfg.peer_va[node];
	return 0;
}

/*
 * Local side of a posted WR is always the staging bounce (write src and
 * read dest). local_seg is only registered so peers can import our pool;
 * we never attach it as the local tseg of a WR we post.
 */
static struct ubcore_target_seg *xmfs_src_seg(struct xmfs_sb_info *sbi)
{
	return sbi->urma_cfg.staging_seg;
}

static int xmfs_local_data_op(struct xmfs_sb_info *sbi,
			      struct xmfs_urma_msg *msg)
{
	unsigned long off = xmfs_addr_offset(msg->offset);
	void *src;

	switch (msg->ops) {
	case XMFS_URMA_READ:
		if (!msg->local_addr)
			return -EINVAL;
		memcpy(msg->local_addr, sbi->kaddr + off, msg->len);
		return 0;
	case XMFS_URMA_WRITE:
		src = msg->write_buffer ? msg->write_buffer : msg->local_addr;
		if (!src)
			return -EINVAL;
		memcpy(sbi->kaddr + off, src, msg->len);
		return 0;
	case XMFS_URMA_CAS: {
		u64 *p = (u64 *)(sbi->kaddr + off);
		u64 old;

		old = atomic64_cmpxchg((atomic64_t *)p, msg->cas_cmp_data,
				       msg->cas_swap_data);
		if (msg->local_addr)
			*(u64 *)msg->local_addr = old;
		return 0;
	}
	default:
		return -EOPNOTSUPP;
	}
}

static int xmfs_urma_send_and_wait_jetty(struct xmfs_sb_info *sbi,
					 struct ubcore_jfs_wr *wr,
					 struct xmfs_urma_msg *msg,
					 u32 jetty_i)
{
	int err = 0;
	struct ubcore_jfs_wr *bad_wr = NULL;
	struct ubcore_jfs_wr *tmp;
	struct ubcore_jfs_wr *retry_wr;
	struct ubcore_jfs_wr *failed_head = NULL;
	int ret = 0;
	int retry;
	int timeout;
	unsigned int delay = 50;
	unsigned int multi = 1;

	if (sbi->debug)
		multi = 1000;

	if (sbi->debug)
		timeout = msecs_to_jiffies(20000);
	else
		timeout = msecs_to_jiffies(20000);

	retry_wr = wr;
	for (retry = 0; retry < XMFS_POST_RETRY_CNT && retry_wr; retry++) {
		struct ubcore_jetty *jetty = sbi->urma_cfg.jetty[jetty_i];

		bad_wr = NULL;
		if (!jetty || !retry_wr->tjetty) {
			xmfs_error(NULL,
				   "post wr aborted: jetty[%u]=%p tjetty=%p op=%u",
				   jetty_i, jetty, retry_wr->tjetty,
				   retry_wr->opcode);
			failed_head = retry_wr;
			ret = -EINVAL;
			goto wait_posted;
		}
		err = ubcore_post_jetty_send_wr(jetty, retry_wr, &bad_wr);
		if (!err) {
			retry_wr = NULL;
			break;
		}

		if (bad_wr)
			retry_wr = bad_wr;
		usleep_range(delay * multi, delay * multi + 50 * multi);
		delay = min(delay * 2, 5000U);
	}
	failed_head = retry_wr;
	if (failed_head) {
		xmfs_error(NULL, "still have unposted wr after retry=%d",
			   XMFS_POST_RETRY_CNT);

		for (tmp = failed_head; tmp; tmp = tmp->next) {
			struct wr_status *wrs =
				(struct wr_status *)(uintptr_t)tmp->user_ctx;

			kfree(wrs);
			wrs = NULL;
		}

		ret = -EAGAIN;
	}

wait_posted:
	for (tmp = wr; tmp && tmp != failed_head; tmp = tmp->next) {
		struct wr_status *wrs =
			(struct wr_status *)(uintptr_t)tmp->user_ctx;
		ktime_t deadline = ktime_add_us(ktime_get(), XMFS_WRS_POLL_US);

		while (ktime_before(ktime_get(), deadline)) {
			if (READ_ONCE(wrs->status) != URMA_ISSUING)
				break;
			cpu_relax();
		}
		if (READ_ONCE(wrs->status) == URMA_ISSUING)
			err = wait_for_completion_interruptible_timeout(&wrs->done,
									timeout);
		else
			err = 1;
		if (err <= 0) {
			xmfs_warning(sbi->sb,
				     "request wait failed: %d, op %d, status %d, offset %lld, length %lld",
				     err, wrs->ops, wrs->ret, msg->offset,
				     msg->len);
			ret = -EAGAIN;
		}

		if (wrs->status == URMA_ERROR) {
			xmfs_error(NULL,
				   "urma send get err %d ret %d ops %d len %d %d",
				   wrs->status, wrs->ret, wrs->ops,
				   wr->rw.src.sge->len, wr->rw.dst.sge->len);
			ret = -EAGAIN;
		}
		xmfs_wrs_put(&wrs);
	}

	return ret;
}

static int xmfs_urma_send_and_wait(struct xmfs_sb_info *sbi,
				   struct ubcore_jfs_wr *wr,
				   struct xmfs_urma_msg *msg)
{
	return xmfs_urma_send_and_wait_jetty(sbi, wr, msg,
					     xmfs_urma_pick_jetty(sbi));
}

static int xmfs_urma_get_read_wr(struct xmfs_sb_info *sbi,
				 struct ubcore_jfs_wr **wr,
				 struct xmfs_urma_msg *msg, u32 jetty_i)
{
	int trunk_size;
	u32 node = xmfs_addr_node(msg->offset);
	unsigned long off = xmfs_addr_offset(msg->offset);

	if (sbi->debug)
		trunk_size = 4096;
	else
		trunk_size = XMFS_URMA_DEFAULT_WR_SIZE;

	u64 wr_count = DIV_ROUND_UP(msg->len, trunk_size);
	struct ubcore_jfs_wr *wr_ptr, *wr_pre = NULL;
	*wr = vzalloc(wr_count * sizeof(struct ubcore_jfs_wr));
	if (!*wr)
		return -ENOMEM;

	wr_ptr = *wr;
	for (u64 read_count = 0; read_count < msg->len;
	     read_count += trunk_size) {
		struct wr_status *wrs =
			kzalloc(sizeof(*wrs), GFP_KERNEL);
		if (!wrs)
			return -ENOMEM;

		wr_ptr->rw.src.sge = vzalloc(sizeof(*wr_ptr->rw.src.sge));
		wr_ptr->rw.dst.sge = vzalloc(sizeof(*wr_ptr->rw.dst.sge));
		if (!wr_ptr->rw.src.sge || !wr_ptr->rw.dst.sge)
			return -ENOMEM;

		wrs->status = URMA_ISSUING;
		init_completion(&wrs->done);
		wrs->ret = 1;
		wrs->ops = XMFS_URMA_READ;
		wrs->magic = XMFS_MAGIC;
		refcount_set(&wrs->refs, 1);
		xmfs_wrs_get(wrs);
		u64 read_len = read_count + trunk_size < msg->len ?
					    trunk_size :
					    msg->len - read_count;
		if (wr_pre)
			wr_pre->next = wr_ptr;
		wr_ptr->opcode = UBCORE_OPC_READ;
		wr_ptr->flag.bs.complete_enable = 1;
		wr_ptr->tjetty = xmfs_data_tjetty(sbi, node, jetty_i);
		if (!wr_ptr->tjetty || !xmfs_data_seg(sbi, node) ||
		    !xmfs_peer_va(sbi, node) || !xmfs_src_seg(sbi) ||
		    !msg->local_addr) {
			xmfs_error(NULL,
				   "read wr missing target node=%u jetty_i=%u tjetty=%p seg=%p va=%llu",
				   node, jetty_i, wr_ptr->tjetty,
				   xmfs_data_seg(sbi, node),
				   xmfs_peer_va(sbi, node));
			return -EINVAL;
		}
		wr_ptr->rw.src.sge->addr =
			xmfs_peer_va(sbi, node) + off + read_count;
		wr_ptr->rw.src.sge->len = read_len;
		wr_ptr->rw.src.sge->tseg = xmfs_data_seg(sbi, node);
		wr_ptr->rw.src.num_sge = 1;
		wr_ptr->rw.dst.sge->addr =
			(u64)msg->local_addr + read_count;
		wr_ptr->rw.dst.sge->len = read_len;
		wr_ptr->rw.dst.sge->tseg = xmfs_src_seg(sbi);
		wr_ptr->rw.dst.num_sge = 1;
		wr_ptr->user_ctx = (u64)(uintptr_t)wrs;
		wr_ptr->next = NULL;
		wr_pre = wr_ptr++;
	}
	msg->wr_cnt = wr_count;
	return 0;
}

static int xmfs_urma_get_write_wr(struct xmfs_sb_info *sbi,
				  struct ubcore_jfs_wr **wr,
				  struct xmfs_urma_msg *msg, u32 jetty_i)
{
	*wr = vzalloc(sizeof(**wr));
	if (!*wr)
		return -ENOMEM;

	struct wr_status *wrs = kzalloc(sizeof(*wrs), GFP_KERNEL);

	if (!wrs)
		return -ENOMEM;

	(*wr)->rw.src.sge = vzalloc(sizeof(*(*wr)->rw.src.sge));
	(*wr)->rw.dst.sge = vzalloc(sizeof(*(*wr)->rw.dst.sge));
	if (!(*wr)->rw.src.sge || !(*wr)->rw.dst.sge)
		return -ENOMEM;

	wrs->status = URMA_ISSUING;
	init_completion(&wrs->done);
	wrs->ret = 2;
	wrs->ops = XMFS_URMA_WRITE;
	wrs->magic = XMFS_MAGIC;
	wrs->slot = -1;
	refcount_set(&wrs->refs, 1);
	xmfs_wrs_get(wrs);
	memcpy(msg->write_buffer, msg->local_addr, msg->len);
	(*wr)->opcode = UBCORE_OPC_WRITE;
	(*wr)->flag.bs.complete_enable = 1;
	(*wr)->tjetty = xmfs_data_tjetty(sbi, xmfs_addr_node(msg->offset),
					 jetty_i);
	(*wr)->rw.src.sge->addr = (u64)msg->write_buffer;
	(*wr)->rw.src.sge->len = msg->len;
	(*wr)->rw.src.sge->tseg = xmfs_src_seg(sbi);
	(*wr)->rw.src.num_sge = 1;
	(*wr)->rw.dst.sge->addr =
		xmfs_peer_va(sbi, xmfs_addr_node(msg->offset)) +
		xmfs_addr_offset(msg->offset);
	(*wr)->rw.dst.sge->len = msg->len;
	(*wr)->rw.dst.sge->tseg =
		xmfs_data_seg(sbi, xmfs_addr_node(msg->offset));
	(*wr)->rw.dst.num_sge = 1;
	(*wr)->user_ctx = (u64)(uintptr_t)wrs;
	(*wr)->next = NULL;
	msg->wr_cnt = 1;
	return 0;
}

static int xmfs_urma_get_cas_wr(struct xmfs_sb_info *sbi,
				struct ubcore_jfs_wr **wr,
				struct xmfs_urma_msg *msg, u32 jetty_i)
{
	*wr = vzalloc(sizeof(**wr));
	if (!*wr)
		return -ENOMEM;

	struct wr_status *wrs = kzalloc(sizeof(*wrs), GFP_KERNEL);

	if (!wrs)
		return -ENOMEM;

	(*wr)->cas.src = vzalloc(sizeof(*(*wr)->cas.src));
	(*wr)->cas.dst = vzalloc(sizeof(*(*wr)->cas.dst));
	if (!(*wr)->cas.src || !(*wr)->cas.dst)
		return -ENOMEM;

	wrs->status = URMA_ISSUING;
	init_completion(&wrs->done);
	wrs->ret = 3;
	wrs->ops = XMFS_URMA_CAS;
	wrs->magic = XMFS_MAGIC;
	refcount_set(&wrs->refs, 1);
	xmfs_wrs_get(wrs);
	(*wr)->opcode = UBCORE_OPC_CAS;
	(*wr)->flag.bs.complete_enable = 1;
	(*wr)->tjetty = xmfs_data_tjetty(sbi, xmfs_addr_node(msg->offset),
					 jetty_i);
	(*wr)->cas.src->addr = (u64)msg->local_addr;
	(*wr)->cas.src->len = msg->len;
	(*wr)->cas.src->tseg = xmfs_src_seg(sbi);
	(*wr)->cas.dst->addr =
		xmfs_peer_va(sbi, xmfs_addr_node(msg->offset)) +
		xmfs_addr_offset(msg->offset);
	(*wr)->cas.dst->len = msg->len;
	(*wr)->cas.dst->tseg =
		xmfs_data_seg(sbi, xmfs_addr_node(msg->offset));
	(*wr)->cas.cmp_data = msg->cas_cmp_data;
	(*wr)->cas.swap_data = msg->cas_swap_data;
	(*wr)->user_ctx = (u64)(uintptr_t)wrs;
	(*wr)->next = NULL;
	msg->wr_cnt = 1;
	return 0;
}

static void xmfs_urma_free_wr(struct xmfs_urma_msg *msg,
			      struct ubcore_jfs_wr *wr, int err)
{
	struct ubcore_jfs_wr *first_wr = wr;
	struct wr_status *wrs;

	if (!wr)
		return;
	while (wr) {
		switch (msg->ops) {
		case XMFS_URMA_READ:
		case XMFS_URMA_WRITE:
			vfree(wr->rw.src.sge);
			vfree(wr->rw.dst.sge);
			break;
		case XMFS_URMA_CAS:
			vfree(wr->cas.src);
			vfree(wr->cas.dst);
			break;
		default:
			break;
		}
		wrs = (struct wr_status *)wr->user_ctx;
		if (wrs && err != -EAGAIN && err != 0)
			kfree(wrs);

		wr = wr->next;
	}
	vfree(first_wr);
}

int xmfs_pmem_write(struct xmfs_sb_info *sbi, unsigned long offset,
		    const void *buf, unsigned long size)
{
	if (xmfs_addr_use_ldst(sbi, offset)) {
		memcpy(sbi->kaddr + xmfs_addr_offset(offset), buf, size);
		return 0;
	}
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE:
		if (!sbi->urma_cfg.ubc_dev) {
			memcpy(sbi->kaddr + xmfs_addr_offset(offset), buf,
			       size);
			return 0;
		}
		fallthrough;
#ifdef CONFIG_XMFS_FS_URMA
	case XMFS_URMA_MODE: {
		unsigned long written = 0;
		u32 slot;

		while (written < size) {
			unsigned long chunk = size - written;
			struct xmfs_urma_msg msg;
			int err;

			if (chunk > PAGE_SIZE)
				chunk = PAGE_SIZE;
			memset(&msg, 0, sizeof(msg));
			msg.ops = XMFS_URMA_WRITE;
			msg.offset = offset + written;
			msg.len = chunk;
			msg.local_addr = (void *)(buf + written);
			msg.write_buffer =
				urma_pool_acquire(&sbi->urma_cfg.pool, &slot);
			if (!msg.write_buffer) {
				xmfs_info(NULL,
					  "pmem write cannot get a buffer to write");
				return -EINVAL;
			}
			msg.slot = slot;
			err = xmfs_urma_send(sbi, &msg);
			urma_pool_release(&sbi->urma_cfg.pool, slot);
			if (err)
				return err;

			written += chunk;
		}
		return 0;
	}
#endif
	default:
		return -ENODEV;
	}
}
EXPORT_SYMBOL(xmfs_pmem_write);

static int
xmfs_urma_get_read_wr_pages(struct xmfs_sb_info *sbi, struct ubcore_jfs_wr **wr,
			    struct xmfs_urma_msg *msg, unsigned long *offsets,
			    struct page **pages, unsigned long page_num,
			    void **kaddrs, int *cnt, u32 jetty_i)
{
	u64 wr_count = DIV_ROUND_UP(msg->len, PAGE_SIZE);
	struct ubcore_jfs_wr *wr_ptr, *wr_pre = NULL;
	u32 node;
	unsigned long off;

	*wr = vzalloc(wr_count * sizeof(struct ubcore_jfs_wr));
	if (!*wr)
		return -ENOMEM;

	wr_ptr = *wr;
	for (u64 read_count = 0; read_count < page_num; read_count++) {
		struct wr_status *wrs =
			kzalloc(sizeof(*wrs), GFP_KERNEL);
		if (!wrs)
			return -ENOMEM;

		wr_ptr->rw.src.sge = vzalloc(sizeof(*wr_ptr->rw.src.sge));
		wr_ptr->rw.dst.sge = vzalloc(sizeof(*wr_ptr->rw.dst.sge));
		if (!wr_ptr->rw.src.sge || !wr_ptr->rw.dst.sge)
			return -ENOMEM;

		wrs->status = URMA_ISSUING;
		init_completion(&wrs->done);
		wrs->ret = 4;
		wrs->ops = XMFS_URMA_READ;
		wrs->magic = XMFS_MAGIC;
		refcount_set(&wrs->refs, 1);
		xmfs_wrs_get(wrs);
		u64 read_len = PAGE_SIZE;

		if (wr_pre)
			wr_pre->next = wr_ptr;

		kaddrs[read_count] = kmap_local_page(pages[read_count]);
		*cnt = read_count + 1;
		node = xmfs_addr_node(offsets[read_count]);
		off = xmfs_addr_offset(offsets[read_count]);
		wr_ptr->opcode = UBCORE_OPC_READ;
		wr_ptr->flag.bs.complete_enable = 1;
		wr_ptr->tjetty = xmfs_data_tjetty(sbi, node, jetty_i);
		wr_ptr->rw.src.sge->addr = xmfs_peer_va(sbi, node) + off;
		wr_ptr->rw.src.sge->len = read_len;
		wr_ptr->rw.src.sge->tseg = xmfs_data_seg(sbi, node);
		wr_ptr->rw.src.num_sge = 1;
		wr_ptr->rw.dst.sge->addr = (u64)kaddrs[read_count];
		wr_ptr->rw.dst.sge->len = read_len;
		wr_ptr->rw.dst.sge->tseg = xmfs_src_seg(sbi);
		wr_ptr->rw.dst.num_sge = 1;
		wr_ptr->user_ctx = (u64)(uintptr_t)wrs;
		wr_ptr->next = NULL;
		wr_pre = wr_ptr++;
	}
	return 0;
}

static int xmfs_urma_get_write_wr_pages(struct xmfs_sb_info *sbi,
					struct ubcore_jfs_wr **wr,
					struct xmfs_urma_msg *msg, int *slots,
					struct page **pages,
					unsigned long page_num, u32 jetty_i)
{
	u64 wr_count = DIV_ROUND_UP(msg->len, PAGE_SIZE);
	struct ubcore_jfs_wr *wr_ptr, *wr_pre = NULL;
	void *write_buffer;
	u32 node = xmfs_addr_node(msg->offset);
	unsigned long off = xmfs_addr_offset(msg->offset);

	*wr = vzalloc(wr_count * sizeof(struct ubcore_jfs_wr));
	if (!*wr)
		return -ENOMEM;

	wr_ptr = *wr;
	write_buffer =
		urma_pool_acquire_nslots(&sbi->urma_cfg.pool, page_num, slots);
	if (!write_buffer) {
		xmfs_info(NULL, "%s get write buffer failed", __func__);
		return -EAGAIN;
	}
	for (u64 read_count = 0; read_count < page_num; read_count++) {
		struct wr_status *wrs =
			kzalloc(sizeof(*wrs), GFP_KERNEL);
		void *kaddr;

		if (!wrs)
			return -ENOMEM;

		wr_ptr->rw.src.sge = vzalloc(sizeof(*wr_ptr->rw.src.sge));
		wr_ptr->rw.dst.sge = vzalloc(sizeof(*wr_ptr->rw.dst.sge));
		if (!wr_ptr->rw.src.sge || !wr_ptr->rw.dst.sge)
			return -ENOMEM;

		wrs->status = URMA_ISSUING;
		init_completion(&wrs->done);
		wrs->ret = 5;
		wrs->ops = XMFS_URMA_WRITE;
		wrs->magic = XMFS_MAGIC;
		refcount_set(&wrs->refs, 1);
		xmfs_wrs_get(wrs);
		wrs->slot = slots[read_count];
		u64 read_len = PAGE_SIZE;

		if (wr_pre)
			wr_pre->next = wr_ptr;

		kaddr = kmap_local_page(pages[read_count]);
		memcpy(write_buffer + read_count * PAGE_SIZE, kaddr, PAGE_SIZE);
		kunmap_local(kaddr);

		wr_ptr->opcode = UBCORE_OPC_WRITE;
		wr_ptr->flag.bs.complete_enable = 1;
		wr_ptr->tjetty = xmfs_data_tjetty(sbi, node, jetty_i);
		wr_ptr->rw.dst.sge->addr = xmfs_peer_va(sbi, node) + off +
					   read_count * PAGE_SIZE;
		wr_ptr->rw.dst.sge->len = read_len;
		wr_ptr->rw.dst.sge->tseg = xmfs_data_seg(sbi, node);
		wr_ptr->rw.dst.num_sge = 1;
		wr_ptr->rw.src.sge->addr =
			(u64)(write_buffer + read_count * PAGE_SIZE);
		wr_ptr->rw.src.sge->len = read_len;
		wr_ptr->rw.src.sge->tseg = xmfs_src_seg(sbi);
		wr_ptr->rw.src.num_sge = 1;
		wr_ptr->user_ctx = (u64)(uintptr_t)wrs;
		wr_ptr->next = NULL;
		wr_pre = wr_ptr++;
	}
	return 0;
}

int xmfs_urma_send_pages(struct xmfs_sb_info *sbi, struct xmfs_urma_msg *msg,
			 unsigned long *offsets, struct page **pages,
			 unsigned long page_num)
{
	struct ubcore_jfs_wr *wr = NULL;
	void **kaddrs;
	int *slots;
	int err = 0;
	int cnt = 0;
	unsigned long i;
	u32 jetty_i = xmfs_urma_pick_jetty(sbi);

	if (msg->ops == XMFS_URMA_WRITE &&
	    xmfs_addr_use_ldst(sbi, msg->offset)) {
		unsigned long off = xmfs_addr_offset(msg->offset);

		for (i = 0; i < page_num; i++) {
			void *kaddr = kmap_local_page(pages[i]);

			memcpy(sbi->kaddr + off + i * PAGE_SIZE, kaddr,
			       PAGE_SIZE);
			kunmap_local(kaddr);
		}
		return 0;
	}
	if (msg->ops == XMFS_URMA_READ) {
		unsigned long remote_n = 0;

		for (i = 0; i < page_num; i++) {
			if (xmfs_addr_use_ldst(sbi, offsets[i])) {
				void *kaddr = kmap_local_page(pages[i]);

				memcpy(kaddr,
				       sbi->kaddr +
					       xmfs_addr_offset(offsets[i]),
				       PAGE_SIZE);
				kunmap_local(kaddr);
			} else {
				remote_n++;
			}
		}
		if (!remote_n)
			return 0;
		if (remote_n != page_num) {
			unsigned long *roffs;
			struct page **rpages;
			unsigned long r = 0;

			roffs = kmalloc_array(remote_n, sizeof(*roffs),
					      GFP_KERNEL);
			rpages = kmalloc_array(remote_n, sizeof(*rpages),
					       GFP_KERNEL);
			if (!roffs || !rpages) {
				kfree(roffs);
				kfree(rpages);
				return -ENOMEM;
			}
			for (i = 0; i < page_num; i++) {
				if (xmfs_addr_use_ldst(sbi, offsets[i]))
					continue;
				roffs[r] = offsets[i];
				rpages[r] = pages[i];
				r++;
			}
			msg->len = remote_n * PAGE_SIZE;
			err = xmfs_urma_send_pages(sbi, msg, roffs, rpages,
						   remote_n);
			kfree(roffs);
			kfree(rpages);
			return err;
		}
	}

	slots = vzalloc(sizeof(int) * page_num);
	if (!slots)
		return -ENOMEM;
	kaddrs = vzalloc(sizeof(void *) * page_num);
	if (!kaddrs) {
		vfree(slots);
		return -ENOMEM;
	}

	switch (msg->ops) {
	case XMFS_URMA_READ:
		err = xmfs_urma_get_read_wr_pages(sbi, &wr, msg, offsets, pages,
						  page_num, kaddrs, &cnt,
						  jetty_i);
		break;
	case XMFS_URMA_WRITE:
		err = xmfs_urma_get_write_wr_pages(sbi, &wr, msg, slots, pages,
						   page_num, jetty_i);
		break;
	default:
		xmfs_error(NULL, "What exactly are you going to do?");
		err = -EOPNOTSUPP;
	}

	if (err) {
		xmfs_error(NULL, "failed to alloc wr or local buffer %ld %d",
			   page_num, err);
		goto free_ret;
	}

	err = xmfs_urma_send_and_wait_jetty(sbi, wr, msg, jetty_i);

free_ret:
	if (msg->ops == XMFS_URMA_READ) {
		for (int i = 0; i < cnt; i++)
			kunmap_local(kaddrs[i]);
	}
	vfree(kaddrs);
	xmfs_urma_free_wr(msg, wr, err);
	vfree(slots);
	return err;
}

int xmfs_pmem_write_multi_pages(struct xmfs_sb_info *sbi, unsigned long offset,
				struct page **pages, unsigned long page_num)
{
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE:
		return 0;
#ifdef CONFIG_XMFS_FS_URMA
	case XMFS_URMA_MODE: {
		if (page_num == 0)
			return 0;
		unsigned long chunk = PAGE_SIZE * page_num;
		struct xmfs_urma_msg msg;
		int err;

		if (xmfs_addr_use_ldst(sbi, offset)) {
			unsigned long i;
			unsigned long off = xmfs_addr_offset(offset);

			for (i = 0; i < page_num; i++) {
				void *kaddr = kmap_local_page(pages[i]);

				memcpy(sbi->kaddr + off + i * PAGE_SIZE, kaddr,
				       PAGE_SIZE);
				kunmap_local(kaddr);
			}
			return 0;
		}

		memset(&msg, 0, sizeof(msg));
		msg.ops = XMFS_URMA_WRITE;
		msg.offset = offset;
		msg.len = chunk;
		err = xmfs_urma_send_pages(sbi, &msg, &offset, pages, page_num);
		if (err)
			return err;

		return 0;
	}
#endif
	default:
		return -ENODEV;
	}
}
EXPORT_SYMBOL(xmfs_pmem_write_multi_pages);

int xmfs_pmem_read_multi_pages(struct xmfs_sb_info *sbi, unsigned long *offsets,
			       struct page **pages, unsigned long page_num)
{
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE:
		return 0;
#ifdef CONFIG_XMFS_FS_URMA
	case XMFS_URMA_MODE: {
		if (page_num == 0)
			return 0;
		unsigned long chunk = PAGE_SIZE * page_num;
		struct xmfs_urma_msg msg;
		int err;

		memset(&msg, 0, sizeof(msg));
		msg.ops = XMFS_URMA_READ;
		msg.len = chunk;
		err = xmfs_urma_send_pages(sbi, &msg, offsets, pages, page_num);
		if (err)
			return err;

		return 0;
	}
#endif
	default:
		return -ENODEV;
	}
}
EXPORT_SYMBOL(xmfs_pmem_read_multi_pages);

int xmfs_send_request(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req,
		      struct xmfs_grant_wait *gw, int id)
{
	struct ubcore_jfs_wr *bad_send_wr = NULL;
	struct ubcore_jfs_wr send_wr = {};
	struct ubcore_sge sge = {};
	int ret, slot;
	struct xmfs_rw_msg *buf;

	int timeout;

	if (sbi->mode == XMFS_SHARED_MEM_MODE)
		return xmfs_mbox_send_request(sbi, req, gw, id);

	if (sbi->debug)
		timeout = msecs_to_jiffies(20000);
	else
		timeout = msecs_to_jiffies(20000);

	buf = urma_pool_acquire(&sbi->urma_cfg.send_pool, &slot);
	if (!buf) {
		xmfs_info(NULL, "cannot get buf to send request");
		return -ENOMEM;
	}
	memcpy(buf, req, sizeof(struct xmfs_rw_msg));
	sge.addr = (u64)buf;
	sge.len = sizeof(*req);
	sge.tseg = sbi->urma_cfg.send_seg;

	send_wr.opcode = UBCORE_OPC_SEND;
	send_wr.tjetty = xmfs_send_tjetty(sbi, id);
	if (!send_wr.tjetty) {
		xmfs_error(sbi->sb, "drop send request: node %d has no send tjetty",
			   id);
		urma_pool_release(&sbi->urma_cfg.send_pool, slot);
		if (gw)
			xa_erase(&sbi->urma_cfg.grant_waits, req->request_id);
		return -EAGAIN;
	}
	send_wr.send.src.sge = &sge;
	send_wr.send.src.num_sge = 1;
	send_wr.flag.value = 0;
	send_wr.flag.bs.complete_enable = 1;
	send_wr.user_ctx = slot;
	send_wr.next = NULL;

	if (req->ops == XMFS_GC)
		xmfs_info(NULL, "gc req send %d", req->status);
	ret = ubcore_post_jetty_send_wr(sbi->urma_cfg.send_jetty, &send_wr,
					&bad_send_wr);
	if (ret) {
		xmfs_info(NULL, "err send request failed %d, release %d", ret,
			  slot);
		urma_pool_release(&sbi->urma_cfg.send_pool, slot);
		if (gw)
			xa_erase(&sbi->urma_cfg.grant_waits, req->request_id);
		return ret;
	}

	/*
	 * GC is fire-and-forget. SETATTR waits only for ATTR_SIZE (needs a
	 * Host log slot). Other SETATTR and any call without gw return here.
	 */
	if (req->ops == XMFS_GC)
		return 0;
	if (req->ops == XMFS_SETATTR && !xmfs_setattr_req_needs_reply(req))
		return 0;
	if (!gw)
		return 0;

	ret = wait_for_completion_interruptible_timeout(&gw->done, timeout);
	xa_erase(&sbi->urma_cfg.grant_waits, req->request_id);

	if (ret <= 0) {
		if (ret == 0)
			ret = -ETIMEDOUT;
		xmfs_warning(sbi->sb,
			     "slave request wait failed: %d, request ID %ld",
			     ret, req->request_id);
		return ret;
	}
	if (gw->grant.type != MSG_RW_GRANT &&
	    gw->grant.type != MSG_RW_ALLOC_GRANT) {
		xmfs_warning(sbi->sb,
			     "unexpected grant: type %d, request ID %ld, op %d",
			     gw->grant.type, gw->grant.request_id,
			     gw->grant.ops);
		return -EINVAL;
	}

	return 0;
}

static int xmfs_urma_get_write_wr_ubuf(struct xmfs_sb_info *sbi,
				       struct ubcore_jfs_wr **wr,
				       struct xmfs_urma_msg *msg, u32 jetty_i)
{
	*wr = vzalloc(sizeof(**wr));
	if (!*wr)
		return -ENOMEM;

	struct wr_status *wrs = kzalloc(sizeof(*wrs), GFP_KERNEL);

	if (!wrs)
		return -ENOMEM;

	(*wr)->rw.src.sge = vzalloc(sizeof(*(*wr)->rw.src.sge));
	(*wr)->rw.dst.sge = vzalloc(sizeof(*(*wr)->rw.dst.sge));
	if (!(*wr)->rw.src.sge || !(*wr)->rw.dst.sge)
		return -ENOMEM;

	wrs->status = URMA_ISSUING;
	init_completion(&wrs->done);
	wrs->ret = 7;
	wrs->ops = XMFS_URMA_WRITE;
	wrs->magic = XMFS_MAGIC;
	wrs->slot = -1;
	refcount_set(&wrs->refs, 1);
	xmfs_wrs_get(wrs);
	(*wr)->opcode = UBCORE_OPC_WRITE;
	(*wr)->flag.bs.complete_enable = 1;
	(*wr)->tjetty = xmfs_data_tjetty(sbi, xmfs_addr_node(msg->offset),
					 jetty_i);
	(*wr)->rw.src.sge->addr = (u64)msg->write_buffer;
	(*wr)->rw.src.sge->len = msg->len;
	(*wr)->rw.src.sge->tseg = xmfs_src_seg(sbi);
	(*wr)->rw.src.num_sge = 1;
	(*wr)->rw.dst.sge->addr =
		xmfs_peer_va(sbi, xmfs_addr_node(msg->offset)) +
		xmfs_addr_offset(msg->offset);
	(*wr)->rw.dst.sge->len = msg->len;
	(*wr)->rw.dst.sge->tseg =
		xmfs_data_seg(sbi, xmfs_addr_node(msg->offset));
	(*wr)->rw.dst.num_sge = 1;
	(*wr)->user_ctx = (u64)(uintptr_t)wrs;
	(*wr)->next = NULL;
	msg->wr_cnt = 1;
	return 0;
}

static int xmfs_urma_get_read_wr_ubuf(struct xmfs_sb_info *sbi,
				      struct ubcore_jfs_wr **wr,
				      struct xmfs_urma_msg *msg, u32 jetty_i)
{
	int trunk_size;
	u32 node = xmfs_addr_node(msg->offset);
	unsigned long off = xmfs_addr_offset(msg->offset);

	if (sbi->debug)
		trunk_size = 4096;
	else
		trunk_size = msg->len;

	u64 wr_count = DIV_ROUND_UP(msg->len, trunk_size);
	struct ubcore_jfs_wr *wr_ptr, *wr_pre = NULL;
	*wr = vzalloc(wr_count * sizeof(struct ubcore_jfs_wr));
	if (!*wr)
		return -ENOMEM;

	wr_ptr = *wr;
	for (u64 read_count = 0; read_count < msg->len;
	     read_count += trunk_size) {
		struct wr_status *wrs =
			kzalloc(sizeof(*wrs), GFP_KERNEL);
		if (!wrs)
			return -ENOMEM;

		wr_ptr->rw.src.sge = vzalloc(sizeof(*wr_ptr->rw.src.sge));
		wr_ptr->rw.dst.sge = vzalloc(sizeof(*wr_ptr->rw.dst.sge));
		if (!wr_ptr->rw.src.sge || !wr_ptr->rw.dst.sge)
			return -ENOMEM;

		wrs->status = URMA_ISSUING;
		init_completion(&wrs->done);
		wrs->ret = 1;
		wrs->ops = XMFS_URMA_READ;
		wrs->magic = XMFS_MAGIC;
		refcount_set(&wrs->refs, 1);
		xmfs_wrs_get(wrs);
		u64 read_len = read_count + trunk_size < msg->len ?
					    trunk_size :
					    msg->len - read_count;
		if (wr_pre)
			wr_pre->next = wr_ptr;
		wr_ptr->opcode = UBCORE_OPC_READ;
		wr_ptr->flag.bs.complete_enable = 1;
		wr_ptr->tjetty = xmfs_data_tjetty(sbi, node, jetty_i);
		wr_ptr->rw.src.sge->addr =
			xmfs_peer_va(sbi, node) + off + read_count;
		wr_ptr->rw.src.sge->len = read_len;
		wr_ptr->rw.src.sge->tseg = xmfs_data_seg(sbi, node);
		wr_ptr->rw.src.num_sge = 1;
		wr_ptr->rw.dst.sge->addr =
			(u64)msg->local_addr + read_count;
		wr_ptr->rw.dst.sge->len = read_len;
		wr_ptr->rw.dst.sge->tseg = xmfs_src_seg(sbi);
		wr_ptr->rw.dst.num_sge = 1;
		wr_ptr->user_ctx = (u64)(uintptr_t)wrs;
		wr_ptr->next = NULL;
		wr_pre = wr_ptr++;
	}
	msg->wr_cnt = wr_count;

	return 0;
}

static int xmfs_urma_send_ubuf(struct xmfs_sb_info *sbi,
			       struct xmfs_urma_msg *msg)
{
	struct ubcore_jfs_wr *wr = NULL;
	int err = 0;
	u32 jetty_i = xmfs_urma_pick_jetty(sbi);

	if (xmfs_addr_use_ldst(sbi, msg->offset))
		return xmfs_local_data_op(sbi, msg);

	switch (msg->ops) {
	case XMFS_URMA_READ:
		err = xmfs_urma_get_read_wr_ubuf(sbi, &wr, msg, jetty_i);
		break;
	case XMFS_URMA_WRITE:
		err = xmfs_urma_get_write_wr_ubuf(sbi, &wr, msg, jetty_i);
		break;
	default:
		xmfs_error(NULL, "What exactly are you going to do?");
		return -EOPNOTSUPP;
	}

	if (err) {
		xmfs_error(NULL, "failed to alloc wr or local buffer");
		goto free_ret;
	}

	err = xmfs_urma_send_and_wait_jetty(sbi, wr, msg, jetty_i);

free_ret:
	xmfs_urma_free_wr(msg, wr, err);
	return err;
}

int xmfs_urma_write_ubuf(struct xmfs_sb_info *sbi, void __user *buf,
			 size_t size, unsigned long offset)
{
	int chunk_size;
	int *slots;
	size_t written = 0;
	int err;
	void *write_buffer;

	if (xmfs_addr_use_ldst(sbi, offset)) {
		if (copy_from_user(sbi->kaddr + xmfs_addr_offset(offset), buf,
				   size))
			return -EFAULT;
		return 0;
	}

	/*
	 * D6: trunk headers live in HEADER_TABLE. Data extents are contiguous
	 * full trunks - do not skip a page at each 2MB boundary.
	 */
	if (sbi->debug)
		chunk_size = PAGE_SIZE;
	else
		chunk_size = XMFS_DEFAULT_CHUNK_SIZE;
	slots = vzalloc(sizeof(int) * (size + PAGE_SIZE - 1) / PAGE_SIZE);

	if (!slots)
		return -ENOMEM;
	write_buffer =
		urma_pool_acquire_nslots(&sbi->urma_cfg.pool,
					 (size + PAGE_SIZE - 1) / PAGE_SIZE,
					 slots);
	if (!write_buffer) {
		vfree(slots);
		xmfs_info(NULL, "write ubuf cannot get a buffer to write");
		return -EINVAL;
	}
	err = copy_from_user(write_buffer, buf, size);
	if (err) {
		xmfs_error(NULL, "write ubuf cannot copy from, size is %ld", size);
		urma_pool_release_nslots(&sbi->urma_cfg.pool,
					 (size + PAGE_SIZE - 1) / PAGE_SIZE,
					 slots);
		vfree(slots);
		return err;
	}
	while (written < size) {
		unsigned long chunk = size - written;
		struct xmfs_urma_msg msg;

		if (chunk > chunk_size)
			chunk = chunk_size;
		msg.ops = XMFS_URMA_WRITE;
		msg.len = chunk;
		msg.offset = offset + written;
		msg.write_buffer = write_buffer + written;
		err = xmfs_urma_send_ubuf(sbi, &msg);
		if (err)
			break;

		written += chunk;
	}
	urma_pool_release_nslots(&sbi->urma_cfg.pool,
				 (size + PAGE_SIZE - 1) / PAGE_SIZE, slots);
	vfree(slots);
	return err;
}

/*
 * Copy userspace into grant extents. Local extents: one copy_from_user into
 * the pool. Remote extents: reuse xmfs_urma_write_ubuf() staging+URMA.
 */
int xmfs_urma_write_ubuf_extents(struct xmfs_sb_info *sbi, void __user *buf,
				 const struct xmfs_data_extent *extents,
				 const size_t *write_lens,
				 unsigned int extent_count)
{
	unsigned int e;
	size_t buf_off = 0;
	int err;

	if (!sbi || !buf || !extents || !write_lens || !extent_count)
		return 0;

	for (e = 0; e < extent_count; e++) {
		unsigned long packed;
		size_t len = write_lens[e];

		if (!len)
			continue;
		packed = xmfs_pack_addr(extents[e].node_id, extents[e].addr);
		err = xmfs_urma_write_ubuf(sbi, buf + buf_off, len, packed);
		if (err)
			return err;
		buf_off += len;
	}
	return 0;
}


int xmfs_urma_read_ubuf(struct xmfs_sb_info *sbi, void __user *buf,
			struct xmfs_read_extent *exts, int ext_cnt, size_t size)
{
	unsigned long copied = 0;
	int i, err = 0;

	if (!sbi || !buf || !exts || ext_cnt <= 0 || !size)
		return 0;

	for (i = 0; i < ext_cnt && copied < size; i++) {
		size_t len = min_t(size_t, exts[i].nr_pages * PAGE_SIZE,
				   size - copied);
		unsigned long packed = exts[i].start_offset;

		if (!len)
			break;

		if (xmfs_addr_use_ldst(sbi, packed)) {
			if (copy_to_user(buf + copied,
					 sbi->kaddr + xmfs_addr_offset(packed),
					 len))
				return -EFAULT;
		} else {
			void *local_buf;
			struct xmfs_urma_msg msg = {};

			local_buf = vzalloc(len);
			if (!local_buf)
				return -ENOMEM;
			msg.ops = XMFS_URMA_READ;
			msg.local_addr = local_buf;
			msg.len = len;
			msg.offset = packed;
			err = xmfs_urma_send_ubuf(sbi, &msg);
			if (!err && copy_to_user(buf + copied, local_buf, len))
				err = -EFAULT;
			vfree(local_buf);
			if (err)
				return err;
		}
		copied += len;
	}
	return 0;
}

static int xmfs_urma_init_write_wr(struct xmfs_sb_info *sbi,
				   struct ubcore_jfs_wr *wr, void *local_buf,
				   unsigned long remote_off, unsigned long len,
				   u32 node_id, u32 jetty_i)
{
	struct wr_status *wrs;

	wrs = kzalloc(sizeof(*wrs), GFP_KERNEL);
	if (!wrs)
		return -ENOMEM;

	wr->rw.src.sge = vzalloc(sizeof(*wr->rw.src.sge));
	wr->rw.dst.sge = vzalloc(sizeof(*wr->rw.dst.sge));
	if (!wr->rw.src.sge || !wr->rw.dst.sge) {
		kfree(wrs);
		vfree(wr->rw.src.sge);
		vfree(wr->rw.dst.sge);
		wr->rw.src.sge = NULL;
		wr->rw.dst.sge = NULL;
		return -ENOMEM;
	}

	WRITE_ONCE(wrs->status, URMA_ISSUING);
	init_completion(&wrs->done);
	wrs->ret = 9;
	wrs->ops = XMFS_URMA_WRITE;
	wrs->magic = XMFS_MAGIC;
	wrs->slot = -1;
	refcount_set(&wrs->refs, 1);
	xmfs_wrs_get(wrs);

	wr->opcode = UBCORE_OPC_WRITE;
	wr->flag.bs.complete_enable = 1;
	wr->tjetty = xmfs_data_tjetty(sbi, node_id, jetty_i);
	wr->rw.src.sge->addr = (u64)local_buf;
	wr->rw.src.sge->len = len;
	wr->rw.src.sge->tseg = xmfs_src_seg(sbi);
	wr->rw.src.num_sge = 1;
	wr->rw.dst.sge->addr = xmfs_peer_va(sbi, node_id) + remote_off;
	wr->rw.dst.sge->len = len;
	wr->rw.dst.sge->tseg = xmfs_data_seg(sbi, node_id);
	wr->rw.dst.num_sge = 1;
	wr->user_ctx = (u64)(uintptr_t)wrs;
	wr->next = NULL;
	return 0;
}

static void xmfs_urma_free_write_chain(struct ubcore_jfs_wr *wr, int wr_cnt,
				       int err)
{
	int i;
	struct wr_status *wrs;

	if (!wr)
		return;

	for (i = 0; i < wr_cnt; i++) {
		vfree(wr[i].rw.src.sge);
		vfree(wr[i].rw.dst.sge);
		wrs = (struct wr_status *)(uintptr_t)wr[i].user_ctx;
		if (wrs && err && err != -EAGAIN)
			kfree(wrs);
	}
	vfree(wr);
}

static int xmfs_urma_post_write_chain(struct xmfs_sb_info *sbi,
				      struct ubcore_jfs_wr *wr, int wr_cnt,
				      u32 jetty_i)
{
	struct xmfs_urma_msg msg = {};
	int err;

	if (!wr || wr_cnt <= 0)
		return 0;

	wr[wr_cnt - 1].next = NULL;
	err = xmfs_urma_send_and_wait_jetty(sbi, wr, &msg, jetty_i);
	xmfs_urma_free_write_chain(wr, wr_cnt, err);
	return err;
}

int xmfs_urma_write_buf_extents(struct xmfs_sb_info *sbi, void *buf,
				const struct xmfs_data_extent *extents,
				const size_t *write_lens,
				unsigned int extent_count)
{
	struct ubcore_jfs_wr *wr;
	unsigned int e, wr_cnt, wr_max, chunk_size;
	size_t buf_off;
	u32 jetty_i;
	int err;

	if (!sbi || !buf || !extents || !write_lens || !extent_count)
		return 0;

	if (sbi->debug)
		chunk_size = PAGE_SIZE;
	else
		chunk_size = XMFS_DEFAULT_CHUNK_SIZE;

	wr_max = 0;
	for (e = 0; e < extent_count; e++) {
		if (write_lens[e] &&
		    !xmfs_addr_use_ldst(sbi,
					xmfs_pack_addr(extents[e].node_id,
						       extents[e].addr)))
			wr_max += DIV_ROUND_UP(write_lens[e], chunk_size);
	}

	wr = NULL;
	if (wr_max) {
		wr = vzalloc(wr_max * sizeof(*wr));
		if (!wr)
			return -ENOMEM;
	}

	jetty_i = xmfs_urma_pick_jetty(sbi);
	wr_cnt = 0;
	buf_off = 0;
	for (e = 0; e < extent_count; e++) {
		size_t written = 0;

		if (xmfs_addr_use_ldst(sbi,
				       xmfs_pack_addr(extents[e].node_id,
						      extents[e].addr))) {
			if (write_lens[e])
				memcpy(sbi->kaddr + extents[e].addr,
				       buf + buf_off, write_lens[e]);
			buf_off += write_lens[e];
			continue;
		}
		while (written < write_lens[e]) {
			unsigned long chunk = write_lens[e] - written;

			if (chunk > chunk_size)
				chunk = chunk_size;
			err = xmfs_urma_init_write_wr(sbi, &wr[wr_cnt],
						      buf + buf_off,
						      extents[e].addr + written,
						      chunk,
						      extents[e].node_id,
						      jetty_i);
			if (err) {
				xmfs_urma_free_write_chain(wr, wr_cnt, err);
				return err;
			}
			if (wr_cnt > 0)
				wr[wr_cnt - 1].next = &wr[wr_cnt];
			wr_cnt++;
			written += chunk;
			buf_off += chunk;
		}
	}

	return xmfs_urma_post_write_chain(sbi, wr, wr_cnt, jetty_i);
}

int xmfs_urma_write_logs(struct xmfs_sb_info *sbi, unsigned long log_base,
			 int slot_start, const struct xmfs_log *logs,
			 unsigned int count)
{
	struct ubcore_jfs_wr *wr;
	void *buf;
	u32 *slots;
	unsigned int i, nr_pages;
	size_t log_size = sizeof(*logs);
	u32 jetty_i;
	int err;

	if (!sbi || !logs || !count)
		return 0;

	if (xmfs_addr_use_ldst(sbi, xmfs_pack_addr(0, log_base))) {
		memcpy(sbi->kaddr + log_base +
			       (unsigned long)slot_start * log_size,
		       logs, count * log_size);
		return 0;
	}

	nr_pages = DIV_ROUND_UP(count * log_size, PAGE_SIZE);
	slots = vzalloc(nr_pages * sizeof(*slots));
	if (!slots)
		return -ENOMEM;

	buf = urma_pool_acquire_nslots(&sbi->urma_cfg.pool, nr_pages, slots);
	if (!buf) {
		vfree(slots);
		return -EINVAL;
	}

	wr = vzalloc(count * sizeof(*wr));
	if (!wr) {
		urma_pool_release_nslots(&sbi->urma_cfg.pool, nr_pages, slots);
		vfree(slots);
		return -ENOMEM;
	}

	jetty_i = xmfs_urma_pick_jetty(sbi);
	for (i = 0; i < count; i++) {
		void *src = buf + i * log_size;
		unsigned long dst;

		memcpy(src, &logs[i], log_size);
		dst = log_base + (slot_start + i) * log_size;
		err = xmfs_urma_init_write_wr(sbi, &wr[i], src, dst, log_size,
					      0, jetty_i);
		if (err) {
			xmfs_urma_free_write_chain(wr, i, err);
			urma_pool_release_nslots(&sbi->urma_cfg.pool, nr_pages,
						 slots);
			vfree(slots);
			return err;
		}
		if (i > 0)
			wr[i - 1].next = &wr[i];
	}

	err = xmfs_urma_post_write_chain(sbi, wr, count, jetty_i);
	urma_pool_release_nslots(&sbi->urma_cfg.pool, nr_pages, slots);
	vfree(slots);
	return err;
}

int xmfs_urma_fill_write_page(struct xmfs_sb_info *sbi,
			      struct ubcore_jfs_wr *wr,
			      struct xmfs_urma_msg *msg, int slot)
{
	struct wr_status *wrs = kzalloc(sizeof(*wrs), GFP_KERNEL);

	if (!wrs)
		return -ENOMEM;
	wr->rw.src.sge = vzalloc(sizeof(*wr->rw.src.sge));
	wr->rw.dst.sge = vzalloc(sizeof(*wr->rw.dst.sge));
	if (!wr->rw.src.sge || !wr->rw.dst.sge) {
		kfree(wrs);
		if (wr->rw.src.sge)
			vfree(wr->rw.src.sge);
		if (wr->rw.dst.sge)
			vfree(wr->rw.dst.sge);
		return -ENOMEM;
	}

	wrs->status = URMA_ISSUING;
	init_completion(&wrs->done);
	wrs->ret = 6;
	wrs->ops = XMFS_URMA_WRITE;
	wrs->magic = XMFS_MAGIC;
	wrs->slot = -1;
	refcount_set(&wrs->refs, 1);
	xmfs_wrs_get(wrs);
	memcpy(msg->write_buffer, msg->local_addr, msg->len);

	wr->opcode = UBCORE_OPC_WRITE;
	wr->flag.bs.complete_enable = 1;
	wr->tjetty = xmfs_data_tjetty(sbi, xmfs_addr_node(msg->offset),
				     xmfs_urma_pick_jetty(sbi));
	wr->rw.src.sge->addr = (u64)msg->write_buffer;
	wr->rw.src.sge->len = msg->len;
	wr->rw.src.sge->tseg = xmfs_src_seg(sbi);
	wr->rw.src.num_sge = 1;
	wr->rw.dst.sge->addr =
		xmfs_peer_va(sbi, xmfs_addr_node(msg->offset)) +
		xmfs_addr_offset(msg->offset);
	wr->rw.dst.sge->len = msg->len;
	wr->rw.dst.sge->tseg =
		xmfs_data_seg(sbi, xmfs_addr_node(msg->offset));
	wr->rw.dst.num_sge = 1;
	wr->user_ctx = (u64)(uintptr_t)wrs;
	wr->next = NULL;
	msg->wr_cnt = 1;
	return 0;
}

int xmfs_urma_send_write_pages(struct xmfs_sb_info *sbi,
			       struct ubcore_jfs_wr *wr)
{
	struct ubcore_jfs_wr *cur;
	struct wr_status *wrs;
	int err;

	if (!wr)
		return -EINVAL;
	struct xmfs_urma_msg msg;

	msg.offset = 0;
	msg.len = 0;
	err = xmfs_urma_send_and_wait(sbi, &wr[0], &msg);

	cur = &wr[0];
	while (cur) {
		vfree(cur->rw.src.sge);
		vfree(cur->rw.dst.sge);
		wrs = (struct wr_status *)cur->user_ctx;
		if (wrs && err != -EAGAIN && err != 0)
			kfree(wrs);
		cur = cur->next;
	}

	vfree(wr);

	return err;
}

int xmfs_pmem_read(struct xmfs_sb_info *sbi, unsigned long offset, void *buf,
		   unsigned long size)
{
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE:
		memcpy(buf, sbi->kaddr + offset, size);
		return 0;
#ifdef CONFIG_XMFS_FS_URMA
	case XMFS_URMA_MODE:
		if (xmfs_addr_use_ldst(sbi, offset)) {
			memcpy(buf, sbi->kaddr + xmfs_addr_offset(offset),
			       size);
			return 0;
		}
		return get_meta_and_copy(sbi, offset, buf, size, NULL, 0);
#endif
	default:
		return -ENODEV;
	}
}
EXPORT_SYMBOL(xmfs_pmem_read);

int xmfs_pmem_cas(struct xmfs_sb_info *sbi, unsigned long offset,
		  u64 old_val, u64 new_val)
{
	switch (sbi->mode) {
	case XMFS_SHARED_MEM_MODE:
	case XMFS_HYBRID_MODE: {
		u64 *p = (u64 *)(sbi->kaddr + offset);

		return atomic64_cmpxchg((atomic64_t *)p, old_val, new_val) ==
				       old_val ?
			       0 :
			       -EAGAIN;
	}
#ifdef CONFIG_XMFS_FS_URMA
	case XMFS_URMA_MODE: {
		struct xmfs_urma_msg msg;
		u64 result;
		int err;

		if (xmfs_addr_use_ldst(sbi, offset)) {
			u64 *p = (u64 *)(sbi->kaddr + xmfs_addr_offset(offset));

			return atomic64_cmpxchg((atomic64_t *)p, old_val,
					       new_val) == old_val ?
				       0 :
				       -EAGAIN;
		}

		memset(&msg, 0, sizeof(msg));
		msg.ops = XMFS_URMA_CAS;
		msg.offset = offset;
		msg.len = 8;
		msg.local_addr = &result;
		msg.cas_cmp_data = old_val;
		msg.cas_swap_data = new_val;
		err = xmfs_urma_send(sbi, &msg);
		if (err)
			return err;
		return result == old_val ? 0 : -EAGAIN;
	}
#endif
	default:
		return -ENODEV;
	}
}
EXPORT_SYMBOL(xmfs_pmem_cas);

int xmfs_urma_send(struct xmfs_sb_info *sbi, struct xmfs_urma_msg *msg)
{
	struct ubcore_jfs_wr *wr = NULL;
	int err = 0;
	u32 jetty_i = xmfs_urma_pick_jetty(sbi);

	if (xmfs_addr_use_ldst(sbi, msg->offset))
		return xmfs_local_data_op(sbi, msg);

	if (msg->ops == XMFS_URMA_WRITE && msg->len > PAGE_SIZE) {
		xmfs_error(NULL,
			   "write more than PAGE_SIZE is now unsupported");
		return -EOPNOTSUPP;
	}

	switch (msg->ops) {
	case XMFS_URMA_READ:
		err = xmfs_urma_get_read_wr(sbi, &wr, msg, jetty_i);
		break;
	case XMFS_URMA_WRITE:
		err = xmfs_urma_get_write_wr(sbi, &wr, msg, jetty_i);
		break;
	case XMFS_URMA_CAS:
		err = xmfs_urma_get_cas_wr(sbi, &wr, msg, jetty_i);
		break;
	default:
		xmfs_error(NULL, "What exactly are you going to do?");
		return -EOPNOTSUPP;
	}

	if (err) {
		xmfs_error(NULL, "failed to alloc wr or local buffer");
		goto free_ret;
	}

	err = xmfs_urma_send_and_wait_jetty(sbi, wr, msg, jetty_i);

free_ret:
	xmfs_urma_free_wr(msg, wr, err);
	return err;
}

static void xmfs_post_read_free(struct ubcore_jfs_wr *wr, struct wr_status *wrs)
{
	if (wr) {
		kfree(wr->rw.src.sge);
		kfree(wr->rw.dst.sge);
		kfree(wr);
	}
	kfree(wrs);
}

int xmfs_urma_post_read(struct xmfs_sb_info *sbi, void *dst, size_t len,
			unsigned long packed, void (*done)(void *data, int err),
			void *data, bool nowait)
{
	gfp_t gfp = nowait ? GFP_NOWAIT | __GFP_NOWARN : GFP_KERNEL;
	struct ubcore_jfs_wr *wr, *bad = NULL;
	struct wr_status *wrs;
	u32 node = xmfs_addr_node(packed);
	u32 jetty_i;
	int err;

	if (!sbi || !dst || !len || !done)
		return -EINVAL;

	wr = kzalloc(sizeof(*wr), gfp);
	wrs = kzalloc(sizeof(*wrs), gfp);
	if (!wr || !wrs)
		goto again;
	wr->rw.src.sge = kzalloc(sizeof(*wr->rw.src.sge), gfp);
	wr->rw.dst.sge = kzalloc(sizeof(*wr->rw.dst.sge), gfp);
	if (!wr->rw.src.sge || !wr->rw.dst.sge)
		goto again;

	refcount_set(&wrs->refs, 1);
	wrs->magic = XMFS_MAGIC;
	wrs->ops = XMFS_URMA_READ;
	wrs->slot = -1;
	wrs->status = URMA_ISSUING;
	wrs->done_fn = done;
	wrs->done_data = data;
	wrs->wr = wr;
	init_completion(&wrs->done);

	jetty_i = xmfs_urma_pick_jetty(sbi);
	wr->opcode = UBCORE_OPC_READ;
	wr->flag.bs.complete_enable = 1;
	wr->tjetty = xmfs_data_tjetty(sbi, node, jetty_i);
	wr->rw.src.sge->addr = xmfs_peer_va(sbi, node) +
			       xmfs_addr_offset(packed);
	wr->rw.src.sge->len = len;
	wr->rw.src.sge->tseg = xmfs_data_seg(sbi, node);
	wr->rw.src.num_sge = 1;
	wr->rw.dst.sge->addr = (u64)(uintptr_t)dst;
	wr->rw.dst.sge->len = len;
	wr->rw.dst.sge->tseg = xmfs_src_seg(sbi);
	wr->rw.dst.num_sge = 1;
	wr->user_ctx = (u64)(uintptr_t)wrs;

	if (!wr->tjetty || !wr->rw.src.sge->tseg || !wr->rw.dst.sge->tseg ||
	    !xmfs_peer_va(sbi, node)) {
		xmfs_post_read_free(wr, wrs);
		return -EIO;
	}
	if (!sbi->urma_cfg.jetty[jetty_i]) {
		xmfs_post_read_free(wr, wrs);
		return -EIO;
	}
	err = ubcore_post_jetty_send_wr(sbi->urma_cfg.jetty[jetty_i], wr, &bad);
	if (err) {
		xmfs_post_read_free(wr, wrs);
		return nowait ? -EAGAIN : -EIO;
	}
	return 0;

again:
	xmfs_post_read_free(wr, wrs);
	return nowait ? -EAGAIN : -ENOMEM;
}

#else

void xmfs_urma_stop_pollers(struct xmfs_sb_info *sbi)
{
}

void xmfs_urma_unregister(struct xmfs_sb_info *sbi)
{
}

int xmfs_urma_register(struct xmfs_sb_info *sbi, struct xmfs_fs_context *ctx)
{
	return -EOPNOTSUPP;
}

void xmfs_urma_unimport(struct xmfs_sb_info *sbi)
{
}

int xmfs_urma_import(struct xmfs_sb_info *sbi, struct xmfs_fs_context *ctx)
{
	return -EOPNOTSUPP;
}

int xmfs_import_jetty(struct xmfs_sb_info *sbi, struct urma_info info,
		      int index, bool is_send)
{
	return -EOPNOTSUPP;
}

int xmfs_import_peer(struct xmfs_sb_info *sbi, const struct xmfs_pool_pub *pub)
{
	return -EOPNOTSUPP;
}

int xmfs_urma_register_pool_seg(struct xmfs_sb_info *sbi)
{
	return 0;
}

void xmfs_fill_pool_pub(struct xmfs_sb_info *sbi, struct xmfs_pool_pub *pub)
{
}

int xmfs_request_remote_alloc(struct xmfs_sb_info *sbi, u32 target,
			      unsigned long pages, struct xmfs_rw_msg *grant)
{
	if (sbi && sbi->mode == XMFS_SHARED_MEM_MODE)
		return xmfs_mbox_request_alloc(sbi, target, pages, grant);
	return -EOPNOTSUPP;
}

int xmfs_send_request(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req,
		      struct xmfs_grant_wait *gw, int id)
{
	if (sbi->mode == XMFS_SHARED_MEM_MODE)
		return xmfs_mbox_send_request(sbi, req, gw, id);
	return -EOPNOTSUPP;
}

int xmfs_urma_send(struct xmfs_sb_info *sbi, struct xmfs_urma_msg *msg)
{
	return -EOPNOTSUPP;
}

int xmfs_urma_post_read(struct xmfs_sb_info *sbi, void *dst, size_t len,
			unsigned long packed, void (*done)(void *data, int err),
			void *data, bool nowait)
{
	return -EOPNOTSUPP;
}

int xmfs_pmem_write_multi_pages(struct xmfs_sb_info *sbi, unsigned long offset,
				struct page **pages, unsigned long page_num)
{
	return -EOPNOTSUPP;
}

int xmfs_pmem_read_multi_pages(struct xmfs_sb_info *sbi, unsigned long *offsets,
			       struct page **pages, unsigned long page_num)
{
	unsigned long i;

	if (!sbi || !offsets || !pages || !page_num)
		return 0;

	/*
	 * Single-writer build: every published page is in the local pool.
	 * Callers mark the folio uptodate after this returns, so a stub
	 * that fails the copy would publish uninitialized pages.
	 */
	for (i = 0; i < page_num; i++) {
		void *kaddr;

		if (!pages[i])
			return -EINVAL;
		if (!xmfs_addr_use_ldst(sbi, offsets[i]))
			return -EOPNOTSUPP;
		kaddr = kmap_local_page(pages[i]);
		memcpy(kaddr, sbi->kaddr + xmfs_addr_offset(offsets[i]),
		       PAGE_SIZE);
		kunmap_local(kaddr);
	}
	return 0;
}

int xmfs_urma_write_ubuf(struct xmfs_sb_info *sbi, void __user *buf,
			 size_t size, unsigned long offset)
{
	return -EOPNOTSUPP;
}
int xmfs_urma_write_ubuf_extents(struct xmfs_sb_info *sbi, void __user *buf,
				 const struct xmfs_data_extent *extents,
				 const size_t *write_lens,
				 unsigned int extent_count)
{
	return -EOPNOTSUPP;
}


int xmfs_urma_read_ubuf(struct xmfs_sb_info *sbi, void __user *buf,
			struct xmfs_read_extent *exts, int ext_cnt, size_t size)
{
	unsigned long copied = 0;
	int i;

	if (!sbi || !buf || !exts || ext_cnt <= 0 || !size)
		return 0;

	/*
	 * Same local half as the URMA build. read/pread on both host and
	 * slave is an ubuf iter and lands here; shared memory is a copy
	 * out of the pool, not a remote READ.
	 */
	for (i = 0; i < ext_cnt && copied < size; i++) {
		size_t len = min_t(size_t, exts[i].nr_pages * PAGE_SIZE,
				   size - copied);
		unsigned long packed = exts[i].start_offset;

		if (!len)
			break;
		if (!xmfs_addr_use_ldst(sbi, packed))
			return -EOPNOTSUPP;
		if (copy_to_user(buf + copied,
				 sbi->kaddr + xmfs_addr_offset(packed), len))
			return -EFAULT;
		copied += len;
	}
	return 0;
}

int xmfs_pmem_write(struct xmfs_sb_info *sbi, unsigned long offset,
		    const void *buf, unsigned long size)
{
	if (!sbi || !buf)
		return -EINVAL;
	if (sbi->mode != XMFS_SHARED_MEM_MODE &&
	    sbi->mode != XMFS_HYBRID_MODE)
		return -EOPNOTSUPP;
	if (!xmfs_addr_use_ldst(sbi, offset))
		return -EOPNOTSUPP;
	memcpy(sbi->kaddr + xmfs_addr_offset(offset), buf, size);
	return 0;
}
EXPORT_SYMBOL(xmfs_pmem_write);

int xmfs_pmem_read(struct xmfs_sb_info *sbi, unsigned long offset, void *buf,
		   unsigned long size)
{
	if (!sbi || !buf)
		return -EINVAL;
	if (sbi->mode != XMFS_SHARED_MEM_MODE &&
	    sbi->mode != XMFS_HYBRID_MODE)
		return -EOPNOTSUPP;
	if (!xmfs_addr_use_ldst(sbi, offset))
		return -EOPNOTSUPP;
	memcpy(buf, sbi->kaddr + xmfs_addr_offset(offset), size);
	return 0;
}
EXPORT_SYMBOL(xmfs_pmem_read);

int xmfs_pmem_cas(struct xmfs_sb_info *sbi, unsigned long offset,
		  u64 old_val, u64 new_val)
{
	u64 *p;

	if (!sbi)
		return -EINVAL;
	if (sbi->mode != XMFS_SHARED_MEM_MODE &&
	    sbi->mode != XMFS_HYBRID_MODE)
		return -EOPNOTSUPP;
	if (!xmfs_addr_use_ldst(sbi, offset))
		return -EOPNOTSUPP;
	p = (u64 *)(sbi->kaddr + xmfs_addr_offset(offset));
	return atomic64_cmpxchg((atomic64_t *)p, old_val, new_val) == old_val ?
		       0 :
		       -EAGAIN;
}
EXPORT_SYMBOL(xmfs_pmem_cas);

#endif
