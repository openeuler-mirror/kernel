// SPDX-License-Identifier: GPL-2.0-only
/*
 * Shared-memory control mailbox for load/store mounts.
 *
 * URMA keeps its jetty SEND path. This file runs only when mode is
 * XMFS_SHARED_MEM_MODE and the host published a non-zero slot count.
 */

#include "xmfs_i.h"

#include <linux/delay.h>
#include <linux/kthread.h>
#include <linux/slab.h>
#include <linux/wait.h>

static struct xmfs_mbox_hdr *xmfs_mbox_hdr(struct xmfs_sb_info *sbi)
{
	return (struct xmfs_mbox_hdr *)(sbi->kaddr + MSG_RING_OFFSET);
}

static struct xmfs_mbox_slot *xmfs_mbox_body(struct xmfs_sb_info *sbi, u32 idx)
{
	return (struct xmfs_mbox_slot *)((char *)xmfs_mbox_hdr(sbi) +
					 XMFS_MBOX_HDR_RESERVE +
					 (size_t)idx * XMFS_MBOX_STRIDE);
}

static struct xmfs_alloc_slot *xmfs_alloc_slot(struct xmfs_sb_info *sbi,
					       u32 receiver, u32 sender)
{
	u32 col = sender > receiver ? sender - 1 : sender;
	u32 idx = receiver * XMFS_ALLOC_PER_NODE + col;

	return (struct xmfs_alloc_slot *)(sbi->kaddr + MSG_RING_OFFSET +
					  MSG_RING_SIZE - XMFS_ALLOC_AREA +
					  (size_t)idx * XMFS_ALLOC_STRIDE);
}

static void xmfs_alloc_serve(struct xmfs_sb_info *sbi)
{
	u32 peer;

	if (sbi->id < 0 || sbi->id >= XMFS_ALLOC_NODES)
		return;
	for (peer = 0; peer < XMFS_ALLOC_NODES; peer++) {
		struct xmfs_alloc_slot *slot;
		struct xmfs_data_reserve_result dr = {};
		int err;

		if (peer == (u32)sbi->id)
			continue;
		slot = xmfs_alloc_slot(sbi, sbi->id, peer);
		/* Serve the slot only after READY. */
		if (smp_load_acquire(&slot->state) != XMFS_MBOX_READY)
			continue;
		if (cmpxchg(&slot->state, XMFS_MBOX_READY,
			    XMFS_MBOX_PROCESSING) != XMFS_MBOX_READY)
			continue;
		err = xmfs_reserve_local_data(sbi, slot->pages, &dr);
		if (err) {
			slot->result = err;
			slot->extent_count = 0;
			/* Publish ERROR after the result stores. */
			smp_store_release(&slot->state, XMFS_MBOX_ERROR);
			continue;
		}
		slot->result = 0;
		slot->extent_count = dr.extent_count;
		slot->allocated_pages = dr.allocated_pages;
		slot->remaining_pages = dr.remaining_pages;
		memcpy(slot->extents, dr.extents, sizeof(slot->extents));
		/* Payload is visible before the flag. */
		smp_wmb();
		/* Publish DONE after the extent stores. */
		smp_store_release(&slot->state, XMFS_MBOX_DONE);
		wake_up_all(&sbi->mbox_wq);
	}
}

static int xmfs_mbox_get_quota(struct xmfs_mbox_hdr *hdr, u32 id, u32 cap)
{
	u32 held;

	if (id >= XMFS_MAX_NODES)
		return -EINVAL;
	for (;;) {
		held = READ_ONCE(hdr->held[id]);
		if (held >= cap)
			return -EAGAIN;
		if (cmpxchg(&hdr->held[id], held, held + 1) == held)
			return 0;
	}
}

static void xmfs_mbox_put_quota(struct xmfs_mbox_hdr *hdr, u32 id)
{
	u32 held;

	if (id >= XMFS_MAX_NODES)
		return;
	do {
		held = READ_ONCE(hdr->held[id]);
		if (!held)
			return;
	} while (cmpxchg(&hdr->held[id], held, held - 1) != held);
}

static void xmfs_mbox_drop_slot(struct xmfs_sb_info *sbi, u32 idx,
				bool already_empty)
{
	struct xmfs_mbox_hdr *hdr = sbi->mbox_hdr;

	if (!already_empty) {
		/* Free the slot after the reply is read. */
		smp_store_release(&hdr->state[idx], XMFS_MBOX_EMPTY);
	}
	spin_lock(&sbi->mbox_lock);
	clear_bit(idx, sbi->mbox_owned);
	spin_unlock(&sbi->mbox_lock);
	xmfs_mbox_put_quota(hdr, sbi->id);
	WRITE_ONCE(sbi->mbox_epoch, sbi->mbox_epoch + 1);
	wake_up_all(&sbi->mbox_wq);
}

static int xmfs_mbox_claim(struct xmfs_sb_info *sbi, u32 *slot)
{
	struct xmfs_mbox_hdr *hdr = sbi->mbox_hdr;
	u32 n = hdr->slot_count;
	u32 start, i, idx;
	int err;

	err = xmfs_mbox_get_quota(hdr, sbi->id, sbi->mbox_per_node);
	if (err)
		return err;

	start = READ_ONCE(sbi->mbox_cursor);
	for (i = 0; i < n; i++) {
		idx = (start + i) % n;
		if (cmpxchg(&hdr->state[idx], XMFS_MBOX_EMPTY,
			    XMFS_MBOX_CLAIMED) != XMFS_MBOX_EMPTY)
			continue;
		WRITE_ONCE(sbi->mbox_cursor, (idx + 1) % n);
		spin_lock(&sbi->mbox_lock);
		set_bit(idx, sbi->mbox_owned);
		spin_unlock(&sbi->mbox_lock);
		*slot = idx;
		return 0;
	}

	xmfs_mbox_put_quota(hdr, sbi->id);
	return -EAGAIN;
}

static bool xmfs_mbox_slot_ready(struct xmfs_mbox_hdr *hdr, u32 idx)
{
	/* See the state the peer published. */
	u32 st = smp_load_acquire(&hdr->state[idx]);

	return st == XMFS_MBOX_DONE || st == XMFS_MBOX_ERROR;
}

static bool xmfs_mbox_local_done(struct xmfs_sb_info *sbi)
{
	struct xmfs_mbox_hdr *hdr = sbi->mbox_hdr;
	unsigned int idx;

	for_each_set_bit(idx, sbi->mbox_owned, sbi->mbox_slots) {
		if (xmfs_mbox_slot_ready(hdr, idx))
			return true;
	}
	return false;
}

static bool xmfs_mbox_host_once(struct xmfs_sb_info *sbi)
{
	struct xmfs_mbox_hdr *hdr = sbi->mbox_hdr;
	u32 n = READ_ONCE(hdr->slot_count);
	u32 start = READ_ONCE(hdr->cursor);
	u32 i;

	for (i = 0; i < n; i++) {
		struct xmfs_mbox_slot *body;
		struct xmfs_rw_msg req, grant;
		u32 idx = (start + i) % n;
		u32 st;

		/* See the state the peer published. */
		st = smp_load_acquire(&hdr->state[idx]);
		if (st != XMFS_MBOX_READY)
			continue;
		if (cmpxchg(&hdr->state[idx], XMFS_MBOX_READY,
			    XMFS_MBOX_PROCESSING) != XMFS_MBOX_READY)
			continue;

		WRITE_ONCE(hdr->cursor, (idx + 1) % n);
		body = xmfs_mbox_body(sbi, idx);
		memcpy(&req, &body->msg, sizeof(req));
		if (!req.slave_id && body->writer_id)
			req.slave_id = body->writer_id;
		memset(&grant, 0, sizeof(grant));
		xmfs_host_handle_urma_request(sbi, req.slave_id, &req, &grant);
		if (!grant.request_id)
			grant.request_id = req.request_id;
		grant.slave_id = req.slave_id;
		grant.ops = req.ops;
		memcpy(&body->msg, &grant, sizeof(grant));
		/* Payload is visible before the flag. */
		smp_wmb();
		/* Publish the state after the payload. */
		smp_store_release(&hdr->state[idx],
				  grant.type == MSG_RW_ERROR ?
				  XMFS_MBOX_ERROR : XMFS_MBOX_DONE);
		return true;
	}
	return false;
}

static void xmfs_mbox_reap_background(struct xmfs_sb_info *sbi)
{
	struct xmfs_mbox_hdr *hdr = sbi->mbox_hdr;
	unsigned int idx = 0;

	if (!hdr || !sbi->mbox_slots)
		return;

	for (;;) {
		struct xmfs_mbox_slot *body;
		struct xmfs_rw_msg grant;
		struct inode *inode;
		unsigned int e, p;

		idx = find_next_bit(sbi->mbox_owned, sbi->mbox_slots, idx);
		if (idx >= sbi->mbox_slots)
			break;
		body = xmfs_mbox_body(sbi, idx);
		if (!READ_ONCE(body->pad) || !xmfs_mbox_slot_ready(hdr, idx)) {
			idx++;
			continue;
		}
		memcpy(&grant, &body->msg, sizeof(grant));
		body->pad = 0;
		xmfs_mbox_drop_slot(sbi, idx, false);
		if (grant.type == MSG_RW_ERROR) {
			inode = ilookup(sbi->sb, grant.i_ino);
			if (inode) {
				XMFS_I(inode)->die = true;
				iput(inode);
			}
		} else if (grant.version) {
			for (e = 0; e < grant.extent_count; e++) {
				for (p = 0; p < grant.extents[e].pages; p++)
					xmfs_maybe_seal_trunk(
						sbi,
						xmfs_pack_addr(
							grant.extents[e].node_id,
							grant.extents[e].addr +
							(unsigned long)p * PAGE_SIZE),
						grant.version + e);
			}
		}
		atomic_dec(&sbi->mbox_bg);
		wake_up_all(&sbi->mbox_wq);
		idx++;
	}
}

static int xmfs_mbox_thread(void *data)
{
	struct xmfs_sb_info *sbi = data;
	unsigned int delay = 0;
	unsigned long drain_deadline = 0;

	while (!kthread_should_stop() || atomic_read(&sbi->mbox_bg)) {
		bool busy = false;

		if (kthread_should_stop()) {
			if (!drain_deadline)
				drain_deadline = jiffies + msecs_to_jiffies(2000);
			if (time_after(jiffies, drain_deadline))
				break;
		}
		if (!sbi->id && xmfs_mbox_host_once(sbi))
			busy = true;
		xmfs_alloc_serve(sbi);
		xmfs_mbox_reap_background(sbi);
		if (xmfs_mbox_local_done(sbi)) {
			wake_up_all(&sbi->mbox_wq);
			busy = true;
		}
		if (busy) {
			delay = 0;
			cond_resched();
			continue;
		}
		delay = delay ? min(delay * 2, 1000U) : 4U;
		usleep_range(delay, delay + 4);
	}
	xmfs_mbox_reap_background(sbi);
	wake_up_all(&sbi->mbox_wq);
	return 0;
}

int xmfs_mbox_post_commit(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req)
{
	struct xmfs_mbox_slot *body;
	unsigned long deadline;
	u32 slot;
	int err;

	if (!sbi || sbi->mode != XMFS_SHARED_MEM_MODE || !sbi->mbox_slots)
		return -EOPNOTSUPP;

	deadline = jiffies + msecs_to_jiffies(20000);
	for (;;) {
		u32 seen = READ_ONCE(sbi->mbox_epoch);

		err = xmfs_mbox_claim(sbi, &slot);
		if (!err)
			break;
		if (err != -EAGAIN)
			return err;
		if (time_after(jiffies, deadline) || READ_ONCE(sbi->mbox_dead))
			return READ_ONCE(sbi->mbox_dead) ? -EIO : -ETIMEDOUT;
		wait_event_timeout(sbi->mbox_wq,
				   READ_ONCE(sbi->mbox_dead) ||
				   READ_ONCE(sbi->mbox_epoch) != seen, 1);
	}

	atomic_inc(&sbi->mbox_bg);
	body = xmfs_mbox_body(sbi, slot);
	body->writer_id = sbi->id;
	body->request_id = req->request_id;
	body->pad = 1;
	memcpy(&body->msg, req, sizeof(*req));
	/* Payload is visible before the flag. */
	smp_wmb();
	/* Publish READY after the body stores. */
	smp_store_release(&sbi->mbox_hdr->state[slot], XMFS_MBOX_READY);
	wake_up_all(&sbi->mbox_wq);
	return 0;
}

int xmfs_mbox_request_alloc(struct xmfs_sb_info *sbi, u32 target,
			    unsigned long pages, struct xmfs_rw_msg *grant)
{
	struct xmfs_alloc_slot *slot;
	unsigned long deadline;
	u32 state;

	if (!sbi || sbi->mode != XMFS_SHARED_MEM_MODE || !grant || !pages)
		return -EINVAL;
	if (!target || target == (u32)sbi->id || target >= XMFS_ALLOC_NODES ||
	    sbi->id < 0 || sbi->id >= XMFS_ALLOC_NODES)
		return -EINVAL;

	slot = xmfs_alloc_slot(sbi, target, sbi->id);
	deadline = jiffies + msecs_to_jiffies(20000);
	for (;;) {
		state = cmpxchg(&slot->state, XMFS_MBOX_EMPTY,
				XMFS_MBOX_CLAIMED);
		if (state == XMFS_MBOX_EMPTY)
			break;
		if (time_after(jiffies, deadline) || READ_ONCE(sbi->mbox_dead))
			return READ_ONCE(sbi->mbox_dead) ? -EIO : -ETIMEDOUT;
		wait_event_timeout(sbi->mbox_wq,
				   READ_ONCE(slot->state) == XMFS_MBOX_EMPTY ||
				   READ_ONCE(sbi->mbox_dead), 1);
	}

	slot->from_id = sbi->id;
	slot->pages = pages;
	slot->extent_count = 0;
	slot->allocated_pages = 0;
	slot->remaining_pages = pages;
	slot->result = 0;
	/* Payload is visible before the flag. */
	smp_wmb();
	/* Publish READY after the body stores. */
	smp_store_release(&slot->state, XMFS_MBOX_READY);
	wake_up_all(&sbi->mbox_wq);

	deadline = jiffies + msecs_to_jiffies(20000);
	for (;;) {
		/* See the state the peer published. */
		state = smp_load_acquire(&slot->state);
		if (state == XMFS_MBOX_DONE || state == XMFS_MBOX_ERROR)
			break;
		if (time_after(jiffies, deadline) || READ_ONCE(sbi->mbox_dead)) {
			if (cmpxchg(&slot->state, XMFS_MBOX_READY,
				    XMFS_MBOX_EMPTY) == XMFS_MBOX_READY)
				return READ_ONCE(sbi->mbox_dead) ? -EIO :
								   -ETIMEDOUT;
			continue;
		}
		wait_event_timeout(sbi->mbox_wq,
				   /* See the state the peer published. */
				   smp_load_acquire(&slot->state) ==
					   XMFS_MBOX_DONE ||
				   /* See the state the peer published. */
				   smp_load_acquire(&slot->state) ==
					   XMFS_MBOX_ERROR ||
				   READ_ONCE(sbi->mbox_dead), 1);
	}

	if (slot->state == XMFS_MBOX_ERROR || !slot->extent_count) {
		int err = slot->result ? slot->result : -ENOSPC;

		/* Free the slot after the reply is read. */
		smp_store_release(&slot->state, XMFS_MBOX_EMPTY);
		return err;
	}
	grant->extent_count = slot->extent_count;
	grant->allocated_pages = slot->allocated_pages;
	grant->remaining_pages = slot->remaining_pages;
	grant->target_node = target;
	memcpy(grant->extents, slot->extents, sizeof(grant->extents));
	/* Free the slot after the reply is read. */
	smp_store_release(&slot->state, XMFS_MBOX_EMPTY);
	wake_up_all(&sbi->mbox_wq);
	return 0;
}

static int xmfs_mbox_wait_slot(struct xmfs_sb_info *sbi, u32 idx)
{
	struct xmfs_mbox_hdr *hdr = sbi->mbox_hdr;
	long left = msecs_to_jiffies(20000);

	left = wait_event_timeout(sbi->mbox_wq,
				  xmfs_mbox_slot_ready(hdr, idx) ||
				  READ_ONCE(sbi->mbox_dead), left);
	if (xmfs_mbox_slot_ready(hdr, idx))
		return 0;
	if (READ_ONCE(sbi->mbox_dead))
		return -EIO;

	if (cmpxchg(&hdr->state[idx], XMFS_MBOX_READY,
		    XMFS_MBOX_EMPTY) == XMFS_MBOX_READY) {
		xmfs_mbox_drop_slot(sbi, idx, true);
		return -ETIMEDOUT;
	}

	/* Host already owns the slot and will publish DONE or ERROR. */
	wait_event(sbi->mbox_wq, xmfs_mbox_slot_ready(hdr, idx) ||
		   READ_ONCE(sbi->mbox_dead));
	if (xmfs_mbox_slot_ready(hdr, idx))
		return 0;
	return -EIO;
}

int xmfs_mbox_send_request(struct xmfs_sb_info *sbi, struct xmfs_rw_msg *req,
			   struct xmfs_grant_wait *gw, int id)
{
	struct xmfs_mbox_slot *body;
	unsigned long deadline;
	u32 slot;
	int err;

	if (!sbi || sbi->mode != XMFS_SHARED_MEM_MODE || !sbi->mbox_slots)
		return -EOPNOTSUPP;
	if (req->ops == XMFS_GC) {
		xa_erase(&sbi->urma_cfg.grant_waits, req->request_id);
		return 0;
	}

	(void)id;
	deadline = jiffies + msecs_to_jiffies(20000);
	for (;;) {
		u32 seen = READ_ONCE(sbi->mbox_epoch);

		err = xmfs_mbox_claim(sbi, &slot);
		if (!err)
			break;
		if (err != -EAGAIN)
			goto out;
		if (time_after(jiffies, deadline) || READ_ONCE(sbi->mbox_dead)) {
			err = READ_ONCE(sbi->mbox_dead) ? -EIO : -ETIMEDOUT;
			goto out;
		}
		wait_event_timeout(sbi->mbox_wq,
				   READ_ONCE(sbi->mbox_dead) ||
				   READ_ONCE(sbi->mbox_epoch) != seen, 1);
	}

	body = xmfs_mbox_body(sbi, slot);
	body->writer_id = sbi->id;
	body->request_id = req->request_id;
	memcpy(&body->msg, req, sizeof(*req));
	/* Payload is visible before the flag. */
	smp_wmb();
	/* Publish READY after the body stores. */
	smp_store_release(&sbi->mbox_hdr->state[slot], XMFS_MBOX_READY);

	err = xmfs_mbox_wait_slot(sbi, slot);
	if (err == -ETIMEDOUT)
		goto out;
	if (err) {
		/* See the state the peer published. */
		u32 st = smp_load_acquire(&sbi->mbox_hdr->state[slot]);

		if (st == XMFS_MBOX_DONE || st == XMFS_MBOX_ERROR ||
		    st == XMFS_MBOX_READY || st == XMFS_MBOX_CLAIMED)
			xmfs_mbox_drop_slot(sbi, slot, false);
		goto out;
	}

	if (gw)
		memcpy(&gw->grant, &body->msg, sizeof(gw->grant));
	xmfs_mbox_drop_slot(sbi, slot, false);

	if (gw && gw->grant.type == MSG_RW_ERROR)
		err = gw->grant.status < 0 ? gw->grant.status : -ENOSPC;
	else if (gw && gw->grant.type != MSG_RW_GRANT &&
		 gw->grant.type != MSG_RW_ALLOC_GRANT)
		err = -EINVAL;
	else
		err = 0;
out:
	xa_erase(&sbi->urma_cfg.grant_waits, req->request_id);
	return err;
}

int xmfs_mbox_publish(struct xmfs_sb_info *sbi)
{
	struct xmfs_mbox_hdr *hdr;
	u32 slots, per_node;

	BUILD_BUG_ON(sizeof(struct xmfs_mbox_hdr) > XMFS_MBOX_HDR_RESERVE);
	BUILD_BUG_ON(sizeof(struct xmfs_mbox_slot) > XMFS_MBOX_STRIDE);
	BUILD_BUG_ON(sizeof(struct xmfs_alloc_slot) > XMFS_ALLOC_STRIDE);
	BUILD_BUG_ON(XMFS_MBOX_USABLE > XMFS_MBOX_MAX);

	if (!sbi || sbi->id || sbi->mode != XMFS_SHARED_MEM_MODE ||
	    !sbi->mbox_slots)
		return 0;

	slots = sbi->mbox_slots;
	if (slots > XMFS_MBOX_USABLE)
		return -EINVAL;
	per_node = max_t(u32, 1, slots / 4);

	hdr = xmfs_mbox_hdr(sbi);
	memset(hdr, 0, XMFS_MBOX_HDR_RESERVE);
	memset(sbi->kaddr + MSG_RING_OFFSET + MSG_RING_SIZE - XMFS_ALLOC_AREA,
	       0, XMFS_ALLOC_AREA);
	hdr->version = XMFS_MBOX_VERSION;
	hdr->slot_count = slots;
	hdr->per_node = per_node;
	hdr->stride = XMFS_MBOX_STRIDE;
	/* Payload is visible before the flag. */
	smp_wmb();
	/* Publish the header after its fields. */
	smp_store_release(&hdr->magic, XMFS_MBOX_MAGIC);

	sbi->mbox_hdr = hdr;
	sbi->mbox_per_node = per_node;
	return 0;
}

static int xmfs_mbox_attach(struct xmfs_sb_info *sbi)
{
	struct xmfs_mbox_hdr *hdr = xmfs_mbox_hdr(sbi);
	u32 slots, per_node;

	/* See the header the host published. */
	if (smp_load_acquire(&hdr->magic) != XMFS_MBOX_MAGIC)
		return 0;
	if (hdr->version != XMFS_MBOX_VERSION)
		return -EINVAL;
	slots = READ_ONCE(hdr->slot_count);
	per_node = READ_ONCE(hdr->per_node);
	if (!slots || slots > XMFS_MBOX_USABLE || !per_node ||
	    per_node > slots)
		return -EINVAL;

	sbi->mbox_hdr = hdr;
	sbi->mbox_slots = slots;
	sbi->mbox_per_node = per_node;
	return 0;
}

int xmfs_mbox_start(struct xmfs_sb_info *sbi)
{
	struct task_struct *thread;
	int err = 0;

	if (!sbi || sbi->mode != XMFS_SHARED_MEM_MODE)
		return 0;
	if (sbi->id)
		err = xmfs_mbox_attach(sbi);
	if (err || !sbi->mbox_slots)
		return err;

	if (!sbi->mbox_hdr)
		sbi->mbox_hdr = xmfs_mbox_hdr(sbi);
	init_waitqueue_head(&sbi->mbox_wq);
	spin_lock_init(&sbi->mbox_lock);
	atomic_set(&sbi->mbox_bg, 0);
	xa_init(&sbi->urma_cfg.grant_waits);
	thread = kthread_run(xmfs_mbox_thread, sbi, "xmfs_mbox/%d", sbi->id);
	if (IS_ERR(thread))
		return PTR_ERR(thread);
	sbi->mbox_thread = thread;
	return 0;
}

void xmfs_mbox_stop(struct xmfs_sb_info *sbi)
{
	if (!sbi || !sbi->mbox_thread)
		return;
	WRITE_ONCE(sbi->mbox_dead, true);
	wake_up_all(&sbi->mbox_wq);
	kthread_stop(sbi->mbox_thread);
	sbi->mbox_thread = NULL;
}
