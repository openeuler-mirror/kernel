// SPDX-License-Identifier: GPL-2.0
#include <linux/errno.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/overflow.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/sysfs.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "rns_budget.h"
#include "rns_cr.h"

/* No path, history or allocation lock is acquired under this accounting lock. */
static DEFINE_SPINLOCK(rns_budget_lock);
static DECLARE_WAIT_QUEUE_HEAD(rns_budget_waitq);
static u64 rns_data_limit = U64_MAX, rns_meta_limit = U64_MAX;
static u64 rns_workspace_limit = U64_MAX;
static u64 rns_data_used, rns_data_reserved;
static u64 rns_meta_used, rns_meta_reserved, rns_workspace_used;
static u64 rns_data_high = U64_MAX, rns_data_low = U64_MAX;
static u64 rns_meta_high = U64_MAX, rns_meta_low = U64_MAX;
static u64 rns_data_wanted, rns_meta_wanted;
static u64 rns_budget_epoch_id = 1, rns_budget_progress = 1;
static u64 rns_budget_error_generation, rns_budget_manager_generation;
static u64 rns_budget_data_waiters;
static u64 rns_data_quota_misses, rns_data_oversize_failures, rns_meta_quota_failures;
static u64 rns_data_allocator_failures, rns_meta_allocator_failures;
static int rns_budget_error, rns_budget_last_error;
static int rns_budget_cancel_error = -EAGAIN;
static bool rns_budget_configured, rns_budget_admission;
static bool rns_data_pressure, rns_meta_pressure;
static void (*rns_budget_reclaimer)(void);

static u64 rns_meta_capacity(void)
{
	return rns_budget_configured ? rns_meta_limit - rns_workspace_limit : U64_MAX;
}

static bool rns_budget_room(u64 used, u64 reserved, u64 bytes, u64 limit)
{
	return used <= limit && reserved <= limit - used &&
		bytes <= limit - used - reserved;
}

static void rns_budget_changed(void)
{
	/* Wakeups are hints; every waiter rechecks admission and the real quota. */
	rns_budget_progress++;
}

static void rns_budget_pressure(void)
{
	u64 data = rns_data_used + rns_data_reserved;
	u64 meta = rns_meta_used + rns_meta_reserved;

	if (!rns_budget_configured)
		return;
	if (data >= rns_data_high) {
		rns_data_pressure = true;
		rns_data_wanted = max_t(u64, rns_data_wanted, 1);
	}
	if (meta >= rns_meta_high) {
		rns_meta_pressure = true;
		rns_meta_wanted = max_t(u64, rns_meta_wanted, 1);
	}
	if (rns_data_pressure && data <= rns_data_low &&
	    rns_budget_room(rns_data_used, rns_data_reserved,
			    rns_data_wanted, rns_data_limit)) {
		rns_data_pressure = false;
		rns_data_wanted = 0;
	}
	if (rns_meta_pressure && meta <= rns_meta_low &&
	    rns_budget_room(rns_meta_used, rns_meta_reserved,
			    rns_meta_wanted, rns_meta_capacity())) {
		rns_meta_pressure = false;
		rns_meta_wanted = 0;
	}
}

static void rns_budget_kick(void)
{
	void (*kick)(void);

	kick = READ_ONCE(rns_budget_reclaimer);
	if (kick)
		kick();
}

/* Under the budget lock; each allocation checks the total before adding. */
static u64 rns_budget_resident(void)
{
	return rns_data_used + rns_meta_used + rns_workspace_used;
}

int rns_budget_configure(u64 data_limit, u64 meta_limit, u64 workspace_limit,
			 u64 generation)
{
	unsigned long flags;
	int ret = 0;

	if (!data_limit || !meta_limit || !generation || workspace_limit >= meta_limit)
		return -EINVAL;
	spin_lock_irqsave(&rns_budget_lock, flags);
	if (rns_budget_configured && rns_budget_manager_generation == generation &&
	    rns_data_limit == data_limit && rns_meta_limit == meta_limit &&
	    rns_workspace_limit == workspace_limit) {
		/* An idempotent READY must not clear a pending storage error. */
		ret = 0;
	} else if (rns_budget_admission || rns_budget_data_waiters ||
	    rns_data_reserved || rns_meta_reserved) {
		ret = -EBUSY;
	} else if (rns_data_used > data_limit ||
		   rns_meta_used > meta_limit - workspace_limit ||
		   rns_workspace_used > workspace_limit) {
		ret = -ENOMEM;
	} else {
		rns_data_limit = data_limit;
		rns_meta_limit = meta_limit;
		rns_workspace_limit = workspace_limit;
		/* The caller can set explicit high/low marks before opening admission. */
		rns_data_high = data_limit;
		rns_data_low = data_limit;
		rns_meta_high = meta_limit - workspace_limit;
		rns_meta_low = meta_limit - workspace_limit;
		rns_budget_manager_generation = generation;
		rns_budget_configured = true;
		rns_budget_error = 0;
		rns_data_wanted = 0;
		rns_meta_wanted = 0;
		rns_data_pressure = false;
		rns_meta_pressure = false;
		rns_budget_epoch_id++;
		rns_budget_changed();
		rns_budget_pressure();
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	if (!ret)
		wake_up_all(&rns_budget_waitq);
	return ret;
}

int rns_budget_set_watermarks(u64 data_high, u64 data_low,
			      u64 meta_high, u64 meta_low)
{
	unsigned long flags;
	int ret = 0;

	spin_lock_irqsave(&rns_budget_lock, flags);
	if (!rns_budget_configured || !data_high || !meta_high ||
	    data_low > data_high || data_high > rns_data_limit ||
	    meta_low > meta_high || meta_high > rns_meta_capacity()) {
		ret = -EINVAL;
	} else {
		rns_data_high = data_high;
		rns_data_low = data_low;
		rns_meta_high = meta_high;
		rns_meta_low = meta_low;
		rns_budget_pressure();
		rns_budget_changed();
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	if (!ret) {
		wake_up_all(&rns_budget_waitq);
		rns_budget_kick();
	}
	return ret;
}

void rns_budget_set_admission(bool open)
{
	unsigned long flags;

	spin_lock_irqsave(&rns_budget_lock, flags);
	if (rns_budget_admission != open) {
		rns_budget_admission = open;
		if (!open) {
			rns_budget_cancel_error = -EAGAIN;
			rns_budget_epoch_id++;
		}
		rns_budget_changed();
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	wake_up_all(&rns_budget_waitq);
}

void rns_budget_set_reclaimer(void (*kick)(void))
{
	WRITE_ONCE(rns_budget_reclaimer, kick);
}

void rns_budget_status(struct rns_budget_status *status)
{
	unsigned long flags;

	if (!status)
		return;
	spin_lock_irqsave(&rns_budget_lock, flags);
	*status = (struct rns_budget_status) {
		.data_limit = rns_data_limit, .data_used = rns_data_used,
		.data_reserved = rns_data_reserved,
		.meta_limit = rns_meta_limit, .meta_used = rns_meta_used,
		.meta_reserved = rns_meta_reserved,
		.workspace_limit = rns_workspace_limit, .workspace_used = rns_workspace_used,
		.epoch = rns_budget_epoch_id, .progress = rns_budget_progress,
		.error_generation = rns_budget_error_generation,
		.manager_generation = rns_budget_manager_generation,
		.data_waiters = rns_budget_data_waiters,
		.data_quota_misses = rns_data_quota_misses,
		.data_oversize_failures = rns_data_oversize_failures,
		.meta_quota_failures = rns_meta_quota_failures,
		.data_allocator_failures = rns_data_allocator_failures,
		.meta_allocator_failures = rns_meta_allocator_failures,
		.legacy_resident = rns_budget_resident(), .legacy_logs = rns_data_used,
		.reclaim_error = rns_budget_error,
		.last_reclaim_error = rns_budget_last_error,
		.configured = rns_budget_configured, .admission = rns_budget_admission,
	};
	spin_unlock_irqrestore(&rns_budget_lock, flags);
}

static int rns_budget_status_get(char *buffer, const struct kernel_param *parameter)
{
	struct rns_budget_status status;

	rns_budget_status(&status);
	return sysfs_emit(buffer,
		"configured=%u admission=%u Dlimit=%llu Dused=%llu Dreserved=%llu Mlimit=%llu Mused=%llu Mreserved=%llu Rlimit=%llu Rused=%llu waiters=%llu epoch=%llu error_generation=%llu reclaim_error=%d last_reclaim_error=%d progress=%llu manager_generation=%llu data_quota_misses=%llu data_oversize_failures=%llu meta_quota_failures=%llu data_allocator_failures=%llu meta_allocator_failures=%llu legacy_resident=%llu legacy_logs=%llu\n",
		status.configured, status.admission,
		status.data_limit, status.data_used, status.data_reserved,
		status.meta_limit, status.meta_used, status.meta_reserved,
		status.workspace_limit, status.workspace_used, status.data_waiters,
		status.epoch, status.error_generation, status.reclaim_error,
		status.last_reclaim_error,
		status.progress, status.manager_generation, status.data_quota_misses,
		status.data_oversize_failures, status.meta_quota_failures,
		status.data_allocator_failures, status.meta_allocator_failures,
		status.legacy_resident, status.legacy_logs);
}

static const struct kernel_param_ops rns_budget_status_ops = {
	.get = rns_budget_status_get,
};

module_param_cb(memory_status, &rns_budget_status_ops, NULL, 0444);
MODULE_PARM_DESC(memory_status, "Read-only resident DATA/META budget and reclaim status");

static int rns_budget_try_reserve(u64 bytes, struct rns_budget_ticket *ticket,
				  enum rns_budget_class kind)
{
	unsigned long flags;
	bool kick = false, wake = false;
	int ret = 0;

	if (!ticket || ticket->remaining)
		return -EINVAL;
	if (!bytes) {
		ticket->kind = kind;
		return 0;
	}
	spin_lock_irqsave(&rns_budget_lock, flags);
	if (kind == RNS_BUDGET_DATA && !rns_budget_admission) {
		ret = -EAGAIN;
	} else if (kind == RNS_BUDGET_DATA && bytes > rns_data_limit) {
		if (rns_data_oversize_failures != U64_MAX)
			rns_data_oversize_failures++;
		ret = -ENOMEM;
	} else if (kind == RNS_BUDGET_DATA && rns_budget_error) {
		ret = rns_budget_error;
		/* One explicit new attempt can retry storage, but returns its old error. */
		kick = true;
	} else if (kind == RNS_BUDGET_DATA &&
		   !rns_budget_room(rns_data_used, rns_data_reserved, bytes, rns_data_limit)) {
		if (rns_data_quota_misses != U64_MAX)
			rns_data_quota_misses++;
		rns_data_wanted = max(rns_data_wanted, bytes);
		rns_data_pressure = true;
		kick = true;
		ret = -EAGAIN;
	} else if (kind == RNS_BUDGET_META && bytes > rns_meta_capacity()) {
		/* A request larger than all ordinary META cannot be reclaimed into fit. */
		if (rns_meta_quota_failures != U64_MAX)
			rns_meta_quota_failures++;
		ret = -ENOMEM;
	} else if (kind == RNS_BUDGET_META &&
		   !rns_budget_room(rns_meta_used, rns_meta_reserved, bytes, rns_meta_capacity())) {
		if (rns_meta_quota_failures != U64_MAX)
			rns_meta_quota_failures++;
		wake = !rns_meta_pressure || bytes > rns_meta_wanted;
		rns_meta_wanted = max(rns_meta_wanted, bytes);
		rns_meta_pressure = true;
		if (wake)
			rns_budget_changed();
		kick = true;
		ret = -ENOMEM;
	} else {
		if (kind == RNS_BUDGET_DATA)
			rns_data_reserved += bytes;
		else
			rns_meta_reserved += bytes;
		ticket->remaining = bytes;
		ticket->kind = kind;
		rns_budget_pressure();
		if (kind == RNS_BUDGET_META && rns_meta_pressure) {
			rns_budget_changed();
			wake = true;
		}
		kick = rns_data_pressure || rns_meta_pressure;
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	if (wake)
		wake_up_all(&rns_budget_waitq);
	if (kick)
		rns_budget_kick();
	return ret;
}

int rns_budget_data_try_reserve(u64 bytes, struct rns_budget_ticket *ticket)
{
	return rns_budget_try_reserve(bytes, ticket, RNS_BUDGET_DATA);
}

int rns_budget_meta_try_reserve(u64 bytes, struct rns_budget_ticket *ticket)
{
	return rns_budget_try_reserve(bytes, ticket, RNS_BUDGET_META);
}

int rns_budget_ticket_consume(struct rns_budget_ticket *ticket, u64 bytes)
{
	unsigned long flags;
	u64 *reserved, *used;
	int ret = 0;

	if (!ticket || (unsigned int)ticket->kind > RNS_BUDGET_META ||
	    bytes > ticket->remaining)
		return -EINVAL;
	spin_lock_irqsave(&rns_budget_lock, flags);
	reserved = ticket->kind == RNS_BUDGET_DATA ? &rns_data_reserved : &rns_meta_reserved;
	used = ticket->kind == RNS_BUDGET_DATA ? &rns_data_used : &rns_meta_used;
	if (bytes > *reserved || bytes > U64_MAX - *used) {
		ret = -EINVAL;
	} else if (bytes > U64_MAX - rns_budget_resident()) {
		ret = -EOVERFLOW;
	} else {
		*reserved -= bytes;
		*used += bytes;
		ticket->remaining -= bytes;
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return ret;
}

void rns_budget_ticket_cancel(struct rns_budget_ticket *ticket)
{
	unsigned long flags;
	u64 *reserved;
	bool changed = false;

	if (!ticket || !ticket->remaining)
		return;
	spin_lock_irqsave(&rns_budget_lock, flags);
	if (WARN_ON_ONCE((unsigned int)ticket->kind > RNS_BUDGET_META))
		goto out;
	reserved = ticket->kind == RNS_BUDGET_DATA ? &rns_data_reserved : &rns_meta_reserved;
	if (WARN_ON_ONCE(ticket->remaining > *reserved))
		goto out;
	*reserved -= ticket->remaining;
	ticket->remaining = 0;
	rns_budget_changed();
	rns_budget_pressure();
	changed = true;
out:
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	if (changed)
		wake_up_all(&rns_budget_waitq);
}

static bool rns_budget_release_used(u64 *used, u64 bytes)
{
	unsigned long flags;
	bool released = false;

	spin_lock_irqsave(&rns_budget_lock, flags);
	if (bytes <= *used) {
		*used -= bytes;
		rns_budget_changed();
		rns_budget_pressure();
		released = true;
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	if (released)
		wake_up_all(&rns_budget_waitq);
	return released;
}

void rns_budget_data_release(u64 bytes)
{
	bool released = rns_budget_release_used(&rns_data_used, bytes);

	WARN_ON_ONCE(!released);
}

static void rns_budget_meta_release(u64 bytes)
{
	bool released = rns_budget_release_used(&rns_meta_used, bytes);

	WARN_ON_ONCE(!released);
}

static void *rns_budget_meta_alloc(size_t bytes, gfp_t gfp)
{
	struct rns_budget_ticket ticket = {};
	size_t reserved = kmalloc_size_roundup(bytes);
	void *pointer;
	int ret;

	if (!bytes)
		return kmalloc(0, gfp);
	if (reserved < bytes || rns_budget_meta_try_reserve(reserved, &ticket))
		return NULL;
	pointer = kmalloc(bytes, gfp);
	if (!pointer) {
		rns_budget_ticket_cancel(&ticket);
		rns_budget_allocator_failed(RNS_BUDGET_META);
		return NULL;
	}
	ret = rns_budget_ticket_consume(&ticket, ksize(pointer));
	rns_budget_ticket_cancel(&ticket);
	if (ret) {
		kfree(pointer);
		return NULL;
	}
	return pointer;
}

void *rns_budget_kmalloc(size_t bytes, gfp_t gfp)
{
	return rns_budget_meta_alloc(bytes, gfp);
}

void *rns_budget_kzalloc(size_t bytes, gfp_t gfp)
{
	return rns_budget_meta_alloc(bytes, gfp | __GFP_ZERO);
}

void rns_budget_kfree(const void *pointer)
{
	size_t bytes;

	if (ZERO_OR_NULL_PTR(pointer))
		return;
	bytes = ksize(pointer);
	kfree(pointer);
	rns_budget_meta_release(bytes);
}

struct rns_budget_kv_header {
	size_t charged;
};

#define RNS_BUDGET_KV_HEADER ALIGN(sizeof(struct rns_budget_kv_header), ARCH_KMALLOC_MINALIGN)

size_t rns_budget_kvcharge(size_t bytes)
{
	size_t total;

	if (!bytes || check_add_overflow(bytes, (size_t)RNS_BUDGET_KV_HEADER, &total) ||
	    total > SIZE_MAX - (PAGE_SIZE - 1))
		return 0;
	/* kvmalloc does not fall back to vmalloc for requests within one page. */
	if (total <= PAGE_SIZE)
		return kmalloc_size_roundup(total);
	return max_t(size_t, PAGE_ALIGN(total), kmalloc_size_roundup(total));
}

void *rns_budget_kvzalloc(size_t bytes, gfp_t gfp)
{
	struct rns_budget_ticket ticket = {};
	struct rns_budget_kv_header *header;
	size_t total, reserved, charged;
	void *pointer;
	int ret;

	if (!bytes)
		return ZERO_SIZE_PTR;
	reserved = rns_budget_kvcharge(bytes);
	if (!reserved || check_add_overflow(bytes, (size_t)RNS_BUDGET_KV_HEADER, &total) ||
	    reserved < total || rns_budget_meta_try_reserve(reserved, &ticket))
		return NULL;
	pointer = kvzalloc(total, gfp);
	if (!pointer) {
		rns_budget_ticket_cancel(&ticket);
		rns_budget_allocator_failed(RNS_BUDGET_META);
		return NULL;
	}
	charged = is_vmalloc_addr(pointer) ? PAGE_ALIGN(total) : ksize(pointer);
	ret = rns_budget_ticket_consume(&ticket, charged);
	rns_budget_ticket_cancel(&ticket);
	if (ret) {
		kvfree(pointer);
		return NULL;
	}
	header = pointer;
	header->charged = charged;
	return (char *)pointer + RNS_BUDGET_KV_HEADER;
}

size_t rns_budget_kvsize(const void *pointer)
{
	const struct rns_budget_kv_header *header;

	if (ZERO_OR_NULL_PTR(pointer))
		return 0;
	header = (const void *)((const char *)pointer - RNS_BUDGET_KV_HEADER);
	return header->charged;
}

void rns_budget_kvfree(const void *pointer)
{
	size_t charged;
	void *base;

	if (ZERO_OR_NULL_PTR(pointer))
		return;
	charged = rns_budget_kvsize(pointer);
	base = (char *)pointer - RNS_BUDGET_KV_HEADER;
	kvfree(base);
	rns_budget_meta_release(charged);
}

void rns_budget_allocator_failed(enum rns_budget_class kind)
{
	unsigned long flags;
	u64 *failures;

	if ((unsigned int)kind > RNS_BUDGET_META)
		return;
	spin_lock_irqsave(&rns_budget_lock, flags);
	failures = kind == RNS_BUDGET_DATA ?
		&rns_data_allocator_failures : &rns_meta_allocator_failures;
	if (*failures != U64_MAX)
		(*failures)++;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	rns_budget_kick();
}

u64 rns_budget_epoch(void)
{
	unsigned long flags;
	u64 epoch;

	spin_lock_irqsave(&rns_budget_lock, flags);
	epoch = rns_budget_epoch_id;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return epoch;
}

static int rns_budget_wait_state(u64 bytes, u64 epoch)
{
	if (epoch != rns_budget_epoch_id)
		return rns_budget_cancel_error;
	if (!rns_budget_admission)
		return -EAGAIN;
	if (bytes > rns_data_limit)
		return -ENOMEM;
	if (rns_budget_error)
		return rns_budget_error;
	if (!rns_budget_room(rns_meta_used, rns_meta_reserved, 1, rns_meta_capacity()))
		return -ENOMEM;
	return rns_budget_room(rns_data_used, rns_data_reserved, bytes, rns_data_limit) ? 1 : 0;
}

static bool rns_budget_wait_ready(u64 bytes, u64 epoch, u64 error_generation)
{
	unsigned long flags;
	bool ready;

	spin_lock_irqsave(&rns_budget_lock, flags);
	ready = rns_budget_wait_state(bytes, epoch) ||
		error_generation != rns_budget_error_generation;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return ready;
}

int rns_budget_data_wait(u64 bytes, u64 epoch)
{
	unsigned long flags;
	u64 failure;
	int ret;

	might_sleep();
	spin_lock_irqsave(&rns_budget_lock, flags);
	ret = rns_budget_wait_state(bytes, epoch);
	if (ret) {
		spin_unlock_irqrestore(&rns_budget_lock, flags);
		return ret < 0 ? ret : 0;
	}
	if (rns_budget_data_waiters == U64_MAX) {
		spin_unlock_irqrestore(&rns_budget_lock, flags);
		return -EOVERFLOW;
	}
	rns_budget_data_waiters++;
	rns_data_pressure = true;
	rns_data_wanted = max(rns_data_wanted, bytes);
	failure = rns_budget_error_generation;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	rns_budget_kick();
	ret = wait_event_interruptible(rns_budget_waitq,
				       rns_budget_wait_ready(bytes, epoch, failure));
	spin_lock_irqsave(&rns_budget_lock, flags);
	rns_budget_data_waiters--;
	if (!ret) {
		if (epoch != rns_budget_epoch_id)
			ret = rns_budget_cancel_error;
		else if (failure != rns_budget_error_generation)
			ret = rns_budget_last_error;
		else
			ret = rns_budget_wait_state(bytes, epoch);
		if (ret > 0)
			ret = 0;
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return ret;
}

void rns_budget_cancel_waiters(int error)
{
	unsigned long flags;

	if (error >= 0 || error < -MAX_ERRNO)
		error = -EAGAIN;
	spin_lock_irqsave(&rns_budget_lock, flags);
	rns_budget_cancel_error = error;
	rns_budget_epoch_id++;
	rns_budget_changed();
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	wake_up_all(&rns_budget_waitq);
}

bool rns_budget_reclaim_needed(void)
{
	unsigned long flags;
	bool needed;

	spin_lock_irqsave(&rns_budget_lock, flags);
	rns_budget_pressure();
	needed = rns_budget_configured && (rns_data_pressure || rns_meta_pressure);
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return needed;
}

void rns_budget_reclaim_result(int error)
{
	unsigned long flags;

	if (error > 0 || error < -MAX_ERRNO)
		error = -EIO;
	spin_lock_irqsave(&rns_budget_lock, flags);
	rns_budget_error = error;
	if (error) {
		rns_budget_last_error = error;
		rns_budget_error_generation++;
	}
	rns_budget_pressure();
	rns_budget_changed();
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	wake_up_all(&rns_budget_waitq);
}

int rns_budget_workspace_charge(u64 bytes)
{
	unsigned long flags;
	int ret = 0;

	spin_lock_irqsave(&rns_budget_lock, flags);
	if (!rns_budget_room(rns_workspace_used, 0, bytes, rns_workspace_limit))
		ret = -ENOMEM;
	else if (bytes > U64_MAX - rns_budget_resident())
		ret = -EOVERFLOW;
	else
		rns_workspace_used += bytes;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return ret;
}

void rns_budget_workspace_release(u64 bytes)
{
	unsigned long flags;
	int ret = -EINVAL;

	spin_lock_irqsave(&rns_budget_lock, flags);
	if (bytes <= rns_workspace_used) {
		rns_workspace_used -= bytes;
		rns_budget_changed();
		ret = 0;
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	WARN_ON_ONCE(ret);
	if (!ret)
		wake_up_all(&rns_budget_waitq);
}

void rns_capture_preimage_release(struct rns_preimage *image)
{
	struct rns_preimage_block *block, *next;

	if (!image)
		return;
	list_for_each_entry_safe(block, next, &image->blocks, node) {
		list_del(&block->node);
		kfree(block);
		rns_budget_data_release(PAGE_SIZE);
		cond_resched();
	}
	memset(image, 0, sizeof(*image));
	INIT_LIST_HEAD(&image->blocks);
}

void rns_cr_capture_alloc_failed(struct rns_chain *chain)
{
	if (chain)
		rns_budget_kick();
}
