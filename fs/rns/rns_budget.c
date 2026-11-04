// SPDX-License-Identifier: GPL-2.0
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/math64.h>
#include <linux/overflow.h>
#include <linux/sizes.h>
#include <linux/spinlock.h>
#include <linux/slab.h>

#include "rns_cr.h"

/* No path, history or allocation lock is acquired under this accounting lock. */
static DEFINE_SPINLOCK(rns_budget_lock);
static u64 rns_resident_bytes;
static u64 rns_log_bytes;
static u64 rns_failure_generation;
static bool rns_allocation_failed;

void rns_capture_preimage_release(struct rns_preimage *image)
{
	struct rns_preimage_block *block, *next;

	if (!image)
		return;
	list_for_each_entry_safe(block, next, &image->blocks, node) {
		list_del(&block->node);
		kfree(block);
		rns_cr_memory_release(PAGE_SIZE, true);
		cond_resched();
	}
	memset(image, 0, sizeof(*image));
	INIT_LIST_HEAD(&image->blocks);
}

int rns_cr_memory_charge(u64 bytes, bool log)
{
	unsigned long flags;
	u64 resident, logs;
	int ret = 0;

	spin_lock_irqsave(&rns_budget_lock, flags);
	if (check_add_overflow(rns_resident_bytes, bytes, &resident) ||
	    check_add_overflow(rns_log_bytes, log ? bytes : 0, &logs)) {
		ret = -EOVERFLOW;
	} else {
		rns_resident_bytes = resident;
		rns_log_bytes = logs;
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return ret;
}

int rns_cr_memory_release(u64 bytes, bool log)
{
	unsigned long flags;
	int ret = 0;

	spin_lock_irqsave(&rns_budget_lock, flags);
	if (bytes > rns_resident_bytes || (log && bytes > rns_log_bytes) ||
	    (!log && bytes > rns_resident_bytes - rns_log_bytes)) {
		ret = -EINVAL;
	} else {
		rns_resident_bytes -= bytes;
		if (log)
			rns_log_bytes -= bytes;
	}
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	return ret;
}

void rns_cr_capture_alloc_failed(struct rns_chain *chain)
{
	unsigned long flags;

	if (!chain)
		return;
	spin_lock_irqsave(&rns_budget_lock, flags);
	if (rns_failure_generation != U64_MAX)
		rns_failure_generation++;
	rns_allocation_failed = true;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
}

int rns_cr_budget_snapshot(u64 threshold_mb, struct rns_cr_budget *budget)
{
	unsigned long flags;
	u64 threshold;

	if (!budget)
		return -EINVAL;
	*budget = (struct rns_cr_budget) {};
	if (!threshold_mb ||
	    check_mul_overflow(threshold_mb, (u64)SZ_1M, &threshold))
		return -EINVAL;
	spin_lock_irqsave(&rns_budget_lock, flags);
	budget->resident = rns_resident_bytes;
	budget->logs = rns_log_bytes;
	budget->failure_generation = rns_failure_generation;
	budget->requested = rns_allocation_failed || rns_resident_bytes > threshold;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
	/* Quotient/remainder keep the 30 percent calculation below U64_MAX. */
	if (budget->requested)
		budget->target = div64_u64(budget->logs, 10) * 3 +
			DIV_ROUND_UP_ULL((budget->logs % 10) * 3, 10);
	return 0;
}

void rns_cr_budget_complete(const struct rns_cr_budget *budget)
{
	unsigned long flags;

	if (!budget || !budget->requested)
		return;
	spin_lock_irqsave(&rns_budget_lock, flags);
	/* Saturation keeps the retry hint set instead of losing a new failure. */
	if (budget->failure_generation == rns_failure_generation &&
	    rns_failure_generation != U64_MAX)
		rns_allocation_failed = false;
	spin_unlock_irqrestore(&rns_budget_lock, flags);
}
