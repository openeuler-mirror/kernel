/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_BUDGET_H
#define _RNS_BUDGET_H

#include <linux/gfp_types.h>
#include <linux/types.h>

enum rns_budget_class {
	RNS_BUDGET_DATA,
	RNS_BUDGET_META,
};

/* A caller-owned, non-copyable reservation; initialize to zero before use. */
struct rns_budget_ticket {
	u64 remaining;
	enum rns_budget_class kind;
};

struct rns_budget_status {
	u64 data_limit, data_used, data_reserved;
	u64 meta_limit, meta_used, meta_reserved;
	u64 workspace_limit, workspace_used;
	u64 epoch, progress, error_generation, manager_generation;
	u64 data_waiters;
	u64 data_quota_misses, data_oversize_failures, meta_quota_failures;
	u64 data_allocator_failures, meta_allocator_failures;
	u64 legacy_resident, legacy_logs;
	int reclaim_error;
	int last_reclaim_error;
	bool configured, admission;
};

/*
 * The manager supplies positive byte limits and a new nonzero generation.
 * workspace_limit is a reserved subset strictly smaller than meta_limit.
 */
int rns_budget_configure(u64 data_limit, u64 meta_limit, u64 workspace_limit,
			 u64 generation);
/* The manager derives ordered watermarks from the configured limits. */
void rns_budget_set_watermarks(u64 data_high, u64 data_low,
			       u64 meta_high, u64 meta_low);
void rns_budget_set_admission(bool open);
void rns_budget_set_reclaimer(void (*kick)(void));
void rns_budget_status(struct rns_budget_status *status);

/* Non-sleeping: DATA shortage is EAGAIN; META shortage is ENOMEM. */
int rns_budget_data_try_reserve(u64 bytes, struct rns_budget_ticket *ticket);
int rns_budget_meta_try_reserve(u64 bytes, struct rns_budget_ticket *ticket);
/* Consume only after successful physical allocation; also updates legacy DFX. */
int rns_budget_ticket_consume(struct rns_budget_ticket *ticket, u64 bytes);
void rns_budget_ticket_cancel(struct rns_budget_ticket *ticket);
/* Call only after the corresponding physical DATA memory has been freed. */
void rns_budget_data_release(u64 bytes);
/* Ordinary META allocation; quota admission precedes physical allocation. */
void *rns_budget_kmalloc(size_t bytes, gfp_t gfp);
void *rns_budget_kzalloc(size_t bytes, gfp_t gfp);
void rns_budget_kfree(const void *pointer);
/* The returned pointer must use this family's kvsize/kvfree, never ksize. */
void *rns_budget_kvzalloc(size_t bytes, gfp_t gfp);
/* Fixed META admission probe: zero for a zero/overflowing allocation size. */
size_t rns_budget_kvcharge(size_t bytes);
size_t rns_budget_kvsize(const void *pointer);
void rns_budget_kvfree(const void *pointer);
void rns_budget_allocator_failed(enum rns_budget_class kind);

/* No reservation is retained while sleeping. Zero means retry admission. */
u64 rns_budget_epoch(void);
int rns_budget_data_wait(u64 bytes, u64 epoch);
/* Invalidate existing waits without permanently poisoning subsequent epochs. */
void rns_budget_cancel_waiters(void);

bool rns_budget_reclaim_needed(void);
/* Publish a completed attempt; never fabricates a successful memory release. */
void rns_budget_reclaim_result(int error);

/* Only for actual bounded, preallocated background/control scratch arenas. */
int rns_budget_workspace_charge(u64 bytes);
void rns_budget_workspace_release(u64 bytes);

#endif /* _RNS_BUDGET_H */
