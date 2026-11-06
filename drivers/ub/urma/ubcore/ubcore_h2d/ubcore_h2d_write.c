// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D data channel layer: large-result write mode and
 * resource recycling
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note: Part 1 implements the framework + inline fallback only, the real
 * D-to-H write path is deferred to Part 2.
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Implement huge_sync_send framework + inline fallback
 * History: 2026-11-06: Remove all huge_sync_send (write-mode) logic
 * History: 2026-11-07: Add the global single-flight gate
 * History: 2026-11-07: Track the msn of the in-flight write
 * History: 2026-11-07: Track the dst eid of the in-flight write
 * History: 2026-11-09: Make the write gate per context
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/types.h>

#include "ubcore_log.h"
#include "ubcore_h2d.h"

/* ---------- write gate ---------- */

/*
 * Acquire the write gate of ctx. On success records the msn and the dst eid
 * of this write and returns 0; returns -EBUSY (state untouched) when the
 * gate of ctx is already held. Guarantees at most one write per ctx is in
 * flight at any time; pair every successful acquire with one release.
 */
int ubcore_h2d_write_gate_acquire(struct ubcore_h2d_context *ctx,
				  uint32_t *msn, const union ubcore_eid *dst_eid)
{
	if (IS_ERR_OR_NULL(ctx) || msn == NULL || dst_eid == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	if (atomic_cmpxchg(&ctx->write_gate.held, 0, 1) != 0) {
		ubcore_log_err_rl("h2d write gate is already held.\n");
		return -EBUSY;
	}

	ctx->write_gate.msn = *msn;
	ctx->write_gate.dst_eid = *dst_eid;
	return 0;
}

/* Release the write gate of ctx acquired by a successful acquire. */
void ubcore_h2d_write_gate_release(struct ubcore_h2d_context *ctx)
{
	if (IS_ERR_OR_NULL(ctx))
		return;

	(void)atomic_xchg(&ctx->write_gate.held, 0);
}

/*
 * Read the msn of the write currently holding the gate of ctx. Returns 0
 * with the msn copied to *msn, or -EINVAL when the gate is not held.
 */
int ubcore_h2d_write_gate_get_msn(struct ubcore_h2d_context *ctx, uint32_t *msn)
{
	if (IS_ERR_OR_NULL(ctx) || msn == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	if (atomic_read(&ctx->write_gate.held) == 0) {
		ubcore_log_err_rl("h2d write gate is not held.\n");
		return -EINVAL;
	}

	*msn = ctx->write_gate.msn;
	return 0;
}

/*
 * Read the dst eid of the write currently holding the gate of ctx. Returns
 * 0 with the eid copied to *dst_eid, or -EINVAL when the gate is not held.
 */
int ubcore_h2d_write_gate_get_dst_eid(struct ubcore_h2d_context *ctx,
				      union ubcore_eid *dst_eid)
{
	if (IS_ERR_OR_NULL(ctx) || dst_eid == NULL) {
		ubcore_log_err_rl("Invalid parameter.\n");
		return -EINVAL;
	}

	if (atomic_read(&ctx->write_gate.held) == 0) {
		ubcore_log_err_rl("h2d write gate is not held.\n");
		return -EINVAL;
	}

	*dst_eid = ctx->write_gate.dst_eid;
	return 0;
}
