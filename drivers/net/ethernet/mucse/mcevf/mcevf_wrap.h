/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2018-2026 Mucse Corporation */
/*
 * Portions derived from the Linux kernel DIM implementation:
 * Copyright (c) 2019 Mellanox Technologies.
 * Originally dual-licensed under GPL-2.0 or Linux-OpenIB.
 */

/*
 * mcevf_wrap.h - Adaptation surface for the derived (single-kernel) build.
 *
 * Companion of mcevf_wrap.c.  mcevf.h includes this header unconditionally.
 * Everything here must be gated by HAVE_/NEED_ macros so that the derived
 * build's preprocessing (coan/unifdef) can resolve it: the derived tree
 * drops the whole compat/ directory, so this pair of files is the only
 * compat surface it carries.  Keep block-specific comments inside their
 * #ifndef blocks, so they are stripped together with the code they
 * describe.  Future adaptations are added as additional macro-gated
 * sections below (currently only DIM).
 */
#ifndef _MCEVF_WRAP_H_
#define _MCEVF_WRAP_H_

#include <linux/bitops.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/types.h>
#include <linux/workqueue.h>

static inline void mcevf_netif_napi_add(struct net_device *dev,
					struct napi_struct *napi,
					int (*poll)(struct napi_struct *, int))
{
	netif_napi_add(dev, napi, poll, NAPI_POLL_WEIGHT);
}

/* ethtool_sprintf() landed in upstream v5.13 (commit 7888fe53b706); on
 * older kernels the definition is provided by mcevf_wrap.c under the
 * upstream name, so call sites stay unmodified.
 */
__printf(2, 3) void ethtool_sprintf(u8 **data, const char *fmt, ...);

#endif /* _MCEVF_WRAP_H_ */
