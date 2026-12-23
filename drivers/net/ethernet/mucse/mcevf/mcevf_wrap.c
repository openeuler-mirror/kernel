// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2018-2026 Mucse Corporation */
/*
 * Portions derived from the Linux kernel DIM implementation:
 * Copyright (c) 2018, Mellanox Technologies inc.  All rights reserved.
 * Originally dual-licensed under GPL-2.0 or Linux-OpenIB.
 */

/*
 * mcevf_wrap.c - Adaptation implementation for the derived build.
 *
 * Companion of mcevf_wrap.h.  The derived (single-kernel) build drops the
 * whole compat/ directory, so this pair of files is the only compat
 * surface it carries.  Rules:
 *  1. All adaptations must be gated by HAVE_/NEED_ macros so the derived
 *     preprocessing (coan/unifdef) can resolve them; never use #define
 *     call-rewriting, which is invisible to unifdef and gets lost in the
 *     derived tree.
 *  2. compat/ includes stay OUTSIDE the gates: kcompat.h defines
 *     HAVE_CONFIG_DIMLIB etc., and the derived Stage2 deletes the compat
 *     include lines listed in REMOVE_INCLUDES.  DIM declarations and
 *     structures come from mcevf_wrap.h (self-contained).
 *  3. When the kernel provides the implementation (HAVE_CONFIG_DIMLIB),
 *     this file compiles empty and mcevf_wrap.o degrades to an empty
 *     object.
 *  4. Future adaptations are added as additional macro-gated sections
 *     below (currently only DIM), each with a provenance marker.
 */
#include "mcevf_wrap.h"

#include <linux/ethtool.h>
#include <linux/kernel.h>

/* ethtool_sprintf() landed in upstream v5.13 (commit 7888fe53b706); on
 * older kernels provide it here under the upstream name so call sites
 * stay unmodified.  The definition must stay out-of-line: the compiler
 * refuses to inline variadic functions.
 */
void ethtool_sprintf(u8 **data, const char *fmt, ...)
{
	va_list args;

	va_start(args, fmt);
	vsnprintf(*data, ETH_GSTRING_LEN, fmt, args);
	va_end(args);

	*data += ETH_GSTRING_LEN;
}

