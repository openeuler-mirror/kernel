// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

/*
 * mce_wrap.c - Adaptation implementation for the derived build.
 *
 * Companion of mce_wrap.h.
 */
#include "mce_wrap.h"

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

