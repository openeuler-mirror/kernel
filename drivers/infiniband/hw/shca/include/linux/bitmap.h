/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_LINUX_BITMAP_H
#define _COMPAT_LINUX_BITMAP_H

#include "shca_config.h"

#ifndef SHCA_HAVE_BITMAP_KZALLOC
extern unsigned long *bitmap_zalloc(unsigned int nbits, gfp_t flags);
#endif

#ifndef SHCA_HAVE_BITMAP_FREE
extern void bitmap_free(const unsigned long *bitmap);
#endif

#endif
