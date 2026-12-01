/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _COMPAT_LINUX_COMPILER_GCC_H
#define _COMPAT_LINUX_COMPILER_GCC_H

#include "shca_config.h"

#ifndef HAVE_COMPILER_H_DEFINED_FALLTHROUGH
#ifndef fallthrough
# define fallthrough                    do {} while (0)
#endif
#endif

#endif
