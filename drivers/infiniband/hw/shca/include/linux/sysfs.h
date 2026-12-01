/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __COMPAT_SYSFS_H
#define __COMPAT_SYSFS_H
#include "shca_config.h"
#include <linux/sysfs.h>

#ifndef HAVE_SYSFS_EMIT
int sysfs_emit(char *buf, const char *fmt, ...);
#endif
#endif
