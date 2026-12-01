// SPDX-License-Identifier: GPL-2.0-only

#include <linux/module.h>
#include <linux/mm.h>

#include "shca_config.h"
#ifndef SHCA_HAVE_SYSFS_EMIT
#ifdef CONFIG_SYSFS
int sysfs_emit(char *buf, const char *fmt, ...)
{
	va_list args;
	int len;

	if (WARN(!buf || offset_in_page(buf),
		 "invalid %s: buf:%p\n", __func__, buf))
		return 0;

	va_start(args, fmt);
	len = vscnprintf(buf, PAGE_SIZE, fmt, args);
	va_end(args);

	return len;
}
EXPORT_SYMBOL_GPL(sysfs_emit);
#endif
#endif
