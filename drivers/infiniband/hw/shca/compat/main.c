// SPDX-License-Identifier: GPL-2.0-only

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>

#include "shca_config.h"

#ifndef SHCA_HAVE_XARRAY
#include <linux/xarray.h>
#include "xarray.h"
#endif

static int __init backport_init(void)
{
	#ifndef SHCA_HAVE_XARRAY
	compat_radix_tree_init();
	#endif

	return 0;
}

static void __exit backport_exit(void)
{
	#ifndef SHCA_HAVE_XARRAY
	compat_radix_tree_clean();
	#endif
}
module_init(backport_init);
module_exit(backport_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("shca_compat");
