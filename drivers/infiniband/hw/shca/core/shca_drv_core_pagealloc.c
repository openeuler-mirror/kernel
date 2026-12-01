// SPDX-License-Identifier: GPL-2.0-only

#include "shca_driver.h"
#include "shca_types.h"

S32 drv_core_pagealloc_init(struct shca_core_dev *dev)
{
	INIT_LIST_HEAD(&dev->priv.page_free_list);
	return 0;
}

void drv_core_pagealloc_cleanup(struct shca_core_dev *dev)
{
	(void)dev;

}

void drv_core_pagealloc_start(struct shca_core_dev *dev)
{
	(void)dev;
}

void drv_core_pagealloc_stop(struct shca_core_dev *dev)
{
	(void)dev;
}

S32 drv_core_satisfy_startup_pages(struct shca_core_dev *dev, S32 boot)
{
	(void)dev;
	(void)boot;
	return 0;
}

S32 drv_core_reclaim_startup_pages(struct shca_core_dev *dev)
{
	(void)dev;
	return 0;
}
