// SPDX-License-Identifier: GPL-2.0-only

#include <net/devlink.h>
#include "shca_driver.h"
#include "shca_drv_core_devlink.h"
#include "shca_types.h"

static const struct devlink_ops shca_devlink_ops = {
	.eswitch_mode_set = NULL,

};

struct devlink *drv_core_devlink_alloc(struct device *dev)
{
#if defined(SHCA_HAVE_DEVLINK_ALLOC_GET_3_PARAMS)
	return devlink_alloc(&shca_devlink_ops, sizeof(struct shca_core_dev), dev);
#else
	(void)dev;
	return devlink_alloc(&shca_devlink_ops, sizeof(struct shca_core_dev));
#endif
}

void drv_core_devlink_free(struct devlink *devlink)
{
	devlink_free(devlink);
}

S32 drv_core_devlink_register(struct devlink *devlink, struct device *dev)
{
	int ret = 0;
	(void)devlink;
	(void)dev;

	return ret;
}

void drv_core_devlink_unregister(struct devlink *devlink)
{
	(void)devlink;
}
