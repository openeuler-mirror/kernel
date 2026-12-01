// SPDX-License-Identifier: GPL-2.0-only

#ifdef SHCA_SUPPORT_INJECT
#include "shca_driver.h"
#include "shca_define.h"
#include "shca_drv_core_inject_cases.h"

#define DRV_CORE_RESET_INJECT_STRING "-a 1 -u 3 -t callback"
void drv_core_set_reset_inject(struct shca_core_dev *dev)
{
	struct shca_inject_status *dev_inject = NULL;

	if (g_reset_inject & MODPARAM_RESET_INJECT_SETUP) {
		dev_inject = &dev->priv.fw_reset->inject_setup;
		if (dev_inject->inject_status == 0) {
			INJECT_ACTIVE(dev_inject->dev, dev_inject->inject_name, DRV_CORE_RESET_INJECT_STRING);
			dev_inject->inject_status = 1;
		}
	}
	if (g_reset_inject & MODPARAM_RESET_INJECT_TEARDOWN) {
		dev_inject = &dev->priv.fw_reset->inject_teardown;
		if (dev_inject->inject_status == 0) {
			INJECT_ACTIVE(dev_inject->dev, dev_inject->inject_name, DRV_CORE_RESET_INJECT_STRING);
			dev_inject->inject_status = 1;
		}
	}
}

#endif
