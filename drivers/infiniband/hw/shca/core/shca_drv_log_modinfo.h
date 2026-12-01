/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_LOG_MODINFO_H__
#define __SHCA_DRV_LOG_MODINFO_H__

#include "shca_drv_log.h"

static inline void drv_core_module_info_log_print(void)
{
	LOG_DEV_DEBUG(NULL, "module info:\n"
		"shca_version:%s\n"
		"commit_id   :%s\n"
		"branch      :%s\n"
		"build_time  :%s\n"
		"make_mode   :%s\n"
		"build_mode  :%s\n"
		"arch        :%s\n"
		"os_version  :%s\n", SHCA_VERSION, SHCA_COMMIT_ID, SHCA_BRANCH, SHCA_BUILD_TIME,
		SHCA_MAKE_MODE, SHCA_BUILD_MODE, SHCA_ARCH, SHCA_OS_VERSION);
}

#endif
