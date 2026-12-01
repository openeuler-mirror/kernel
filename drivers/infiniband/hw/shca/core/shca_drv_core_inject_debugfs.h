/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _SHCA_DRV_CORE_INJECT_DEBUGFS_H_
#define _SHCA_DRV_CORE_INJECT_DEBUGFS_H_

#ifdef SHCA_SUPPORT_INJECT

#include "shca_drv_inject.h"

#define INJECT_NAME_MAX_LEN		(120)
#define INJECT_USR_DATA_LEN		(64)
#define INJECT_SNPRINTF_LEN_MAX (2 * 1024 * 1024)

#define INJECT_DEBUG_SNPRINTF(rsp, lens, ...)                                  \
	{                                                                          \
		U32 len = snprintf(rsp, INJECT_SNPRINTF_LEN_MAX, __VA_ARGS__);         \
		lens += len;                                                           \
		rsp += len;                                                            \
	}

struct inject_custom_show_rsp {
	U32 mid;
	S32 alive;
	S8 name[INJECT_NAME_MAX_LEN];
	S8 usr_data[INJECT_USR_DATA_LEN];
	inject_type_e type;
};

enum inject_attr {
	INJECT_ATTR_MID,
	INJECT_ATTR_NAME,
	INJECT_ATTR_STATUS,
	INJECT_ATTR_ALIVE,
	INJECT_ATTR_TYPE,
	INJECT_ATTR_USERDATA,
	INJECT_MAX_ATTR,
};

VOID drv_core_inject_clean_debug_files(struct shca_core_dev *dev);

VOID drv_core_inject_create_debugfs_files(struct shca_core_dev *dev);

#endif

#endif
