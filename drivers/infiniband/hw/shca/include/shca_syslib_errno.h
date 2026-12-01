/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_syslib_errno.h
 * @author   chenkuilong
 * @date     2023.4.14
 * @brief    公共库模块错误码定义
 * @note     创建文件
 */
#ifndef __SHCA_SYSLIB_ERRNO_H__
#define __SHCA_SYSLIB_ERRNO_H__

#include "shca_errno.h"
#include "shca_mid.h"
#include "shca_types.h"
#include "shca_base.h"
#include "shca_log.h"

enum ShcaSysErrNo {
	SHCA_OK                         = 0,
	SHCA_SYS_BASE                   = SHCA_MODULE_ERR(SHCA_MODULE_SYS),
	SHCA_SYS_FAIL,
	SHCA_SYS_NULL_PTR,
	SHCA_SYS_SEFL_BASE              = SHCA_SELF_ERR(SHCA_MODULE_SYS),
	SHCA_SYS_TIMEOUT,
	SHCA_SYS_SEM_BASE               = SHCA_MODULE_ERR(SHCA_MODULE_SEM),
	SHCA_SYS_SEM_SELF_BASE          = SHCA_SELF_ERR(SHCA_MODULE_SEM),

	SHCA_SYS_MEMORY_BASE            = SHCA_MODULE_ERR(SHCA_MODULE_MEMORY),
	SHCA_SYS_MEMORY_SELF_BASE       = SHCA_SELF_ERR(SHCA_MODULE_MEMORY),

	SHCA_SYS_LOG_BASE               = SHCA_MODULE_ERR(SHCA_MODULE_LOG),
	SHCA_SYS_LOG_SELF_BASE          = SHCA_SELF_ERR(SHCA_MODULE_LOG),

	SHCA_LIB_LOG_SHOW_FIN,
	SHCA_LIB_LOG_SHOW_ABORT,
	SHCA_LIB_LOG_SHOW_CONT,

	SHCA_LIB_LOG_EXPORT_FIN,
	SHCA_LIB_LOG_EXPORT_CONT,
	SHCA_LIB_LOG_EXPORT_ERR,

	SHCA_SYS_END,
};

enum ShcaTimerErrNo {
	SHCA_TIMER_BASE             = SHCA_MODULE_ERR(SHCA_MODULE_TIMER),
	SHCA_TIMER_SELF_BASE        = SHCA_SELF_ERR(SHCA_MODULE_TIMER),
	SHCA_TIMER_STOPPED,
	SHCA_TIMER_ITEM_UNEXIST,
	SHCA_TIMER_ITEM_EXIST,
	SHCA_TIMER_INVALID,
	SHCA_TIMER_ITEM_ADD_FAILED,
};

static inline VOID fwOspStatusCodeCheck(U32 code)
{
	logSetSerialSwitch(1);

	switch (code) {
	case 0:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"his is the status to indicate successful completion.");
		break;
	case 1:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that a thread exited.");
		break;
	case 2:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate multiprocessing is not configured.");
		break;
	case 3:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the object name was invalid.");
		break;
	case 4:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the object Id was invalid.");
		break;
	case 5:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate you have attempted to create too many instances of a particular object class.");
		break;
	case 6:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"s is the status to indicate that a blocking directive timed out.");
		break;
	case 7:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate the object was deleted while the task was blocked waiting.");
		break;
	case 8:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the specified size was invalid.");
		break;
	case 9:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the specified address is invalid.");
		break;
	case 10:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the specified number was invalid.");
		break;
	case 11:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the item has not been initialized.");
		break;
	case 12:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the object still has resources in use.");
		break;
	case 13:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the request was not satisfied.");
		break;
	case 14:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that a thread is in wrong state was in the wrong execution state for the requested operation.");
		break;
	case 15:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate thread was already suspended.");
		break;
	case 16:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"his is the status to indicate that the operation is illegal on calling thread.");
		break;
	case 17:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate illegal for remote object.");
		break;
	case 18:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"his is the status to indicate that the operation should not be called from this excecution environment.");
		break;
	case 19:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that an invalid thread priority was provided.");
		break;
	case 20:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the specified date/time was invalid.");
		break;
	case 21:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the specified node Id was invalid.");
		break;
	case 22:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"s is the status to indicate that the directive was not configured.");
		break;
	case 23:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the caller is not the owner of the resource.");
		break;
	case 24:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate the directive or requested portion of the directive is not implemented.  This is a hint that you have stumbled across an opportunity to submit code to the osp Project.");
		break;
	case 25:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that an internal osp inconsistency was detected.");
		break;
	case 26:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate that the directive attempted to allocatememory but was unable to do so.");
		break;
	case 27:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status to indicate an driver IO error.");
		break;
	case 28:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status used internally to indicate a blocking device driver call has been interrupted and should be reflected to the called as an INTERRUPTED.");
		break;
	case 29:
		SHCA_LOG_INFO(SHCA_LOG_FD_NULL, SHCA_MODULE_MEMORY,
		"This is the status is used internally to osp when performing operations on behalf of remote tasks.  This is referred to as iproxying operations and this status indicates that the operation could not be completed immediately and the proxy is blocking. @note This status will @b NOT be returned to the user. ");
		break;

	}

	logSetSerialSwitch(0);
}

#endif
