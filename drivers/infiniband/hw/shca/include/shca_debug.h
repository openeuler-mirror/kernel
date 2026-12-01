/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_debug.h
 * @author   yantong
 * @date     2023.3.22
 * @brief    基本定义
 * @note     创建文件
 */

#ifndef __SHCA_DEBUG_H__
#define __SHCA_DEBUG_H__

#include "shca_types.h"
#include "stdio.h"
#include "unistd.h"

#define SHCA_DEBUG_MAX_ARGC    (6)
#define SHCA_BBU_DEBUG_MAX_ARGC    (4)

#ifdef CONFIG_GCOV_ENABLE
EXTERN VOID __gcov_flush(VOID);
#define shca_gcov_flush()    __gcov_flush()
#else
#define shca_gcov_flush()
#endif

#if defined(SHCA_SUPPORT_DEBUG) && !defined(PCLINT) && !defined(SHCA_SUPPORT_FPGA_STUB_HAL)
    #define SHCA_BUG() (*(int *)0 = 0)

    #define SHCA_BUG_ON(_cond)                                                  \
	do {                                                                   \
		if (unlikely(_cond)) {                                         \
			SHCA_BUG();                                            \
		}                                                              \
	} while (0)
#else
    #define SHCA_BUG()
    #define SHCA_BUG_ON(_cond)                                                  \
	do {                                                                   \
		if (_cond)                                                     \
			;                                                      \
	} while (0)
#endif

#endif
