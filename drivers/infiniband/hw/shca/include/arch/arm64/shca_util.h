/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_util.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    基础操作定义
 * @note     创建文件
 */

#ifndef __SHCA_UTIL_ARM64_H__
#define __SHCA_UTIL_ARM64_H__

#include "./../../shca_types.h"

#ifndef mb
/* arm64: 全同步屏障 */
#define mb() (asm VOLATILE("dmb ish" : : : "memory"))
#endif

#ifndef rmb
/* arm64: 读同步屏障 */
#define rmb() (asm VOLATILE("dmb ishld" : : : "memory"))
#endif

#ifndef wmb
/* arm64: 写同步屏障 */
#define wmb() (asm VOLATILE("dmb ishst" : : : "memory"))
#endif

#define shcaDsb() (asm VOLATILE("dsb sy" : : : "memory"))

static inline VOID shcaPrefetch(VOID *mem)
{
	asm VOLATILE("prfm pstl1strm, [%0]" :: "r"(mem));
}

#endif
