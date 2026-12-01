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

#ifndef __SHCA_UTIL_X86_64_H__
#define __SHCA_UTIL_X86_64_H__

#include "./../../shca_types.h"

#ifndef mb
/* x86_64: 全屏障 */
#define mb() (asm VOLATILE("mfence" : : : "memory"))
#endif

#ifndef rmb
/* x86_64: 读屏障 */
#define rmb() (asm VOLATILE("lfence" : : : "memory"))
#endif

#ifndef wmb
/* x86_64: 写屏障 */
#define wmb() (asm VOLATILE("sfence" : : : "memory"))
#endif

static inline VOID shcaPrefetch(VOID *mem)
{
	asm VOLATILE("prefetchnta (%0)" :: "r"(mem));
}

#endif
