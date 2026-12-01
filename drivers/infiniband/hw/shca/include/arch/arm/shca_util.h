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

#ifndef __SHCA_UTIL_ARM_H__
#define __SHCA_UTIL_ARM_H__

#include "./../../shca_types.h"

#ifndef mb
/* arm32: 数据同步屏障 */
#define mb() (asm VOLATILE("dsb" : : : "memory"))
#endif

#ifndef rmb
/* arm32: 读同步屏障 */
#define rmb() (asm VOLATILE("dsb" : : : "memory"))
#endif

#ifndef wmb
/* arm32: 写同步屏障 */
#define wmb() (asm VOLATILE("dsb st" : : : "memory"))
#endif

#define smpMb() (asm VOLATILE("dmb ish" : : : "memory"))
#define smpRmb() (asm VOLATILE("dmb ish" : : : "memory"))
#define smpWmb() (asm VOLATILE("dmb ishst" : : : "memory"))

#define shcaDsb() (asm VOLATILE("dsb" : : : "memory"))

#define __ALT_SMP_ASM(smp, up)                        \
	"9998:    " smp "\n"                        \
	"    .pushsection \".alt.smp.init\", \"a\"\n"        \
	"    .long    9998b\n"                    \
	"    " up "\n"                        \
	"    .popsection\n"

static inline VOID prefetchw(CONST VOID *ptr)
{
	asm VOLATILE(
	".arch_extension    mp\n"
	__ALT_SMP_ASM(
	    "pldw\t%a0",
	    "pld\t%a0"
)
	:: "p" (ptr));
}

static inline VOID shcaPrefetch(VOID *mem)
{
	prefetchw((CONST VOID *)mem);
}

#endif
