/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_bitops.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    x86_64体系结构下的位操作（保证原子性）
 * @note     创建文件
 */

#ifndef __BITOPS_X86_64__
#define __BITOPS_X86_64__

#include "./../../shca_define.h"
#include "./../x86/shca_bitops.h"
#include "./../../shca_types.h"

static inline S32 findFirstBitSet64Atomic(U64 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	    SHCA_ASM("bsf %1, %0;"
	: "=r"(v)
	: "rm"(v));

	return v;
}

static inline S32 findLastBitSet64Atomic(U64 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	SHCA_ASM("bsr %1, %0;"
	: "=r"(v)
	: "rm"(v));
	return v;
}

static inline VOID setBit64Atomic(U32 nr, VOLATILE VOID *addr)
{
	SHCA_ASM(LOCK_PREFIX "bts %1, %0;"
	: "+m"((*(VOLATILE Long *)addr))
	: "dIr"(nr)
	: "memory");
}

static inline VOID clearBit64Atomic(U32 nr, VOLATILE VOID *addr)
{
	SHCA_ASM(LOCK_PREFIX "btr %1, %0;"
	: "+m"((*(VOLATILE Long *)addr))
	: "dIr"(nr)
	: "memory");
}

static inline ULong __ffs(ULong word)
{
	__asm__("bsf %1,%0"
	: "=r" (word)
	: "rm" (word));
	return word;
}

#define ffz(x)  __ffs(~(x))

#endif
