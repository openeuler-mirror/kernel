/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_bitops.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    x86_32体系结构下的位操作（保证原子性）
 * @note     创建文件
 */

#ifndef __BITOPS_X86_32__
#define __BITOPS_X86_32__

#include "./../../shca_define.h"
#include "./../../shca_types.h"

static inline S32 findFirstBitSetAtomic(U32 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	    SHCA_ASM("bsf %1, %0;"
	: "=r"(v)
	: "rm"(v));

	return v;
}

static inline S32 findLastBitSetAtomic(U32 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	SHCA_ASM("bsr %1, %0;"
	: "=r"(v)
	: "rm"(v));
	return v;
}

static inline VOID setBitAtomic(U32 nr, VOLATILE VOID *addr)
{
	SHCA_ASM(LOCK_PREFIX "btsl %1, %0;"
	: "+m"((*(VOLATILE Long *)addr))
	: "dIr"(nr)
	: "memory");
}

static inline VOID clearBitAtomic(U32 nr, VOLATILE VOID *addr)
{
	SHCA_ASM(LOCK_PREFIX "btrl %1, %0;"
	: "+m"((*(VOLATILE Long *)addr))
	: "dIr"(nr)
	: "memory");
}

#endif
