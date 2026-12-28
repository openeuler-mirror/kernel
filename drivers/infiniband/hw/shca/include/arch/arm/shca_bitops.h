/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_bitops.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    arm体系结构下的位操作（保证原子性）
 * @note     创建文件
 */

#ifndef __BITOPS_ARM_32__
#define __BITOPS_ARM_32__

#include <osp_porting/osp_atomic.h>
#include "./../../shca_define.h"
#include "./../../shca_types.h"

static inline S32 findFirstBitSetAtomic(U32 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	    __asm__(
	"rbit %1, %0\n"
	"clz %1, %0"
	: "=r" (v)
	: "Ir" (v));

	return v;
}

static inline S32 findLastBitSetAtomic(U32 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	SHCA_ASM("clz %1, %0;"
	: "=r"(v)
	: "Ir"(v));
	return (SIZEOF(v) << 3) - v - 1;
}

static inline VOID setBitAtomic(U32 nr, VOLATILE VOID *addr)
{
	U32 mask = BIT_MASK(nr);
	U32 *p = ((U32 *)addr) + BIT_WORD(nr);
	U32 tmp;
	U32 result;

	SHCA_ASM(
	    "1: ldrex    %0, %2\n"
	    "   orr     %0, %0, %3\n"
	    "   strex    %1, %0, %2\n"
	    "   teq %1, #0\n"
	    "   bne 1b"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p)
	: "Ir"(mask)
	: "cc", "memory"
);

}

static inline VOID clearBitAtomic(U32 nr, VOLATILE VOID *addr)
{
	U32 mask = BIT_MASK(nr);
	U32 *p = ((U32 *)addr) + BIT_WORD(nr);
	U32 result;
	U32 tmp;

	mask = ~mask;

	SHCA_ASM(
	    "1: ldrex    %0, %2\n"
	    "   and     %0, %0, %3\n"
	    "   strex    %1, %0, %2\n"
	    "   teq %1, #0\n"
	    "   bne 1b"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p)
	: "Ir"(mask)
	: "cc", "memory"
);
}

static inline S32 testAndSetBitAtomic(U32 nr, VOLATILE VOID *addr)
{
	U32 mask = BIT_MASK_32(nr);
	U32 *p = ((U32 *)addr) + BIT_WORD_32(nr);
	U32 tmp;
	U32 result;
	U32 ret;
	U32 old  = *p;

	SHCA_ASM(
	    "1: ldrex    %0, %2\n"
	    "   mov     %3, %0\n"
	    "   orr     %0, %0, %4\n"
	    "   strex    %1, %0,[%5]\n"
	    "   teq %1, #0\n"
	    "   bne 1b"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p), "=&r"(ret)
	: "Ir"(mask), "Ir"(p)
	: "cc", "memory"
);

	*p = old | mask;

	if (0 != (old & mask))
		return 1;
	else
		return 0;
}

static inline S32 testAndClearBitAtomic(U32 nr, VOLATILE VOID *addr)
{

	U32 mask = BIT_MASK_32(nr);
	U32 *p = ((U32 *)addr) + BIT_WORD_32(nr);
	U32 result;
	U32 tmp;
	U32 ret;
	U32 old  = *p;

	mask = ~mask;

	SHCA_ASM(
	    "1: ldrex    %0, %2\n"
	    "   mov     %3, %0\n"
	    "   and     %0, %0, %4\n"
	    "   strex    %1, %0,[%5]\n"
	    "   teq %1, #0\n"
	    "   bne 1b"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p), "=&r"(ret)
	: "Ir"(mask), "Ir"(p)
	: "cc", "memory"
);

	if (0 != (old & ~mask))
		return 1;
	else
		return 0;

}

static inline unsigned int __clz(unsigned int x)
{
	unsigned int ret;

	asm("clz\t%0, %1" : "=r" (ret) : "r" (x));

	return ret;
}

static inline int _fls(int x)
{
	return 32 - __clz(x);
}

static inline int _ffs(int x)
{
	return _fls(x & -x);
}

static inline unsigned long __ffs(unsigned long x)
{
	return _ffs(x) - 1;
}

#define ffz(x) __ffs(~(x))

static inline S32 findFirstBitSet64Atomic(U64 v)
{
	return ospAtomic64FindFirstBitSet(v);
}

static inline VOID setBit64Atomic(U64 nr, VOLATILE VOID *addr)
{
	ospAtomic64SetBit(nr, (U64 *)addr);
}

static inline VOID clearBit64Atomic(U64 nr, VOLATILE VOID *addr)
{
	ospAtomic64ClearBit(nr, (U64 *)addr);
}

#endif
