/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_bitops.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    arm64体系结构下的位操作（保证原子性）
 * @note     创建文件
 */

#ifndef __BITOPS_ARM_64__
#define __BITOPS_ARM_64__

#include "./../../shca_define.h"
#include "./../../shca_types.h"

static inline VOID setBitAtomic(U32 nr, VOLATILE VOID *addr)
{
	U32 mask = BIT_MASK(nr);
	U32 *p = ((U32 *)addr) + BIT_WORD(nr);
	U32 tmp;
	U32 result;

	SHCA_ASM(
	    "   prfm    pstl1strm, %w2\n"
	    "1: ldxr    %w0, %w2\n"
	    "   orr     %w0, %w0, %w3\n"
	    "   stxr    %w1, %w0, %w2\n"
	    "   cbnz    %w1, 1b\n"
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
	    "   prfm    pstl1strm, %w2\n"
	    "1: ldxr    %w0, %w2\n"
	    "   and     %w0, %w0, %w3\n"
	    "   stxr    %w1, %w0, %w2\n"
	    "   cbnz    %w1, 1b\n"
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
	    "   prfm    pstl1strm, %w2\n"
	    "1: ldxr    %w0, %w2\n"
	    "   mov     %w3, %w0\n"
	    "   orr     %w0, %w0, %w4\n"
	    "   stxr    %w1, %w0,[%5]\n"
	    "   cbnz    %w1, 1b\n"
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
	    "   prfm    pstl1strm, %w2\n"
	    "1: ldxr    %w0, %w2\n"
	    "   mov     %w3, %w0\n"
	    "   and     %w0, %w0, %w4\n"
	    "   stxr    %w1, %w0,[%5]\n"
	    "   cbnz    %w1, 1b\n"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p), "=&r"(ret)
	: "Ir"(mask), "Ir"(p)
	: "cc", "memory"
);

	if (0 != (old & ~mask))
		return 1;
	else
		return 0;

}

static inline S32 findFirstBitSetAtomic(U32 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	    __asm__(
	"rbit %w1, %w0\n"
	"clz %w1, %w0"
	: "=r" (v)
	: "Ir" (v));

	return v;
}

static inline S32 findLastBitSetAtomic(U32 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	SHCA_ASM("clz %w1, %w0;"
	: "=r"(v)
	: "Ir"(v));
	return (SIZEOF(v) << 3) - v - 1;
}

static inline S32 findFirstBitSet64Atomic(U64 v)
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

static inline S32 findLastBitSet64Atomic(U64 v)
{
	if (v == 0)
		return SHCA_BITIDX_INVALID;

	SHCA_ASM("clz %1, %0;"
	: "=r"(v)
	: "Ir"(v));
	return (SIZEOF(v) << 3) - v - 1;
}

static inline VOID setBit64Atomic(U64 nr, VOLATILE VOID *addr)
{
	U64 mask = BIT_MASK(nr);
	U64 *p = ((U64 *)addr) + BIT_WORD(nr);
	U64 tmp;
	U64 result;

	SHCA_ASM(
	    "   prfm    pstl1strm, %2\n"
	    "1: ldxr    %0, %2\n"
	    "   orr     %0, %0, %3\n"
	    "   stxr    %w1, %0, %2\n"
	    "   cbnz    %w1, 1b\n"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p)
	: "Ir"(mask)
	: "cc", "memory"
);

}

static inline VOID clearBit64Atomic(U64 nr, VOLATILE VOID *addr)
{
	U64 mask = BIT_MASK(nr);
	U64 *p = ((U64 *)addr) + BIT_WORD(nr);
	U64 result;
	U64 tmp;

	mask = ~mask;

	SHCA_ASM(
	    "   prfm    pstl1strm, %2\n"
	    "1: ldxr    %0, %2\n"
	    "   and     %0, %0, %3\n"
	    "   stxr    %w1, %0, %2\n"
	    "   cbnz    %w1, 1b\n"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p)
	: "Ir"(mask)
	: "cc", "memory"
);
}

static inline S32 testAndSetBit64Atomic(U64 nr, VOLATILE VOID *addr)
{
	U64 mask = BIT_MASK(nr);
	U64 *p = ((U64 *)addr) + BIT_WORD(nr);
	U32 tmp;
	U64 result;
	U64 ret;
	U64 old  = *p;

	SHCA_ASM(
	    "   prfm    pstl1strm, %2\n"
	    "1: ldxr    %0, %2\n"
	    "   mov     %3, %0\n"
	    "   orr     %0, %0, %4\n"
	    "   stxr    %w1, %0,[%5]\n"
	    "   cbnz    %w1, 1b\n"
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

static inline S32 testAndClearBit64Atomic(U64 nr, VOLATILE VOID *addr)
{

	U64 mask = BIT_MASK(nr);
	U64 *p = ((U64 *)addr) + BIT_WORD(nr);
	U64 result;
	U32 tmp;
	U64 ret;
	U64 old  = *p;

	mask = ~mask;

	SHCA_ASM(
	    "   prfm    pstl1strm, %2\n"
	    "1: ldxr    %0, %2\n"
	    "   mov     %3, %0\n"
	    "   and     %0, %0, %4\n"
	    "   stxr    %w1, %0,[%5]\n"
	    "   cbnz    %w1, 1b\n"
	: "=&r"(result), "=&r"(tmp), "+Q"(*p), "=&r"(ret)
	: "Ir"(mask), "Ir"(p)
	: "cc", "memory"
);

	if (0 != (old & ~mask))
		return 1;
	else
		return 0;

}

static inline ULong __ffs(ULong word)
{
	return __builtin_ctzl(word);
}

#define ffz(x)  __ffs(~(x))

#endif
