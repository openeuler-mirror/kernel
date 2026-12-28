/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_bitops.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    位操作，提供了原子位操作、非原子位操作
 * @note     创建文件
 */

#ifndef __BITOPS_H__
#define __BITOPS_H__

#include "shca_types.h"
#include "shca_define.h"
#include "shca_base.h"
#include "shca_syslib_errno.h"
#include "shca_util.h"
#include "shca_log.h"
#include "shca_debug.h"

#ifdef __arm64__
#include "./arch/arm64/shca_bitops.h"
#endif

#ifdef __arm__
#include "./arch/arm/shca_bitops.h"
#endif

#ifdef __x86_64__
#include "./arch/x86_64/shca_bitops.h"
#endif

#ifdef __i386__
#include "./arch/x86/shca_bitops.h"
#endif

#define SHCA_DEFINE_BITMAP(name, bits)                ULong(name)[((bits)/(SIZEOF(ULong)*8)) + \
								   !!((bits)%(SIZEOF(ULong)*8))]

#define SHCA_SET_BIT_NON_ATOMIC(value, p)             setBitNonAtomic(value, p)
#define SHCA_CLEAR_BIT_NON_ATOMIC(value, p)           clearBitNonAtomic(value, p)
#define SHCA_CLEAR_BITS_NON_ATOMIC(value, p)          clearBitsNonAtomic(value, p)
#define SHCA_CHANGE_BIT_NON_ATOMIC(value, p)          changeBitNonAtomic(value, p)
#define SHCA_TEST_AND_SET_BIT_NON_ATOMIC(value, p)    testAndSetBitNonAtomic(value, p)
#define SHCA_TEST_AND_CLEAR_BIT_NON_ATOMIC(value, p)  testAndClearBitNonAtomic(value, p)
#define SHCA_TEST_AND_CHANGE_BIT_NON_ATOMIC(value, p) testAndChangeBitNonAtomic(value, p)
#define SHCA_TEST_BIT_NON_ATOMIC(value, p)            testBitNonAtomic(value, p)
#define SHCA_FIND_LAST_BIT_NON_ATOMIC(value)          findLastBitSetNonAtomic(value)
#define SHCA_FIND_FIRST_BIT_NON_ATOMIC(value, p)      findFirstBitSetAddrNonAtomic(value, p)
#define __SHCA_FIND_LAST_BIT_SET64_NON_ATOMIC(value)  __findLastBitSet64NonAtomic(value)
#define SHCA_FIND_LAST_BIT_SET64_NON_ATOMIC(value)    findLastBitSet64NonAtomic(value)
#define SHCA_ROUNDUP_POW_OF_TWO(value)                roundupPowOfTwo(value)
#define SHCA_FIND_FIRST_ZERO_BIT(p, value)            findFirstZeroBit(p, value)
#define SHCA_FIND_AND_SET_FIRST_ZERO_BIT(p, value)    findAndSetFirstZeroBit(p, value)
#define SHCA_HWEIGHT_32(value)                        hweight32(value)

static inline void setBitNonAtomic(u32 nr, VOLATILE unsigned long *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return;
	}

	ULong mask = BIT_MASK(nr);
	ULong *p   = ((ULong *)addr) + BIT_WORD(nr);

	*p |= mask;
}

static inline VOID clearBitNonAtomic(U32 nr, VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return;
	}

	ULong mask = BIT_MASK(nr);
	ULong *p   = ((ULong *)addr) + BIT_WORD(nr);

	*p &= ~mask;
}

static inline VOID clearBitsNonAtomic(U32 nrMax, VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return;
	}

	ULong cntMax = BIT_WORD(nrMax);
	ULong i;
	ULong mask = 0;

	for (i = 0; i < cntMax; i++)
		addr[i] &= mask;
	if ((nrMax + 1) % (SIZEOF(ULong) * 8) == 0) {
		addr[cntMax] &= mask;
	} else {
		mask = BIT_MASK(nrMax + 1) - 1;
		addr[cntMax] &= ~mask;
	}
}

static inline VOID changeBitNonAtomic(U32 nr, VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return;
	}

	ULong mask = BIT_MASK(nr);
	ULong *p   = ((ULong *)addr) + BIT_WORD(nr);

	*p ^= mask;
}

static inline S32 testAndSetBitNonAtomic(U32 nr, VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return -SHCA_SYS_NULL_PTR;
	}

	ULong mask = BIT_MASK(nr);
	ULong *p   = ((ULong *)addr) + BIT_WORD(nr);
	ULong old  = *p;

	*p = old | mask;

	if (0 != (old & mask))
		return 1;
	else
		return 0;
}

static inline S32 testAndClearBitNonAtomic(U32 nr, VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return -SHCA_SYS_NULL_PTR;
	}

	ULong mask = BIT_MASK(nr);
	ULong *p   = ((ULong *)addr) + BIT_WORD(nr);
	ULong old  = *p;

	*p = old & ~mask;

	if (0 != (old & mask))
		return 1;
	else
		return 0;
}

static inline S32 testAndChangeBitNonAtomic(U32 nr, VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return -SHCA_SYS_NULL_PTR;
	}

	ULong mask = BIT_MASK(nr);
	ULong *p   = ((ULong *)addr) + BIT_WORD(nr);
	ULong old  = *p;

	*p = old ^ mask;

	if (0 != (old & mask))
		return 1;
	else
		return 0;
}

static inline S32 testBitNonAtomic(U32 nr, CONST VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return -SHCA_SYS_NULL_PTR;
	}

	return 1UL & (addr[BIT_WORD(nr)] >> (nr & (BITS_PER_LONG-1)));
}

static inline S32 findLastBitSetNonAtomic(S32 x)
{
	return x ? SIZEOF(x) * 8 - __builtin_clz(x) : 0;
}

static inline S32 findFirstBitSetNonAtomic(S32 x)
{
	return x ? (__builtin_ctz(x) + 1) : 0;
}

static inline S32 findFirstBitSetAddrNonAtomic(U32 maxNr, CONST VOLATILE ULong *addr)
{
	if (addr == NULL) {
		SHCA_BUG_ON(addr == NULL);
		return -SHCA_SYS_NULL_PTR;
	}

	S32 maxCnt = BIT_WORD(maxNr);
	S32 i;
	S32 idx;

	for (i = 0; i <= maxCnt; i++) {
		idx = findFirstBitSetNonAtomic(addr[i]);
		if (idx > 0)
			break;
	}

	if (idx > 0)
		idx += i * (SIZEOF(ULong)*8);
	return idx > (S32)maxNr?0:idx;
}

static inline ULong __findLastBitSet64NonAtomic(ULong word)
{
	return (SIZEOF(word) * 8) - 1 - __builtin_clzl(word);
}

#if BITS_PER_LONG == 32
static inline S32 findLastBitSet64NonAtomic(U64 x)
{
	U32 h = x >> 32;

	if (h)
		return findLastBitSetNonAtomic(h) + 32;
	return findLastBitSetNonAtomic(x);
}
#elif BITS_PER_LONG == 64
static inline S32 findLastBitSet64NonAtomic(U64 x)
{
	if (x == 0)
		return 0;
	return __findLastBitSet64NonAtomic(x) + 1;
}
#else
#error BITS_PER_LONG not 32 or 64
#endif

#ifndef SHCA_SUPPORT_RTEMS
static __always_inline S32 fls(S32 x)
{
	return x ? SIZEOF(x) * 8 - __builtin_clz(x):0;
}
#endif

static inline ULong roundupPowOfTwo(ULong size)
{
	return (1UL << fls(size - 1));
}

static inline ULong findFirstZeroBit(CONST ULong *addr, ULong size)
{
	CONST ULong *p = addr;
	ULong result = 0;
	ULong tmp;

	while (size & ~(BITS_PER_LONG-1)) {
		tmp = *(p++);
		if (~tmp)
			goto found;
		result += BITS_PER_LONG;
		size -= BITS_PER_LONG;
	}
	if (!size)
		return result;

	tmp = (*p) | (~0UL << size);
	if (tmp == ~0UL)
		return result + size;
found:
	return result + ffz(tmp);
}

static inline ULong findAndSetFirstZeroBit(CONST ULong *addr, ULong size)
{
	ULong bitsn;

	do {
		bitsn = findFirstZeroBit(addr, size);
	} while ((bitsn < size) && testAndSetBitNonAtomic(bitsn, (VOLATILE ULong *)addr));

	return bitsn;
}

static inline unsigned int hweight32(unsigned int w)
{
	unsigned int res = w - ((w >> 1) & 0x55555555);

	res = (res & 0x33333333) + ((res >> 2) & 0x33333333);
	res = (res + (res >> 4)) & 0x0F0F0F0F;
	res = res + (res >> 8);
	return (res + (res >> 16)) & 0x000000FF;
}

#endif
