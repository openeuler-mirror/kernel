/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_atomic.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    x86_64体系结构下的原子操作
 * @note     创建文件
 */

#ifndef __ATOMIC_X86_64_H__
#define __ATOMIC_X86_64_H__

#include "./../../shca_define.h"
#include "./../x86/shca_atomic.h"
#include "./../../shca_types.h"

struct Atomic64 {
	VOLATILE S64 counter;
};

#define atomic64Read(v) (*(VOLATILE S64 *)&(v)->counter)

#define atomic64Set(v, i) (((v)->counter) = (i))

static inline VOID atomic64Add(S64 i, struct Atomic64 *v)
{
	SHCA_ASM(LOCK_PREFIX "addq %1,%0"
	: "+m" (v->counter)
	: "ir" (i));
}

static inline S64 atomic64AddReturn(S64 i, struct Atomic64 *v)
{
	S64 __i;

	__i = i;
	    SHCA_ASM(LOCK_PREFIX "xaddq %0, %1;"
	: "=r"(i)
	: "m"(v->counter), "0"(i));

	return i + __i;
}

static inline BOOL atomic64AddNegative(S64 i, struct Atomic64 *v)
{
	return atomic64AddReturn(i, v) < 0 ? SHCA_TRUE : SHCA_FALSE;
}

static inline VOID atomic64Inc(struct Atomic64 *v)
{
	SHCA_ASM(LOCK_PREFIX "incq %0" : "+m" (v->counter));
}

#define atomic64IncReturn(v) (atomic64AddReturn(1, v))

static inline BOOL atomic64IncAndTest(struct Atomic64 *v)
{
	return atomic64IncReturn(v) == 0 ? SHCA_TRUE : SHCA_FALSE;
}

static inline VOID atomic64Sub(S64 i, struct Atomic64 *v)
{
	SHCA_ASM(LOCK_PREFIX "subq %1,%0"
	: "+m" (v->counter)
	: "ir" (i));
}

static inline S64 atomic64SubReturn(S64 i, struct Atomic64 *v)
{
	return atomic64AddReturn(-i, v);
}

static inline BOOL atomic64SubAndTest(S64 i, struct Atomic64 *v)
{
	return atomic64SubReturn(i, v) == 0 ? SHCA_TRUE : SHCA_FALSE;
}

static inline VOID atomic64Dec(struct Atomic64 *v)
{
	SHCA_ASM(LOCK_PREFIX "decq %0" : "+m" (v->counter));
}

#define atomic64DecReturn(v) (atomic64SubReturn(1, v))

static inline BOOL atomic64DecAndTest(struct Atomic64 *v)
{
	U8 c;

	SHCA_ASM(LOCK_PREFIX "decq %0; sete %1"
	: "+m"(v->counter), "=qm"(c)
	: : "memory");

	if (c == 1)
		return SHCA_TRUE;
	else
		return SHCA_FALSE;
}

#endif
