/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_atomic.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    x86_32体系结构下的原子操作
 * @note     创建文件
 */

#ifndef __ATOMIC_X86_H__
#define __ATOMIC_X86_H__

#include "./../../shca_define.h"
#include "./../../shca_types.h"

struct Atomic {
	VOLATILE S32 counter;
};

#define atomicRead(v) ((v)->counter)

#define atomicSet(v, i) (((v)->counter) = (i))

static inline VOID atomicAdd(S32 i, struct Atomic *v)
{
	SHCA_ASM(
	LOCK_PREFIX "addl %1,%0"
	: "+m" (v->counter)
	: "ir" (i));
}

static inline S32 atomicAddReturn(S32 i, struct Atomic *v)
{
	S32 __i;

	__i = i;
	    SHCA_ASM(LOCK_PREFIX "xaddl %0, %1;"
	: "=r"(i)
	: "m"(v->counter), "0"(i));

	return i + __i;
}

static inline BOOL atomicAddNegative(S32 i, struct Atomic *v)
{
	U8 c;

	SHCA_ASM(
	LOCK_PREFIX "addl %2,%0; sets %1"
	: "+m" (v->counter), "=qm" (c)
	: "ir" (i) : "memory");

	if (c == 1)
		return SHCA_TRUE;
	else
		return SHCA_FALSE;
}

static inline VOID atomicInc(struct Atomic *v)
{
	SHCA_ASM(
	LOCK_PREFIX "incl %0"
	: "+m" (v->counter));
}

#define atomicIncReturn(v) (atomicAddReturn(1, v))

static inline BOOL atomicIncAndTest(struct Atomic *v)
{
	U8 c;

	SHCA_ASM(
	LOCK_PREFIX "incl %0; sete %1"
	: "+m" (v->counter), "=qm" (c)
	: : "memory");

	if (c == 1)
		return SHCA_TRUE;
	else
		return SHCA_FALSE;
}

static inline VOID atomicSub(S32 i, struct Atomic *v)
{
	SHCA_ASM(
	LOCK_PREFIX "subl %1,%0"
	: "+m" (v->counter)
	: "ir" (i));
}

static inline S32 atomicSubReturn(S32 i, struct Atomic *v)
{
	return atomicAddReturn(-i, v);
}

static inline BOOL atomicSubAndTest(S32 i, struct Atomic *v)
{
	U8 c;

	SHCA_ASM(
	LOCK_PREFIX "subl %2,%0; sete %1"
	: "+m" (v->counter), "=qm" (c)
	: "ir" (i) : "memory");

	if (c == 1)
		return SHCA_TRUE;
	else
		return SHCA_FALSE;
}

static inline VOID atomicDec(struct Atomic *v)
{
	SHCA_ASM(
	LOCK_PREFIX "decl %0"
	: "+m" (v->counter));
}

#define atomicDecReturn(v) (atomicSubReturn(1, v))

static inline BOOL atomicDecAndTest(struct Atomic *v)
{
	U8 c;

	SHCA_ASM(
	LOCK_PREFIX "decl %0; sete %1"
	: "+m" (v->counter), "=qm" (c)
	: : "memory");

	if (c == 1)
		return SHCA_TRUE;
	else
		return SHCA_FALSE;
}

static inline BOOL cmpAndSet(U32 *mem, U32 oldVal, U32 newVal)
{
	U32 ret;
	VOLATILE U32 *ptr = (VOLATILE U32 *)mem;

	SHCA_ASM(
	LOCK_PREFIX "cmpxchgl %2,%1"
	: "=a"(ret), "+m"(*ptr)
	: "r"(newVal), "0"(oldVal)
	: "memory");

	if (ret == oldVal)
		return SHCA_TRUE;
	else
		return SHCA_FALSE;
}

#endif
