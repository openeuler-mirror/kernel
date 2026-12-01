/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_atomic.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    arm32体系结构下的原子操作
 * @note     创建文件
 */

#ifndef __ATOMIC_ARM_H__
#define __ATOMIC_ARM_H__

#include "./../../shca_define.h"
#include "./shca_util.h"
#include "./../../shca_types.h"

struct Atomic {
	VOLATILE S32 counter;
};

#define atomicRead(v) ((v)->counter)
#define atomicSet(v, i) (((v)->counter) = (i))

#define ATOMIC_OP(op, asm_op)                            \
static inline void atomic##op(int i, struct Atomic *v)       \
{                                                       \
	    S32 tmp;                                          \
	    S32 result;                                         \
	    prefetchw((CONST VOID *)&v->counter);               \
	    SHCA_ASM("// atomic_" #op "\n"                       \
	    "1: ldrex %0, [%4]\n"                                \
	    " " #asm_op " %0, %0, %3\n"                         \
	    " strex %1, %0, [%4]\n"                            \
	    " teq %1, #0\n"                                   \
	    " bne 1b"                                   \
	    : "=&r" (result), "=&r" (tmp), "+Q" (v->counter)    \
	: "Ir" (i), "r" (&v->counter));                      \
}

#define ATOMIC_OP_RETURN(op, asm_op)                       \
static inline int atomic##op##Return(int i, struct Atomic *v) \
{                                                             \
	    S32 tmp;                                                \
	    S32 result;                                               \
	    prefetchw((CONST VOID *)&v->counter);                     \
	    SHCA_ASM("// atomic_" #op "_return\n"                      \
	    "1: ldrex    %0,[%4]\n"                                   \
	    " " #asm_op " %0, %0, %3\n"                            \
	    " strex %1, %0, [%4]\n"                                  \
	    " teq %1, #0\n"                                   \
	    " bne 1b"                                   \
	    : "=&r"(result), "=&r"(tmp), "+Q"(v->counter)               \
	    : "Ir"(i), "r" (&v->counter)                              \
	: "cc", "memory");                                          \
	return result;                                            \
}

#define ATOMIC_OP_AND_TEST(op)                               \
static inline int atomic##op##AndTest(int i, struct Atomic *v)  \
{                                                            \
	    S32 result = 0;                                          \
							     \
	    result = atomic##op##Return(i, v);                  \
							     \
	return result == 0;                                     \
}

#define ATOMIC_OP_NEGATIVE(op)                              \
static inline int atomic##op##Negative(int i, struct Atomic *v) \
{                                                           \
	    S32 result = 0;                                         \
							    \
	    result = atomic##op##Return(i, v);                 \
							    \
	return result < 0;                                      \
}

ATOMIC_OP(Add, add)
#define atomicAdd atomicAdd

ATOMIC_OP_RETURN(Add, add)
#define atomicAddReturn atomicAddReturn

ATOMIC_OP_AND_TEST(Add)
#define atomicAddAndTest atomicAddAndTest

ATOMIC_OP_NEGATIVE(Add)
#define atomicAddNegtive atomicAddNegtive

static inline VOID atomicInc(struct Atomic *v)
{
	atomicAdd(1, v);
}

#define atomicIncReturn(v)  (atomicAddReturn(1, v))

static inline S32 atomicIncAndTest(struct Atomic *v)
{
	return atomicAddAndTest(1, v);
}

ATOMIC_OP(Sub, sub)
#define atomicSub atomicSub

ATOMIC_OP_RETURN(Sub, sub)
#define atomicSubReturn atomicSubReturn

ATOMIC_OP_AND_TEST(Sub)
#define atomicSubAndTest atomicSubAndTest

static inline VOID atomicDec(struct Atomic *v)
{
	atomicSub(1, v);
}

#define atomicDecReturn(v)  (atomicSubReturn(1, v))

static inline S32 atomicDecAndTest(struct Atomic *v)
{
	return atomicSubAndTest(1, v);
}

static inline BOOL cmpAndSet(U32 *mem, U32 oldVal, U32 newVal)
{
	U32 ret;
	U32 old;
	VOLATILE U32 *ptr = (VOLATILE U32 *)mem;

	prefetchw((CONST VOID *)ptr);

	do {
		SHCA_ASM(
		    " ldrex %1, %2\n"
		    " mov %0, #0\n"
		    " teq %1, %3\n"
		    " strexeq %0, %4, %2\n"
		    : "=&r" (ret), "=&r" (old), "+Q"(*ptr)
		    : "Kr" (oldVal), "r" (newVal)
		    : "memory", "cc");
	} while (ret);

	return (old == oldVal);
}

struct Atomic64 {
	VOLATILE S64 counter;
};

static inline long long atomic64Read(CONST struct Atomic64 *v)
{
	long long result;

	__asm__ __volatile__("@ atomic64_read\n"
"    ldrexd    %0, %H0, [%1]"
	    : "=&r" (result)
	    : "r" (&v->counter), "Qo" (v->counter)
);

	return result;
}

static inline VOID atomic64Set(struct Atomic64 *v, long long i)
{
	long long tmp;

	prefetchw((CONST VOID *)&v->counter);
	__asm__ __volatile__("@ atomic64_set\n"
"1:    ldrexd    %0, %H0, [%2]\n"
"    strexd    %0, %3, %H3, [%2]\n"
"    teq    %0, #0\n"
"    bne    1b"
	    : "=&r" (tmp), "=Qo" (v->counter)
	    : "r" (&v->counter), "r" (i)
	    : "cc");
}

#define ATOMIC64_OP(op, op1, op2)                              \
static inline VOID atomic64##op(long long i, struct Atomic64 *v)    \
{                                                              \
	long long result;                                          \
	unsigned long tmp;                                         \
							       \
	    prefetchw((CONST VOID *)&v->counter);                      \
	    __asm__ __volatile__("@ atomic64_" #op "\n"                \
"1:    ldrexd    %0, %H0, [%3]\n"                              \
"    " #op1 " %Q0, %Q0, %Q4\n"                                 \
"    " #op2 " %R0, %R0, %R4\n"                                 \
"    strexd    %1, %0, %H0, [%3]\n"                            \
"    teq    %1, #0\n"                                          \
"    bne    1b"                                                \
	    : "=&r" (result), "=&r" (tmp), "+Qo" (v->counter)          \
	    : "r" (&v->counter), "r" (i)                               \
	    : "cc");                                                   \
}

#define ATOMIC64_OP_RETURN(op, op1, op2)                       \
static inline long long                                        \
atomic64##op##Return(long long i, struct Atomic64 *v)     \
{                                                              \
	long long result;                                          \
	unsigned long tmp;                                         \
							       \
	    prefetchw((CONST VOID *)&v->counter);                      \
							       \
	    __asm__ __volatile__("@ atomic64_" #op "_return\n"         \
"1:    ldrexd    %0, %H0, [%3]\n"                              \
"    " #op1 " %Q0, %Q0, %Q4\n"                                 \
"    " #op2 " %R0, %R0, %R4\n"                                 \
"    strexd    %1, %0, %H0, [%3]\n"                            \
"    teq    %1, #0\n"                                          \
"    bne    1b"                                                \
	    : "=&r" (result), "=&r" (tmp), "+Qo" (v->counter)          \
	    : "r" (&v->counter), "r" (i)                               \
	    : "cc");                                                   \
							       \
	return result;                                             \
}

#define ATOMIC64_FETCH_OP(op, op1, op2)                        \
static inline long long                                        \
atomic64_fetch_##op##_relaxed(long long i, struct Atomic64 *v)      \
{                                                              \
	    long long result, val;                                     \
	unsigned long tmp;                                         \
							       \
	    prefetchw((CONST VOID *)&v->counter);                      \
							       \
	    __asm__ __volatile__("@ atomic64_fetch_" #op "\n"          \
"1:    ldrexd    %0, %H0, [%4]\n"                              \
"    " #op1 " %Q1, %Q0, %Q5\n"                                 \
"    " #op2 " %R1, %R0, %R5\n"                                 \
"    strexd    %2, %1, %H1, [%4]\n"                            \
"    teq    %2, #0\n"                                          \
"    bne    1b"                                                \
	    : "=&r" (result), "=&r" (val), "=&r" (tmp), "+Qo" (v->counter)    \
	    : "r" (&v->counter), "r" (i)                               \
	    : "cc");                                                   \
							       \
	return result;                                             \
}

ATOMIC64_OP(Add, adds, adc)
ATOMIC64_OP_RETURN(Add, adds, adc)
ATOMIC64_FETCH_OP(Add, adds, adc)
ATOMIC64_OP(Sub, subs, sbc)
ATOMIC64_OP_RETURN(Sub, subs, sbc)
ATOMIC64_FETCH_OP(Sub, subs, sbc)

#define atomic64Inc(v) atomic64Add(1LL, (v))
#define atomic64Dec(v) atomic64Sub(1LL, (v))
#define atomic64IncReturn(v) atomic64AddReturn(1LL, (v))
#define atomic64DecReturn(v) atomic64SubReturn(1LL, (v))

ATOMIC64_OP(And, and, and)
ATOMIC64_FETCH_OP(And, and, and)
ATOMIC64_OP(Andnot, bic, bic)
ATOMIC64_FETCH_OP(Andnot, bic, bic)
ATOMIC64_OP(Or,  orr, orr)
ATOMIC64_FETCH_OP(Or,  orr, orr)
ATOMIC64_OP(Xor, eor, eor)
ATOMIC64_FETCH_OP(Xor, eor, eor)

#undef ATOMIC64_FETCH_OP
#undef ATOMIC64_OP_RETURN
#undef ATOMIC64_OP

#endif
