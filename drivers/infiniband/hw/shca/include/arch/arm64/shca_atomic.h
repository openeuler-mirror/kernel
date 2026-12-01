/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_atomic.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    arm64体系结构下的原子操作
 * @note     创建文件
 */

#ifndef __ATOMIC_ARM64_H__
#define __ATOMIC_ARM64_H__

#ifndef __arm64__
#error "Please don't include this file directly,try to include shca_atomic.h"
#endif

#include "./../../shca_define.h"
#include "./../../shca_types.h"

#define __LL_SC_FALLBACK(asm_ops) asm_ops

struct Atomic {
	VOLATILE int counter;
};

#define ATOMIC_INIT(i)    { (i) }

#define atomicRead(v)        ((v)->counter)

#define atomicSet(v, i)        (((v)->counter) = (i))

#ifndef __stringify
#define __stringify(x) #x
#endif

#define ATOMIC_OP(op, asm_op)                            \
static inline void atomic##op(int i, struct Atomic *v)        \
{                                                        \
	unsigned long tmp;                                    \
	int result;                                            \
	    asm VOLATILE(\
	    "    prfm    pstl1strm, %2\n"                        \
	    "1:    ldxr    %w0, %w2\n"                                \
	    "    " #asm_op "    %w0, %w0, %w3\n"                    \
	    "    stxr    %w1, %w0, %w2\n"                        \
	    "    cbnz    %x1, 1b\n"                                \
	    : "=&r" (result), "=&r" (tmp), "+Q" (v->counter)    \
	: "Ir" (i));                                            \
}

#define ATOMIC_OP_RETURN(op, asm_op) \
static inline int atomic##op##Return(int i, struct Atomic *v)\
{\
	unsigned long tmp;\
	int result;     \
	    __asm__ __VOLATILE__("// atomic_" #op "_return\n"  \
	    "   prfm    pstl1strm,%2\n" \
	    "1: ldxr    %w0,%2\n"    \
	    "    " #asm_op "    %w0, %w0, %w3\n"                \
	    "    stxr    %w1, %w0, %2\n"                    \
	    "   cbnz    %w1,1b\n" \
	    : "=&r"(result), "=&r"(tmp), "+Q"(v->counter)\
	    : "Ir"(i)\
	: "cc", "memory");\
	return result; \
}

#define ATOMIC_OP_AND_TEST(op)\
static inline int atomic##op##AndTest(int i, struct Atomic *v) \
{\
	int result = 0;\
	    \
	    result = atomic##op##Return(i, v);\
	    \
	return result == 0;\
}

#define ATOMIC_OP_NEGATIVE(op)\
static inline int atomic##op##Negative(int i, struct Atomic *v) \
{\
	int result = 0;\
	    \
	    result = atomic##op##Return(i, v);\
	    \
	return result < 0;\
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

static inline int atomicIncAndTest(struct Atomic *v)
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

static inline int atomicDecAndTest(struct Atomic *v)
{
	return atomicSubAndTest(1, v);
}

static inline BOOL cmpAndSet(U32 *mem, U32 oldVal, U32 newVal)
{
	U32 ret;
	U32 old;
	VOLATILE U32 *ptr = (VOLATILE U32 *)mem;

	SHCA_ASM(
	" prfm pstl1strm, %w2\n"
	"1: ldaxr %w1, %w2\n"
	" eor %w0, %w1, %w3\n"
	" cbnz %w0, 2f\n"
	" stxr %w0, %w4, %2\n"
	" cbnz %w0, 1b\n"
	"2:"
	: "=&r" (ret), "=&r" (old), "+Q"(*ptr)
	: "Kr" (oldVal), "r" (newVal)
	: "memory", "cc");
	if (ret == 0)
		return SHCA_TRUE;
	else
		return SHCA_FALSE;
}

struct Atomic64 {
	VOLATILE long long counter;
};

#define ATOMIC64_INIT(i)    { (i) }

#define atomic64Read(v)        (*(VOLATILE long long *)&(v)->counter)

#define atomic64Set(v, i)        (((v)->counter) = (i))

#define ATOMIC64_OP(op, asm_op)                \
static inline VOID atomic64##op(S64 i, struct Atomic64 *v)\
{                                           \
	    S64 result;                                \
	    U64 tmp;                        \
					    \
	    asm VOLATILE("// atomic64_" #op "\n"    \
	    "    prfm    pstl1strm, %2\n"            \
	    "1:    ldxr    %0, %2\n"                    \
	    "    " #asm_op "    %0, %0, %3\n"            \
	    "    stxr    %w1, %0, %2\n"                \
	    "    cbnz    %w1, 1b"                              \
	    : "=&r" (result), "=&r" (tmp), "+Q" (v->counter)  \
	    : "r" (i));                                          \
}

#define ATOMIC64_OP_RETURN(op, asm_op)\
static inline S64 atomic64##op##Return(S64 i, struct Atomic64 *v)\
{                                                               \
	S64 result;                                                   \
	U64 tmp;                                             \
	    asm VOLATILE("// atomic64_" #op "\n"    \
	    "    prfm    pstl1strm, %2\n"            \
	    "1:    ldxr    %0, %2\n"                                        \
	    "    " #asm_op "    %0, %0, %3\n"                                \
	    "    stxr    %w1, %0, %2\n"                                    \
	    "    cbnz    %w1, 1b\n"                                        \
	    : "=&r" (result), "=&r" (tmp), "+Q" (v->counter)            \
	    : "Ir" (i)                                                    \
	: "cc", "memory");                                            \
								\
	return result;                                                \
}

#define ATOMIC64_OP_AND_TEST(op)\
static inline BOOL atomic64##op##AndTest(S64 i, struct Atomic64 *v)\
{\
	S64 result;\
	    result = atomic64##op##Return(i, v);\
	return result == 0 ? SHCA_TRUE : SHCA_FALSE; \
}

#define ATOMIC64_OP_NEGATIVE(op)\
static inline BOOL atomic64##op##Negative(S64 i, struct Atomic64 *v)\
{\
	S64 result;\
	    result = atomic64##op##Return(i, v);\
	return result < 0 ? SHCA_TRUE : SHCA_FALSE; \
}

ATOMIC64_OP(Add, add)
#define atomic64Add atomic64Add

ATOMIC64_OP_RETURN(Add, add)
#define atomic64AddReturn atomic64AddReturn

ATOMIC64_OP_AND_TEST(Add)
#define atomic64AddAndTest atomic64AddAndTest

ATOMIC64_OP_NEGATIVE(Add)
#define atomic64AddNegtive atomic64AddNegtive

static inline VOID atomic64Inc(struct Atomic64 *v)
{
	atomic64Add(1, v);
}

#define atomic64IncReturn(v)  (atomic64AddReturn(1, v))

static inline BOOL atomic64IncAndTest(struct Atomic64 *v)
{
	return atomic64AddAndTest(1, v);
}

	ATOMIC64_OP(Sub, sub)
 #define atomic64Sub atomic64Sub

ATOMIC64_OP_RETURN(Sub, sub)
#define atomic64SubReturn atomic64SubReturn

ATOMIC64_OP_AND_TEST(Sub)
#define atomic64SubAndTest atomic64SubAndTest

static inline VOID atomic64Dec(struct Atomic64 *v)
{
	atomic64Sub(1, v);
}

#define atomic64DecReturn(v)  (atomic64SubReturn(1, v))

static inline BOOL atomic64DecAndTest(struct Atomic64 *v)
{
	return atomic64SubAndTest(1, v);
}

#endif
