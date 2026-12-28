/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_types.h
 * @author   yantong
 * @date     2023.3.22
 * @brief    基本数据类型定义
 * @note     创建文件
 */

#ifndef __SHCA_TYPES_H__
#define __SHCA_TYPES_H__

#ifdef __cplusplus
extern "C"{
#endif

#ifdef __KERNEL__
#include <linux/version.h>
#include <linux/stddef.h>
#else
#include <stddef.h>
#endif

typedef unsigned char       U8;
typedef unsigned short      U16;
typedef unsigned int        U32;
typedef unsigned long       ULong;
typedef unsigned long long  U64;

typedef char                S8;
typedef short               S16;
typedef int                 S32;
typedef long                Long;
typedef long long           S64;

#ifdef SHCA_SUPPORT_TEST

#ifndef STATIC
#define STATIC
#endif

#else

#ifndef STATIC
#define STATIC     static
#endif

#endif

#ifndef VOID
#define VOID       void
#endif

#ifndef REGISTER
#define REGISTER   register
#endif

#ifndef EXTERN
#define EXTERN     extern
#endif

#ifndef CONST
#define CONST      const
#endif

#ifndef SIZEOF
#define SIZEOF     sizeof
#endif

#ifndef VOLATILE
#define VOLATILE   volatile
#endif

#ifndef INLINE
#define INLINE     inline
#endif

#define SHCA_FALSE 0
#define SHCA_TRUE  1

#ifndef BOOL
#define BOOL int
#endif

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif

#ifndef likely
#define likely(x)    __builtin_expect(!!(x), 1)
#endif

#ifndef unlikely
#define unlikely(x)  __builtin_expect(!!(x), 0)
#endif

#ifndef offsetof
#define offsetof(TYPE, MEMBER)    ((size_t)(&((TYPE *)0)->MEMBER))
#endif

#ifndef SHCA_MIN
#define SHCA_MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif

#ifndef SHCA_MAX
#define SHCA_MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif

#ifndef SHCA_MIN_NON_ZERO
#define SHCA_MIN_NON_ZERO(a, b) ((a) == 0 ? (b) : \
				    ((b) == 0 ? (a) : (SHCA_MIN(a, b))))
#endif

#ifndef SHCA_CAST
#define SHCA_CAST(t, exp)     ((t) (exp))
#endif

#ifndef TYPEOF
#ifdef __cplusplus
#define TYPEOF decltype
#else
#define TYPEOF typeof
#endif
#endif

#ifndef container_of
#ifndef PCLINT
#define container_of(ptr, type, member) ({ \
		    const TYPEOF(((type *)0)->member) * __mptr = (ptr); \
		    (type *)((char *)__mptr - offsetof(type, member)); })
#else
#define container_of(ptr, type, member) \
	    ((type *)(void *)(char *)ptr)
#endif
#endif

#ifndef SHCA_DESC
#define SHCA_DESC(a) 1
#endif

#ifndef SHCA_IN
#define SHCA_IN
#endif

#ifndef SHCA_OUT
#define SHCA_OUT
#endif

#ifndef SHCA_PACKED
#if __GNUC__ >= 9
#define SHCA_PACKED
#else
#define SHCA_PACKED             __packed
#endif
#endif

union RmMiscInfo {
	struct {
	U8 idx;
	U8 status;
	U8 valid;
	U8 hasInQueued;
	};
	U32 val;
};

#define BIT63 ((U64)((U64)1UL << 63))
#define BIT62 ((U64)((U64)1UL << 62))
#define BIT61 ((U64)((U64)1UL << 61))
#define BIT60 ((U64)((U64)1UL << 60))
#define BIT59 ((U64)((U64)1UL << 59))
#define BIT58 ((U64)((U64)1UL << 58))
#define BIT57 ((U64)((U64)1UL << 57))
#define BIT56 ((U64)((U64)1UL << 56))
#define BIT55 ((U64)((U64)1UL << 55))
#define BIT54 ((U64)((U64)1UL << 54))
#define BIT53 ((U64)((U64)1UL << 53))
#define BIT52 ((U64)((U64)1UL << 52))
#define BIT51 ((U64)((U64)1UL << 51))
#define BIT50 ((U64)((U64)1UL << 50))
#define BIT49 ((U64)((U64)1UL << 49))
#define BIT48 ((U64)((U64)1UL << 48))
#define BIT47 ((U64)((U64)1UL << 47))
#define BIT46 ((U64)((U64)1UL << 46))
#define BIT45 ((U64)((U64)1UL << 45))
#define BIT44 ((U64)((U64)1UL << 44))
#define BIT43 ((U64)((U64)1UL << 43))
#define BIT42 ((U64)((U64)1UL << 42))
#define BIT41 ((U64)((U64)1UL << 41))
#define BIT40 ((U64)((U64)1UL << 40))
#define BIT39 ((U64)((U64)1UL << 39))
#define BIT39 ((U64)((U64)1UL << 39))
#define BIT38 ((U64)((U64)1UL << 38))
#define BIT37 ((U64)((U64)1UL << 37))
#define BIT36 ((U64)((U64)1UL << 36))
#define BIT35 ((U64)((U64)1UL << 35))
#define BIT34 ((U64)((U64)1UL << 34))
#define BIT33 ((U64)((U64)1UL << 33))
#define BIT32 ((U64)((U64)1UL << 32))
#define BIT31 ((U32)((U32)1UL << 31))
#define BIT30 ((U32)((U32)1UL << 30))
#define BIT29 ((U32)((U32)1UL << 29))
#define BIT28 ((U32)((U32)1UL << 28))
#define BIT27 ((U32)((U32)1UL << 27))
#define BIT26 ((U32)((U32)1UL << 26))
#define BIT25 ((U32)((U32)1UL << 25))
#define BIT24 ((U32)((U32)1UL << 24))
#define BIT23 ((U32)((U32)1UL << 23))
#define BIT22 ((U32)((U32)1UL << 22))
#define BIT21 ((U32)((U32)1UL << 21))
#define BIT20 ((U32)((U32)1UL << 20))
#define BIT19 ((U32)((U32)1UL << 19))
#define BIT18 ((U32)((U32)1UL << 18))
#define BIT17 ((U32)((U32)1UL << 17))
#define BIT16 ((U32)((U32)1UL << 16))
#define BIT15 ((U32)((U32)1UL << 15))
#define BIT14 ((U32)((U32)1UL << 14))
#define BIT13 ((U32)((U32)1UL << 13))
#define BIT12 ((U32)((U32)1UL << 12))
#define BIT11 ((U32)((U32)1UL << 11))
#define BIT10 ((U32)((U32)1UL << 10))
#define BIT9  ((U32)((U32)1UL << 9))
#define BIT8  ((U32)((U32)1UL << 8))
#define BIT7  ((U32)((U32)1UL << 7))
#define BIT6  ((U32)((U32)1UL << 6))
#define BIT5  ((U32)((U32)1UL << 5))
#define BIT4  ((U32)((U32)1UL << 4))
#define BIT3  ((U32)((U32)1UL << 3))
#define BIT2  ((U32)((U32)1UL << 2))
#define BIT1  ((U32)((U32)1UL << 1))
#define BIT0  ((U32)((U32)1UL << 0))

#define BM1                     0x00000001UL
#define BM2                     0x00000003UL
#define BM3                     0x00000007UL
#define BM4                     0x0000000FUL
#define BM5                     0x0000001FUL
#define BM6                     0x0000003FUL
#define BM7                     0x0000007FUL
#define BM8                     0x000000FFUL
#define BM9                     0x000001FFUL
#define BM10                    0x000003FFUL
#define BM11                    0x000007FFUL
#define BM12                    0x00000FFFUL
#define BM13                    0x00001FFFUL
#define BM14                    0x00003FFFUL
#define BM15                    0x00007FFFUL
#define BM16                    0x0000FFFFUL
#define BM17                    0x0001FFFFUL
#define BM18                    0x0003FFFFUL
#define BM19                    0x0007FFFFUL
#define BM20                    0x000FFFFFUL
#define BM21                    0x001FFFFFUL
#define BM22                    0x003FFFFFUL
#define BM23                    0x007FFFFFUL
#define BM24                    0x00FFFFFFUL
#define BM25                    0x01FFFFFFUL
#define BM26                    0x03FFFFFFUL
#define BM27                    0x07FFFFFFUL
#define BM28                    0x0FFFFFFFUL
#define BM29                    0x1FFFFFFFUL
#define BM30                    0x3FFFFFFFUL
#define BM31                    0x7FFFFFFFUL
#define BM32                    0xFFFFFFFFUL
#define BM33                    0x00000001FFFFFFFFULL
#define BM34                    0x00000003FFFFFFFFULL
#define BM35                    0x00000007FFFFFFFFULL
#define BM36                    0x0000000FFFFFFFFFULL
#define BM37                    0x0000001FFFFFFFFFULL
#define BM38                    0x0000003FFFFFFFFFULL
#define BM39                    0x0000007FFFFFFFFFULL
#define BM40                    0x000000FFFFFFFFFFULL
#define BM41                    0x000001FFFFFFFFFFULL
#define BM42                    0x000003FFFFFFFFFFULL
#define BM43                    0x000007FFFFFFFFFFULL
#define BM44                    0x00000FFFFFFFFFFFULL
#define BM45                    0x00001FFFFFFFFFFFULL
#define BM46                    0x00003FFFFFFFFFFFULL
#define BM47                    0x00007FFFFFFFFFFFULL
#define BM48                    0x0000FFFFFFFFFFFFULL
#define BM49                    0x0001FFFFFFFFFFFFULL
#define BM50                    0x0003FFFFFFFFFFFFULL
#define BM51                    0x0007FFFFFFFFFFFFULL
#define BM52                    0x000FFFFFFFFFFFFFULL
#define BM53                    0x001FFFFFFFFFFFFFULL
#define BM54                    0x003FFFFFFFFFFFFFULL
#define BM55                    0x007FFFFFFFFFFFFFULL
#define BM56                    0x00FFFFFFFFFFFFFFULL
#define BM57                    0x01FFFFFFFFFFFFFFULL
#define BM58                    0x03FFFFFFFFFFFFFFULL
#define BM59                    0x07FFFFFFFFFFFFFFULL
#define BM60                    0x0FFFFFFFFFFFFFFFULL
#define BM61                    0x1FFFFFFFFFFFFFFFULL
#define BM62                    0x3FFFFFFFFFFFFFFFULL
#define BM63                    0x7FFFFFFFFFFFFFFFULL
#define BM64                    0xFFFFFFFFFFFFFFFFULL

#define WORD_OFFSET_0  0
#define WORD_OFFSET_1  1
#define WORD_OFFSET_2  2
#define WORD_OFFSET_3  3
#define WORD_OFFSET_4  4
#define WORD_OFFSET_5  5
#define WORD_OFFSET_6  6
#define WORD_OFFSET_7  7
#define WORD_OFFSET_8  8
#define WORD_OFFSET_9  9
#define WORD_OFFSET_10 10
#define WORD_OFFSET_11 11
#define WORD_OFFSET_12 12
#define WORD_OFFSET_13 13
#define WORD_OFFSET_14 14
#define WORD_OFFSET_15 15
#define WORD_OFFSET_16 16
#define WORD_OFFSET_17 17
#define WORD_OFFSET_18 18
#define WORD_OFFSET_19 19
#define WORD_OFFSET_20 20
#define WORD_OFFSET_21 21
#define WORD_OFFSET_22 22
#define WORD_OFFSET_23 23
#define WORD_OFFSET_24 24
#define WORD_OFFSET_25 25
#define WORD_OFFSET_26 26
#define WORD_OFFSET_27 27
#define WORD_OFFSET_28 28
#define WORD_OFFSET_29 29
#define WORD_OFFSET_30 30
#define WORD_OFFSET_31 31
#define WORD_OFFSET_32 32
#define WORD_OFFSET_33 33
#define WORD_OFFSET_34 34
#define WORD_OFFSET_35 35
#define WORD_OFFSET_36 36
#define WORD_OFFSET_37 37
#define WORD_OFFSET_38 38
#define WORD_OFFSET_39 39
#define WORD_OFFSET_40 40
#define WORD_OFFSET_41 41
#define WORD_OFFSET_42 42
#define WORD_OFFSET_43 43
#define WORD_OFFSET_44 44
#define WORD_OFFSET_45 45
#define WORD_OFFSET_46 46
#define WORD_OFFSET_47 47
#define WORD_OFFSET_48 48
#define WORD_OFFSET_49 49
#define WORD_OFFSET_50 50
#define WORD_OFFSET_51 51
#define WORD_OFFSET_52 52
#define WORD_OFFSET_53 53
#define WORD_OFFSET_54 54
#define WORD_OFFSET_55 55
#define WORD_OFFSET_56 56
#define WORD_OFFSET_57 57
#define WORD_OFFSET_58 58
#define WORD_OFFSET_59 59
#define WORD_OFFSET_60 60
#define WORD_OFFSET_61 61
#define WORD_OFFSET_62 62
#define WORD_OFFSET_63 63

#define DW_CHAR		sizeof(char)
#define DW_SHORT	sizeof(short)
#define DW_LONG		sizeof(long)

#define SHCA_BIT(i)         (1ul << (i))

#define SHCA_PTR_BYTE_OFFSET(_ptr, _offset) \
	    ((void *)((uintptr_t)(_ptr) + (uintptr_t)(_offset)))

#define SHCA_PTR_BYTE_DIFF(_start, _end) \
	    ((ptrdiff_t)((uintptr_t)(_end) - (uintptr_t)(_start)))

#define SHCA_PTR_OFFSET_START(_current, _end, _start) \
	do { \
		if (SHCA_PTR_BYTE_DIFF(_current, _end) == 0) { \
			(_current) = (_start); \
		} \
	} while (0)

#ifdef __cplusplus
}
#endif

#endif
