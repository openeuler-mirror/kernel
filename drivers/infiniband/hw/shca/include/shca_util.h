/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_util.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    基础操作定义
 * @note     创建文件
 */

#ifndef __SHCA_UTIL_H__
#define __SHCA_UTIL_H__

#include "shca_define.h"
#include "shca_types.h"

#ifdef __aarch64__
#define __arm64__
#endif

#ifdef __arm64__
#include "./arch/arm64/shca_util.h"
#endif

#ifdef __arm__
#include "./arch/arm/shca_util.h"
#endif

#ifdef __x86_64__
#include "./arch/x86_64/shca_util.h"
#endif

#ifdef __i386__
#include "./arch/x86/shca_util.h"
#endif

#ifndef PCLINT
#define min(x, y) ({TYPEOF(x) _x = (x); \
	    TYPEOF(y) _y = (y);  \
	    (VOID) (&_x == &_y); \
	    _x < _y ? _x : _y; })
#else
#define min(x, y) ((x) < (y) ? (x) : (y))
#endif

#ifndef PCLINT
#define max(x, y) ({TYPEOF(x) _x = (x); \
	    TYPEOF(y) _y = (y);  \
	    (VOID) (&_x == &_y); \
	    _x > _y ? _x : _y; })
#else
#define max(x, y) ((x) > (y) ? (x) : (y))
#endif

#ifndef SWAP_IN_ARRAY
#define SWAP_IN_ARRAY(type, ary, i, j)      \
do {                                        \
	type temp = ary[(i)];               \
	ary[(i)] = ary[(j)];                \
	ary[(j)] = temp;                    \
} while (0)
#endif

#ifndef barrier
#define barrier() SHCA_ASM("" : : : "memory")
#endif

#ifndef mb
/* 全内存屏障 */
#define mb() barrier()
#endif

#ifndef rmb
/* 读内存屏障 */
#define rmb() mb()
#endif

#ifndef wmb
/* 写内存屏障 */
#define wmb() mb()
#endif

#ifndef smpMb
/* 多核全内存屏障 */
#define smpMb() mb()
#endif

#ifndef smpWmb
/* 多核写内存屏障 */
#define smpWmb() wmb()
#endif

#ifndef smpRmb
/* 多核读内存屏障 */
#define smpRmb() rmb()
#endif

#ifndef shcaDsb
/* 数据同步屏障 */
#define shcaDsb() mb()
#endif

#define TAILQ_ENTRY(type)    \
struct {    \
	struct type *tqeNext;   \
	struct type **tqePrev;  \
}

#define TAILQ_HEAD(name, type) \
struct name {                  \
	struct type *tqhFirst;    \
	struct type **tqhLast;    \
}

#define TAILQ_CAST(tailqEntry, struct_name) \
	((struct struct_name *)&(tailqEntry)->tailqHead)

#ifndef TAILQ_INSERT_TAIL
#define TAILQ_INSERT_TAIL(head, elm, field) do {  \
	    TAILQ_NEXT((elm), field) = NULL;              \
	    (elm)->field.tqePrev = (head)->tqhLast;     \
	    *(head)->tqhLast = (elm);                    \
	    (head)->tqhLast = &TAILQ_NEXT((elm), field); \
} while (0)
#endif

#define TAILQ_EMPTY(head) ((head)->tqhFirst == NULL)

#define TAILQ_FIRST(head) ((head)->tqhFirst)

#define TAILQ_LAST(head, headname)   \
	(*(((struct headname *)((head)->tqhLast))->tqhLast))

#define TAILQ_PREV(elm, headname, field)   \
	(*(((struct headname *)((elm)->field.tqePrev))->tqhLast))

#ifndef TAILQ_NEXT
#define TAILQ_NEXT(elm, field) ((elm)->field.tqeNext)
#endif

#define TAILQ_FOREACH(var, head, field)  \
	for ((var) = TAILQ_FIRST((head));    \
	(var);                           \
	(var) = TAILQ_NEXT((var), field))

#define TAILQ_FOREACH_FROM(var, head, field)                \
	for ((var) = ((var) ? (var) : TAILQ_FIRST((head)));  \
	(var);                                              \
	(var) = TAILQ_NEXT((var), field))

#define TAILQ_FOREACH_SAFE(var, head, field, tvar)          \
	for ((var) = TAILQ_FIRST((head));                       \
	(var) && ((tvar) = TAILQ_NEXT((var), field), 1);  \
	(var) = (tvar))

#define TAILQ_FOREACH_FROM_SAFE(var, head, field, tvar)     \
	for ((var) = ((var) ? (var) : TAILQ_FIRST((head)));  \
	(var) && ((tvar) = TAILQ_NEXT((var), field), 1);  \
	(var) = (tvar))

#define TAILQ_FOREACH_REVERSE(var, head, headname, field)   \
	for ((var) = TAILQ_LAST((head), headname);              \
	(var);                                              \
	(var) = TAILQ_PREV((var), headname, field))

#define TAILQ_FOREACH_REVERSE_FROM(var, head, headname, field)      \
	for ((var) = ((var) ? (var) : TAILQ_LAST((head), headname)); \
	(var);                                                      \
	(var) = TAILQ_PREV((var), headname, field))

#define TAILQ_FOREACH_REVERSE_SAFE(var, head, headname, field, tvar) \
	for ((var) = TAILQ_LAST((head), headname);	                     \
	(var) && ((tvar) = TAILQ_PREV((var), headname, field), 1);	 \
	(var) = (tvar))

#define TAILQ_FOREACH_REVERSE_FROM_SAFE(var, head, headname, field, tvar) \
	for ((var) = ((var) ? (var) : TAILQ_LAST((head), headname));       \
	(var) && ((tvar) = TAILQ_PREV((var), headname, field), 1);	      \
	(var) = (tvar))

#define TAILQ_REMOVE(head, elm, field) do {             \
	if ((TAILQ_NEXT((elm), field)) != NULL) {           \
		TAILQ_NEXT((elm), field)->field.tqePrev =       \
		    (elm)->field.tqePrev;                       \
	} else {                                            \
		(head)->tqhLast = (elm)->field.tqePrev;         \
	}                                                   \
	    *(elm)->field.tqePrev = TAILQ_NEXT((elm), field);  \
} while (0)

#endif
