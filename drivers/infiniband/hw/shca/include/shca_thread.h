/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_thread.h
 * @author   yantong
 * @date     2023.3.22
 * @brief    线程封装数据结构定义
 * @note     创建文件
 */

#ifndef __SHCA_THREAD_H__
#define __SHCA_THREAD_H__

#include "shca_types.h"
#include "shca_slist.h"
#include "pthread.h"
#include "shca_sem.h"

#define SHCA_THREAD_NAME_LEN    (16)
#define SHCA_THREAD_NICE        (-15)

#define SHCA_THD_CREATE(p)                         shcaThdCreate(p)
#define SHCA_THD_SETNAME(p)                        shcaThdSetname(p)
#define SHCA_THD_DESTROY(p)                        shcaThdDestroy(p)
#define SHCA_THREAD_CUSTOM_CREATE(func, arg, size) shcaThreadCustomCreate(func, arg, size)
#define SHCA_THREAD_CREATE(func, arg)              shcaThreadCreate(func, arg)
#define SHCA_THREAD_TRACE_ID_GET                   shcaThreadTraceIdGet(VOID)
#define SHCA_THREAD_TID_GET                        shcaThreadTidGet(VOID)
#define SHCA_THREAD_PRIORITYSET(value)             shcaThreadPrioritySet(nice)
#define SHCA_THREAD_YIELD                          shcaThreadYield(VOID)


struct ShcaThreadInfo;

typedef int (*ThdHandle)(struct ShcaThreadInfo *pCtxt);

struct ShcaThreadInfo {
	VOID* (*func)(VOID *pCtxt);
    #ifdef SHCA_SUPPORT_RTEMS
	U32               pThreadId;
    #else
	pthread_t         pThreadId;
    #endif
	S32               thdsn;
	S32               state;
	VOID *pPrivate;
	S8 *pThdName;
	ShcaSem_s         semInfo;
	ThdHandle         ops;
} SHCA_PACKED;

VOID shcaThdSetname(S8 *pName);

S32 shcaThdCreate(struct ShcaThreadInfo *pThd);

S32 shcaThdDestroy(struct ShcaThreadInfo *pThd);

VOID shcaThreadExit(void);

#ifdef __cplusplus
EXTERN "C" {
#endif

#define SHCA_THREAD_MAX_NUM 127

#ifdef SHCA_CFG_ASAN
#define SHCA_THREAD_STACK_SIZE_MAX       (1 * 1024 * 1024)
#define SHCA_THREAD_STACK_SIZE_MIN       (1 * 1024 * 1024)
#else
#define SHCA_THREAD_STACK_SIZE_MAX       (6 * 1024)
#define SHCA_THREAD_STACK_SIZE_MIN       (1 * 1024)
#endif

typedef VOID *(*pThreadFuncCb)(VOID *arg);

S32 shcaThreadCancle(ULong threadId);

S32 shcaThreadCustomCreate(pThreadFuncCb func, VOID *arg, U32 stackSize);

S32 shcaThreadCreate(pThreadFuncCb func, VOID *arg);

U64 shcaThreadTraceIdGet(void);

U32 shcaThreadTidGet(void);

ULong shcaThreadTidCodeGet(void);

VOID shcaThreadPrioritySet(S32 niceValue);

S32 shcaThreadYield(void);

#ifdef __cplusplus
}
#endif

#endif
