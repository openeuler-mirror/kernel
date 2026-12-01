/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_sem.h
 * @author   yantong
 * @date     2023.3.23
 * @brief    Sem接口
 * @note     创建文件
 */

#ifndef __SHCA_SEM_H__
#define __SHCA_SEM_H__

#define SHCA_SEM_INIT(p, val)               shcaSemInit(p, val)
#define SHCA_SEM_TIMED_WAIT(p, tm)          shcaSemTimedWait(p, tm)
#define SHCA_SEM_WAIT(p)                    shcaSemWait(p)
#define SHCA_SEM_ADD_SIGNAL(p)              shcaSemAddSignal(p)
#define SHCA_SEM_DESTROY(p)                 shcaSemDestroy(p)

#ifdef SHCA_SUPPORT_RTEMS

#include <stdio.h>

#include <osp_porting/osp_semaphore.h>
#include <osp_porting/osp_common.h>

#include "shca_types.h"

typedef OspID ShcaSem_s;

S32 shcaSemInit(ShcaSem_s *pSem, U32 semCnt);

static inline S32 shcaSemDestroy(ShcaSem_s *pSem)
{
	S32 err = 0;
	OspStatusCode_e rc;

	rc = ospSemaphoreDelete(*pSem);
	if (rc != OSP_SUCCESSFUL)
		err = -rc;
	return err;
}

S32 shcaSemTimedWait(ShcaSem_s *pSem, U32 tmMs);

S32 shcaSemWait(ShcaSem_s *pSem);

static inline S32 shcaSemAddSignal(ShcaSem_s *pSem)
{
	S32 err = 0;
	OspStatusCode_e rc;

	rc = ospSemaphoreRelease(*pSem);
	if (rc != OSP_SUCCESSFUL)
		err = -rc;
	return err;
}

#else

#include "pthread.h"
#include "shca_types.h"
#include "shca_mutexlock.h"

typedef struct ShcaSem {
	ShcaMutex_s mutex;
	pthread_cond_t cond;
	S32 semCnt;
	U32 waitCnt: 31;
	U32 waking: 1;
} SHCA_PACKED ShcaSem_s;

	S32 shcaSemInit(ShcaSem_s *pSem, U32 semCnt);

static inline S32 shcaSemDestroy(ShcaSem_s *pSem)
{
	S32 rc = 0;

	SHCA_BUG_ON(pSem->waitCnt != 0);
	pSem->waking = 0;

	rc = pthread_cond_destroy(&pSem->cond);

	shcaMutexDestroy(&pSem->mutex);
	return rc;
}

S32 shcaSemTimedWait(ShcaSem_s *pSem, U32 tmMs);

S32 shcaSemWait(ShcaSem_s *pSem);

static inline S32 shcaSemAddSignal(ShcaSem_s *pSem)
{
	S32 rc = 0;

	shcaMutexLock(&pSem->mutex);

	pSem->semCnt++;

	rc = pthread_cond_signal(&pSem->cond);

	shcaMutexUnlock(&pSem->mutex);
	return rc;
}

#endif

#endif
