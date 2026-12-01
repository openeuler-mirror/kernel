/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file    shca_mutexlock.h
 * @author  yantong
 * @date    2023.3.23
 * @brief   锁函数的封装函数实现
 * @note
 */
#ifndef __SHCA_MUTEXLOCK_H__
#define __SHCA_MUTEXLOCK_H__

#ifdef __cplusplus
EXTERN "C"{
#endif

#include "shca_types.h"

#define SHCA_MUTEX_INIT(p)     shcaMutexInit(p)
#define SHCA_MUTEX_TRYLOCK(p)  shcaMutexTrylock(p)
#define SHCA_MUTEX_LOCK(p)     shcaMutexLock(p)
#define SHCA_MUTEX_UNLOCK(p)   shcaMutexUnlock(p)
#define SHCA_MUTEX_DESTROY(p)  shcaMutexDestroy(p)

#ifdef SHCA_SUPPORT_RTEMS

#include <osp_porting/osp_mutex.h>
#include "shca_debug.h"

typedef OspMutex_t ShcaMutex_s;
#ifndef SHCA_MUTEX_INITIALIZER
#define SHCA_MUTEX_INITIALIZER RTEMS_MUTEX_INITIALIZER(NULL)
#endif

static inline S32 shcaMutexInit(ShcaMutex_s *pMutex)
{
		ospMutexInit(pMutex, NULL);
		return 0;
}

static inline VOID shcaMutexDestroy(ShcaMutex_s *pMutex)
{
		ospMutexDestroy(pMutex);
}

static inline S32 shcaMutexTrylock(ShcaMutex_s *pMutex)
{
		S32 err = 0;

		err = ospMutexTryLock(pMutex);

		return err;
}

static inline VOID shcaMutexLock(ShcaMutex_s *pMutex)
{
		S32 err = 0;

		err = shcaMutexTrylock(pMutex);
		if (err == 0)
			return;

		ospMutexLock(pMutex);
		return;
}

static inline VOID shcaMutexUnlock(ShcaMutex_s *pMutex)
{
		ospMutexUnlock(pMutex);
}

#else

#include <pthread.h>
#include "shca_errno.h"
#include "shca_debug.h"

typedef pthread_mutex_t ShcaMutex_s;
#ifndef SHCA_MUTEX_INITIALIZER
#define SHCA_MUTEX_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#endif
static inline S32 shcaMutexInit(ShcaMutex_s *pMutex)
{
		S32 err = 0;
		S32 rc = 0;

		err = pthread_mutex_init(pMutex, NULL);
		if (err == 0) {
			goto l_end;
		} else if ((err == SHCA_EAGAIN) || (err == SHCA_ENOMEM)) {
			rc = -err;
			goto l_end;
		} else {
			rc = -err;
			SHCA_BUG();
			goto l_end;
		}

l_end:
		return rc;
}

static inline VOID shcaMutexDestroy(ShcaMutex_s *pMutex)
{
		S32 err = 0;

		err = pthread_mutex_destroy(pMutex);
		if (err != 0)
			SHCA_BUG();
}

static inline S32 shcaMutexTrylock(ShcaMutex_s *pMutex)
{
		S32 err = 0;
		int rc  = 0;

		err = pthread_mutex_trylock(pMutex);
		if (err == 0) {
			goto end;
		} else if (err == SHCA_EBUSY) {
			rc = -err;
			goto end;
		} else {
			rc = -err;
			SHCA_BUG();
			goto end;
		}

end:
		return rc;
}

static inline VOID shcaMutexLock(ShcaMutex_s *pMutex)
{
		S32 err = 0;

		err = shcaMutexTrylock(pMutex);
		if (err >= 0)
			return;

		err = pthread_mutex_lock(pMutex);
		if (err == 0)
			return;

		SHCA_BUG();
}

static inline VOID shcaMutexUnlock(ShcaMutex_s *pMutex)
{
		S32 err = 0;

		err = pthread_mutex_unlock(pMutex);
		if (err == 0)
			return;

		SHCA_BUG();
}

#endif

#ifdef __cplusplus
}
#endif

#endif
