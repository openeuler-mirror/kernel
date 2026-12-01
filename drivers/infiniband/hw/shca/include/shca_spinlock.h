/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_spinlock.h
 * @author   yantong
 * @date     2023.3.24
 * @brief    定义用户态自旋锁
 * @note     创建文件
 */

#ifndef __SPINLOCK_H__
#define __SPINLOCK_H__

#include <sched.h>
#include <unistd.h>
#include <pthread.h>

#include "shca_util.h"
#include "shca_syslib_errno.h"
#include "shca_time.h"
#include "shca_log.h"
#include "shca_debug.h"
#include "shca_types.h"

#define SPIN_INVALID_CORE 0xff
#define SPIN_TIMEOUT (50 * 1000 * 1000)
#define SPIN_CAS(ptr, oldVal, newVal) __sync_bool_compare_and_swap(ptr, oldVal, newVal)
#ifdef SHCA_SUPPORT_RTEMS
#define SPIN_BARRIER() (__asm__ __volatile__("dmb ish" : : : "memory"))
#define SPIN_PAUSE() (__asm__ __volatile__("yield" : : : "memory"))
#else
#define SPIN_BARRIER() (__asm__ __volatile__("" : : : "memory"))
#define SPIN_PAUSE() (__asm__ __volatile__("pause" : : : "memory"))
#endif

#define SHCA_SPIN_LOCK_INIT(p)       spinLockInit(p)
#define SHCA_SPIN_LOCK(p)            spinLock(p)
#define SHCA_SPIN_UN_LOCK(p)         spinUnLock(p)
#define SHCA_SPIN_TRYLOCK(p)         spinTrylock(p)

struct SpinLock {
	U8 cnt;
} __packed;

#ifdef SHCA_SUPPORT_NO_INLINE
S32 spinLockInit(struct SpinLock *pLock);

S32 spinLock(struct SpinLock *pLock);

S32 spinUnLock(struct SpinLock *pLock);

S32 spinTrylock(struct SpinLock *pLock);

#else
static inline S32 spinLockInit(struct SpinLock *pLock)
{
	*(VOLATILE U8 *)&(pLock->cnt) = 0;
	return SHCA_OK;
}

static inline S32 spinLock(struct SpinLock *pLock)
{
#if defined(SHCA_SUPPORT_DEBUG)
	U64 t0 = 0, t1 = 0;
#endif

	if (SPIN_CAS(&pLock->cnt, 0, 1))
		goto exit;

#if defined(SHCA_SUPPORT_DEBUG)
	t0 = SHCA_US_GET();
#endif

	do {
		do {
#if defined(SHCA_SUPPORT_DEBUG)
			t1 = SHCA_US_GET();
			if ((t1 > t0) && (t1 - t0) > SPIN_TIMEOUT)
				SHCA_BUG();
#endif
			SPIN_PAUSE();
		} while (*(VOLATILE U8 *)&pLock->cnt != 0);
	} while (!SPIN_CAS(&pLock->cnt, 0, 1));

exit:
	SPIN_BARRIER();
	return SHCA_OK;
}

static inline S32 spinUnLock(struct SpinLock *pLock)
{
	SPIN_BARRIER();
	*(VOLATILE U8 *)&(pLock->cnt) = 0;
	return SHCA_OK;
}

static inline S32 spinTrylock(struct SpinLock *pLock)
{
	do {
		if (SPIN_CAS(&pLock->cnt, 0, 1)) {
			SPIN_BARRIER();
			return SHCA_OK;
		}
	} while (0 == *(VOLATILE U8 *)&pLock->cnt);

	return -SHCA_SYS_FAIL;
}

#endif
#endif
