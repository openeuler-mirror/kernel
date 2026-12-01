/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file	 shca_drv_inject.h
 * @author	 Liu Jinxiang
 * @date	 2023.09.28
 * @brief	 故障注入头文件
 * @note
 */
#ifndef _SHCA_DRV_INJECT_H_
#define _SHCA_DRV_INJECT_H_

#include <linux/list.h>
#include "shca_types.h"
#include "shca_drv_log.h"

struct shca_core_dev;

#ifdef SHCA_SUPPORT_INJECT

#define SHCA_INJECT_STRTOL_BASE	 (0)
#define SHCA_INJECT_USR_DATA_LEN (128)
#define SHCA_INJECT_NAME_MAX_LEN (120)
#define INJECT_CMD_MAX_LEN		 (200)

#if defined(SHCA_SUPPORT_DEBUG) && !defined(PCLINT)
#define SHCA_INJECT_BUG() (*(int *)0 = 0)

#define SHCA_INJECT_BUG_ON(_cond)                                              \
	do {                                                                       \
		if (unlikely(_cond)) {                                                 \
			SHCA_INJECT_BUG();                                                \
		}                                                                      \
	} while (0)
#else
#define SHCA_INJECT_BUG()
#define SHCA_INJECT_BUG_ON(_cond)                                              \
	do {                                                                       \
		if (_cond)                                                             \
			;                                                                     \
	} while (0)
#endif

struct shca_inject_usable_array {
	U64 *array_addr;
	struct mutex array_lock;
};

struct shca_inject_mem_mgr {
	S8 *base_addr;
	S8 *end_addr;
	S8 *cursor;
	struct shca_inject_usable_array usable_array;
};

struct shca_inject_mem {
	struct shca_inject_mem_mgr inject_mem_mgr;
	struct list_head *g_inject_hash_table;
	struct list_head g_inject_list;
	struct mutex list_lock;
};

struct shca_inject_debug {
	struct dentry *dbg_root;
	struct mutex dbg_lock;
	S8 inject_cmd[INJECT_CMD_MAX_LEN];
};

enum {
	SHCA_INJECT_MID_CQ,
	SHCA_INJECT_MID_RESET,
	SHCA_INJECT_MID_EQ,
	SHCA_INJECT_MID_QP,
	SHCA_INJECT_MID_MR,
	SHCA_INJECT_MID_SRQ,
};

typedef void (*inject_callback)(S8 *user_data, ...);

struct inject_name {
	CONST S8 *name;
	U32 hash_code;
};

enum inject_type {
	INJECT_TYPE_CALLBACK = 0,
	INJECT_TYPE_PAUSE = 1,
	INJECT_TYPE_ABORT = 2,
	INJECT_TYPE_RESET = 3,
	INJECT_TYPE_BUTT
};

struct shca_injection {
	struct list_head hash_node;
	struct list_head list_node;
	struct inject_name inject_name;
	S32 mid;
	S8 user_data[SHCA_INJECT_USR_DATA_LEN];
	S32 alive;
	enum inject_type type;
	inject_callback callback;
	struct mutex lock;
};

VOID inject_lock(struct shca_injection *injection);

VOID inject_unlock(struct shca_injection *injection);

S32 inject_init(struct shca_core_dev *dev);

struct shca_injection *inject_find(struct shca_core_dev *dev, CONST S8 *name);

S32 inject_register(struct shca_core_dev *dev, CONST S8 *name,
					inject_callback callback, S32 mid);

S32 inject_unregister(struct shca_core_dev *dev, CONST S8 *name);

VOID inject_fill(struct shca_injection *src, struct shca_injection *dst);

VOID inject_active_intf(struct shca_core_dev *dev, CONST S8 *name,
						CONST S8 *cmd);

VOID inject_deactive_intf(struct shca_core_dev *dev, CONST S8 *name);

BOOL inject_execute_callback(struct shca_core_dev *dev, CONST S8 *name);

S32 inject_count(struct shca_core_dev *dev);

VOID inject_clear_intf(struct shca_core_dev *dev);

S32 inject_uninit(struct shca_core_dev *dev);

#define INJECT_INIT(dev)   inject_init(dev)
#define INJECT_UNINIT(dev) inject_uninit(dev)
#define INJECT_REG(dev, name, callback, mid)                                   \
	inject_register(dev, name, (inject_callback)callback, mid)
#define INJECT_UNREG(dev, name) inject_unregister(dev, name)

#define INJECT_START(dev, name, ...)						\
	do {									\
		if (inject_execute_callback(dev, name)) {			\
			struct shca_injection *injection = inject_find(dev, name);	\
			LOG_DEV_INFO(DEV_BDF(dev), "inject(%s) active, alive dec=%d,"	\
					"type=%u, user_data=%s\n", name, injection->alive,	\
					injection->type, injection->user_data);		\
			injection->callback(injection->user_data, __VA_ARGS__);	\
		}								\
	} while (0)

#define INJECT_END

#define INJECT_GET_ALIVE(dev, name)                                            \
	({                                                                         \
		struct shca_injection *injection = inject_find(dev, name);                  \
		injection->alive;                                                      \
	})

#define INJECT_ACTIVE(dev, name, cmd) inject_active_intf(dev, name, cmd)
#define INJECT_DEACTIVE(dev, name)	  inject_deactive_intf(dev, name)
#define INJECT_COUNT(dev)			  inject_count(dev)
#define INJECT_CLEAR(dev)			  inject_clear_intf(dev)

#else
typedef VOID (*inject_callback)(S8 *user_data, ...);

static inline S32 inject_init(struct shca_core_dev *dev)
{
	(VOID) dev;
	return 0;
}

static inline S32 inject_uninit(struct shca_core_dev *dev)
{
	(VOID) dev;
	return 0;
}

static inline S32 inject_register(struct shca_core_dev *dev, CONST S8 *name,
								  inject_callback callback, S32 mid)
{
	(VOID) dev;
	(VOID) name;
	(VOID) callback;
	(VOID) mid;
	return 0;
}

static inline S32 inject_unregister(struct shca_core_dev *dev, CONST S8 *name)
{
	(VOID) dev;
	(VOID) name;
	return 0;
}

#define INJECT_INIT(dev)   inject_init(dev)
#define INJECT_UNINIT(dev) inject_uninit(dev)
#define INJECT_REG(dev, name, callback, mid)                                   \
	inject_register(dev, name, (inject_callback)callback, mid)
#define INJECT_UNREG(dev, name) inject_unregister(dev, name)
#define INJECT_START(dev, name, ...)
#define INJECT_END
#define INJECT_GET_ALIVE(dev, name) 0
#define INJECT_ACTIVE(dev, name, cmd)
#define INJECT_DEACTIVE(dev, name)
#define INJECT_COUNT(dev) 0
#define INJECT_CLEAR(dev)
#endif

#endif
