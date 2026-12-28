/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_LOG_H__
#define __SHCA_DRV_LOG_H__

#include <linux/kernel.h>
#include <linux/spinlock.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/bug.h>
#include "shca_types.h"
#include "shca_drv_core_types.h"
#include "shca_version.h"

#ifdef __cplusplus
extern "C"{
#endif

enum debug_level_e {
		LEVEL_ERROR,
		LEVEL_WARN,
		LEVEL_INFO,
		LEVEL_DEBUG,
};

struct shca_log_s {
		struct {
		S8 *buf;
		S32  buf_size;
		S64  head;
		S64  tail;
		spinlock_t lock;
		U8   is_drop;
		};
		struct {
		S8 *file_path;
		struct file *file;
		S64 file_pos;
		S64 file_size;
		};
};

struct shca_ctxt_s {
		void *buff;
		S32		len;
};

struct shca_debug_s {
		enum debug_level_e   level;
		struct shca_ctxt_s __percpu *ctxt;
		struct task_struct   *task;
		struct shca_log_s    log;
};

void shca_level_set(int level);
S32  shca_debug_init(void);
void shca_debug_exit(void);
S32 shca_level_get(void);
S8 *shca_log_path_query(void);

static inline const S8 *shca_debug_level_name(enum debug_level_e lv)
{
		static const S8 *level[] = {
		[LEVEL_ERROR] = "ERROR",
		[LEVEL_WARN]  = "WARN",
		[LEVEL_INFO]  = "INFO",
		[LEVEL_DEBUG] = "DBG",
		};

		return level[lv];
}

#ifdef __KERNEL__
#define shca_print(level, fmt, ...) \
	printk(level"[SHCA]%s():%d;" fmt, __func__, __LINE__, ##__VA_ARGS__)

#define shca_print_ratelimit(level, fmt, ...) \
		printk_ratelimited(level"[SHCA]%s():%d;" fmt, __func__, __LINE__, ##__VA_ARGS__)

#define shca_core_dev_warn(__dev, format, ...)	dev_warn(__dev, format,	##__VA_ARGS__)
#else
#include <assert.h>
#include <sys/time.h>
#define __percpu

#define filename_printf(x) (strrchr((x), '/') ? strrchr((x), '/') + 1 : (x))

#define shca_print(level, fmt, ...)
#define shca_print_ratelimit(level, fmt, ...)
#define shca_core_dev_warn(__dev, format, ...)
#endif

#ifdef SHCA_SUPPORT_DEBUG

#define LOG_INFO_PREFIX_LEN		32
#define LOG_ERROR_PREFIX_LEN	33
#define MEGABYTE				20
#define DRV_KLOG_MAX_LOOP	(4096)
#define DRV_LOG_BUF_SIZE		(1024LL << 11)
#define DRV_LOG_FILE_SIZE		(200LL << 20)
#define DRV_LOG_FILE_PATH		"/var/log/shca"
#define DRV_LOG_FILE_PREFIX	"shca_drv"
#define DEBUG_DROP_LOG_STRING	"\nwarnning:drop some logs\n\n"

void shca_log_string(enum debug_level_e level, const S8 *file, const S8 *func,
		S32 line, const S8 *bdf, const S8 *fmt, ...)__printf(6, 7);
BOOL shca_log_limit(U32 cycle, U32 total_count, U32 *start_time, U8 *curr_conut);
void shca_log_sync(void);

extern S32 g_ramfs_test_enable;
static inline S32 shca_ramfs_test_query(void)
{
		return g_ramfs_test_enable;
}

static inline void shca_ramfs_test_store(S32 val)
{
		g_ramfs_test_enable = val;
}

#define WRITE_LOG(level, bdf, fmt, ...) \
	shca_log_string(level, __FILE__, __func__, __LINE__, bdf, fmt, ##__VA_ARGS__)

#define LOG_LIMIT(bdf, cycle, total_count, level, format, ...) \
do { \
	static U32 start_time; \
	static U8 curr_count; \
	if (!shca_log_limit(cycle, total_count, &start_time, &curr_count)) { \
		WRITE_LOG(level, bdf, format, ##__VA_ARGS__); \
	} \
} while (0)

#define LOG_DEV_DEBUG(bdf, fmt, ...) WRITE_LOG(LEVEL_DEBUG, bdf, fmt, ##__VA_ARGS__)
#define LOG_DEV_INFO(bdf, fmt, ...)  WRITE_LOG(LEVEL_INFO,  bdf, fmt, ##__VA_ARGS__)
#define LOG_DEV_WARN(bdf, fmt, ...)  WRITE_LOG(LEVEL_WARN,  bdf, fmt, ##__VA_ARGS__)
#define LOG_DEV_ERROR(bdf, fmt, ...) WRITE_LOG(LEVEL_ERROR, bdf, fmt, ##__VA_ARGS__)

#define LOG_LIMIT_DEBUG(bdf, t, ts, fmt, ...) LOG_LIMIT(bdf, t, ts, LEVEL_DEBUG, fmt, ##__VA_ARGS__)
#define LOG_LIMIT_INFO(bdf, t, ts, fmt, ...)  LOG_LIMIT(bdf, t, ts, LEVEL_INFO,  fmt, ##__VA_ARGS__)
#define LOG_LIMIT_WARN(bdf, t, ts, fmt, ...)  LOG_LIMIT(bdf, t, ts, LEVEL_WARN,  fmt, ##__VA_ARGS__)
#define LOG_LIMIT_ERROR(bdf, t, ts, fmt, ...) LOG_LIMIT(bdf, t, ts, LEVEL_ERROR, fmt, ##__VA_ARGS__)

#define CMR_LOG_DEBUG(bdf, fmt, ...) WRITE_LOG(LEVEL_DEBUG, bdf, "CMR_DEBUG " fmt, ##__VA_ARGS__)
#define CMR_LOG_INFO(bdf, fmt, ...)  WRITE_LOG(LEVEL_INFO,  bdf, "CMR_INFO " fmt, ##__VA_ARGS__)
#define CMR_LOG_WARN(bdf, fmt, ...)  WRITE_LOG(LEVEL_WARN,  bdf, "CMR_WARN " fmt, ##__VA_ARGS__)
#define CMR_LOG_ERROR(bdf, fmt, ...) WRITE_LOG(LEVEL_ERROR, bdf, "CMR_ERROR " fmt, ##__VA_ARGS__)

#else
#define shca_printk_ratelimited(dev, level, fmt, ...)						\
	do {																	\
		if (level <= shca_level_get()) {									\
			if (level == LEVEL_INFO) {										\
				if (dev == NULL) {											\
					dev_info_ratelimited(dev, fmt, ##__VA_ARGS__);			\
				} else {													\
					pr_info_ratelimited("shca_core " fmt, ##__VA_ARGS__);	\
				}															\
			} else if (level == LEVEL_WARN) {								\
				if (dev == NULL) {											\
					dev_warn_ratelimited(dev, fmt, ##__VA_ARGS__);			\
				} else {													\
					pr_warn_ratelimited("shca_core " fmt, ##__VA_ARGS__);	\
				}															\
			} else if (level == LEVEL_ERROR) {								\
				if (dev == NULL) {											\
					dev_err_ratelimited(dev, fmt, ##__VA_ARGS__);			\
				} else {													\
					pr_err_ratelimited("shca_core " fmt, ##__VA_ARGS__);	\
				}															\
			} else if (level == LEVEL_DEBUG) {								\
				if (dev == NULL) {											\
					dev_dbg_ratelimited(dev, fmt, ##__VA_ARGS__);			\
				} else {													\
					pr_debug_ratelimited("shca_core " fmt, ##__VA_ARGS__);	\
				}															\
			}																\
		}																	\
	} while (0)

#define shca_printk(dev, level, fmt, ...)						\
	do {															\
		if (level <= shca_level_get()) {						\
			if (level == LEVEL_DEBUG) {							\
				if (dev == NULL) {								\
					pr_debug("shca_core " fmt, ##__VA_ARGS__);	\
				} else {										\
					dev_dbg(dev, fmt, ##__VA_ARGS__);			\
				}												\
			} else if (level == LEVEL_INFO) {					\
				if (dev == NULL) {								\
					pr_info("shca_core " fmt, ##__VA_ARGS__);	\
				} else {										\
					dev_info(dev, fmt, ##__VA_ARGS__);			\
				}												\
			} else if (level == LEVEL_WARN) {					\
				if (dev == NULL) {								\
					pr_warn("shca_core " fmt, ##__VA_ARGS__);	\
				} else {										\
					dev_warn(dev, fmt, ##__VA_ARGS__);			\
				}												\
			} else if (level == LEVEL_ERROR) {					\
				if (dev == NULL) {								\
					pr_err("shca_core " fmt, ##__VA_ARGS__);	\
				} else {										\
					dev_err(dev, fmt, ##__VA_ARGS__);			\
				}												\
			}													\
		}														\
	} while (0)

#define LOG_DEV_DEBUG(dev, fmt, ...) shca_printk(dev, LEVEL_DEBUG, fmt, ##__VA_ARGS__)
#define LOG_DEV_INFO(dev, fmt, ...)  shca_printk(dev, LEVEL_INFO,  fmt, ##__VA_ARGS__)
#define LOG_DEV_WARN(dev, fmt, ...)  shca_printk(dev, LEVEL_WARN,  fmt, ##__VA_ARGS__)
#define LOG_DEV_ERROR(dev, fmt, ...) shca_printk(dev, LEVEL_ERROR, fmt, ##__VA_ARGS__)

#define CMR_LOG_DEBUG(dev, fmt, ...) shca_printk(dev, LEVEL_DEBUG, "CMR_DEBUG " fmt, ##__VA_ARGS__)
#define CMR_LOG_INFO(dev, fmt, ...)  shca_printk(dev, LEVEL_INFO,  "CMR_INFO "  fmt, ##__VA_ARGS__)
#define CMR_LOG_WARN(dev, fmt, ...)  shca_printk(dev, LEVEL_WARN,  "CMR_WARN "  fmt, ##__VA_ARGS__)
#define CMR_LOG_ERROR(dev, fmt, ...) shca_printk(dev, LEVEL_ERROR, "CMR_ERROR " fmt, ##__VA_ARGS__)

#define LOG_LIMIT_DEBUG(dev, t, ts, fmt, ...)	\
	shca_printk_ratelimited(dev, LEVEL_DEBUG, fmt, ##__VA_ARGS__)
#define LOG_LIMIT_INFO(dev, t, ts, fmt, ...)	\
	shca_printk_ratelimited(dev, LEVEL_INFO, fmt, ##__VA_ARGS__)
#define LOG_LIMIT_WARN(dev, t, ts, fmt, ...)	\
	shca_printk_ratelimited(dev, LEVEL_WARN, fmt, ##__VA_ARGS__)
#define LOG_LIMIT_ERROR(dev, t, ts, fmt, ...)	\
	shca_printk_ratelimited(dev, LEVEL_ERROR, fmt, ##__VA_ARGS__)
#endif

#ifdef __KERNEL__
#ifdef SHCA_SUPPORT_DEBUG
void shca_log_binary(const S8 *file, const S8 *func, S32 line, S8 *ptr,
							S32 size, S8 *str);

#define LOG_LEVEL(log_lvl, fmt, ...) WRITE_LOG(log_lvl, fmt, ##__VA_ARGS__)

#define LOG_SYNC() shca_log_sync()

#define LOG_DEBUG_DATA_DUMP(ptr, size, str) \
	shca_log_binary(__FILE__, __func__, __LINE__, (S8 *)ptr, size, str)

static inline BOOL shca_fs_requires_dev(struct file *fp)
{
		if (shca_ramfs_test_query())
			return SHCA_FALSE;
		return (fp->f_inode->i_sb->s_type->fs_flags & FS_REQUIRES_DEV);
}

#else
#define LOG_DEBUG_DATA_DUMP(ptr, size, str)
#endif

#else
#define SHCA_DRV_TEST_LOG_PATH "./shca_drv_test"
#define LOG_NAME_LEN 64
#define LOG_LEVEL(log_lvl, fmt, ...)	shca_print(log_lvl, fmt, ##__VA_ARGS__)
#define LOG_SYNC()
#define LOG_DEBUG_DATA_DUMP(ptr, size, str)

static inline BOOL shca_fs_requires_dev(struct file *fp)
{
		(void)fp;
		return SHCA_TRUE;
}

void shca_set_log_loop_flag(BOOL flag);
void shca_set_log_loop_index(int index);
#endif

#ifdef SHCA_SUPPORT_DEBUG
#define LOG_BUG_ON(cond, fmt, ...) do {			\
		if ((cond)) {									\
			LOG_DEV_ERROR(NULL, fmt, ##__VA_ARGS__);	\
			LOG_SYNC();								\
			BUG();										\
		}												\
} while (0)

#define SHCA_BUG_ON(cond) do { \
		if ((cond)) { \
			pr_err("BUG_ON's condition(%s) has been triggered\n", #cond);		\
			LOG_DEV_ERROR(NULL, "BUG_ON's condition(%s) has been triggered\n", #cond);	\
			LOG_SYNC();                     \
		}                                   \
		BUG_ON(cond);                       \
} while (0)

#define SHCA_BUG(void) do { \
		LOG_SYNC();     \
		BUG(void);      \
	} while (0)

#define SHCA_BUG_ON_NO_SYNC(cond) do {  \
		if ((cond)) { \
			pr_err("BUG_ON's condition(%s) has been triggered\n", #cond); \
			LOG_DEV_ERROR(NULL, "BUG_ON's condition(%s) has been triggered\n", #cond); \
		}                                       \
		BUG_ON(cond);                           \
	} while (0)

#define SHCA_BUG_NO_SYNC(void) BUG(void)

#else
#define SHCA_BUG_ON(cond) do { \
		if ((cond)) { \
			LOG_DEV_ERROR(NULL, "BUG_ON's condition(%s) has been triggered\n", #cond); \
		}                                               \
	} while (0)

#define SHCA_BUG()
#define SHCA_BUG_ON_NO_SYNC(cond) do {	\
		if ((cond)) { \
			LOG_DEV_ERROR(NULL, "BUG_ON's condition(%s) has been triggered\n", #cond); \
		}                                       \
	} while (0)

#define SHCA_BUG_NO_SYNC()
#endif

#define SHCA_WARN_ON(cond) WARN_ON(cond)

#ifdef __cplusplus
}
#endif
#endif
