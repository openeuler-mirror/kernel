/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_FW_DUMP_H__
#define __SHCA_DRV_CORE_FW_DUMP_H__

#include "shca_driver.h"

#define SHCA_FW_DUMP_WORK_NO_CANCEL (0)
#define SHCA_FW_DUMP_WORK_CANCELED  (1)
#define SHCA_FW_DUMP_WORK_NO_CONN   (0)
#define SHCA_FW_DUMP_WORK_CONN      (1)
#define SHCA_FW_DUMP_NO_RUNNING     (0)
#define SHCA_FW_DUMP_RUNNING        (1)
#define DUMP_SYSFS_BUF_LEN          (20)
#define SHCA_FW_FILE_NAME_LENGTH    (128)
#define SHCA_FW_DUMP_DMA_SIZE       (1024 * 1024)
#define SHCA_FW_DUMP_DMA_SIZE_KB    (1024)
#define SHCA_FW_DUMP_KB_TO_BYTE     (1024)
#define SHCA_FW_DUMP_FILE_DIR       "/var/log/shca"

enum {
	SHCA_FW_DUMP_SW_STAT_OFF = 0x0,
	SHCA_FW_DUMP_SW_STAT_ON  = 0x1,
};

enum {
	SHCA_FW_DUMP_TYPE_CORE = 0x0,
	SHCA_FW_DUMP_TYPE_LOG  = 0x1,
	SHCA_FW_DUMP_TYPE_MAX
};

static inline const S8 *drv_core_dump_type_to_str(U8 type)
{
	static const S8 *drv_core_dump_type_str[] = {
		[SHCA_FW_DUMP_TYPE_CORE]	= "CORE_DUMP",
		[SHCA_FW_DUMP_TYPE_LOG]		= "LOG_DUMP",
		[SHCA_FW_DUMP_TYPE_MAX]	= "unknown type code"
	};
	type = type > SHCA_FW_DUMP_TYPE_MAX ? SHCA_FW_DUMP_TYPE_MAX : type;
	return drv_core_dump_type_str[type];
}

enum {
	SHCA_FW_DUMP_WORK_TYPE_CORE_FIRST = 0x0,
	SHCA_FW_DUMP_WORK_TYPE_LOG_FIRST  = 0x1,
	SHCA_FW_DUMP_WORK_TYPE_CORE_CONN  = 0x2,
	SHCA_FW_DUMP_WORK_TYPE_LOG_CONN   = 0x3,
	SHCA_FW_DUMP_WORK_TYPE_CORE_STOP  = 0x4,
	SHCA_FW_DUMP_WORK_TYPE_LOG_STOP   = 0x5,
	SHCA_FW_DUMP_WORK_TYPE_MAX
};

struct dump_conn {
	atomic_t conn_work_flag;
	struct semaphore dump_sem;
	char *dump_buf;
	BOOL end_flag;
	U32 session;
	U32 package_idx;
	size_t package_size;
	size_t sum_file_size;
	BOOL err_rep;
	char file_name[SHCA_FW_FILE_NAME_LENGTH];
};

struct drv_core_fw_dump {
	struct shca_core_dev    *dev;
	struct drv_core_nb    nb[SHCA_FW_DUMP_TYPE_MAX];
	struct workqueue_struct *work_queue;
	struct work_struct    dump_work[SHCA_FW_DUMP_WORK_TYPE_MAX];
	dma_addr_t    alloc_dma[SHCA_FW_DUMP_TYPE_MAX];
	dma_addr_t    dma[SHCA_FW_DUMP_TYPE_MAX];
	void *alloc_dma_buf[SHCA_FW_DUMP_TYPE_MAX];
	void *dma_buf[SHCA_FW_DUMP_TYPE_MAX];
	S32     alloc_size[SHCA_FW_DUMP_TYPE_MAX];
	U32 core_dump_size;
	atomic_t cancel_work_flag;
	struct kobject    *kobj;
	struct kobject    dump_kobj[SHCA_FW_DUMP_TYPE_MAX];

	struct dump_conn dump[SHCA_FW_DUMP_TYPE_MAX];
};

struct drv_core_fw_dump *drv_core_fw_dump_create(struct shca_core_dev *dev);
S32 drv_core_fw_dump_init(struct drv_core_fw_dump *fw_dump);
VOID drv_core_fw_dump_cleanup(struct drv_core_fw_dump *fw_dump);
VOID drv_core_fw_dump_destroy(struct shca_core_dev *dev);
S32 drv_core_fw_core_dump_cmd_exec(struct drv_core_fw_dump *fw_dump, U8 dump_type,
	S8 cmd_type, S8 *sub_stat);
S32 drv_core_dump_sysfs_init(struct drv_core_fw_dump *fw_dump);
VOID drv_core_dump_sysfs_cleanup(struct drv_core_fw_dump *fw_dump);
S32 drv_core_dump_sem_down_trylock(struct drv_core_fw_dump *fw_dump, U8 dump_type);
VOID drv_core_dump_sem_down(struct drv_core_fw_dump *fw_dump, U8 dump_type);
VOID drv_core_dump_sem_up(struct drv_core_fw_dump *fw_dump, U8 dump_type);

#endif
