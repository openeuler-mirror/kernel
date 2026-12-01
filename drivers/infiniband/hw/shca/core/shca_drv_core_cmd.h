/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_CMD_H__
#define __SHCA_DRV_CORE_CMD_H__
#include "shca_driver.h"
#include "shca_types.h"

#ifndef __maybe_unused
#define __maybe_unused __attribute__((unused))
#endif

extern BOOL g_cmd_checksum_disable;
extern BOOL g_cmd_if_rev_check;
S32 drv_core_cmd_init(struct shca_core_dev *dev);
VOID drv_core_cmd_set_state(struct shca_core_dev *dev, enum shca_cmdif_state cmdif_state);
VOID drv_core_cmd_cleanup(struct shca_core_dev *dev);
VOID drv_core_cmd_flush(struct shca_core_dev *dev);
BOOL shca_drv_core_cmd_is_down(struct shca_core_dev *dev);
void drv_core_free_cmd_msg(struct shca_core_dev *dev,
					struct shca_cmd_msg *msg);
struct shca_cmd_msg *drv_core_alloc_cmd_msg(struct shca_core_dev *dev,
					gfp_t flags, S32 size, U8 token);

VOID drv_core_cmd_clean_debug_files(struct shca_core_dev *dev);
VOID drv_core_cmd_create_debugfs_files(struct shca_core_dev *dev);

S32 drv_core_cmd_sysfs_init(struct shca_core_dev *dev);
VOID drv_core_cmd_sysfs_cleanup(struct shca_core_dev *dev);
S32 drv_core_cmd_running_read(struct shca_core_dev *dev, char *tbuf);
#endif
