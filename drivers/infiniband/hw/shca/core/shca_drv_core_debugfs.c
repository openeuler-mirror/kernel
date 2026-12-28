// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include <linux/uaccess.h>

#include "shca_drv_log.h"
#include "shca_driver.h"
#include "shca_drv_log.h"
#include "shca_drv_core_eq.h"
#include "shca_ifc.h"

struct dentry *shca_debugfs_root;
EXPORT_SYMBOL(shca_debugfs_root);

struct dentry *shca_drv_debugfs_get_dev_root(struct shca_core_dev *dev)
{
	return dev->priv.dbg_root;
}
EXPORT_SYMBOL(shca_drv_debugfs_get_dev_root);

void shca_drv_register_debugfs(void)
{
	shca_debugfs_root = shca_debugfs_create_dir(DEBUGFS_ROOT_DIR, NULL);
	if (IS_ERR_OR_NULL(shca_debugfs_root))
		LOG_DEV_ERROR(NULL, "shca debugfs root create fail!\n");
}

void shca_drv_unregister_debugfs(void)
{
	debugfs_remove_recursive(shca_debugfs_root);
}

STATIC ssize_t drv_log_level_read(struct file *filp, char __user *buf, size_t count,
			   loff_t *pos)
{
	S32 ret;
	S32 level;
	S8 log_buf[8];

	(void)filp;
	level = shca_level_get();
	ret = snprintf(log_buf, sizeof(log_buf), "%d\n", level);
	return simple_read_from_buffer(buf, count, pos, log_buf, ret);
}

STATIC ssize_t drv_log_level_write(struct file *filp, const char __user *buf,
				size_t count, loff_t *pos)
{
	S32 ret;
	S8 log_buf[8] = {0};
	S32 level;

	(void)filp;
	if (count >= 8) {
		ret = -EINVAL;
		goto out;
	}
	if (copy_from_user(log_buf, buf, count)) {
		ret = -EFAULT;
		goto out;
	}

	ret = sscanf(log_buf, "%d", &level);
	if (ret != 1) {
		ret = -EINVAL;
		goto out;
	}

	LOG_DEV_INFO(NULL, "set log level to %d\n", level);
	shca_level_set(level);

	*pos = count;
	ret = count;
out:
	return ret;
}

STATIC const struct file_operations logfops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_log_level_write,
	.read	= drv_log_level_read,
};

void shca_drv_log_debugfs_init(void)
{
	shca_debugfs_create_file("drv_log_level", 0600, shca_debugfs_root, NULL, &logfops);
}
EXPORT_SYMBOL(shca_drv_log_debugfs_init);
