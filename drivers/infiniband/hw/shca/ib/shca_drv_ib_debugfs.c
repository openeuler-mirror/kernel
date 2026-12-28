// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include "shca_drv_ib.h"
#include "shca_drv_log.h"
#include "shca_ifc.h"
#include "shca_ifc_fw.h"

STATIC ssize_t drv_io_debug_log_enable_read(struct file *filp,
				char __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	char outbuf[8];
	int err;

	err = snprintf(outbuf, sizeof(outbuf), "%d\n", dev->priv.io_debug_log_enable);
	if (err < 0)
		goto out;

	err = simple_read_from_buffer(buf, count, pos, outbuf, err);
out:
	return err;
}

STATIC ssize_t drv_io_debug_log_enable_write(struct file *filp,
			const S8 __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	char input_str[8] = {0};
	S32 io_debug_log_enable;
	ssize_t ret = 0;
	S32 err;

	if (*pos != 0 || count >= 8) {
		ret = -EINVAL;
		goto out;
	}

	if (copy_from_user(input_str, buf, count)) {
		ret = -EFAULT;
		goto out;
	}
	err = sscanf(input_str, "%d", &io_debug_log_enable);
	if (err != 1) {
		ret = -EINVAL;
		goto out;
	}
	dev->priv.io_debug_log_enable = io_debug_log_enable;
	ret = count;
out:
	return ret;
}

STATIC const struct file_operations io_debug_log_enable_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_io_debug_log_enable_write,
	.read	= drv_io_debug_log_enable_read,
};

STATIC ssize_t drv_cmr_debug_log_enable_read(struct file *filp,
				char __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	char outbuf[8];
	int err;

	err = snprintf(outbuf, sizeof(outbuf), "%d\n", dev->priv.cmr_debug_log_enable);
	if (err < 0)
		goto out;

	err = simple_read_from_buffer(buf, count, pos, outbuf, err);
out:
	return err;
}

STATIC ssize_t drv_cmr_debug_log_enable_write(struct file *filp,
			const S8 __user *buf, size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	char input_str[8] = {0};
	S32 cmr_debug_log_enable;
	ssize_t ret = 0;
	S32 err;

	if (*pos != 0) {
		ret = -EINVAL;
		goto out;
	}

	if (copy_from_user(input_str, buf, count)) {
		ret = -EFAULT;
		goto out;
	}
	err = sscanf(input_str, "%d", &cmr_debug_log_enable);
	if (err != 1) {
		ret = -EINVAL;
		goto out;
	}
	dev->priv.cmr_debug_log_enable = cmr_debug_log_enable;
	ret = count;
out:
	return ret;
}

STATIC const struct file_operations cmr_debug_log_enable_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_cmr_debug_log_enable_write,
	.read	= drv_cmr_debug_log_enable_read,
};

VOID drv_ib_debug_log_debugfs_init(struct shca_core_dev *dev)
{
	dev->priv.io_debug_log_debugfs = shca_debugfs_create_file("io_debug_log_enable",
		0600, shca_drv_debugfs_get_dev_root(dev), dev, &io_debug_log_enable_fops);
	dev->priv.cmr_debug_log_debugfs = shca_debugfs_create_file("cmr_debug_log_enable",
		0600, shca_drv_debugfs_get_dev_root(dev), dev, &io_debug_log_enable_fops);
}

VOID drv_ib_io_debug_log_debugfs_cleanup(struct shca_core_dev *dev)
{
	debugfs_remove_recursive(dev->priv.io_debug_log_debugfs);
	debugfs_remove_recursive(dev->priv.cmr_debug_log_debugfs);

}
