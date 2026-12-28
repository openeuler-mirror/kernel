// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include <linux/bitmap.h>
#include <linux/uaccess.h>
#include "shca_drv_log.h"
#include "shca_driver.h"
#include "shca_drv_core_traceid.h"
#include "shca_drv_core_register.h"

#define MAX_BUF_SIZE_OF_ADDR 64
static U32 g_bar0_offset;

static ssize_t drv_core_addr_to_val_read(struct file *filp, char __user *buf, size_t count,
				loff_t *pos)
{
	S32 ret;
	U32 value = 0;
	S8 tbuf[MAX_BUF_SIZE_OF_ADDR] = {0};
	struct shca_core_dev *dev = filp->private_data;

	if (!dev && g_bar0_offset > sizeof(*dev->pci_bar_reg)) {
		ret = -EINVAL;
		goto out;
	}

	value = SHCA_LE_32_TO_HOST(ioread32((char *)(dev->pci_bar_reg) + g_bar0_offset));
	ret = snprintf(tbuf, sizeof(tbuf), "%u:0x%x\n", g_bar0_offset, value);
	ret = simple_read_from_buffer(buf, count, pos, tbuf, ret);

out:
	return ret;
}

static ssize_t drv_core_addr_to_val_write(struct file *filp, const char __user *buf,
				size_t count, loff_t *pos)
{
	S32 ret;

	S8 rbuf[MAX_BUF_SIZE_OF_ADDR] = {0};
	struct shca_core_dev *dev = filp->private_data;

	if (!dev || count > 12) {
		ret = -EFAULT;
		goto out;
	}

	if (copy_from_user(rbuf, buf, count)) {
		ret = -EFAULT;
		goto out;
	}

	if (kstrtouint(rbuf, 0, &g_bar0_offset) ||
			(g_bar0_offset > sizeof(*dev->pci_bar_reg)) || g_bar0_offset%4) {
		g_bar0_offset = 0;
		ret = -EFAULT;
		goto out;
	}

	*pos = count;
	ret = count;

out:
	return ret;
}

static const struct file_operations addr_to_val_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_addr_to_val_read,
	.write	= drv_core_addr_to_val_write,
};

void drv_core_reg_debugfs_init(struct shca_core_dev *dev)
{
	struct dentry **reg;

	reg = &dev->priv.reg_debugfs;

	*reg = shca_debugfs_create_dir("bar0_reg", shca_drv_debugfs_get_dev_root(dev));
	if (!IS_ERR_OR_NULL(*reg)) {
		shca_debugfs_create_file("addr_to_val", 0600, *reg, dev,
				&addr_to_val_fops);
	}
}

void drv_core_reg_debugfs_uninit(struct shca_core_dev *dev)
{
	if (dev->priv.reg_debugfs != NULL) {
		debugfs_remove_recursive(dev->priv.reg_debugfs);
		dev->priv.reg_debugfs = NULL;
	}
}
