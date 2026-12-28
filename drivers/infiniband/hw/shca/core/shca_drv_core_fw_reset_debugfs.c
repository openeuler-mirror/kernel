// SPDX-License-Identifier: GPL-2.0-only

#include "shca_drv_core_fw_reset.h"
#include "shca_drv_core_tout.h"
#include "shca_endian.h"
#include "shca_drv_core_register.h"
#include "shca_ifc_fw.h"
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/bitmap.h>

STATIC ssize_t drv_core_swreset_write(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	ssize_t ret = 0;
	struct shca_core_dev *dev = filp->private_data;

	(void)pos;
	(void)buf;
	if (!dev) {
		ret = -ENXIO;
		LOG_DEV_ERROR(NULL, "dev find fail\n");
		goto end;
	}
	shca_drv_core_fw_reset_push_eqe(dev, SHCA_SYNC_RST_TYPE_SWRESET);

	ret = count;
end:
	return ret;
}

STATIC const struct file_operations swreset_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_swreset_write,
};

STATIC ssize_t drv_core_swreset_write_cmden(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	ssize_t ret = 0;
	struct shca_core_dev *dev = filp->private_data;

	(void)pos;
	(void)buf;
	if (!dev) {
		ret = -ENXIO;
		LOG_DEV_ERROR(NULL, "dev find fail\n");
		goto end;
	}

	iowrite32(SHCA_HOST_TO_LE_32(1 << 8), &dev->pci_bar_reg->cmd_dbell);

	ret = count;

end:
	return ret;
}

STATIC const struct file_operations swreset_cmden_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_swreset_write_cmden,
};

STATIC ssize_t drv_core_global_reset_write(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	ssize_t ret = 0;
	struct shca_core_dev *dev = filp->private_data;

	(void)pos;
	(void)buf;
	if (!dev) {
		ret = -ENXIO;
		LOG_DEV_ERROR(NULL, "dev find fail\n");
		goto end;
	}
	shca_drv_core_fw_reset_push_eqe(dev, SHCA_SYNC_RST_TYPE_GLOBAL_RESET);

	ret = count;
end:
	return ret;
}

STATIC const struct file_operations global_reset_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_global_reset_write,
};

#ifdef SHCA_SUPPORT_INJECT
STATIC ssize_t drv_core_fw_inject_stat_read(struct file *filp, char __user *buf, size_t count,
			   loff_t *pos)
{
	struct shca_inject_status *dev_inject = filp->private_data;
	char outlen[20];
	int err;

	err = snprintf(outlen, sizeof(outlen), "%d", dev_inject->inject_status);
	if (err < 0)
		goto out;

	err = simple_read_from_buffer(buf, count, pos, outlen, err);
out:
	return err;
}

STATIC ssize_t drv_core_fw_inject_stat_write(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	int inject_status;
	char stat_str[12] = {0};
	char inject_str[32] = {0};
	ssize_t ret = 0;
	struct shca_inject_status *dev_inject = filp->private_data;

	int err;

	if (*pos != 0 || count > 6) {
		err = -EINVAL;
		goto end;
	}

	if (copy_from_user(stat_str, buf, count)) {
		err = -EFAULT;
		goto end;
	}

	err = sscanf(stat_str, "%d", &inject_status);
	if (err != 1) {
		err = -EINVAL;
		goto end;
	}
	ret = snprintf(inject_str, sizeof(inject_str), "-a 1 -u %d -t callback", inject_status);
	if (!dev_inject || ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev_inject->dev), "inject_status find fail or snprintf error %ld\n", ret);
		ret = -ENXIO;
		goto end;
	}
	if (dev_inject->inject_status == 0) {
		INJECT_ACTIVE(dev_inject->dev, dev_inject->inject_name, inject_str);
		dev_inject->inject_status = 1;
	} else {
		INJECT_DEACTIVE(dev_inject->dev, dev_inject->inject_name);
		dev_inject->inject_status = 0;
	}
	ret = count;
end:
	return ret;
}

STATIC const struct file_operations inject_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_fw_inject_stat_write,
	.read	= drv_core_fw_inject_stat_read,
};

STATIC ssize_t drv_core_fw_reset_timeout_inject_read(struct file *filp, char __user *buf, size_t count,
			   loff_t *pos)
{
	struct shca_inject_status *dev_inject = filp->private_data;
	char outlen[20];
	int err;

	err = snprintf(outlen, sizeof(outlen), "%d", dev_inject->inject_status);
	if (err < 0)
		goto out;

	err = simple_read_from_buffer(buf, count, pos, outlen, err);
out:
	return err;
}

STATIC ssize_t drv_core_fw_reset_timeout_inject_write(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	int inject_count;
	char cmd_str[12] = {0};
	char inject_str[32] = {0};
	ssize_t ret = 0;
	struct shca_inject_status *dev_inject = filp->private_data;

	int err;

	if (*pos != 0 || count > 6) {
		err = -EINVAL;
		goto end;
	}

	if (copy_from_user(cmd_str, buf, count)) {
		err = -EFAULT;
		goto end;
	}

	err = sscanf(cmd_str, "%d", &inject_count);
	if (err != 1) {
		err = -EINVAL;
		goto end;
	}
	ret = snprintf(inject_str, sizeof(inject_str), "-a %d -u %d -t callback",
								inject_count, SHCA_FW_RESET_SWRESET_TIMEOUT);
	if (!dev_inject || ret < 0) {
		LOG_DEV_ERROR(NULL, "inject_reset_timeout find fail or snprintf error %ld\n", ret);
		ret = -ENXIO;
		goto end;
	}
	if (dev_inject->inject_status == 0) {
		INJECT_ACTIVE(dev_inject->dev, dev_inject->inject_name, inject_str);
		dev_inject->inject_status = 1;
	} else {
		INJECT_DEACTIVE(dev_inject->dev, dev_inject->inject_name);
		dev_inject->inject_status = 0;
	}
	ret = count;
end:
	return ret;
}

STATIC const struct file_operations reset_timeout_inject_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_fw_reset_timeout_inject_write,
	.read	= drv_core_fw_reset_timeout_inject_read,
};
#endif

STATIC ssize_t drv_core_recovery_ctrl_write(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	U32 recovery_ctrl;
	char stat_str[12] = {0};
	ssize_t ret = 0;
	struct shca_core_dev *dev = filp->private_data;
	int err;

	if (*pos != 0 || count > 6) {
		ret = -EINVAL;
		goto end;
	}
	if (copy_from_user(stat_str, buf, count)) {
		err = -EFAULT;
		goto end;
	}
	err = sscanf(stat_str, "0x%04x", &recovery_ctrl);
	if (err != 1) {
		ret = -EINVAL;
		goto end;
	}
	dev->recovery_ctrl = recovery_ctrl;
	ret = count;
end:
	return ret;
}

STATIC ssize_t drv_core_recovery_ctrl_read(struct file *filp, char __user *buf,
												size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	char outlen[20];
	int err;

	err = snprintf(outlen, sizeof(outlen), "0x%04x", dev->recovery_ctrl);
	if (err < 0)
		goto out;
	err = simple_read_from_buffer(buf, count, pos, outlen, err);
out:
	return err;
}

STATIC const struct file_operations recovery_ctrl_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_recovery_ctrl_write,
	.read	= drv_core_recovery_ctrl_read,
};

void drv_core_reset_debugfs_init(struct shca_core_dev *dev)
{
	dev->priv.reset_debugfs = shca_debugfs_create_dir("reset", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dev->priv.reset_debugfs)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "Create reset debugfs dir fail.\n");
		goto end;
	}

	shca_debugfs_create_file("swreset", 0200,
						dev->priv.reset_debugfs, dev, &swreset_fops);
	shca_debugfs_create_file("global_reset", 0200,
						dev->priv.reset_debugfs, dev, &global_reset_fops);
	debugfs_create_u64("swreset_sleep_time", 0600, dev->priv.reset_debugfs,
					   &(dev->timeouts->timeout[SHCA_TO_HCA_SWRESET_SLEEP_MS]));
	shca_debugfs_create_file("swreset_write_cmden", 0200, dev->priv.reset_debugfs,
					   dev, &swreset_cmden_fops);
#ifdef SHCA_SUPPORT_INJECT
	shca_debugfs_create_file("setup_inject", 0600,
						dev->priv.reset_debugfs, &dev->priv.fw_reset->inject_setup, &inject_fops);
	shca_debugfs_create_file("teardown_inject", 0600,
						dev->priv.reset_debugfs, &dev->priv.fw_reset->inject_teardown, &inject_fops);
	shca_debugfs_create_file("sw_reset_timeout_inject", 0600,
			dev->priv.reset_debugfs, &dev->priv.fw_reset->inject_sw_reset_timeout, &reset_timeout_inject_fops);
	shca_debugfs_create_file("global_reset_timeout_inject", 0600,
			dev->priv.reset_debugfs, &dev->priv.fw_reset->inject_global_reset_timeout, &reset_timeout_inject_fops);
#endif
	shca_debugfs_create_file("recovery_control", 0600,
						dev->priv.reset_debugfs, dev, &recovery_ctrl_fops);

end:
	return;
}

void drv_core_reset_debugfs_cleanup(struct shca_core_dev *dev)
{
	debugfs_remove_recursive(dev->priv.reset_debugfs);
	dev->priv.reset_debugfs = NULL;
}
