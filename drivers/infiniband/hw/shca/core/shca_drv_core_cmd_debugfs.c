// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include <linux/bitmap.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include "shca_drv_log.h"
#include "shca_driver.h"
#include "shca_drv_core_traceid.h"
#include "shca_drv_core_cmd.h"

#define	SHCA_NSTOMS(_ns)	((_ns)/(1000000ULL))

STATIC ssize_t drv_core_cmd_data_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_cmd_debug *dbg = &dev->cmd.dbg;
	ssize_t ret;

	if (!dbg->out_msg) {
		ret = -ENOMEM;
		goto out;
	}

	ret = simple_read_from_buffer(buf, count, pos, dbg->out_msg,
					dbg->outlen);
out:
	return ret;
}

STATIC const struct file_operations dfops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_cmd_data_read,
};

STATIC ssize_t drv_core_cmd_outlen_read(struct file *filp, char __user *buf, size_t count,
			   loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_cmd_debug *dbg = &dev->cmd.dbg;
	char outlen[8];
	int err;

	err = snprintf(outlen, sizeof(outlen), "%d", dbg->outlen);
	if (err < 0)
		goto out;

	err = simple_read_from_buffer(buf, count, pos, outlen, err);
out:
	return err;
}

STATIC const struct file_operations olfops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_cmd_outlen_read,
};

STATIC ssize_t drv_core_cmd_dbg_write(struct file *filp, const char __user *buf,
			 size_t count, loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_cmd_debug *dbg = &dev->cmd.dbg;
	char lbuf[3];
	int err;
	(void)pos;

	drv_core_trace_id_build();
	if (!dbg->in_msg || !dbg->out_msg) {
		err = -ENOMEM;
		goto out;
	}

	if (count < sizeof(lbuf) - 1) {
		err = -EINVAL;
		goto out;
	}

	if (copy_from_user(lbuf, buf, sizeof(lbuf) - 1)) {
		err = -EFAULT;
		goto out;
	}

	lbuf[sizeof(lbuf) - 1] = 0;

	if (strcmp(lbuf, "go")) {
		err = -EINVAL;
		goto out;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "before shca_drv_core_cmd_exec count is %lu\n", (unsigned long)count);
	err = shca_drv_core_cmd_exec(dev, dbg->in_msg, dbg->inlen, dbg->out_msg, dbg->outlen);
	dbg->status = err;
	LOG_DEV_DEBUG(DEV_BDF(dev), "after shca_drv_core_cmd_exec err is %lu\n", (unsigned long)err);
	err = err ? err : (int)count;
out:
	return err;
}

STATIC const struct file_operations fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_cmd_dbg_write,
};

STATIC ssize_t drv_core_cmd_modeops_write(struct file *filp, const char __user *buf,
			 size_t count, loff_t *pos)
{
	char lbuf[8];
	ssize_t err = 0;
	struct shca_core_dev *dev = filp->private_data;

	(void)pos;

	if (count == 0) {
		err = -EINVAL;
		goto out;
	}

	if (count > sizeof(lbuf)) {
		err = -EINVAL;
		goto out;
	}

	if (copy_from_user(lbuf, buf, count)) {
		err = -EFAULT;
		goto out;
	}

	lbuf[count - 1] = 0;
	if (strcmp(lbuf, "events") == 0) {
		drv_core_cmd_use_events(dev);
	} else if (strcmp(lbuf, "polling") == 0) {
		drv_core_cmd_use_polling(dev);
		LOG_DEV_INFO(DEV_BDF(dev), "cmd mode changed to the polling mode\n");
	} else {
		err = -EINVAL;
		goto out;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "%s mod is %s count is %lu\n", __func__, lbuf, count);
	err = err ? err : (ssize_t)count;
out:
	return err;
}

STATIC ssize_t drv_core_cmd_modeops_read(struct file *filp, char __user *buf, size_t count,
			   loff_t *pos)
{
	char outlen[8];
	ssize_t err;
	struct shca_core_dev *dev = filp->private_data;

	if (dev->cmd.mode == CMD_MODE_IRQ)
		err = snprintf(outlen, sizeof(outlen), "events");
	else
		err = snprintf(outlen, sizeof(outlen), "polling");
	if (err < 0)
		goto out;

	err = simple_read_from_buffer(buf, count, pos, outlen, err);
out:
	return err;
}

STATIC const struct file_operations modeops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_cmd_modeops_write,
	.read	= drv_core_cmd_modeops_read,
};

#define MAX_BUF_SIZE_OF_U64 22
static ssize_t drv_core_cmd_stat_average_read(struct file *filp, char __user *buf, size_t count,
				loff_t *pos)
{
	struct shca_op_cmd_stats *stats;
	S32 ret;
	S8 tbuf[MAX_BUF_SIZE_OF_U64];
	U64 field = 0;

	stats = filp->private_data;
	spin_lock_irq(&stats->lock);
	if (stats->run_times)
		field = div64_u64(stats->sum, stats->run_times);
	spin_unlock_irq(&stats->lock);
	ret = snprintf(tbuf, sizeof(tbuf), "%llu\n", field);
	return simple_read_from_buffer(buf, count, pos, tbuf, ret);
}

static ssize_t drv_core_cmd_stat_average_write(struct file *filp, const char __user *buf,
				size_t count, loff_t *pos)
{
	struct shca_op_cmd_stats *stats;
	(void)buf;
	stats = filp->private_data;
	spin_lock_irq(&stats->lock);
	stats->sum = 0;
	stats->run_times = 0;
	spin_unlock_irq(&stats->lock);

	*pos += count;

	return count;
}

static const struct file_operations stats_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_cmd_stat_average_read,
	.write	= drv_core_cmd_stat_average_write,
};

#define MAX_BUF_SIZE_OF_S32 12
static ssize_t drv_core_cmd_stat_slots_read(struct file *filp, char __user *buf, size_t count,
			  loff_t *pos)
{
	struct shca_cmd *cmd;
	S8 tbuf[MAX_BUF_SIZE_OF_S32];
	S32 weight;
	S32 field;
	S32 ret;

	cmd = filp->private_data;
	weight = bitmap_weight(&cmd->bitmask, cmd->max_reg_cmds);
	field = cmd->max_reg_cmds - weight;
	ret = snprintf(tbuf, sizeof(tbuf), "%d\n", field);
	return simple_read_from_buffer(buf, count, pos, tbuf, ret);
}

static const struct file_operations slots_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_cmd_stat_slots_read,
};

static ssize_t drv_core_cmd_runops_read(struct file *filp, char __user *buf, size_t count,
			  loff_t *pos)
{
	S32 ret = 0;
	S32 len = 0;
	char *tbuf;
	struct shca_core_dev *dev;

	dev = filp->private_data;
	tbuf  = vmalloc(PAGE_SIZE);
	if (unlikely(!tbuf)) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(dev), "running ops tbuf alloc failed.\n");
		goto end;
	}

	len = drv_core_cmd_running_read(dev, tbuf);
	ret = simple_read_from_buffer(buf, count, pos, tbuf, len);

	vfree(tbuf);

end:
	return ret;
}

static const struct file_operations cmd_run_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_cmd_runops_read,
};

static ssize_t drv_core_cmd_duration_read(struct file *filp, char __user *buf, size_t count,
			   loff_t *pos)
{
	S32 ret;
	U64 max_duration_ms = 0;
	S8 tbuf[MAX_BUF_SIZE_OF_U64];
	struct shca_op_cmd_stats *stats;

	stats = filp->private_data;

	spin_lock_irq(&stats->lock);
	if (stats->max_duration)
		max_duration_ms = SHCA_NSTOMS(stats->max_duration);
	spin_unlock_irq(&stats->lock);

	ret = snprintf(tbuf, sizeof(tbuf), "%llums\n", max_duration_ms);
	return simple_read_from_buffer(buf, count, pos, tbuf, ret);
}

static const struct file_operations stats_cmd_duration_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_cmd_duration_read,
};

void drv_core_cmdif_debugfs_init(struct shca_core_dev *dev)
{
	struct shca_op_cmd_stats *stats;
	struct dentry **cmd;
	const S8 *namep;
	S32 i;

	cmd = &dev->priv.cmdif_debugfs;
	*cmd = shca_debugfs_create_dir("commands", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(*cmd)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "create commands debugfs dir failed.\n");
		goto end;
	}
	shca_debugfs_create_file("slots_inuse", 0400, *cmd, &dev->cmd, &slots_fops);
	shca_debugfs_create_file("cmd_running", 0400, *cmd, dev, &cmd_run_fops);

	for (i = 0; i < SHCA_CMD_OP_MAX; i++) {
		stats = &dev->cmd.stats[i];
		namep = shca_drv_core_command_str(i);
		if (strcmp(namep, SHCA_CMD_OP_UNKNOWN_CODE)) {
			stats->root = shca_debugfs_create_dir(namep, *cmd);
			if (IS_ERR_OR_NULL(stats->root)) {
				LOG_DEV_ERROR(DEV_BDF(dev), "stats root debugfs dir failed.\n");
				goto end;
			}

			shca_debugfs_create_file("average", 0400, stats->root, stats,
						&stats_fops);
			shca_debugfs_create_file("max_duration", 0400, stats->root, stats,
						&stats_cmd_duration_fops);
			debugfs_create_u64("run_times", 0400, stats->root, &stats->run_times);
			debugfs_create_u64("failed_num", 0400, stats->root, &stats->failed_num);
			debugfs_create_u64("failed_mbox_status_num", 0400, stats->root,
					   &stats->failed_mbox_status_num);
			debugfs_create_u32("last_failed_errno", 0400, stats->root,
					   &stats->last_failed_errno);
			debugfs_create_u8("last_failed_mbox_status", 0400, stats->root,
					  &stats->last_failed_mbox_status);
			debugfs_create_x32("last_failed_syndrome", 0400, stats->root,
					   &stats->last_failed_syndrome);
		}
	}

end:
	return;
}

void drv_core_cmdif_debugfs_cleanup(struct shca_core_dev *dev)
{
	if (dev->priv.cmdif_debugfs != NULL)
		debugfs_remove_recursive(dev->priv.cmdif_debugfs);
}

void drv_core_cmd_clean_debug_files(struct shca_core_dev *dev)
{
	struct shca_cmd_debug *dbg = &dev->cmd.dbg;

	drv_core_cmdif_debugfs_cleanup(dev);
	debugfs_remove_recursive(dbg->dbg_root);
	dbg->dbg_root = NULL;
}
EXPORT_SYMBOL(drv_core_cmd_clean_debug_files);

void drv_core_cmd_create_debugfs_files(struct shca_core_dev *dev)
{
	struct shca_cmd_debug *dbg = &dev->cmd.dbg;

	dbg->dbg_root = shca_debugfs_create_dir("cmd", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dbg->dbg_root)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "create cmd debugfs dir failed.\n");
		goto end;
	}

	shca_debugfs_create_file("in", 0200, dbg->dbg_root, dev, &dfops);
	shca_debugfs_create_file("out", 0400, dbg->dbg_root, dev, &dfops);
	shca_debugfs_create_file("out_len", 0600, dbg->dbg_root, dev, &olfops);
	debugfs_create_u32("status", 0400, dbg->dbg_root, &dbg->status);
	shca_debugfs_create_file("run", 0200, dbg->dbg_root, dev, &fops);
	shca_debugfs_create_file("mode", 0600, dbg->dbg_root, dev, &modeops);

end:
	drv_core_cmdif_debugfs_init(dev);
}
EXPORT_SYMBOL(drv_core_cmd_create_debugfs_files);
