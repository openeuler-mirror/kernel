// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/bitmap.h>
#include "shca_define.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_irq.h"
#include "shca_ifc.h"
#include "shca_drv_core_icm.h"
#include "shca_drv_core_register.h"

#define SHCA_EQ_DEBUG_FILE_WR_ONLY (0200)
#define EQ_TYPE_LEN (16)
#define EVENT_TYPE_LEN (16)

enum {
	EQ_DFX_FIELDS = 0,
};

static S8 *eq_fields[] = {
	[EQ_DFX_FIELDS] = "dfx_fields",
};

STATIC ssize_t drv_core_gen_eqe_write(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	S32 len		= 0;
	S32 type	= 0;
	S8 *tmp_buf = NULL;
	ssize_t ret = 0;
	struct shca_core_dev *dev;
	S8 in_buf[EQ_TYPE_LEN] = {0};

	(void)pos;
	len = SHCA_MIN(count, sizeof(in_buf));

	if (copy_from_user(in_buf, buf, len)) {
		ret = -EFAULT;
		goto end;
	}

	in_buf[len] = '\0';

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_DEBUG(NULL, "dev find fail\n");
		goto end;
	}

	type = (S32)simple_strtol(in_buf, &tmp_buf, 0);

	CMR_LOG_DEBUG(DEV_BDF(dev), "gen eq type is %d\n", type);

	ret = drv_core_gen_eqe_cmd(dev, type);
	if (ret)
		CMR_LOG_DEBUG(DEV_BDF(dev), "gen eqe fail\n");

	ret = ret ? ret : (ssize_t)count;

end:
	return ret;
}

STATIC const struct file_operations gen_eqe_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_gen_eqe_write,
};

STATIC S32 drv_core_async_type_get(struct shca_core_dev *dev,
					const S8 __user *buf, size_t count, U32 *event_type, U32 *pf1_flag)
{
	S32 ret = 0;
	U32 type;
	S32 len		= 0;
	S8 *tmp_buf = NULL;
	S8 in_buf[EVENT_TYPE_LEN] = {0};
	U64 io_event_mask = drv_core_async_io_events_mask_get(dev);
	U64 io_pf1_event_mask = drv_core_async_io_pf1_events_mask_get(dev);

	len = SHCA_MIN(count, sizeof(in_buf));

	if (copy_from_user(in_buf, buf, len)) {
		ret = -EFAULT;
		CMR_LOG_DEBUG(DEV_BDF(dev), "ret = %d\n", ret);
		goto end;
	}

	in_buf[len] = '\0';

	type = (S32)simple_strtoul(in_buf, &tmp_buf, 0);

	CMR_LOG_DEBUG(DEV_BDF(dev), "type is %u\n", type);
	if (type & BIT31) {
		*pf1_flag = 1;
		type &= ~BIT31;
	} else
		*pf1_flag = 0;

	if (type >= SHCA_EVENT_TYPE_IO_MAX) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "ret = %d\n", ret);
		goto end;
	}

	if (((*pf1_flag == 0) && (io_event_mask & (1ull << type))) ||
		((*pf1_flag == 1) && (io_pf1_event_mask & (1ull << type)))) {
		*event_type = type;
	} else {
		CMR_LOG_DEBUG(DEV_BDF(dev), "io_event_mask = %llu type(%u) is no support\n",
						io_event_mask, type);
		ret = -EINVAL;
	}

end:
	return ret;
}

STATIC ssize_t drv_core_async_event_switch_on(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	ssize_t ret = 0;
	struct shca_core_dev *dev;
	U32 io_event;
	struct drv_core_eq_async *eq = NULL;
	U32 pf1_flag;
	(void)pos;
	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_DEBUG(NULL, "dev find fail\n");
		goto end;
	}

	ret = drv_core_async_type_get(dev, buf, count, &io_event, &pf1_flag);
	if (ret) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "get type fail ret = %d\n", (S32)ret);
		goto end;
	}

	eq = &dev->priv.eq_table->aeq[SHCA_EQ_TYPE_IO];
	if (pf1_flag == 0)
		drv_core_write_io_eqn(dev, io_event, eq->core.eqn);
	else
		drv_core_write_io_pf1_eqn(dev, io_event, eq->core.eqn);

	CMR_LOG_DEBUG(DEV_BDF(dev), "type %s(0x%x) is write to io eq\n",
								drv_core_eqe_type_str(io_event), io_event);
	ret = ret ? ret : (ssize_t)count;
end:
	return ret;
}

STATIC const struct file_operations async_event_switch_on_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_async_event_switch_on,
};

STATIC ssize_t drv_core_async_event_switch_off(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	ssize_t ret = 0;
	struct shca_core_dev *dev;
	U32 io_event;
	U32 pf1_flag;
	(void)pos;
	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_DEBUG(NULL, "dev find fail\n");
		goto end;
	}

	ret = drv_core_async_type_get(dev, buf, count, &io_event, &pf1_flag);
	if (ret) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "get type fail ret = %d\n", (S32)ret);
		goto end;
	}

	if (pf1_flag == 0)
		drv_core_write_io_eqn(dev, io_event, SHCA_EQN_RESET);
	else
		drv_core_write_io_pf1_eqn(dev, io_event, SHCA_EQN_RESET);

	CMR_LOG_DEBUG(DEV_BDF(dev), "type %s(0x%x) is write to io eq\n",
								drv_core_eqe_type_str(io_event), io_event);

	ret = ret ? ret : (ssize_t)count;
end:
	return ret;
}

STATIC const struct file_operations async_event_switch_off_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_async_event_switch_off,
};

STATIC ssize_t drv_core_eq_overflow_type_write(struct file *filp, const S8 __user *buf,
									  size_t count, loff_t *pos)
{
	S32 len		= 0;
	S32 type	= 0;
	S8 *tmp_buf = NULL;
	ssize_t ret = 0;
	struct shca_core_dev *dev;
	S8 in_buf[16] = {0};

	(void)pos;
	len = SHCA_MIN(count, sizeof(in_buf));

	if (copy_from_user(in_buf, buf, len)) {
		ret = -EFAULT;
		goto end;
	}

	in_buf[len] = '\0';

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_DEBUG(NULL, "dev find fail\n");
		goto end;
	}

	type = (S32)simple_strtol(in_buf, &tmp_buf, 0);

	CMR_LOG_DEBUG(DEV_BDF(dev), "eq overflow type is %d\n", type);
	if (type <= EQ_OVERFLOW_TYPE_CEQ)
		shca_drv_core_eq_overflow_type_set(type);
	else
		CMR_LOG_DEBUG(DEV_BDF(dev), "type should be <= %d\n", EQ_OVERFLOW_TYPE_CEQ);

	ret = (ssize_t)count;

end:
	return ret;
}

STATIC const struct file_operations eq_overflow_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_eq_overflow_type_write,
};

void drv_core_eq_debugfs_init(struct shca_core_dev *dev)
{
	dev->priv.eq_debugfs = shca_debugfs_create_dir("EQs", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dev->priv.eq_debugfs)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "Create debugfs dir fail.\n");
		goto end;
	}

	shca_debugfs_create_file("gen_eqe", SHCA_EQ_DEBUG_FILE_WR_ONLY,
						dev->priv.eq_debugfs, dev, &gen_eqe_fops);
	debugfs_create_file("async_event_switch_on", SHCA_EQ_DEBUG_FILE_WR_ONLY,
						dev->priv.eq_debugfs, dev, &async_event_switch_on_fops);
	debugfs_create_file("async_event_switch_off", SHCA_EQ_DEBUG_FILE_WR_ONLY,
						dev->priv.eq_debugfs, dev, &async_event_switch_off_fops);

	shca_debugfs_create_file("eq_overflow_type", SHCA_EQ_DEBUG_FILE_WR_ONLY,
						dev->priv.eq_debugfs, dev, &eq_overflow_fops);

end:
	return;
}

void drv_core_eq_debugfs_cleanup(struct shca_core_dev *dev)
{
	debugfs_remove_recursive(dev->priv.eq_debugfs);
	dev->priv.eq_debugfs = NULL;
}

S32 drv_core_eq_read_field(struct shca_core_dev *dev, void *data, S32 index, S8 *out_buf)
{
	S32 len = 0;
	struct drv_core_eq *eq = (struct drv_core_eq *)data;

	switch (index) {
	case EQ_DFX_FIELDS:
		len = snprintf(out_buf, SHCA_DEBUG_READ_BUF_LEN,
			"eqn:%#x\n"
			"pbl_count:%#llx\n"
			"get_eqe_cnt:%llu\n"
			"bind_cq_cnt:%u\n"
			"eqsz:%u\n"
			"oi:%u\n"
			"sw_owner_bit:%u\n"
			"status:%s\n"
			"pf_id:%u\n"
			"pbl_mode:%u\n"
			"pbl_idx:%#llx\n"
			"intr:%u\n"
			"pgsz:%u\n"
			"tph_en:%u\n"
			"tph_value:%#x\n",
			eq->eqn, eq->pbl_count, eq->get_eqe_cnt, eq->bind_cq_cnt,
			eq->seqc.log_eq_size, eq->seqc.oi, eq->seqc.sw_owner_bit,
			(eq->seqc.sw_status == DRV_EQ_STATUS_OK ? "ok" : "invalid"),
			eq->seqc.pf_id, eq->seqc.pbl_mode, eq->seqc.pbl_index,
			eq->seqc.intr, eq->seqc.log_page_size,
			eq->seqc.TPH_en, eq->seqc.TPH_value);
		break;
	default:
		CMR_LOG_WARN(DEV_BDF(dev), "invalid index %d\n", index);
		break;
	}

	LOG_DEBUG_DATA_DUMP(&(eq->seqc), sizeof(eq->seqc), "eq seqc hex data");

	return len;
}

S32 drv_core_debug_eq_add(struct shca_core_dev *dev, struct drv_core_eq *eq)
{
	S32 ret = 0;

	if (!shca_drv_debugfs_get_dev_root(dev)) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist, ret (%d)\n", ret);
		goto end;
	}

	if (!dev->priv.eq_debugfs) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "eq debugfs dir not exist, ret (%d)\n", ret);
		goto end;
	}

	eq->dbg = drv_core_add_res_tree(dev, SHCA_DBG_RSC_EQ, dev->priv.eq_debugfs,
									drv_core_eq_read_field, eq->eqn, eq_fields,
									(S32)ARRAY_SIZE(eq_fields), eq);
	if (!eq->dbg) {
		ret = -EINVAL;
		CMR_LOG_DEBUG(DEV_BDF(dev), "debug res tree add failed ret (%d)\n", ret);
	}

end:
	return ret;
}

void drv_core_debug_eq_remove(struct shca_core_dev *dev, struct drv_core_eq *eq)
{
	if (!shca_drv_debugfs_get_dev_root(dev)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "root dir not exist\n");
		goto end;
	}

	if (!dev->priv.eq_debugfs) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "eq debugfs dir not exist\n");
		goto end;
	}

	if (eq->dbg) {
		drv_core_rm_res_tree(eq->dbg);
		eq->dbg = NULL;
	}

end:
	return;
}
