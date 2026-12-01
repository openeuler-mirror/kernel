// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include "shca_define.h"
#include "shca_drv_log.h"
#include "shca_drv_core_eq.h"
#include "shca_ifc.h"
#include "shca_drv_core_icm.h"

#define SHCA_DEBUG_RSC_FILE_NAME_LEN (32)
#define SHCA_DEBUG_FILE_ONLY_READ	 (0400)

STATIC ssize_t drv_core_dbg_read(struct file *filp, S8 __user *buf,
								 size_t count, loff_t *pos)
{
	ssize_t ret = 0;
	S8 *out_buf;
	struct shca_rsc_debug *dbg;
	struct drv_core_field_desc *desc;

	if (*pos != 0)
		goto end;

	desc = filp->private_data;
	dbg	 = (void *)(desc - desc->index) - sizeof(*dbg);
	if (dbg->type >= SHCA_DBG_RSC_MAX) {
		CMR_LOG_DEBUG(NULL, "read invalid type %d\n", dbg->type);
		goto end;
	}

	out_buf = kvzalloc(SHCA_DEBUG_READ_BUF_LEN, GFP_KERNEL);
	if (dbg->func_tab.read_func)
		ret = dbg->func_tab.read_func(dbg->dev, dbg->object, desc->index, out_buf);

	ret = simple_read_from_buffer(buf, count, pos, out_buf, ret);
	kvfree(out_buf);
end:
	return ret;
}

STATIC const struct file_operations cmr_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.read  = drv_core_dbg_read,
};

struct shca_rsc_debug *drv_core_add_res_tree(struct shca_core_dev *dev,
											 enum drv_core_dbg_rsc_type type,
											 struct dentry *root,
											 shca_drv_core_debugfs_read rfunc,
											 S32 rsn, S8 **field, S32 nfile,
											 void *data)
{
	S32 i;
	S8 resn[SHCA_DEBUG_RSC_FILE_NAME_LEN];
	struct shca_rsc_debug *dbg_node = NULL;

	if (type >= SHCA_DBG_RSC_MAX) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "cmr debugfs reg invalid type %d\n", type);
		goto end;
	}

	dbg_node = kzalloc(sizeof(*dbg_node) + nfile * sizeof(dbg_node->fields[0]),
					   GFP_KERNEL);
	if (!dbg_node) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "dbg node buf alloc failed, type:%d, sz %lu, nfile %d\n",
			type, sizeof(*dbg_node), nfile);
		goto end;
	}

	dbg_node->dev				 = dev;
	dbg_node->object			 = data;
	dbg_node->type				 = type;
	dbg_node->func_tab.read_func = rfunc;
	sprintf(resn, "0x%x", rsn);
	dbg_node->root = shca_debugfs_create_dir(resn, root);
	if (IS_ERR_OR_NULL(dbg_node->root)) {
		CMR_LOG_DEBUG(DEV_BDF(dev), "create dbg node debugfs dir failed, type:%d\n", type);
		goto end;
	}
	for (i = 0; i < nfile; i++) {
		dbg_node->fields[i].index = i;
		shca_debugfs_create_file(field[i], SHCA_DEBUG_FILE_ONLY_READ, dbg_node->root,
							&dbg_node->fields[i], &cmr_fops);
	}

end:
	return dbg_node;
}
EXPORT_SYMBOL(drv_core_add_res_tree);

void drv_core_rm_res_tree(struct shca_rsc_debug *dbg)
{
	debugfs_remove_recursive(dbg->root);
	kfree(dbg);
}
EXPORT_SYMBOL(drv_core_rm_res_tree);

STATIC CONST S8 *get_rsc_cnt_type(enum cmr_rsc_cnt_type rsc_type)
{
	switch (rsc_type) {
	case CMR_RSC_CNT_TYPE_QP_USER:
		return "QP(User)";
	case CMR_RSC_CNT_TYPE_QP:
		return "QP(Kernel)";
	case CMR_RSC_CNT_TYPE_SRQ_USER:
		return "SRQ(User)";
	case CMR_RSC_CNT_TYPE_SRQ:
		return "SRQ(Kernel)";
	case CMR_RSC_CNT_TYPE_CQ_USER:
		return "CQ(User)";
	case CMR_RSC_CNT_TYPE_CQ:
		return "CQ(Kernel)";
	case CMR_RSC_CNT_TYPE_MR_USER:
		return "MR(User)";
	case CMR_RSC_CNT_TYPE_MR:
		return "MR(Kernel)";
	case CMR_RSC_CNT_TYPE_MR_DMA:
		return "MR(DMA)";
	case CMR_RSC_CNT_TYPE_UAR:
		return "UAR(Kernel)";
	case CMR_RSC_CNT_TYPE_DBR_USER:
		return "DBR(User)";
	case CMR_RSC_CNT_TYPE_DBR:
		return "DBR(Kernel)";
	case CMR_RSC_CNT_TYPE_EQ:
		return "EQ";
	case CMR_RSC_CNT_TYPE_PD_USER:
		return "PD(User)";
	case CMR_RSC_CNT_TYPE_PD:
		return "PD(Kernel)";
	default:
		return "UNKNOWN";
	}
}

STATIC ssize_t drv_core_rsc_cnt_read(struct file *filp, S8 __user *buf,
									 size_t count, loff_t *pos)
{
	struct shca_core_dev *dev;
	U32 len				  = 0;
	S32 ret				  = 0;
	U32 i				  = 0;
	U64 rsc_total		  = 0;
	U64 manage_size_total = 0;
	U64 buf_size_total	  = 0;
	U64 pbl_total		  = 0;
	U64 mem_total		  = 0;

	if (*pos != 0) {
		ret = 0;
		goto end;
	}

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_DEBUG(NULL, "dev find fail\n");
		goto end;
	}

	mutex_lock(&dev->priv.rsc_cnt_mutex);
	len = snprintf(&dev->priv.rsc_cnt_out_buf[0],
				   sizeof(dev->priv.rsc_cnt_out_buf),
				   "%-10s\t %-20s\t %-20s\t %-20s\t %-20s\t\n", "Resource name",
				   "Resource count", "Control size(Byte)",
				   "Resource memory(4kB)", "PBL count");

	for (i = 0; i < CMR_RSC_CNT_TYPE_MAX; i++) {
		len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
						sizeof(dev->priv.rsc_cnt_out_buf) - len,
						"%-10s\t %-20llu\t ", get_rsc_cnt_type(i),
						dev->priv.rsc_cnt_info[i].count);
		rsc_total += dev->priv.rsc_cnt_info[i].count;

		len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
						sizeof(dev->priv.rsc_cnt_out_buf) - len, "%-20llu\t ",
						dev->priv.rsc_cnt_info[i].manage_size);
		manage_size_total += dev->priv.rsc_cnt_info[i].manage_size;

		len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
						sizeof(dev->priv.rsc_cnt_out_buf) - len, "%-20llu\t ",
						dev->priv.rsc_cnt_info[i].buf_size);
		buf_size_total += dev->priv.rsc_cnt_info[i].buf_size;

		len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
						sizeof(dev->priv.rsc_cnt_out_buf) - len, "%-20llu\n",
						dev->priv.rsc_cnt_info[i].pbl_count);
		pbl_total += dev->priv.rsc_cnt_info[i].pbl_count;
	}

	len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
					sizeof(dev->priv.rsc_cnt_out_buf) - len,
					"%-10s\t %-20llu\t %-20llu\t %-20llu\t %-20llu\t\n", "total",
					rsc_total, manage_size_total, buf_size_total, pbl_total);

	len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
					sizeof(dev->priv.rsc_cnt_out_buf) - len,
					"ICM PAGE(4K) = %llu\n",
					dev->priv.icm_page_info.icm_dbg.icm_page_num);

	len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
					sizeof(dev->priv.rsc_cnt_out_buf) - len,
					"ICM PAGE(2M) = %llu\n",
					dev->priv.icm_page_info.icm_dbg.icm_pages_num);

	mem_total = manage_size_total + buf_size_total * PAGE_SIZE_4K +
				dev->priv.icm_page_info.icm_dbg.icm_page_num * PAGE_SIZE_4K +
				dev->priv.icm_page_info.icm_dbg.icm_pages_num * PAGE_SIZE_2M;

	len += snprintf(&dev->priv.rsc_cnt_out_buf[len],
					sizeof(dev->priv.rsc_cnt_out_buf) - len,
					"memory total(Byte) = %llu\n", mem_total);
	mutex_unlock(&dev->priv.rsc_cnt_mutex);

	ret = simple_read_from_buffer(buf, count, pos, dev->priv.rsc_cnt_out_buf,
								  len);

end:
	return ret;
}

STATIC const struct file_operations rsc_cnt_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.read  = drv_core_rsc_cnt_read,
};

#define SHCA_DEBUG_RSC_FULL_RECORD_LEN (64 * 5)

STATIC CONST S8 *get_rsc_full_record_type_str(enum shca_debug_rsc_full_type rsc_type)
{
	switch (rsc_type) {
	case SHCA_DEBUG_RSC_FULL_TYPE_QP:
		return "QP";
	case SHCA_DEBUG_RSC_FULL_TYPE_CQ:
		return "CQ";
	case SHCA_DEBUG_RSC_FULL_TYPE_SRQ:
		return "SRQ";
	case SHCA_DEBUG_RSC_FULL_TYPE_MR:
		return "MR";
	case SHCA_DEBUG_RSC_FULL_TYPE_MAX:
	default:
		return "INVAL";
	}
}

STATIC ssize_t drv_core_rsc_full_read(struct file *filp, S8 __user *buf,
									 size_t count, loff_t *pos)
{
	struct shca_core_dev *dev;
	U32 len				  = 0;
	S32 ret				  = 0;
	U32 i				  = 0;
	S8 rsc_full_record_buf[SHCA_DEBUG_RSC_FULL_RECORD_LEN] = {0};

	if (*pos != 0) {
		ret = 0;
		goto end;
	}

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_DEBUG(NULL, "dev find fail\n");
		goto end;
	}

	mutex_lock(&dev->priv.rsc_cnt_mutex);
	len = snprintf(rsc_full_record_buf, SHCA_DEBUG_RSC_FULL_RECORD_LEN,
				   "%-4s\t %-10s\t %-32s\n", "type", "full count", "last time");

	for (i = 0; i < SHCA_DEBUG_RSC_FULL_TYPE_MAX; i++) {
		len += snprintf(rsc_full_record_buf + len, SHCA_DEBUG_RSC_FULL_RECORD_LEN - len,
						"%-4s\t %-10u\t %-32s\n",
						get_rsc_full_record_type_str(i),
						dev->priv.rsc_full_record[i].rsc_full_cnt,
						dev->priv.rsc_full_record[i].full_time_last);
	}

	mutex_unlock(&dev->priv.rsc_cnt_mutex);

	ret = simple_read_from_buffer(buf, count, pos, rsc_full_record_buf, len);

end:
	return ret;
}

STATIC const struct file_operations rsc_full_read_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.read  = drv_core_rsc_full_read,
};

void drv_core_rsc_cnt_debugfs_init(struct shca_core_dev *dev)
{
	mutex_lock(&dev->priv.rsc_cnt_mutex);
	memset(&dev->priv.rsc_cnt_info[0], 0, sizeof(dev->priv.rsc_cnt_info));
	memset(&dev->priv.rsc_cnt_out_buf[0], 0, sizeof(dev->priv.rsc_cnt_out_buf));
	mutex_unlock(&dev->priv.rsc_cnt_mutex);

	shca_debugfs_create_file("cmr_rsc_info", SHCA_DEBUG_FILE_ONLY_READ,
						shca_drv_debugfs_get_dev_root(dev), dev, &rsc_cnt_fops);

	shca_debugfs_create_file("shca_rsc_full_record", SHCA_DEBUG_FILE_ONLY_READ,
						shca_drv_debugfs_get_dev_root(dev), dev, &rsc_full_read_fops);

}
EXPORT_SYMBOL(drv_core_rsc_cnt_debugfs_init);

void drv_core_cmr_rsc_cnt_info_set(struct shca_core_dev *dev,
								   enum cmr_rsc_cnt_type rsc_type,
								   enum cmr_rsc_cnt_opt_type opt_type,
								   U32 manage_size, U32 buf_size, U32 pbl_count)
{
	mutex_lock(&dev->priv.rsc_cnt_mutex);

	switch (opt_type) {
	case CMR_RSC_CNT_OPT_TYPE_ADD:
		dev->priv.rsc_cnt_info[rsc_type].count += 1;
		fallthrough;
	case CMR_RSC_CNT_OPT_TYPE_REF_ADD:
		dev->priv.rsc_cnt_info[rsc_type].manage_size += manage_size;
		dev->priv.rsc_cnt_info[rsc_type].buf_size += buf_size / PAGE_SIZE_4K;
		dev->priv.rsc_cnt_info[rsc_type].pbl_count += pbl_count;
		break;
	case CMR_RSC_CNT_OPT_TYPE_DEL:
		dev->priv.rsc_cnt_info[rsc_type].count -= 1;
		fallthrough;
	case CMR_RSC_CNT_OPT_TYPE_REF_DEL:
		dev->priv.rsc_cnt_info[rsc_type].manage_size -= manage_size;
		dev->priv.rsc_cnt_info[rsc_type].buf_size -= buf_size / PAGE_SIZE_4K;
		dev->priv.rsc_cnt_info[rsc_type].pbl_count -= pbl_count;
		break;
	default:
		break;
	}
	mutex_unlock(&dev->priv.rsc_cnt_mutex);
}
EXPORT_SYMBOL(drv_core_cmr_rsc_cnt_info_set);

STATIC INLINE VOID drv_core_get_current_time(S8 *buff, S32 buf_len)
{
	struct tm td;

#if defined(HAVE_TIME64_TO_TM)
	struct timespec64 tv;

	ktime_get_real_ts64(&tv);
	time64_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
	(VOID)snprintf(buff, buf_len, "%04ld-%02d-%02d;%02d:%02d:%02d.%09ld",
			td.tm_year + 1900ul,
			td.tm_mon + 1, td.tm_mday, td.tm_hour,
			td.tm_min, td.tm_sec,
			tv.tv_nsec);
#else
	struct timeval tv;

	do_gettimeofday(&tv);
	time_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
	(VOID)snprintf(buff, buf_len, "%04ld-%02d-%02d;%02d:%02d:%02d.%06ld",
			td.tm_year + 1900ul,
			td.tm_mon + 1, td.tm_mday, td.tm_hour,
			td.tm_min, td.tm_sec,
			tv.tv_usec);
#endif
}

void drv_core_rsc_full_add(struct shca_core_dev *dev,
							enum shca_debug_rsc_full_type rsc_type)
{
	mutex_lock(&dev->priv.rsc_cnt_mutex);

	dev->priv.rsc_full_record[rsc_type].rsc_full_cnt++;
	drv_core_get_current_time(dev->priv.rsc_full_record[rsc_type].full_time_last, SHCA_TIME_BUFF_SIZE);

	mutex_unlock(&dev->priv.rsc_cnt_mutex);
}
EXPORT_SYMBOL(drv_core_rsc_full_add);
