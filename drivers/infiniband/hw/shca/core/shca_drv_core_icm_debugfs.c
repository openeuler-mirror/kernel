// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include "shca_drv_log.h"
#include "shca_driver.h"
#include "linux/uaccess.h"
#include "shca_drv_core_traceid.h"
#include "shca_drv_core_icm.h"
#include <linux/string.h>
#include "shca_ifc_fw.h"

#define SHCA_ICM_DEBUG_ONLY_READ           (0400)
#define SHCA_ICM_DEBUG_WRITE_AND_READ      (0600)
#define SHCA_ICM_DEBUG_READ_STR_LEN        (80)
#define SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN   (10)
#define SHCA_ICM_DEBUG_WRITE_IDX_STR_LEN   (11)
#define SHCA_ICM_DEBUG_READ_BITMAP_STR_LEN (15)
#define SHCA_ICM_DEBUG_WRITE_FPT_STR_LEN   (8)
#define SHCA_ICM_DEBUG_READ_FPT_PA_STR_LEN (20)

EXTERN S32 g_pbl_entry_buddy_order;
EXTERN S32 g_pbl_fpt_num;

STATIC ssize_t drv_core_icm_alloc_page_data_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	char icm_page_num[SHCA_ICM_DEBUG_READ_BITMAP_STR_LEN];
	ssize_t ret;

	if (dbg->icm_page_num == 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "num error\n");
		ret = -ENODATA;
		goto out;
	}
	ret = snprintf(icm_page_num, sizeof(icm_page_num), "%lld\n", dbg->icm_page_num);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}

	ret = simple_read_from_buffer(buf, count, pos, icm_page_num, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_alloc_page_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_icm_alloc_page_data_read,
};

STATIC ssize_t drv_core_icm_alloc_pages_data_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	char icm_pages_num[SHCA_ICM_DEBUG_READ_BITMAP_STR_LEN];
	ssize_t ret;

	if (dbg->icm_pages_num == 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "num error\n");
		ret = -ENODATA;
		goto out;
	}
	ret = snprintf(icm_pages_num, sizeof(icm_pages_num), "%lld\n", dbg->icm_pages_num);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}

	ret = simple_read_from_buffer(buf, count, pos, icm_pages_num, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_alloc_pages_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_icm_alloc_pages_data_read,
};

STATIC ssize_t drv_core_icm_qp_bitmap_data_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	ssize_t ret;
	char qp_num[SHCA_ICM_DEBUG_READ_BITMAP_STR_LEN];

	if (dbg->qp_num == 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "num error\n");
		ret = -ENODATA;
		goto out;
	}

	ret = snprintf(qp_num, sizeof(qp_num), "%d\n", dbg->qp_num);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, qp_num, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_qp_bitmap_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_icm_qp_bitmap_data_read,
};

STATIC ssize_t drv_core_icm_cq_bitmap_data_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	ssize_t ret;
	char cq_num[SHCA_ICM_DEBUG_READ_BITMAP_STR_LEN];

	if (dbg->cq_num == 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "num error\n");
		ret = -ENODATA;
		goto out;
	}
	ret = snprintf(cq_num, sizeof(cq_num), "%d\n", dbg->cq_num);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}

	ret = simple_read_from_buffer(buf, count, pos, cq_num, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_cq_bitmap_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_icm_cq_bitmap_data_read,
};

STATIC ssize_t drv_core_icm_mr_bitmap_data_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	ssize_t ret;
	char mr_num[SHCA_ICM_DEBUG_READ_BITMAP_STR_LEN];

	if (dbg->mr_num == 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "num error\n");
		ret = -ENODATA;
		goto out;
	}

	ret = snprintf(mr_num, sizeof(mr_num), "%d\n", dbg->mr_num);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}

	ret = simple_read_from_buffer(buf, count, pos, mr_num, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_mr_bitmap_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_icm_mr_bitmap_data_read,
};

STATIC ssize_t drv_core_icm_srq_bitmap_data_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	ssize_t ret;
	char srq_num[SHCA_ICM_DEBUG_READ_BITMAP_STR_LEN];

	if (dbg->srq_num == 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "num error\n");
		ret = -ENODATA;
		goto out;
	}

	ret = snprintf(srq_num, sizeof(srq_num), "%d\n", dbg->srq_num);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}

	ret = simple_read_from_buffer(buf, count, pos, srq_num, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_srq_bitmap_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.read	= drv_core_icm_srq_bitmap_data_read,
};

STATIC ssize_t drv_core_icm_context_fpt_paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;

	char fpt_index_str[SHCA_ICM_DEBUG_WRITE_FPT_STR_LEN] = {0};
	U32 fpt_index;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_FPT_STR_LEN) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->fpt_index = 0;
	if (copy_from_user(fpt_index_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	ret = sscanf(fpt_index_str, "%u", &fpt_index);
	if (ret != 1) {
		ret = -ENODATA;
		goto out;
	} else if (fpt_index >= SHCA_CONTEXT_FPT_NUM) {
		ret = -EDOM;
		goto out;
	}
	dbg->fpt_index = fpt_index;
	ret		   = count;
	*pos            = count;
out:
	return ret;

}
STATIC ssize_t drv_core_icm_context_fpt_paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev        = filp->private_data;
	U64 *context_fpt_paddr_image    = dev->priv.icm_page_info.context_fpt_paddr_image;
	struct shca_icm_debug *dbg       = &dev->priv.icm_page_info.icm_dbg;
	U32 fpt_index                    = dbg->fpt_index;
	char context_fpt_paddr[SHCA_ICM_DEBUG_READ_FPT_PA_STR_LEN];
	ssize_t ret;
	ret = snprintf(context_fpt_paddr, sizeof(context_fpt_paddr), "0x%llx\n", context_fpt_paddr_image[fpt_index]);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, context_fpt_paddr, ret);
out:
	return ret;

}

STATIC const struct file_operations icm_context_fpt_paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_fpt_paddr_write,
	.read	= drv_core_icm_context_fpt_paddr_read,
};
STATIC ssize_t drv_core_icm_pbl_fpt_paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;

	char fpt_index_str[SHCA_ICM_DEBUG_WRITE_FPT_STR_LEN] = {0};
	S32 fpt_index;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_FPT_STR_LEN) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->fpt_index = 0;
	if (copy_from_user(fpt_index_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	ret = sscanf(fpt_index_str, "%u", &fpt_index);
	if (ret != 1) {
		ret = -ENODATA;
		goto out;
	} else if (fpt_index >= g_pbl_fpt_num) {
		ret = -EDOM;
		goto out;
	}
	dbg->fpt_index = fpt_index;
	ret		   = count;
	*pos            = count;
out:
	return ret;

}
STATIC ssize_t drv_core_icm_pbl_fpt_paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	U64 *pbl_fpt_paddr_image    = dev->priv.icm_page_info.pbl_fpt_paddr_image;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	U32 fpt_index			   = dbg->fpt_index;
	char pbl_fpt_paddr[SHCA_ICM_DEBUG_READ_FPT_PA_STR_LEN];
	ssize_t ret;
	ret = snprintf(pbl_fpt_paddr, sizeof(pbl_fpt_paddr), "0x%llx\n", pbl_fpt_paddr_image[fpt_index]);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, pbl_fpt_paddr, ret);
out:
	return ret;

}

STATIC const struct file_operations icm_pbl_fpt_paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_pbl_fpt_paddr_write,
	.read	= drv_core_icm_pbl_fpt_paddr_read,
};
VOID drv_core_context_first_mode_get_index(struct shca_core_dev *core_dev, U32 type, U32 num, U32 *fpt_index)
{
	U64 liner_addr	= 0;
	shca_icm_context_num2lineraddr(core_dev, type, num, &liner_addr);
	*fpt_index = FPT_INDEX_GET(liner_addr);

}
VOID drv_core_context_second_mode_get_index(struct shca_core_dev *core_dev, U32 type, U32 num,
												U32 *fpt_index, U32 *spt_index)
{
	U64 liner_addr	= 0;
	shca_icm_context_num2lineraddr(core_dev, type, num, &liner_addr);
	*fpt_index = FPT_INDEX_GET(liner_addr);
	*spt_index = SPT_INDEX_GET(liner_addr);
}

STATIC ssize_t drv_core_icm_context_QP_num2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev    = filp->private_data;
	struct shca_icm_debug *dbg   = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN] = {0};
	S8 *p_hex                    = NULL;
	U32 num;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &num);
	} else {
		ret = kstrtouint(num_str, 10, &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (num > (1ul << SHCA_CAP_GEN(dev, log_max_qp))) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_context_QP_num2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev   = filp->private_data;
	struct shca_icm_debug *dbg  = &dev->priv.icm_page_info.icm_dbg;
	U32 num					    = dbg->component_num;
	enum shca_context_type type = SHCA_CONTEXT_TYPE_QP;
	u64 ctx_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret;
	shca_icm_context_num2paddr(dev, type, num, &ctx_paddr);
	if (dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		drv_core_context_first_mode_get_index(dev, type, num, &fpt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, ctx_paddr);
	} else {
		drv_core_context_second_mode_get_index(dev, type, num, &fpt_index, &spt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
		num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, spt_index, ctx_paddr);
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
out:
	return ret;
}

STATIC const struct file_operations icm_context_QP_num2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_QP_num2paddr_write,
	.read	= drv_core_icm_context_QP_num2paddr_read,
};

STATIC ssize_t drv_core_icm_context_CQ_num2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev    = filp->private_data;
	struct shca_icm_debug *dbg   = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN]      = {0};
	S8 *p_hex                    = NULL;
	U32 num;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &num);
	} else {
		ret = kstrtouint(num_str, 10, &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (num > (1ul << SHCA_CAP_GEN(dev, log_max_cq))) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_context_CQ_num2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev   = filp->private_data;
	struct shca_icm_debug *dbg  = &dev->priv.icm_page_info.icm_dbg;
	U32 num					    = dbg->component_num;
	enum shca_context_type type = SHCA_CONTEXT_TYPE_CQ;
	u64 ctx_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret;
	shca_icm_context_num2paddr(dev, type, num, &ctx_paddr);
	if (dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		drv_core_context_first_mode_get_index(dev, type, num, &fpt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u pa=0x%llx\n",
		num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, ctx_paddr);
	} else {
		drv_core_context_second_mode_get_index(dev, type, num, &fpt_index, &spt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
		num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, spt_index, ctx_paddr);
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_context_CQ_num2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_CQ_num2paddr_write,
	.read	= drv_core_icm_context_CQ_num2paddr_read,
};

STATIC ssize_t drv_core_icm_context_MR_num2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN]    = {0};
	S8 *p_hex                  = NULL;
	U32 num;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &num);
	} else {
		ret = kstrtouint(num_str, 10, &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (num > (1ul << SHCA_CAP_GEN(dev, log_max_mkey))) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_context_MR_num2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev   = filp->private_data;
	struct shca_icm_debug *dbg  = &dev->priv.icm_page_info.icm_dbg;
	U32 num					    = dbg->component_num;
	enum shca_context_type type = SHCA_CONTEXT_TYPE_MR;
	u64 ctx_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret;
	shca_icm_context_num2paddr(dev, type, num, &ctx_paddr);
	if (dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		drv_core_context_first_mode_get_index(dev, type, num, &fpt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u pa=0x%llx\n",
		num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, ctx_paddr);
	} else {
		drv_core_context_second_mode_get_index(dev, type, num, &fpt_index, &spt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
		num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, spt_index, ctx_paddr);
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_context_MR_num2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_MR_num2paddr_write,
	.read	= drv_core_icm_context_MR_num2paddr_read,
};

STATIC ssize_t drv_core_icm_context_SRQ_num2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN]    = {0};
	S8 *p_hex                  = NULL;
	U32 num;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->component_num = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &num);
	} else {
		ret = kstrtouint(num_str, 10, &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (num > (1ul << SHCA_CAP_GEN(dev, log_max_srq))) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_context_SRQ_num2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev   = filp->private_data;
	struct shca_icm_debug *dbg  = &dev->priv.icm_page_info.icm_dbg;
	U32 num					    = dbg->component_num;
	enum shca_context_type type = SHCA_CONTEXT_TYPE_SRQ;
	u64 ctx_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret;
	shca_icm_context_num2paddr(dev, type, num, &ctx_paddr);
	if (dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		drv_core_context_first_mode_get_index(dev, type, num, &fpt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u pa=0x%llx\n",
		num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, ctx_paddr);
	} else {
		drv_core_context_second_mode_get_index(dev, type, num, &fpt_index, &spt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, spt_index, ctx_paddr);
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_context_SRQ_num2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_SRQ_num2paddr_write,
	.read	= drv_core_icm_context_SRQ_num2paddr_read,
};

STATIC ssize_t drv_core_icm_pbl_index2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev       = filp->private_data;
	struct shca_icm_debug *dbg      = &dev->priv.icm_page_info.icm_dbg;
	S8 pbl_index_str[SHCA_ICM_DEBUG_WRITE_IDX_STR_LEN] = {0};
	S8 *p_hex                       = NULL;
	U32 pbl_index;

	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_IDX_STR_LEN) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->pbl_index = 0;
	if (copy_from_user(pbl_index_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(pbl_index_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &pbl_index);
	} else {
		ret = kstrtouint(pbl_index_str, 10, &pbl_index);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (pbl_index > (1ul << g_pbl_entry_buddy_order)*SHCA_PBL_ENTRY_PER_SEG) {
		ret = -EDOM;
		goto out;
	}
	dbg->pbl_index        = pbl_index;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_pbl_index2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	U64 pbl_index			   = dbg->pbl_index;
	U64 pbl_liner_addr;
	u64 pbl_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret                = 0;
	shca_icm_pbl_index2paddr(dev, pbl_index, &pbl_paddr);
	if (dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_SECOND) {
		pbl_liner_addr = pbl_index * SHCA_PBL_ENTRY_SIZE;
		fpt_index = FPT_INDEX_GET(pbl_liner_addr);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "idx=0x%llx mode=%u fpt index=%u pa=0x%llx\n",
			pbl_index, dev->priv.icm_page_info.icm_info.pbl_page_mode, fpt_index, pbl_paddr);
	} else if (dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		pbl_liner_addr = pbl_index * SHCA_PBL_ENTRY_SIZE;
		fpt_index = FPT_INDEX_GET(pbl_liner_addr);
		spt_index = SPT_INDEX_GET(pbl_liner_addr);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str),
			"idx=0x%llx mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
			pbl_index, dev->priv.icm_page_info.icm_info.pbl_page_mode, fpt_index, spt_index, pbl_paddr);
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_pbl_index2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_pbl_index2paddr_write,
	.read	= drv_core_icm_pbl_index2paddr_read,
};

STATIC ssize_t drv_core_icm_context_RESP_num2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN]    = {0};
	S8 *p_hex                  = NULL;
	U32 num;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->component_num = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &num);
	} else {
		ret = kstrtouint(num_str, 10, &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (num > (1ul << SHCA_CAP_GEN(dev, log_max_qp))) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_context_RESP_num2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev   = filp->private_data;
	struct shca_icm_debug *dbg  = &dev->priv.icm_page_info.icm_dbg;
	U32 num					    = dbg->component_num;
	enum shca_context_type type = SHCA_CONTEXT_TYPE_RESP;
	u64 ctx_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret;
	shca_icm_context_num2paddr(dev, type, num, &ctx_paddr);
	if (dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		drv_core_context_first_mode_get_index(dev, type, num, &fpt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, ctx_paddr);
	} else {
		drv_core_context_second_mode_get_index(dev, type, num, &fpt_index, &spt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, spt_index, ctx_paddr);
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_context_RESP_num2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_RESP_num2paddr_write,
	.read	= drv_core_icm_context_RESP_num2paddr_read,
};

STATIC ssize_t drv_core_icm_context_IRBK_num2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN]    = {0};
	S8 *p_hex                  = NULL;
	U32 num;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->component_num = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &num);
	} else {
		ret = kstrtouint(num_str, 10, &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (num > (1ul << SHCA_CAP_GEN(dev, log_max_qp))) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_context_IRBK_num2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev   = filp->private_data;
	struct shca_icm_debug *dbg  = &dev->priv.icm_page_info.icm_dbg;
	U32 num					    = dbg->component_num;
	enum shca_context_type type = SHCA_CONTEXT_TYPE_IRBK;
	u64 ctx_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret;
	shca_icm_context_num2paddr(dev, type, num, &ctx_paddr);
	if (dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		drv_core_context_first_mode_get_index(dev, type, num, &fpt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, ctx_paddr);
	} else {
		drv_core_context_second_mode_get_index(dev, type, num, &fpt_index, &spt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, spt_index, ctx_paddr);
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_context_IRBK_num2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_IRBK_num2paddr_write,
	.read	= drv_core_icm_context_IRBK_num2paddr_read,
};

STATIC ssize_t drv_core_icm_context_SSNT_num2paddr_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN]    = {0};
	S8 *p_hex                  = NULL;
	U32 num;
	ssize_t ret;

	if (count > SHCA_ICM_DEBUG_WRITE_NUM_STR_LEN) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->component_num = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = kstrtouint(p_hex, 16, &num);
	} else {
		ret = kstrtouint(num_str, 10, &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	} else if (num > (1ul << SHCA_CAP_GEN(dev, log_max_qp))) {
		ret = -EDOM;
		goto out;
	}
	dbg->component_num    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

STATIC ssize_t drv_core_icm_context_SSNT_num2paddr_read(struct file *filp, char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev   = filp->private_data;
	struct shca_icm_debug *dbg  = &dev->priv.icm_page_info.icm_dbg;
	U32 num					    = dbg->component_num;
	enum shca_context_type type = SHCA_CONTEXT_TYPE_SSNT;
	u64 ctx_paddr;
	U32 fpt_index;
	U32 spt_index;
	char mode_index_pa_str[SHCA_ICM_DEBUG_READ_STR_LEN];
	ssize_t ret;
	shca_icm_context_num2paddr(dev, type, num, &ctx_paddr);
	if (dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		drv_core_context_first_mode_get_index(dev, type, num, &fpt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, ctx_paddr);
	} else {
		drv_core_context_second_mode_get_index(dev, type, num, &fpt_index, &spt_index);
		ret = snprintf(mode_index_pa_str, sizeof(mode_index_pa_str), "num=%u mode=%u fpt index=%u spt index=%u pa=0x%llx\n",
			num, dev->priv.icm_page_info.icm_info.context_page_mode, fpt_index, spt_index, ctx_paddr);
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "snprintf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	ret = simple_read_from_buffer(buf, count, pos, mode_index_pa_str, ret);
out:
	return ret;
}

STATIC const struct file_operations icm_context_SSNT_num2paddr_fops = {
	.owner	= THIS_MODULE,
	.open	= simple_open,
	.write	= drv_core_icm_context_SSNT_num2paddr_write,
	.read	= drv_core_icm_context_SSNT_num2paddr_read,
};

STATIC ssize_t shca_core_drv_mem_write(struct file *filp, const char __user *buf, size_t count,
			 loff_t *pos)
{
	struct shca_core_dev *dev  = filp->private_data;
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;
	S8 num_str[20]    = {0};
	S8 *p_hex                  = NULL;
	U64 num;
	ssize_t ret = 0;

	if (count > 20) {
		ret = -ENOMEM;
		goto out;
	}
	dbg->paddr = 0;
	if (copy_from_user(num_str, buf, count)) {
		ret = -ENOMEM;
		goto out;
	}
	p_hex = strstr(num_str, "0x");
	if (p_hex != NULL) {
		p_hex = p_hex + strlen("0x");
		ret = sscanf(p_hex, "%llx", &num);
	}
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "sscanf str analyze error(ret:%zd)\n", ret);
		ret = -ENODATA;
		goto out;
	}
	dbg->paddr    = num;
	ret                   = count;
	*pos                  = count;
out:
	return ret;
}

static ssize_t shca_core_drv_mem_read(struct file *file, char __user *buf,
			size_t count, loff_t *ppos)
{
	struct shca_core_dev *core_dev   = file->private_data;
	struct shca_icm_debug *dbg  = &core_dev->priv.icm_page_info.icm_dbg;
	struct device *dev = core_dev->dev;
	phys_addr_t p = dbg->paddr;
	ssize_t ret = 0;
	S8 *addr_print = NULL;
	struct iommu_domain *domain;
	phys_addr_t phys = 0;
	void *vaddr = NULL;
	U32 *kernel_vaddr = NULL;
	U64 i = 0;
	U32 len = 0;

	pr_info("dbg paddr:0x%llx, p:0x%llx\n", dbg->paddr, p);
	domain = iommu_get_domain_for_dev(dev);
	if (!domain) {
		LOG_DEV_WARN(DEV_BDF(core_dev), "iommu_get_domain_for_dev error\n");
		phys = p;
	} else {
		phys = iommu_iova_to_phys(domain, p);
		if (!phys) {
			phys = p;
			LOG_DEV_WARN(DEV_BDF(core_dev), "iommu_iova_to_phys return 0.domain:0x%p,addr:0x%llx\n", domain, phys);
		}
	}
	vaddr = phys_to_virt(phys);
	pr_info("drv_core_dma_to_virt:vaddr:0x%p,domain:0x%p,addr:0x%llx\n", vaddr, domain, phys);
	kernel_vaddr = (U32 *)vaddr;

	addr_print = kzalloc(PHY_TO_VRIT_MEM, GFP_KERNEL);
	if (addr_print == NULL) {
		LOG_DEV_WARN(DEV_BDF(core_dev), "print mem alloc failed,print to dmesg\n");
		for (i = 0; i < ADDR_PRINT_NUM; i = i + 4) {
			pr_info("0x%llx: %08x %08x %08x %08x\n", (p + i * 4ull), kernel_vaddr[i],
					kernel_vaddr[i+1], kernel_vaddr[i+2], kernel_vaddr[i+3]);
		}
	} else {
		for (i = 0; i < ADDR_PRINT_NUM; i = i + 4) {
			len += sprintf(addr_print + len, "0x%llx: %08x %08x %08x %08x\n", (p + i * 4ull), kernel_vaddr[i],
				kernel_vaddr[i+1], kernel_vaddr[i+2], kernel_vaddr[i+3]);
		}
		ret = simple_read_from_buffer(buf, count, ppos, addr_print, len);
		kfree(addr_print);
	}
	return ret;
}

STATIC const struct file_operations mem_map_fops = {
	.owner	= THIS_MODULE,
	.open = simple_open,
	.read = shca_core_drv_mem_read,
	.write = shca_core_drv_mem_write,
};

void drv_core_icm_clean_debug_files(struct shca_core_dev *dev)
{
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;

	debugfs_remove_recursive(dbg->dbg_root);
	dbg->dbg_root = NULL;
}
EXPORT_SYMBOL(drv_core_icm_clean_debug_files);

void drv_core_icm_create_debugfs_files(struct shca_core_dev *dev)
{
	struct shca_icm_debug *dbg = &dev->priv.icm_page_info.icm_dbg;

	dbg->dbg_root = shca_debugfs_create_dir("ICM", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dbg->dbg_root)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "create ICM root debugfs dir fail.\n");
		goto end;
	}

	shca_debugfs_create_file("alloc_page_num", SHCA_ICM_DEBUG_ONLY_READ, dbg->dbg_root, dev,
		&icm_alloc_page_fops);
	shca_debugfs_create_file("alloc_pages_num", SHCA_ICM_DEBUG_ONLY_READ, dbg->dbg_root, dev,
		&icm_alloc_pages_fops);
	shca_debugfs_create_file("qp_num", SHCA_ICM_DEBUG_ONLY_READ, dbg->dbg_root, dev,
		&icm_qp_bitmap_fops);
	shca_debugfs_create_file("cq_num", SHCA_ICM_DEBUG_ONLY_READ, dbg->dbg_root, dev,
		&icm_cq_bitmap_fops);
	shca_debugfs_create_file("mr_num", SHCA_ICM_DEBUG_ONLY_READ, dbg->dbg_root, dev,
		&icm_mr_bitmap_fops);
	shca_debugfs_create_file("srq_num", SHCA_ICM_DEBUG_ONLY_READ, dbg->dbg_root, dev,
		&icm_srq_bitmap_fops);
	shca_debugfs_create_file("context_fpt_pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
		&icm_context_fpt_paddr_fops);
	shca_debugfs_create_file("pbl_fpt_pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
		&icm_pbl_fpt_paddr_fops);
	shca_debugfs_create_file("context_QP_num2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
	&icm_context_QP_num2paddr_fops);
	shca_debugfs_create_file("context_CQ_num2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
	&icm_context_CQ_num2paddr_fops);
	shca_debugfs_create_file("context_MR_num2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
	&icm_context_MR_num2paddr_fops);
	shca_debugfs_create_file("context_SRQ_num2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
	&icm_context_SRQ_num2paddr_fops);
	shca_debugfs_create_file("pbl_index2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
		&icm_pbl_index2paddr_fops);
	shca_debugfs_create_file("context_RESP_num2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
	&icm_context_RESP_num2paddr_fops);
	shca_debugfs_create_file("context_IRBK_num2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
	&icm_context_IRBK_num2paddr_fops);
	shca_debugfs_create_file("context_SSNT_num2pa", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
	&icm_context_SSNT_num2paddr_fops);
	shca_debugfs_create_file("addrphy_to_virt", SHCA_ICM_DEBUG_WRITE_AND_READ, dbg->dbg_root, dev,
		&mem_map_fops);
end:
	return;
}
EXPORT_SYMBOL(drv_core_icm_create_debugfs_files);
