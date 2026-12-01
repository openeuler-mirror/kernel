// SPDX-License-Identifier: GPL-2.0-only

#ifdef SHCA_SUPPORT_INJECT

#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/bitmap.h>
#include "shca_drv_log.h"
#include "shca_driver.h"
#include "shca_drv_inject.h"
#include "shca_drv_core_inject_debugfs.h"

#define SHCA_INJECT_DEBUG_FILE_READ_AND_WRITE (0600)
#define SHCA_INJECT_DEBUG_FILE_READ_ONLY	  (0400)
#define SHCA_INJECT_DEBUG_FILE_WRITE_ONLY	  (0200)
#define INJECT_ARGV_COUNT_MAX				  (32)
#define INJECT_CMD_PARA_CONT1				  (1)
#define INJECT_CMD_PARA_CONT2				  (2)
#define INJECT_CMD_PARA_CONT3				  (3)
#define INJECT_CMD_PARA_CONT4				  (4)
#define INJECT_SHOW_ATTR					  (4)

STATIC BOOL inject_filter_mid(shca_injection_s *injection, CONST S8 *val)
{
	S32 mid	 = 0;
	BOOL ret = SHCA_FALSE;

	mid = (S32)simple_strtol(val, NULL, 0);
	if (mid < 0)
		goto end;

	ret = (BOOL)(mid == injection->mid);

end:
	return ret;
}

STATIC BOOL inject_filter_name(shca_injection_s *injection, CONST S8 *val)
{
	return (BOOL)(!strncmp(val, injection->inject_name.name, strlen(val)));
}

STATIC BOOL inject_filter_status(shca_injection_s *injection, CONST S8 *val)
{
	BOOL ret = SHCA_FALSE;

	if (!strncmp(val, "active", strlen(val)) && (injection->alive != 0)) {
		ret = SHCA_TRUE;
		goto end;
	}
	if (!strncmp(val, "deactive", strlen(val)) && (injection->alive == 0))
		ret = SHCA_TRUE;

end:
	return ret;
}

STATIC VOID inject_fmt_item(shca_injection_s *injection,
							struct inject_custom_show_rsp *rsp)
{
	rsp->mid = injection->mid;
	memcpy(rsp->name, injection->inject_name.name,
		   strlen(injection->inject_name.name));
	rsp->alive = injection->alive;
	rsp->type  = injection->type;
	if (rsp->alive == 0 || injection->user_data[0] == '\0') {
		rsp->usr_data[0] = '\0';
	} else {
		memcpy(rsp->usr_data, injection->user_data,
			   strlen(injection->user_data));
	}
}

S32 split_command(S8 *cmd, S32 *argc, S8 *argv[])
{
	S32 ret	  = 0;
	S8 *token = NULL;

	cmd[strlen(cmd) - 1] = '\0';
	token				 = strsep(&cmd, " ");
	while (token != NULL) {
		if (*argc >= INJECT_ARGV_COUNT_MAX) {
			ret = -EINVAL;
			CMR_LOG_WARN(NULL, "too many arguments: '%s'\n", token);
			goto end;
		}

		argv[*argc] = token;

		token = strsep(&cmd, " ");
		(*argc)++;
	}

end:
	return ret;
}

STATIC S8 *inject_type_n2p(inject_type_e type)
{
	S32 ret							 = SHCA_FALSE;
	static S8 *str[INJECT_TYPE_BUTT] = {"callback", "pause", "abort", "reset"};

	if (type >= INJECT_TYPE_BUTT)
		ret = SHCA_TRUE;
	return ret ? "-" : str[type];
}

STATIC inject_type_e inject_type_p2n(S8 *type)
{
	S8 *str[INJECT_TYPE_BUTT] = {"callback", "pause", "abort", "reset"};
	inject_type_e e			  = INJECT_TYPE_CALLBACK;

	for (; e < INJECT_TYPE_BUTT; e++) {
		if (!strcasecmp(str[e], type))
			break;
	}
	return e;
}

STATIC ssize_t drv_core_inject_deactive_write(struct file *filp,
											  CONST S8 __user *buf,
											  size_t count, loff_t *off)
{
	ssize_t ret						= 0;
	S8 cmd[INJECT_CMD_MAX_LEN]		= {0};
	S32 argc						= 0;
	S8 *argv[INJECT_ARGV_COUNT_MAX] = {0};
	struct shca_core_dev *dev;
	shca_injection_s *injection;
	size_t field_len = 0;

	if (*off != 0)
		goto end;

	if (count > INJECT_CMD_MAX_LEN) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(NULL, "Cmd exceeded length limit\n");
		goto end;
	}

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "dev find fail\n");
		goto end;
	}
	mutex_lock(&dev->priv.inject_dbg.dbg_lock);

	if (copy_from_user(cmd, buf, count)) {
		ret = -EFAULT;
		CMR_LOG_ERROR(DEV_BDF(dev), "Cmd copy from user fail\n");
		goto end_unlock;
	}
	CMR_LOG_DEBUG(DEV_BDF(dev), "Request command :%s\n", cmd);

	argc = 0;
	memset(argv, 0, SIZEOF(*argv) * INJECT_ARGV_COUNT_MAX);
	ret = split_command(cmd, &argc, argv);
	if (ret)
		goto end_unlock;

	if (argc != INJECT_CMD_PARA_CONT1) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev), "InjectDeactive invalid param nums\n");
		goto end_unlock;
	}

	field_len = strlen(argv[0]);
	if (field_len > INJECT_NAME_MAX_LEN - 1) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "InjectActive name exceed max len:%u\n",
				  INJECT_NAME_MAX_LEN - 1);
		goto end_unlock;
	}

	injection = inject_find(dev, argv[0]);
	if (injection == NULL) {
		ret = -ENOENT;
		CMR_LOG_ERROR(DEV_BDF(dev), "Find inject fail\n");
		goto end_unlock;
	}

	inject_lock(injection);
	injection->alive = 0;
	inject_unlock(injection);

end_unlock:
	mutex_unlock(&dev->priv.inject_dbg.dbg_lock);

end:
	ret = ret ? ret : (ssize_t)count;
	return ret;
}

STATIC const struct file_operations inject_deactive_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_inject_deactive_write,
};

STATIC ssize_t drv_core_inject_active_write(struct file *filp,
											CONST S8 __user *buf, size_t count,
											loff_t *off)
{
	ssize_t ret						= 0;
	S8 cmd[INJECT_CMD_MAX_LEN]		= {0};
	S32 argc						= 0;
	S8 *argv[INJECT_ARGV_COUNT_MAX] = {0};
	struct shca_core_dev *dev;
	S8 *attr = NULL;
	shca_injection_s *injection;
	shca_injection_s tmp;
	size_t field_len					   = 0;
	S32 i								   = 0;
	S8 *inject_active_in[INJECT_SHOW_ATTR] = {"type=", "alive=", "userData="};
	S8 *after							   = NULL;

	if (*off != 0)
		goto end;

	if (count > INJECT_CMD_MAX_LEN) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(NULL, "Cmd exceeded length limit\n");
		goto end;
	}

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "dev find fail\n");
		goto end;
	}
	mutex_lock(&dev->priv.inject_dbg.dbg_lock);

	if (copy_from_user(cmd, buf, count)) {
		ret = -EFAULT;
		CMR_LOG_ERROR(DEV_BDF(dev), "Cmd copy from user fail\n");
		goto end_unlock;
	}
	CMR_LOG_DEBUG(DEV_BDF(dev), "Request command :%s\n", cmd);

	argc = 0;
	memset(argv, 0, SIZEOF(*argv) * INJECT_ARGV_COUNT_MAX);
	ret = split_command(cmd, &argc, argv);
	if (ret)
		goto end_unlock;

	if (argc < INJECT_CMD_PARA_CONT1 || argc > INJECT_CMD_PARA_CONT4) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev), "InjectActive invalid param nums\n");
		goto end_unlock;
	}

	field_len = strlen(argv[0]);
	if (field_len > INJECT_NAME_MAX_LEN - 1) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "InjectActive name exceed max len:%u\n",
				  INJECT_NAME_MAX_LEN - 1);
		goto end_unlock;
	}
	memset(&tmp, 0, sizeof(tmp));

	injection = inject_find(dev, argv[0]);
	if (injection == NULL) {
		ret = -ENOENT;
		CMR_LOG_ERROR(DEV_BDF(dev), "Find inject fail\n");
		goto end_unlock;
	}
	tmp.inject_name.name = injection->inject_name.name;

	for (i = 0; i < argc; i++) {
		if (!strncmp(argv[i], inject_active_in[0],
					 strlen(inject_active_in[0]))) {
			attr = strstr(argv[i], inject_active_in[0]) +
				   strlen(inject_active_in[0]);
			tmp.type = inject_type_p2n(attr);
		} else if (!strncmp(argv[i], inject_active_in[1],
							strlen(inject_active_in[1]))) {
			attr = strstr(argv[i], inject_active_in[1]) +
				   strlen(inject_active_in[1]);
			tmp.alive = (S32)simple_strtol(attr, &after, 0);
		} else if (!strncmp(argv[i], inject_active_in[2],
							strlen(inject_active_in[2]))) {
			attr = strstr(argv[i], inject_active_in[2]) +
				   strlen(inject_active_in[2]);
			field_len = strlen(attr);
			if (field_len > INJECT_USR_DATA_LEN - 1) {
				ret = -ENOMEM;
				CMR_LOG_ERROR(DEV_BDF(dev), "InjectActive User data exceed max len:%u\n",
						  INJECT_USR_DATA_LEN - 1);
				goto end_unlock;
			}
			memcpy(tmp.user_data, attr, field_len);
		}
	}

	inject_fill(&tmp, injection);

end_unlock:
	mutex_unlock(&dev->priv.inject_dbg.dbg_lock);

end:
	ret = ret ? ret : (ssize_t)count;
	return ret;
}

STATIC const struct file_operations inject_active_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = drv_core_inject_active_write,
};

STATIC ssize_t drv_core_inject_count_read(struct file *filp, S8 __user *buf,
										  size_t count, loff_t *off)
{
	ssize_t ret	  = 0;
	U32 len_total = 0;
	S8 *rsp		  = NULL;
	S8 *rsp_end;
	struct shca_core_dev *dev;

	if (*off != 0)
		goto end;

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "dev find fail\n");
		goto end;
	}
	mutex_lock(&dev->priv.inject_dbg.dbg_lock);

	rsp = kzalloc(SIZEOF(S8) * INJECT_SNPRINTF_LEN_MAX, GFP_KERNEL);
	if (!rsp) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "Inject rsp kmalloc fail\n");
		goto end_unlock;
	}
	rsp_end = rsp;

	INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "Inject Count: %d\n",
						  inject_count(dev));

	ret = simple_read_from_buffer(buf, count, off, rsp, (ssize_t)len_total);
	if (ret < 0)
		CMR_LOG_ERROR(DEV_BDF(dev), "simple read error %zu\n", ret);

	kfree(rsp);
	rsp = NULL;

end_unlock:
	mutex_unlock(&dev->priv.inject_dbg.dbg_lock);

end:
	return ret;
}

STATIC const struct file_operations inject_count_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.read  = drv_core_inject_count_read,
};

STATIC ssize_t drv_core_inject_show_read(struct file *filp, S8 __user *buf,
										 size_t count, loff_t *off)
{
	BOOL(*filter)(shca_injection_s *injection, CONST S8 *val) = NULL;
	ssize_t ret						= 0;
	U32 len_total					= 0;
	S32 argc						= 0;
	S8 *argv[INJECT_ARGV_COUNT_MAX] = {0};
	S8 *cmd;
	S8 *rsp = NULL;
	S8 *rsp_end;
	struct shca_core_dev *dev;
	U32 inject_count		  = 0;
	S8 *attr				  = NULL;
	struct inject_custom_show_rsp inject_rsp;
	struct list_head *pos = NULL;
	shca_injection_s *injection;
	S8 *inject_show_in[INJECT_SHOW_ATTR] = {"all", "mid=", "name=", "status="};
	S8 *inject_info_format[INJECT_MAX_ATTR] = {"MID",	"Name", "Status",
											   "Alive", "Type", "UserData"};

	if (*off != 0)
		goto end;

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "dev find fail\n");
		goto end;
	}
	mutex_lock(&dev->priv.inject_dbg.dbg_lock);

	cmd = dev->priv.inject_dbg.inject_cmd;
	CMR_LOG_DEBUG(DEV_BDF(dev), "Request command :%s\n", cmd);

	rsp = kzalloc(SIZEOF(S8) * INJECT_SNPRINTF_LEN_MAX, GFP_KERNEL);
	if (!rsp) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "Inject rsp kmalloc fail\n");
		goto end_unlock;
	}
	rsp_end = rsp;

	argc = 0;
	memset(argv, 0, SIZEOF(*argv) * INJECT_ARGV_COUNT_MAX);
	ret = split_command(cmd, &argc, argv);
	if (ret)
		goto end_kfree;

	if (argc != INJECT_CMD_PARA_CONT1) {
		INJECT_DEBUG_SNPRINTF(rsp_end, len_total,
							  "InjectShow invalid param nums\n");
		goto end_kfree;
	}

	if (!strncmp(argv[0], inject_show_in[1], strlen(inject_show_in[1]))) {
		filter = inject_filter_mid;
		attr   = strstr(argv[0], inject_show_in[1]) + strlen(inject_show_in[1]);
	} else if (!strncmp(argv[0], inject_show_in[2],
						strlen(inject_show_in[2]))) {
		filter = inject_filter_name;
		attr   = strstr(argv[0], inject_show_in[2]) + strlen(inject_show_in[2]);
	} else if (!strncmp(argv[0], inject_show_in[3],
						strlen(inject_show_in[3]))) {
		filter = inject_filter_status;
		attr   = strstr(argv[0], inject_show_in[3]) + strlen(inject_show_in[3]);
	} else if (strncmp(argv[0], inject_show_in[0], strlen(inject_show_in[0]))) {
		INJECT_DEBUG_SNPRINTF(rsp_end, len_total,
							  "InjectShow invalid param str %s\n", argv[0]);
		goto end_kfree;
	}

	mutex_lock(&dev->priv.inject_mem.list_lock);
	list_for_each(pos, &dev->priv.inject_mem.g_inject_list) {
		injection = list_entry(pos, shca_injection_s, list_node);
		if (filter == NULL || filter(injection, attr)) {
			memset(&inject_rsp, 0, SIZEOF(inject_rsp));
			inject_fmt_item(injection, &inject_rsp);
			INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "<inject %d>:\n",
								  inject_count);
			INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "%s:\t\t%u\n",
								  inject_info_format[0], inject_rsp.mid);
			INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "%s:\t\t%s\n",
								  inject_info_format[1], inject_rsp.name);
			INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "%s:\t\t%s\n",
								  inject_info_format[2],
								  inject_rsp.alive ? "Active" : "Deactive");
			INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "%s:\t\t%d\n",
								  inject_info_format[3], inject_rsp.alive);
			INJECT_DEBUG_SNPRINTF(
				rsp_end, len_total, "%s:\t\t%s\n", inject_info_format[4],
				inject_rsp.alive ? inject_type_n2p(inject_rsp.type) : "-");
			INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "%s:\t%s\n",
								  inject_info_format[5], inject_rsp.usr_data);
			inject_count++;
		}
	}
	INJECT_DEBUG_SNPRINTF(rsp_end, len_total, "InjectCounts %u\n",
						  inject_count);
	mutex_unlock(&dev->priv.inject_mem.list_lock);

end_kfree:
	ret = simple_read_from_buffer(buf, count, off, rsp, (ssize_t)len_total);
	if (ret < 0)
		CMR_LOG_WARN(NULL, "simple read error %zu\n", ret);

	kfree(rsp);
	rsp = NULL;

end_unlock:
	mutex_unlock(&dev->priv.inject_dbg.dbg_lock);

end:
	return ret;
}

STATIC ssize_t drv_core_inject_show_write(struct file *filp,
										  CONST S8 __user *buf, size_t count,
										  loff_t *off)
{
	ssize_t ret				  = 0;
	S8 *show_cmd			  = NULL;
	struct shca_core_dev *dev = NULL;

	if (*off != 0)
		goto end;

	dev = filp->private_data;
	if (!dev) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "dev find fail\n");
		goto end;
	}
	mutex_lock(&dev->priv.inject_dbg.dbg_lock);

	show_cmd = dev->priv.inject_dbg.inject_cmd;
	memset(show_cmd, 0, sizeof(S8) * INJECT_CMD_MAX_LEN);

	if (count > INJECT_CMD_MAX_LEN) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "Cmd exceeded length limit\n");
		goto end_unlock;
	}

	if (copy_from_user(show_cmd, buf, count)) {
		ret = -EFAULT;
		CMR_LOG_ERROR(DEV_BDF(dev), "Cmd copy from user fail\n");
		goto end_unlock;
	}
	CMR_LOG_DEBUG(DEV_BDF(dev), "Request command :%s\n", show_cmd);

end_unlock:
	mutex_unlock(&dev->priv.inject_dbg.dbg_lock);
	ret = ret ? ret : (ssize_t)count;

end:
	return ret;
}

STATIC const struct file_operations inject_show_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.read  = drv_core_inject_show_read,
	.write = drv_core_inject_show_write,
};

VOID drv_core_inject_clean_debug_files(struct shca_core_dev *dev)
{
	struct shca_inject_debug *dbg_node = NULL;

	dbg_node = &dev->priv.inject_dbg;
	debugfs_remove_recursive(dbg_node->dbg_root);
	dbg_node->dbg_root = NULL;
	mutex_destroy(&dbg_node->dbg_lock);
}
EXPORT_SYMBOL(drv_core_inject_clean_debug_files);

VOID drv_core_inject_create_debugfs_files(struct shca_core_dev *dev)
{
	struct shca_inject_debug *dbg_node = NULL;

	dbg_node		   = &dev->priv.inject_dbg;

	dbg_node->dbg_root = shca_debugfs_create_dir("inject", shca_drv_debugfs_get_dev_root(dev));
	if (IS_ERR_OR_NULL(dbg_node->dbg_root)) {
		CMR_LOG_ERROR(DEV_BDF(dev), "Create debugfs dir fail.\n");
		goto end;
	}

	shca_debugfs_create_file("inject_show", SHCA_INJECT_DEBUG_FILE_READ_AND_WRITE,
						dbg_node->dbg_root, dev, &inject_show_fops);
	shca_debugfs_create_file("inject_count", SHCA_INJECT_DEBUG_FILE_READ_ONLY,
						dbg_node->dbg_root, dev, &inject_count_fops);
	shca_debugfs_create_file("inject_active", SHCA_INJECT_DEBUG_FILE_WRITE_ONLY,
						dbg_node->dbg_root, dev, &inject_active_fops);
	shca_debugfs_create_file("inject_deactive", SHCA_INJECT_DEBUG_FILE_WRITE_ONLY,
						dbg_node->dbg_root, dev, &inject_deactive_fops);

	mutex_init(&dbg_node->dbg_lock);

end:
	return;
}
EXPORT_SYMBOL(drv_core_inject_create_debugfs_files);

#endif
