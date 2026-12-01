// SPDX-License-Identifier: GPL-2.0-only

#include <linux/sysfs.h>
#include <linux/atomic.h>

#include "shca_drv_core_dump.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_log.h"
#include "shca_drv_traceid.h"
#include "shca_drv_core_traceid.h"

struct drv_core_fw_dump_attribute {
	struct attribute attr;
	ssize_t (*show)(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, char *buf);
	ssize_t (*store)(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, const char *buf, size_t count);
};

STATIC ssize_t drv_core_dump_core_switch_show(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, char *buf)
{
	S32 cmd_ret;
	S8 cmd_sub_ret;
	(void)attr;

	cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_CORE,
		FW_DUMP_CMD_TYPE_GET_SW_STAT, &cmd_sub_ret);
	if (!cmd_ret) {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "get fw core sw state success\n");
		cmd_ret = cmd_sub_ret;
	} else {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "get fw core sw state failed\n");
		return snprintf(buf, DUMP_SYSFS_BUF_LEN, "%s\n", "cmd_fail");
	}

	return snprintf(buf, DUMP_SYSFS_BUF_LEN, "%s\n", cmd_ret == FW_DUMP_CMD_RET_STAT_SW_OPEN ?
		"open" : "close");
}

STATIC ssize_t drv_core_dump_core_switch_store(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, const char *buf, size_t count)
{
	S8 cmd_sub_ret;
	S32 cmd_ret;
	S32 var;

	(void)attr;
	if (kstrtoint(buf, 0, &var))
		goto err;
	if (var != SHCA_FW_DUMP_SW_STAT_OFF && var != SHCA_FW_DUMP_SW_STAT_ON) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "core dump set switch is an error value %d\n", var);
		goto err;
	}

	if (var == SHCA_FW_DUMP_SW_STAT_OFF) {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "core dump set switch off\n");
		cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_CORE,
			FW_DUMP_CMD_TYPE_CLOSE_SW, &cmd_sub_ret);
		if (cmd_ret) {
			LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "core dump set switch cmd error\n");
			goto err;
		}
	} else {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "core dump set switch on\n");
		cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_CORE,
			FW_DUMP_CMD_TYPE_OPEN_SW, &cmd_sub_ret);
		if (cmd_ret) {
			LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "core dump set switch cmd error\n");
			goto err;
		}
	}

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "core dump set switch cmd finish: %d\n", var);

	return count;
err:
	return -EINVAL;
}

STATIC ssize_t drv_core_dump_log_switch_show(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, char *buf)
{
	S32 cmd_ret;
	S8 cmd_sub_ret;
	(void)attr;

	cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_LOG,
		FW_DUMP_CMD_TYPE_GET_SW_STAT, &cmd_sub_ret);
	if (!cmd_ret) {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "get fw log sw state success\n");
		cmd_ret = cmd_sub_ret;
	} else {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "get fw log sw state failed\n");
		return snprintf(buf, DUMP_SYSFS_BUF_LEN, "%s\n", "cmd_fail");
	}

	return snprintf(buf, DUMP_SYSFS_BUF_LEN, "%s\n", cmd_ret == FW_DUMP_CMD_RET_STAT_SW_OPEN ?
		"open" : "close");
}

STATIC ssize_t drv_core_dump_log_switch_store(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, const char *buf, size_t count)
{
	S8 cmd_sub_ret;
	S32 cmd_ret;
	S32 var;

	(void)attr;
	if (kstrtoint(buf, 0, &var))
		goto err;
	if (var != SHCA_FW_DUMP_SW_STAT_OFF && var != SHCA_FW_DUMP_SW_STAT_ON) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "log dump set switch is an error value %d\n", var);
		goto err;
	}

	if (var == SHCA_FW_DUMP_SW_STAT_OFF) {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "log dump set switch off\n");
		cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_LOG,
			FW_DUMP_CMD_TYPE_CLOSE_SW, &cmd_sub_ret);
		if (cmd_ret) {
			LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "log dump set switch cmd error\n");
			goto err;
		}
	} else {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "log dump set switch on\n");
		cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_LOG,
			FW_DUMP_CMD_TYPE_OPEN_SW, &cmd_sub_ret);
		if (cmd_ret) {
			LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "core dump set switch cmd error\n");
			goto err;
		}
	}

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "log dump set switch cmd finish: %d\n", var);

	return count;
err:
	return -EINVAL;
}

STATIC ssize_t drv_core_dump_core_run_show(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, char *buf)
{
	S32 ret;
	(void)attr;

	ret = drv_core_dump_sem_down_trylock(fw_dump, SHCA_FW_DUMP_TYPE_CORE);
	if (ret == SHCA_FW_DUMP_NO_RUNNING)
		drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_CORE);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "get core run stat finish\n");

	return snprintf(buf, DUMP_SYSFS_BUF_LEN, "%s\n", ret ? "running" : "no_running");
}

STATIC ssize_t drv_core_dump_core_run_store(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, const char *buf, size_t count)
{
	S32 var;
	S32 cmd_ret;
	S8 cmd_sub_ret = FW_DUMP_CMD_RET_STAT_DUMP_REQ_DUMPING;

	(void)attr;
	if (kstrtoint(buf, 0, &var))
		goto err;
	if (var != 1) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "core dump req is an error value %d\n", var);
		goto err;
	}

	if (drv_core_dump_sem_down_trylock(fw_dump, SHCA_FW_DUMP_TYPE_CORE) == SHCA_FW_DUMP_RUNNING) {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "core dump is running please wait\n");
		goto end;
	}
	drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_CORE);

	cmd_sub_ret = FW_DUMP_CMD_RET_STAT_FAIL;
	cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_CORE,
		FW_DUMP_CMD_TYPE_DUMP_REQ, &cmd_sub_ret);
	if (cmd_ret) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "core dump req cmd error:%s\n", dump_cmd_ret_to_str(cmd_sub_ret));
		goto err;
	}

end:
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "core dump req finish: %s\n", dump_cmd_ret_to_str(cmd_sub_ret));

	return count;
err:
	return -EINVAL;
}

STATIC ssize_t drv_core_dump_log_run_show(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, char *buf)
{
	S32 ret;
	(void)attr;

	ret = drv_core_dump_sem_down_trylock(fw_dump, SHCA_FW_DUMP_TYPE_LOG);
	if (ret == SHCA_FW_DUMP_NO_RUNNING)
		drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_LOG);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "get log run state finish\n");

	return snprintf(buf, DUMP_SYSFS_BUF_LEN, "%s\n", ret ? "running" : "no_running");
}

STATIC ssize_t drv_core_dump_log_run_store(struct drv_core_fw_dump *fw_dump,
		struct drv_core_fw_dump_attribute *attr, const char *buf, size_t count)
{
	S32 var;
	S32 cmd_ret;
	S8 cmd_sub_ret = FW_DUMP_CMD_RET_STAT_DUMP_REQ_DUMPING;

	(void)attr;
	if (kstrtoint(buf, 0, &var))
		goto err;
	if (var != 1) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "log dump req is an error value %d\n", var);
		goto err;
	}

	if (drv_core_dump_sem_down_trylock(fw_dump, SHCA_FW_DUMP_TYPE_LOG) == SHCA_FW_DUMP_RUNNING) {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "log dump is running please wait\n");
		goto err;
	}
	drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_LOG);

	cmd_sub_ret = FW_DUMP_CMD_RET_STAT_FAIL;
	cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_LOG,
		FW_DUMP_CMD_TYPE_DUMP_REQ, &cmd_sub_ret);
	if (cmd_ret) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "log dump req cmd error:%s\n", dump_cmd_ret_to_str(cmd_sub_ret));
		goto err;
	}

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "log dump req finish: %s\n", dump_cmd_ret_to_str(cmd_sub_ret));
	return count;
err:
	return -EINVAL;
}

STATIC ssize_t fw_core_dump_attr_show(struct kobject *kobj, struct attribute *attr, char *buf)
{
	struct drv_core_fw_dump_attribute *ca =
		container_of(attr, struct drv_core_fw_dump_attribute, attr);
	struct drv_core_fw_dump *cd = container_of(kobj, struct drv_core_fw_dump,
					dump_kobj[SHCA_FW_DUMP_TYPE_CORE]);

	if (!ca->show)
		return -EIO;

	return ca->show(cd, ca, buf);
}

STATIC ssize_t fw_core_dump_attr_store(struct kobject *kobj, struct attribute *attr,
		const char *buf, size_t size)
{
	struct drv_core_fw_dump_attribute *ca =
		container_of(attr, struct drv_core_fw_dump_attribute, attr);
	struct drv_core_fw_dump *cd = container_of(kobj, struct drv_core_fw_dump,
						dump_kobj[SHCA_FW_DUMP_TYPE_CORE]);

	if (!ca->store)
		return -EIO;

	return ca->store(cd, ca, buf, size);
}

STATIC ssize_t fw_log_dump_attr_show(struct kobject *kobj, struct attribute *attr, char *buf)
{
	struct drv_core_fw_dump_attribute *ca =
		container_of(attr, struct drv_core_fw_dump_attribute, attr);
	struct drv_core_fw_dump *cd = container_of(kobj, struct drv_core_fw_dump,
						dump_kobj[SHCA_FW_DUMP_TYPE_LOG]);

	if (!ca->show)
		return -EIO;

	return ca->show(cd, ca, buf);
}

STATIC ssize_t fw_log_dump_attr_store(struct kobject *kobj, struct attribute *attr,
		const char *buf, size_t size)
{
	struct drv_core_fw_dump_attribute *ca =
		container_of(attr, struct drv_core_fw_dump_attribute, attr);
	struct drv_core_fw_dump *cd = container_of(kobj, struct drv_core_fw_dump,
						dump_kobj[SHCA_FW_DUMP_TYPE_LOG]);

	if (!ca->store)
		return -EIO;

	return ca->store(cd, ca, buf, size);
}

static const struct sysfs_ops drv_core_fw_dump_sysfs_ops = {
	.show = fw_core_dump_attr_show,
	.store = fw_core_dump_attr_store,
};

static const struct sysfs_ops drv_log_fw_dump_sysfs_ops = {
	.show = fw_log_dump_attr_show,
	.store = fw_log_dump_attr_store,
};

#define DUMP_CACHE_ATTR(_name) struct drv_core_fw_dump_attribute fw_dump_attr_##_name = \
	__ATTR(_name, 0644, drv_core_##_name##_show, drv_core_##_name##_store)

DUMP_CACHE_ATTR(dump_core_switch);
DUMP_CACHE_ATTR(dump_log_switch);
DUMP_CACHE_ATTR(dump_core_run);
DUMP_CACHE_ATTR(dump_log_run);

STATIC struct attribute *fw_core_dump_default_attrs[] = {
	&fw_dump_attr_dump_core_switch.attr,
	&fw_dump_attr_dump_core_run.attr,
	NULL
};

STATIC struct attribute *fw_log_dump_default_attrs[] = {
	&fw_dump_attr_dump_log_switch.attr,
	&fw_dump_attr_dump_log_run.attr,
	NULL
};

#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
ATTRIBUTE_GROUPS(fw_core_dump_default);
ATTRIBUTE_GROUPS(fw_log_dump_default);
#endif

STATIC struct kobj_type fw_core_dump_type = {
	.sysfs_ops      = &drv_core_fw_dump_sysfs_ops,
#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
	.default_groups = fw_core_dump_default_groups
#else
	.default_attrs = fw_core_dump_default_attrs
#endif
};

STATIC struct kobj_type fw_log_dump_type = {
	.sysfs_ops      = &drv_log_fw_dump_sysfs_ops,
#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
	.default_groups = fw_log_dump_default_groups
#else
	.default_attrs = fw_log_dump_default_attrs
#endif
};

S32 drv_core_dump_sysfs_init(struct drv_core_fw_dump *fw_dump)
{
	S32 ret;
	struct shca_core_dev *dev = fw_dump->dev;
	struct device *class_dev = dev->dev;
	const char *dump_name[SHCA_FW_DUMP_TYPE_MAX] = {"core", "log"};

	fw_dump->kobj = kobject_create_and_add("fw_dump", &class_dev->kobj);
	if (!fw_dump->kobj) {
		ret = -ENOMEM;
		goto err_create;
	}

	ret = kobject_init_and_add(&fw_dump->dump_kobj[SHCA_FW_DUMP_TYPE_CORE], &fw_core_dump_type,
				fw_dump->kobj, "%s", dump_name[SHCA_FW_DUMP_TYPE_CORE]);
	if (ret) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(dev), "fw core dump create sysfs object error\n");
		goto err_fw_dump;
	}

	kobject_uevent(&fw_dump->dump_kobj[SHCA_FW_DUMP_TYPE_CORE], KOBJ_ADD);

	ret = kobject_init_and_add(&fw_dump->dump_kobj[SHCA_FW_DUMP_TYPE_LOG], &fw_log_dump_type,
				fw_dump->kobj, "%s", dump_name[SHCA_FW_DUMP_TYPE_LOG]);
	if (ret) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(dev), "fw log dump create sysfs object error\n");
		goto err_core_dump;
	}

	kobject_uevent(&fw_dump->dump_kobj[SHCA_FW_DUMP_TYPE_LOG], KOBJ_ADD);

	return 0;

err_core_dump:
	kobject_put(&fw_dump->dump_kobj[SHCA_FW_DUMP_TYPE_CORE]);

err_fw_dump:
	kobject_put(fw_dump->kobj);

err_create:
	return ret;
}

VOID drv_core_dump_sysfs_cleanup(struct drv_core_fw_dump *fw_dump)
{

	kobject_put(&fw_dump->dump_kobj[SHCA_FW_DUMP_TYPE_CORE]);
	kobject_put(&fw_dump->dump_kobj[SHCA_FW_DUMP_TYPE_LOG]);

	if (fw_dump->kobj)
		kobject_put(fw_dump->kobj);
}
