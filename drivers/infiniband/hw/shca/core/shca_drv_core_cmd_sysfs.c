// SPDX-License-Identifier: GPL-2.0-only

#include <linux/atomic.h>
#include <linux/sysfs.h>

#include "shca_types.h"
#include "shca_driver.h"
#include "shca_drv_core_cmd.h"

#define CMD_SYSFS_BUF_LEN 20

struct drv_core_cmd_cache_attribute {
	struct attribute attr;
	ssize_t (*show)(struct cmd_msg_cache *ch,
		struct drv_core_cmd_cache_attribute *ca, char *buf);
	ssize_t (*store)(struct cmd_msg_cache *ch,
		struct drv_core_cmd_cache_attribute *ca, const char *buf, size_t count);
};

STATIC ssize_t drv_core_cmd_free_show(struct cmd_msg_cache *ch, struct drv_core_cmd_cache_attribute *ca,
	char *buf)
{
	(void)ca;
	return snprintf(buf, CMD_SYSFS_BUF_LEN, "%d\n", ch->free);
}

STATIC ssize_t drv_core_cmd_num_ent_show(struct cmd_msg_cache *ch, struct drv_core_cmd_cache_attribute *ca,
	char *buf)
{
	(void)ca;
	return snprintf(buf, CMD_SYSFS_BUF_LEN, "%d\n", ch->num_ent);
}

STATIC ssize_t drv_core_cmd_num_ent_store(struct cmd_msg_cache *ch, struct drv_core_cmd_cache_attribute *ca,
	const char *buf, size_t count)
{
	struct shca_cmd_msg *msg;
	struct shca_cmd_msg *n;
	LIST_HEAD(remove_list);
	LIST_HEAD(add_list);
	S32 err = count;
	ULong flags;
	S32 add = 0;
	S32 remove;
	U32 var;
	S32 i;

	(void)ca;
	if (kstrtouint(buf, 0, &var))
		return -EINVAL;

	spin_lock_irqsave(&ch->lock, flags);
	if (var < ch->num_ent) {
		remove = ch->num_ent - var;
		for (i = 0; i < remove; i++) {
			if (!list_empty(&ch->head)) {
				msg = list_entry(ch->head.next, typeof(*msg), list);
				list_del(&msg->list);
				list_add(&msg->list, &remove_list);
				ch->free--;
				ch->num_ent--;
			} else {
				err = -EBUSY;
				break;
			}
		}
	} else if (var > ch->num_ent)
		add = var - ch->num_ent;
	spin_unlock_irqrestore(&ch->lock, flags);

	list_for_each_entry_safe(msg, n, &remove_list, list) {
		list_del(&msg->list);
		drv_core_free_cmd_msg(ch->dev, msg);
	}

	for (i = 0; i < add; i++) {
		msg = drv_core_alloc_cmd_msg(ch->dev, GFP_KERNEL, ch->max_inbox_size, 0);
		if (IS_ERR(msg)) {
			err = PTR_ERR(msg);
			if (i)
				pr_warn("cmd sysfs:could add only %d entries\n", i);
			break;
		}
		list_add(&msg->list, &add_list);
	}

	spin_lock_irqsave(&ch->lock, flags);
	list_for_each_entry_safe(msg, n, &add_list, list) {
		list_del(&msg->list);
		list_add_tail(&msg->list, &ch->head);
		ch->num_ent++;
		ch->free++;
		msg->parent = ch;
	}
	spin_unlock_irqrestore(&ch->lock, flags);

	return err;
}

STATIC ssize_t drv_core_cmd_miss_store(struct cmd_msg_cache *ch, struct drv_core_cmd_cache_attribute *ca,
	const char *buf, size_t count)
{
	ULong flags;
	U32 var;

	(void)ca;
	if (kstrtouint(buf, 0, &var))
		return -EINVAL;

	if (var) {
		pr_warn("cmd sysfs: you may only clear the miss value\n");
		return -EINVAL;
	}

	spin_lock_irqsave(&ch->lock, flags);
	ch->miss = 0;
	spin_unlock_irqrestore(&ch->lock, flags);

	return count;
}

STATIC ssize_t drv_core_cmd_miss_show(struct cmd_msg_cache *ch, struct drv_core_cmd_cache_attribute *ca,
	char *buf)
{
	(void)ca;
	return snprintf(buf, CMD_SYSFS_BUF_LEN, "%d\n", ch->miss);
}

STATIC ssize_t drv_core_cmd_total_commands_show(struct cmd_msg_cache *ch, struct drv_core_cmd_cache_attribute *ca,
	char *buf)
{
	(void)ca;
	return snprintf(buf, CMD_SYSFS_BUF_LEN, "%d\n", ch->total_commands);
}

STATIC ssize_t drv_core_cmd_total_commands_store(struct cmd_msg_cache *ch, struct drv_core_cmd_cache_attribute *ca,
	const char *buf, size_t count)
{
	ULong flags;
	U32 var;

	(void)ca;
	if (kstrtouint(buf, 0, &var))
		return -EINVAL;

	if (var) {
		pr_warn("cmd sysfs: you may only clear total_command value\n");
		return -EINVAL;
	}

	spin_lock_irqsave(&ch->lock, flags);
	ch->total_commands = 0;
	spin_unlock_irqrestore(&ch->lock, flags);

	return count;
}

STATIC ssize_t cmd_cache_attr_show(struct kobject *kobj, struct attribute *attr, char *buf)
{
	struct drv_core_cmd_cache_attribute *ca =
		container_of(attr, struct drv_core_cmd_cache_attribute, attr);
	struct cmd_msg_cache *ch = container_of(kobj, struct cmd_msg_cache, kobj);

	if (!ca->show)
		return -EIO;

	return ca->show(ch, ca, buf);
}

STATIC ssize_t cmd_cache_attr_store(struct kobject *kobj, struct attribute *attr, const char *buf, size_t size)
{
	struct drv_core_cmd_cache_attribute *ca =
		container_of(attr, struct drv_core_cmd_cache_attribute, attr);
	struct cmd_msg_cache *ch = container_of(kobj, struct cmd_msg_cache, kobj);

	if (!ca->store)
		return -EIO;

	return ca->store(ch, ca, buf, size);
}

STATIC ssize_t real_miss_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct pci_dev *pdev = container_of(dev, struct pci_dev, dev);
	struct shca_core_dev *cdev = pci_get_drvdata(pdev);
	(void)attr;

	return snprintf(buf, CMD_SYSFS_BUF_LEN, "%d\n", atomic_read(&cdev->cmd.real_miss));
}

STATIC ssize_t real_miss_store(struct device *dev, struct device_attribute *attr, const char *buf,
	size_t count)
{
	struct pci_dev *pdev = container_of(dev, struct pci_dev, dev);
	struct shca_core_dev *cdev = pci_get_drvdata(pdev);
	U32 var;

	(void)attr;
	if (kstrtouint(buf, 0, &var))
		return -EINVAL;

	if (var) {
		pr_warn("cmd sysfs:you may only clear thie value");
		return -EINVAL;
	}

	atomic_set(&cdev->cmd.real_miss, 0);

	return count;
}

static const struct sysfs_ops drv_core_cmd_cache_sysfs_ops = {
	.show = cmd_cache_attr_show,
	.store = cmd_cache_attr_store,
};

#define CMD_CACHE_ATTR(_name) struct drv_core_cmd_cache_attribute cmd_cache_attr_##_name = \
	__ATTR(_name, 0644, drv_core_cmd_##_name##_show, drv_core_cmd_##_name##_store)
#define CMD_CACHE_ATTR_RO(_name) struct drv_core_cmd_cache_attribute cmd_cache_attr_##_name = \
	__ATTR(_name, 0444, drv_core_cmd_##_name##_show, NULL)

CMD_CACHE_ATTR_RO(free);
CMD_CACHE_ATTR(num_ent);
CMD_CACHE_ATTR(miss);
CMD_CACHE_ATTR(total_commands);

struct cache_pdev_attr {
	struct attribute attr;
	struct shca_core_dev *dev;
	struct kobject kobj;
};

STATIC struct attribute *cmd_cache_default_attrs[] = {
	&cmd_cache_attr_free.attr,
	&cmd_cache_attr_num_ent.attr,
	&cmd_cache_attr_miss.attr,
	&cmd_cache_attr_total_commands.attr,
	NULL
};

#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
ATTRIBUTE_GROUPS(cmd_cache_default);
#endif

STATIC struct kobj_type cmd_cache_type = {
	.sysfs_ops      = &drv_core_cmd_cache_sysfs_ops,
#if defined(SHCA_HAVE_KOBJ_TYPE_DEFAULT_GROUPS)
	.default_groups = cmd_cache_default_groups
#else
	.default_attrs = cmd_cache_default_attrs
#endif
};

STATIC DEVICE_ATTR_RW(real_miss);

S32 drv_core_cmd_sysfs_init(struct shca_core_dev *dev)
{
	struct shca_cmd *cmd = &dev->cmd;
	struct cmd_msg_cache *cache = cmd->cache;
	struct cmd_msg_cache *ch;
	struct device *class_dev = dev->dev;
	S32 err;
	S32 i;

	cmd->kobj = kobject_create_and_add("commands_cache", &class_dev->kobj);
	if (!cmd->kobj) {
		err = -ENOMEM;
		goto err_create;
	}

	err = device_create_file(class_dev, &dev_attr_real_miss);
	if (err)
		goto err_rm;

	for (i = 0; i < SHCA_NUM_COMMAND_CACHES; i++) {
		ch = &cache[i];
		err = kobject_init_and_add(&ch->kobj, &cmd_cache_type,
			cmd->kobj, "%d", cmd_cache_ent_size[i]);
		if (err)
			goto err_put;
		ch->dev = dev;
		kobject_uevent(&ch->kobj, KOBJ_ADD);
	}

	return 0;
err_put:
	device_remove_file(class_dev, &dev_attr_real_miss);
	for (; i >= 0; i--) {
		ch = &cache[i];
		kobject_put(&ch->kobj);
	}
err_rm:
	kobject_put(cmd->kobj);
err_create:
	return err;
}

VOID drv_core_cmd_sysfs_cleanup(struct shca_core_dev *dev)
{
	struct device *class_dev = dev->dev;
	struct cmd_msg_cache *ch;
	S32 i;

	device_remove_file(class_dev, &dev_attr_real_miss);
	for (i = SHCA_NUM_COMMAND_CACHES-1; i >= 0; i--) {
		ch = &dev->cmd.cache[i];
		if (ch->dev)
			kobject_put(&ch->kobj);
	}
	if (dev->cmd.kobj) {
		kobject_put(dev->cmd.kobj);
		dev->cmd.kobj = NULL;
	}
}
