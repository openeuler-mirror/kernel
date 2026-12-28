// SPDX-License-Identifier: GPL-2.0-only

#include <linux/uaccess.h>
#include <linux/pci.h>
#include <linux/atomic.h>
#include "shca_types.h"
#include "shca_drv_log.h"
#include "shca_drv_core_fw.h"
#include "shca_drv_core_ifc.h"
#include "shca_drv_core_ioctl.h"
#include "shca_drv_core_cmd.h"
#include "shca_drv_traceid.h"

struct shca_drv_core_mgmt_info g_mgmt_info;

struct shca_drv_core_mgmt_info *drv_core_mgmt_info_get(void)
{
	return &g_mgmt_info;
}
EXPORT_SYMBOL(drv_core_mgmt_info_get);

void drv_core_mgmt_info_init(void)
{
	spin_lock_init(&drv_core_mgmt_info_get()->spin_lock_obj);
	INIT_LIST_HEAD(&drv_core_mgmt_info_get()->core_dev_list_head);

}

S32 drv_core_dev_list_add(struct shca_core_dev *core_dev)
{
	S32 ret = -ENODEV;
	struct list_head *pitem = NULL;

	if (core_dev == NULL)
		return ret;

	spin_lock(&drv_core_mgmt_info_get()->spin_lock_obj);
	list_for_each(pitem, &drv_core_mgmt_info_get()->core_dev_list_head) {
		if (pitem == &core_dev->list_item) {
			pitem = NULL;
			ret = -EEXIST;
			goto l_repeat_add;
		}
	}

	list_add(&core_dev->list_item, &drv_core_mgmt_info_get()->core_dev_list_head);
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "dev add list success\n");
	ret = 0;

l_repeat_add:
	spin_unlock(&drv_core_mgmt_info_get()->spin_lock_obj);
	if (pitem == NULL && core_dev != NULL)
		LOG_DEV_WARN(DEV_BDF(core_dev), "repeat add core_dev\n");
	return ret;
}

S32 drv_core_dev_list_del(struct shca_core_dev *core_dev)
{
	if (core_dev == NULL)
		return -SHCA_DRV_FAILED;

	spin_lock(&drv_core_mgmt_info_get()->spin_lock_obj);
	list_del(&core_dev->list_item);
	spin_unlock(&drv_core_mgmt_info_get()->spin_lock_obj);

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "del dev from list success\n");

	return 0;
}

struct shca_core_dev *drv_core_dev_lookup(struct shca_ioctl_sync_cmd *ioc)
{
	struct shca_core_dev *core_dev = NULL;
	struct list_head *pitem = NULL;

	spin_lock(&drv_core_mgmt_info_get()->spin_lock_obj);
	list_for_each(pitem, &drv_core_mgmt_info_get()->core_dev_list_head) {
		core_dev = list_entry(pitem, struct shca_core_dev, list_item);
		if ((core_dev->pdev->bus->number == ioc->bus) &&
			(pci_domain_nr(core_dev->pdev->bus) == ioc->domain) &&
			(SHCA_PCI_SLOT(core_dev->pdev->devfn) == ioc->deviceId) &&
			(SHCA_PCI_FUNC(core_dev->pdev->devfn) == ioc->func)) {
			spin_unlock(&drv_core_mgmt_info_get()->spin_lock_obj);
			return core_dev;
		}
	}

	spin_unlock(&drv_core_mgmt_info_get()->spin_lock_obj);
	return NULL;
}

STATIC S32 drv_core_ioctl_mgr_handle(struct shca_core_dev *core_dev,
	struct shca_ioctl_sync_cmd *ioc, U32 cmd)
{
	S32 ret;
	S32 in_len;
	S32 out_len;
	S32 req_in_len = ioc->len_req;
	S32 resp_out_len = ioc->len_resp;
	struct shca_ifc_cli_ioctl_in *in;
	struct shca_ifc_cli_ioctl_out *out;

	in_len = ioc->len_req + sizeof(struct shca_cmd_in_header);
	in = kzalloc(in_len, GFP_KERNEL);
	if (in == NULL) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc mem failed\n");
		ret = -ENOMEM;
		goto l_out;
	}

	if (cmd == SHCA_CMD_IOCTL_SYNC_CMD)
		in->in_header.opcode = SHCA_CMD_OP_IOCTL_CLI;
	else if (cmd == SHCA_CMD_IOCTL_PCIE_SCOPE_CMD)
		in->in_header.opcode = SHCA_CMD_OP_PCIE_SCOPE_FOM;

	ret = copy_from_user(in->req_load, (void __user *)ioc->addr_req, req_in_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "copy from user failed\n");
		goto free_in;
	}

	out_len = ioc->len_resp + sizeof(struct shca_cmd_out_header);
	out = kzalloc(out_len, GFP_KERNEL);
	if (out == NULL) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc mem failed\n");
		ret = -ENOMEM;
		goto free_in;
	}

	ret = shca_drv_core_cmd_exec(core_dev, in, in_len, out, out_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "cmd exec failed\n");
		goto free_out;
	}

	ret = copy_to_user((void __user *)ioc->addr_resp, out->resp_load, resp_out_len);
	if (ret)
		LOG_DEV_ERROR(DEV_BDF(core_dev), "copy to user failed\n");

free_out:
	kfree(out);

free_in:
	kfree(in);

l_out:

	return ret;
}

STATIC S32 drv_core_ioctl_capbility_pre_check(struct shca_core_dev *core_dev,
	struct shca_ioctl_sync_cmd *ioc)
{
	S32 ret = 0;

	if ((ioc->len_req > SHCA_CMD_IOCTL_LEN_MAX) || (ioc->len_resp > SHCA_CMD_IOCTL_LEN_MAX)) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ioctl req, (len_req %d or len_resp %d) > max limit %d\n",
			ioc->len_req, ioc->len_resp, SHCA_CMD_IOCTL_LEN_MAX);
		ret = -EINVAL;
		goto l_out;
	}

l_out:
	return ret;
}

STATIC S32 drv_core_ioctl_mgr_sync(ULong arg, U32 cmd)
{
	S32 ret = 0;
	struct shca_ioctl_sync_cmd *ioc;
	struct shca_core_dev *core_dev;
	struct shca_ioctl_sync_cmd __user *user_ioc =
		(struct shca_ioctl_sync_cmd __user *)arg;

	ioc = (struct shca_ioctl_sync_cmd *)memdup_user(
		(const void __user *)user_ioc, sizeof(*ioc));
	if (IS_ERR(ioc)) {
		LOG_DEV_ERROR(NULL, "ioctl memdup_user failed\n");
		return PTR_ERR(ioc);
	}

	drv_trace_id_set(ioc->trace_id);

	core_dev = drv_core_dev_lookup(ioc);
	if (core_dev == NULL) {
		LOG_DEV_ERROR(NULL, "couldn't find the core_dev of [%d:%d:%d:%d], trace_id:%llx\n",
			ioc->domain, ioc->bus, ioc->deviceId, ioc->func, ioc->trace_id);
		ret = -ENODEV;
		goto out;
	}

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "domain:%d, bus:%d, deviceId:%d, devfun:%d, trace_id:%llx\n",
		ioc->domain, ioc->bus, ioc->deviceId, ioc->func, ioc->trace_id);

	atomic_inc(&core_dev->refcnt);
	if (shca_drv_core_cmd_is_down(core_dev) == SHCA_TRUE) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "cmd is down\n");
		ret = -ENODEV;
		goto l_out_free_ioc;
	}

	if (down_interruptible(&core_dev->ioctl_sem)) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ioctl concurrency full\n");
		ret = -ERESTARTSYS;
		goto l_out_free_ioc;
	}

	ret = drv_core_ioctl_capbility_pre_check(core_dev, ioc);
	if (ret != 0) {
		ret = -EINVAL;
		goto l_out_up;
	}

	ret = drv_core_ioctl_mgr_handle(core_dev, ioc, cmd);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ioctl handle failed\n");
		ret = -EBUSY;
	}

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "ioctl end\n");

l_out_up:
	up(&core_dev->ioctl_sem);
l_out_free_ioc:
	atomic_dec(&core_dev->refcnt);
out:
	kfree(ioc);
	return ret;
}

long shca_ioctl_fops(struct file *file, U32 cmd, ULong arg)
{
	S32 ret = -ENOTTY;

	if (file == NULL || arg == 0)
		goto l_out;

	switch (cmd) {
	case SHCA_CMD_IOCTL_SYNC_CMD:
	case SHCA_CMD_IOCTL_PCIE_SCOPE_CMD:
		ret = drv_core_ioctl_mgr_sync(arg, cmd);
		break;
	default:
		break;
	}
l_out:
	return ret;
}
