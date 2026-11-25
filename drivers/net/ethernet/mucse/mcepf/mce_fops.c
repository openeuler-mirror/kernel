// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#include <linux/mm.h>
#include <linux/dma-mapping.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <asm/cacheflush.h>
#include "mce.h"
#include "mce_dcbnl.h"
#include "mce_dcb.h"
#include "mce_lib.h"
#include "mce_fwchnl.h"
#include "ioctl.h"
#include "mce_base.h"
#include "mce_n20/mce_hw_n20.h"

static DEFINE_MUTEX(mce_cdev_table_lock);
static struct mce_cdev_ctx *mce_cdev_table[MAX_MCE_DEVICES];

static void mce_cdev_ctx_release(struct kref *ref)
{
	struct mce_cdev_ctx *ctx =
		container_of(ref, struct mce_cdev_ctx, ref);

	if (ctx->dma_buf)
		dma_free_coherent(ctx->dma_dev, ctx->dma_size,
				  ctx->dma_buf, ctx->dma_phy);
	put_device(ctx->dma_dev);
	kfree(ctx);
}

static struct mce_cdev_ctx *mce_cdev_ctx_get(unsigned int minor)
{
	struct mce_cdev_ctx *ctx = NULL;

	if (minor >= MAX_MCE_DEVICES)
		return NULL;

	mutex_lock(&mce_cdev_table_lock);
	ctx = mce_cdev_table[minor];
	if (ctx)
		kref_get(&ctx->ref);
	mutex_unlock(&mce_cdev_table_lock);

	return ctx;
}

static void mce_cdev_ctx_put(struct mce_cdev_ctx *ctx)
{
	kref_put(&ctx->ref, mce_cdev_ctx_release);
}

int mce_cdev_register(struct mce_pf *pf, struct class *class, dev_t devt,
		      int index)
{
	struct mce_cdev_ctx *ctx;
	struct device *dev;
	int ret;

	if (index < 0 || index >= MAX_MCE_DEVICES)
		return -EINVAL;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	kref_init(&ctx->ref);
	init_rwsem(&ctx->op_sem);
	spin_lock_init(&ctx->state_lock);
	mutex_init(&ctx->dma_lock);
	atomic_set(&ctx->dma_map_count, 0);
	ctx->pf = pf;
	ctx->index = index;
	ctx->dma_dev = get_device(&pf->pdev->dev);

	ctx->cdev = cdev_alloc();
	if (!ctx->cdev) {
		ret = -ENOMEM;
		goto err_ctx;
	}
	ctx->cdev->owner = THIS_MODULE;
	ctx->cdev->ops = &mce_fops;

	mutex_lock(&mce_cdev_table_lock);
	if (mce_cdev_table[index]) {
		mutex_unlock(&mce_cdev_table_lock);
		ret = -EBUSY;
		goto err_cdev;
	}
	mce_cdev_table[index] = ctx;
	mutex_unlock(&mce_cdev_table_lock);

	ret = cdev_add(ctx->cdev, devt, 1);
	if (ret)
		goto err_table;

	dev = device_create(class, NULL, devt, NULL, "%s", pf->name);
	if (IS_ERR(dev)) {
		ret = PTR_ERR(dev);
		goto err_added;
	}

	pf->cdev_ctx = ctx;
	return 0;

err_added:
	cdev_del(ctx->cdev);
	ctx->cdev = NULL;
err_table:
	if (ctx->cdev) {
		kobject_put(&ctx->cdev->kobj);
		ctx->cdev = NULL;
	}
	mutex_lock(&mce_cdev_table_lock);
	if (mce_cdev_table[index] == ctx)
		mce_cdev_table[index] = NULL;
	mutex_unlock(&mce_cdev_table_lock);
	down_write(&ctx->op_sem);
	ctx->open_inhibit = true;
	ctx->pf = NULL;
	up_write(&ctx->op_sem);
	mce_cdev_ctx_put(ctx);
	return ret;

err_cdev:
	kobject_put(&ctx->cdev->kobj);
	ctx->cdev = NULL;
err_ctx:
	ctx->pf = NULL;
	mce_cdev_ctx_put(ctx);
	return ret;
}

void mce_cdev_unregister(struct mce_pf *pf, struct class *class, dev_t devt)
{
	struct mce_cdev_ctx *ctx = pf->cdev_ctx;

	if (!ctx)
		return;

	/* Prevent new opens before invalidating the PF pointer. */
	mutex_lock(&mce_cdev_table_lock);
	if (mce_cdev_table[ctx->index] == ctx)
		mce_cdev_table[ctx->index] = NULL;
	mutex_unlock(&mce_cdev_table_lock);

	/*
	 * Wait for in-flight ioctl/mmap operations to leave, then disconnect
	 * existing file descriptors from PF state before the PF is freed.
	 */
	down_write(&ctx->op_sem);
	ctx->open_inhibit = true;
	ctx->pf = NULL;
	mutex_lock(&ctx->dma_lock);
	if (ctx->dma_buf && !atomic_read(&ctx->dma_map_count)) {
		dma_free_coherent(ctx->dma_dev, ctx->dma_size,
				  ctx->dma_buf, ctx->dma_phy);
		ctx->dma_buf = NULL;
		ctx->dma_size = 0;
	}
	mutex_unlock(&ctx->dma_lock);
	up_write(&ctx->op_sem);

	device_destroy(class, devt);
	if (ctx->cdev) {
		cdev_del(ctx->cdev);
		ctx->cdev = NULL;
	}

	pf->cdev_ctx = NULL;
	mce_cdev_ctx_put(ctx);
}

static void mce_cdev_dma_vma_open(struct vm_area_struct *vma)
{
	struct mce_cdev_ctx *ctx = vma->vm_private_data;

	kref_get(&ctx->ref);
	atomic_inc(&ctx->dma_map_count);
}

static void mce_cdev_dma_vma_close(struct vm_area_struct *vma)
{
	struct mce_cdev_ctx *ctx = vma->vm_private_data;

	atomic_dec(&ctx->dma_map_count);
	mce_cdev_ctx_put(ctx);
}

static const struct vm_operations_struct mce_cdev_dma_vm_ops = {
	.open = mce_cdev_dma_vma_open,
	.close = mce_cdev_dma_vma_close,
};

static int mce_cdev_mmap(struct file *filp, struct vm_area_struct *vma)
{
	unsigned long offset = vma->vm_pgoff << PAGE_SHIFT;
	long size = vma->vm_end - vma->vm_start;
	struct mce_cdev_ctx *ctx = filp->private_data;
	struct mce_pf *pf;
	int ret = 0;

	if (!ctx)
		return -ENODEV;

	down_read(&ctx->op_sem);
	pf = ctx->pf;
	if (!pf || test_bit(MCE_REMOVED, pf->state)) {
		ret = -ENODEV;
		goto out;
	}

	logd(LOG_CDEV, "%s: pgoff:%lu offset:%lu sz:%lu\n", __func__,
	     vma->vm_pgoff, offset, size);

	mutex_lock(&ctx->dma_lock);
	if (!ctx->dma_buf) {
		ret = -EINVAL;
		goto unlock_dma;
	}

	if (offset > ctx->dma_size || size > ctx->dma_size - offset) {
		dev_err(ctx->dma_dev, "invalid mmap offset:%lu,size=%lu\n",
			offset, size);
		ret = -EINVAL;
		goto unlock_dma;
	}

	ret = dma_mmap_coherent(ctx->dma_dev, vma, ctx->dma_buf + offset,
				ctx->dma_phy + offset, size);
	if (ret) {
		dev_err(ctx->dma_dev, "Failed to mmap DMA memory\n");
		ret = -EAGAIN;
		goto unlock_dma;
	}

	vma->vm_ops = &mce_cdev_dma_vm_ops;
	vma->vm_private_data = ctx;
	mce_cdev_dma_vma_open(vma);

unlock_dma:
	mutex_unlock(&ctx->dma_lock);
out:
	up_read(&ctx->op_sem);
	return ret;
}

static int mce_cdev_open(struct inode *inode, struct file *filp)
{
	struct mce_cdev_ctx *ctx;
	struct mce_pf *pf;
	int ret = 0;

	ctx = mce_cdev_ctx_get(iminor(inode));
	if (!ctx)
		return -ENODEV;

	down_read(&ctx->op_sem);
	pf = ctx->pf;
	if (!pf || ctx->open_inhibit || test_bit(MCE_REMOVED, pf->state)) {
		ret = -ENODEV;
		goto out_put;
	}

	spin_lock(&ctx->state_lock);
	if (ctx->open_exclusive) {
		ret = -EBUSY;
		goto unlock_state;
	}
	if (filp->f_flags & O_EXCL) {
		if (ctx->open_count > 0) {
			ret = -EBUSY;
			goto unlock_state;
		}
		ctx->open_exclusive = true;
	}
	ctx->open_count++;
	filp->private_data = ctx;

	spin_unlock(&ctx->state_lock);
	up_read(&ctx->op_sem);
	return 0;

unlock_state:
	spin_unlock(&ctx->state_lock);
out_put:
	up_read(&ctx->op_sem);
	mce_cdev_ctx_put(ctx);
	return ret;
}

static int mce_cdev_release(struct inode *inode, struct file *filp)
{
	struct mce_cdev_ctx *ctx = filp->private_data;

	if (!ctx)
		return 0;

	spin_lock(&ctx->state_lock);
	if (ctx->open_count > 0)
		ctx->open_count--;
	if (filp->f_flags & O_EXCL)
		ctx->open_exclusive = false;
	spin_unlock(&ctx->state_lock);

	filp->private_data = NULL;
	mce_cdev_ctx_put(ctx);
	return 0;
}

static long ioctl_get_devinfo(struct mce_pf *pf, void __user *target)
{
	struct net_device *netdev = pf->vsi[0]->netdev;
	struct mce_vsi *vsi = mce_get_main_vsi(pf);
	struct mce_hw *hw = &pf->hw;
	struct mce_ioctl_devinfo devinfo;

	memset(&devinfo, 0, sizeof(devinfo));
	devinfo.nr_pf = hw->pfvfnum.pf;

	strscpy(devinfo.pci_name, pci_name(hw->pdev), sizeof(devinfo.pci_name));
	devinfo.device_id = hw->device_id;
	devinfo.sub_vendor = hw->subsystem_vendor_id;
	devinfo.sub_device_id = hw->subsystem_device_id;
	devinfo.bd_number = pf->bd_number;

	hw->ops->update_pf_stat(hw);
	devinfo.linkup = hw->fw_stat.stat0.linkup;

	if (netdev) {
		strscpy(devinfo.eth_name, netdev_name(netdev),
			sizeof(devinfo.eth_name));
		memcpy(devinfo.mac_addr, vsi->port_info->addr, 6);
	} else {
		strscpy(devinfo.eth_name, pf->name, sizeof(devinfo.eth_name));
	}
	strscpy(devinfo.adpt_name, pf->name, sizeof(devinfo.adpt_name));

	if (copy_to_user(target, &devinfo, sizeof(devinfo)))
		return -EFAULT;
	return sizeof(devinfo);
}

static long ioctl_getdcbinfo(struct mce_pf *pf, void __user *target)
{
	struct iidc_core_dev_info *cdev_info = pf->cdev_infos;
	struct net_device *netdev = pf->vsi[0]->netdev;
	struct mce_vsi *vsi = mce_get_main_vsi(pf);
	struct mce_ioctl_dcbinfo *info;
	struct mce_dcb *dcb = pf->dcb;
	struct mce_hw *hw = &pf->hw;
	struct mce_pfc_cfg *pfccfg = &dcb->cur_pfccfg;

	info = kmalloc(sizeof(*info), GFP_ATOMIC);
	if (!info)
		return -ENOMEM;

	memset(info, 0x00, sizeof(struct mce_ioctl_dcbinfo));
	/* copy info from pf */
	mce_dcbnl_getpfc(netdev, &info->pfc);
	if (test_bit(MCE_PFC_EN, dcb->flags))
		info->pfc_en = 1;
	mce_dcbnl_getets(netdev, &info->ets);
	if (test_bit(MCE_ETS_EN, dcb->flags))
		info->ets_en = 1;
	if (test_bit(MCE_DCB_EN, dcb->flags))
		info->dcb_en = 1;
	if (test_bit(MCE_DSCP_EN, dcb->flags))
		info->dscp_en = 1;
	if (test_bit(MCE_FLAG_PF_VLAN_Q_MAP, pf->flags))
		info->vlan_to_q_en = 1;
	// add vlan to q
	memcpy(info->prio2buf, pfccfg->rx_pri2buf, IEEE_8021QAZ_MAX_TCS);
	memcpy(info->rx_buffer, pfccfg->fifo_depth,
	       sizeof(int) * MCE_MAX_PRIORITY);
	memcpy(info->dscp_map, dcb->dscp_map, MCE_MAX_DSCP);
	memcpy(info->vlan_to_q, dcb->vlan_to_q, MCE_MAX_VLAN);
	info->speed_limit = hw->speed_limit;
	info->nic_prio = vsi->valid_prio;
	if (cdev_info)
		info->rdma_prio = cdev_info->valid_prio;
	else
		info->rdma_prio = 0;
	info->sp_timeout = hw->sp_timeout;

	if (copy_to_user(target, info, sizeof(struct mce_ioctl_dcbinfo))) {
		kfree(info);
		return -EFAULT;
	}
	kfree(info);
	return 0;
}

static int ioctl_setpfc(struct mce_pf *pf, void __user *pfc)
{
#ifdef CONFIG_DCB
	struct net_device __maybe_unused *netdev = pf->vsi[0]->netdev;
	const struct dcbnl_rtnl_ops *dcbnl_ops = netdev->dcbnl_ops;
	struct mce_dcb *dcb = pf->dcb;
	struct ieee_pfc pfc_new;
	bool dcb_tools;
	int ret = 0;

	dcb_tools = test_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);

	if (copy_from_user(&pfc_new, pfc, sizeof(struct ieee_pfc)))
		return -EFAULT;
	// if mtu more than normal_mtu, no pfc
	if (netdev->mtu > NORMAL_MTU) {
		netdev_err(netdev, "not support pfc mtu more than %d\n", NORMAL_MTU);
		return -EFAULT;
	}

	//if (test_bit(MCE_FLAG_SRIOV_ENA, pf->flags))
	//	return -EFAULT;
	// if not open dcb, open it
	if (!test_bit(MCE_DCB_EN, dcb->flags)) {
		rtnl_lock();
		ret = dcbnl_ops->setstate(netdev, 1);
		rtnl_unlock();
	}

	if (ret == 255)
		return -EFAULT;
	if (!netif_running(netdev))
		return -EFAULT;
	// temp close priv
	if (dcb_tools)
		clear_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);
	ret = dcbnl_ops->ieee_setpfc(netdev, &pfc_new);
	if (ret) {
		if (dcb_tools)
			set_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);
		return ret;
	}
	/* mce_qos owns DCB configuration after a successful PFC update. */
	mce_dcb_set_tools_control(pf, true);
	// echo all vf, pfc changed
	mce_reset_vf(netdev);
#endif
	return 0;
}

static int ioctl_setets(struct mce_pf *pf, void __user *ets)
{
#ifdef CONFIG_DCB
	struct net_device __maybe_unused *netdev = pf->vsi[0]->netdev;
	const struct dcbnl_rtnl_ops *dcbnl_ops = netdev->dcbnl_ops;
	struct mce_dcb *dcb = pf->dcb;
	struct ieee_ets ets_new;
	bool dcb_tools;
	int ret = 0;

	dcb_tools = test_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);

	if (copy_from_user(&ets_new, ets, sizeof(struct ieee_ets)))
		return -EFAULT;

	if (test_bit(MCE_FLAG_SRIOV_ENA, pf->flags))
		return -EFAULT;
	if (!netif_running(netdev))
		return -EFAULT;
	// if not open dcb, open it
	if (!test_bit(MCE_DCB_EN, dcb->flags)) {
		rtnl_lock();
		ret = dcbnl_ops->setstate(netdev, 1);
		rtnl_unlock();
	}

	if (ret == 255)
		return -EFAULT;

	// temp close priv
	if (dcb_tools)
		clear_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);
	ret = dcbnl_ops->ieee_setets(netdev, &ets_new);
	if (ret) {
		if (dcb_tools)
			set_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);
		return ret;
	}
	/* mce_qos owns DCB configuration after a successful ETS update. */
	mce_dcb_set_tools_control(pf, true);
#endif
	return 0;
}

static int ioctl_set_tc_rate_limit(struct mce_pf *pf, void __user *arg)
{
#ifdef CONFIG_DCB
	struct mce_tc_rate_limit rate_limit;
	struct net_device *netdev;

	netdev = pf->vsi[0]->netdev;
	if (copy_from_user(&rate_limit, arg, sizeof(rate_limit)))
		return -EFAULT;

	return mce_dcbnl_set_tc_rate_limit(netdev, rate_limit.max_rate);
#else
	return -EOPNOTSUPP;
#endif
}

static int ioctl_get_tc_rate_limit(struct mce_pf *pf, void __user *arg)
{
#ifdef CONFIG_DCB
	struct mce_tc_rate_limit rate_limit;
	struct net_device *netdev;
	int err;

	netdev = pf->vsi[0]->netdev;
	err = mce_dcbnl_get_tc_rate_limit(netdev, rate_limit.max_rate);
	if (err)
		return err;
	if (copy_to_user(arg, &rate_limit, sizeof(rate_limit)))
		return -EFAULT;
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int ioctl_setdcb(struct mce_pf *pf, void __user *state)
{
#ifdef CONFIG_DCB
	struct net_device __maybe_unused *netdev = pf->vsi[0]->netdev;
	const struct dcbnl_rtnl_ops *dcbnl_ops = netdev->dcbnl_ops;
	struct mce_dcb *dcb = pf->dcb;
	struct mce_dcb_state new_state;
	u8 ret = 0;

	if (copy_from_user(&new_state, state, sizeof(struct mce_dcb_state)))
		return -EFAULT;
	/* if mrdma used, no support for off dcb */
	if (pf->m_status == MRDMA_INSMOD && !new_state.flags)
		return -EFAULT;

	if (new_state.flags) {
		if (!test_bit(MCE_DCB_EN, dcb->flags)) {
			rtnl_lock();
			ret = dcbnl_ops->setstate(netdev, 1);
			rtnl_unlock();
		}
	} else {
		if (test_bit(MCE_DCB_EN, dcb->flags)) {
			rtnl_lock();
			ret = dcbnl_ops->setstate(netdev, 0);
			rtnl_unlock();
		}
	}
#endif
	return 0;
}

static int ioctl_set_dcb_tools_control(struct mce_pf *pf, void __user *arg)
{
#ifdef CONFIG_DCB
	struct mce_dcb_tools_control control;

	if (copy_from_user(&control, arg, sizeof(control)))
		return -EFAULT;
	if (control.enable != 0 && control.enable != 1)
		return -EINVAL;

	mce_dcb_set_tools_control(pf, control.enable);
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int ioctl_get_dcb_tools_control(struct mce_pf *pf, void __user *arg)
{
#ifdef CONFIG_DCB
	struct mce_dcb_tools_control control;
	struct mce_dcb *dcb = pf->dcb;

	mutex_lock(&dcb->dcb_mutex);
	control.enable = test_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);
	mutex_unlock(&dcb->dcb_mutex);

	if (copy_to_user(arg, &control, sizeof(control)))
		return -EFAULT;
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int ioctl_setdscp(struct mce_pf *pf, void __user *dscp)
{
#ifdef CONFIG_DCB
	struct net_device __maybe_unused *netdev = pf->vsi[0]->netdev;
	const struct dcbnl_rtnl_ops *dcbnl_ops = netdev->dcbnl_ops;
	struct mce_dcb *dcb = pf->dcb;
	struct mce_dscp_setup dscp_info;
	struct dcb_app app;
	bool dcb_tools;
	int ret = 0;

	dcb_tools = test_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);

	if (copy_from_user(&dscp_info, dscp, sizeof(struct mce_dscp_setup)))
		return -EFAULT;

	if (!test_bit(MCE_FLAG_DSCP_ENA, pf->flags))
		return -EFAULT;

	if (!test_bit(MCE_DCB_EN, dcb->flags))
		return -EFAULT;

	app.selector = IEEE_8021QAZ_APP_SEL_DSCP;
	app.protocol = dscp_info.dscp;
	app.priority = dscp_info.prio;
	// temp close priv
	if (dcb_tools)
		clear_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);
	if (dscp_info.flag)
		ret = dcbnl_ops->ieee_setapp(netdev, &app);
	else
		ret = dcbnl_ops->ieee_delapp(netdev, &app);
	if (ret) {
		if (dcb_tools)
			set_bit(MCE_FLAG_DCB_TOOLS, dcb->flags);
		return ret;
	}
	/* mce_qos owns DCB configuration after a successful DSCP update. */
	mce_dcb_set_tools_control(pf, true);

	// set to all vfs
	mce_set_vf_dscp_prio(netdev, dscp_info.dscp, dcb->dscp_map[dscp_info.dscp]);
#endif
	return 0;
}

static int ioctl_setvlantoq(struct mce_pf *pf, void __user *vlan_info)
{
	struct mce_dcb *dcb = pf->dcb;
	struct mce_vlan_to_q_setup vlan_to_q_info;

	if (copy_from_user(&vlan_to_q_info, vlan_info, sizeof(struct mce_vlan_to_q_setup)))
		return -EFAULT;

	if (vlan_to_q_info.vlan >= MCE_MAX_VLAN)
		return -EINVAL;

	if (!test_bit(MCE_FLAG_PF_VLAN_Q_MAP, pf->flags))
		return -EFAULT;

	if (vlan_to_q_info.flag)
		dcb->vlan_to_q[vlan_to_q_info.vlan] = vlan_to_q_info.queue;
	else
		dcb->vlan_to_q[vlan_to_q_info.vlan] = 0xff;

	return 0;
}

static int ioctl_setrxbuffer(struct mce_pf *pf, void __user *qos)
{
	struct mce_dcb *dcb = pf->dcb;
	struct mce_hw *hw = &pf->hw;
	struct mce_pfc_cfg *pfccfg = &dcb->cur_pfccfg;
	struct rx_qos qos_info;
	int i, tmp = 0;

	if (copy_from_user(&qos_info, qos, sizeof(struct rx_qos)))
		return -EFAULT;
	if (!test_bit(MCE_DCB_EN, dcb->flags))
		return -EFAULT;

	for (i = 0; i < MCE_MAX_PRIORITY; i++) {
		pfccfg->fifo_head[i] = tmp;
		pfccfg->fifo_tail[i] = tmp + qos_info.rx_buffer[i] - 1;
		pfccfg->fifo_depth[i] = qos_info.rx_buffer[i];
		pfccfg->rx_pri2buf[i] = qos_info.rx_prio2buffer[i];
		tmp += qos_info.rx_buffer[i];
	}
	hw->ops->setup_rx_buffer(hw);

	return 0;
}

static int ioctl_setpfspeed(struct mce_pf *pf, void __user *speed)
{
	struct mce_pf_speed speed_info;
	struct mce_hw *hw = &pf->hw;
	int speed_now;

	if (copy_from_user(&speed_info, speed, sizeof(struct mce_pf_speed)))
		return -EFAULT;

	if (speed_info.flag)
		hw->speed_limit = speed_info.speed;
	else
		hw->speed_limit = 0;

	if (hw->fw_stat.stat0.linkup) {
		u32 val = 0;
		u32 tmp;

		/* setup pf limit again */
		speed_now = speed_unzip(hw->fw_stat.stat0.s_speed);
		if (hw->speed_limit)
			speed_now = min_t(int, speed_now, hw->speed_limit);

		/* update for dcb use */
		hw->qos.link_speed = speed_now;

		val |= F_PF_BW_EN;
		tmp = (((speed_now * 1000) >> 9)) * 500 / hw->axi_mhz;

		tmp = tmp * hw->qos.interal;
		val |= (tmp & (0x3fffffff));

		wr32(hw, N20_DMA_TC_TAL_BW, val);
	}

	return 0;
}

static int ioctl_setsptimeout(struct mce_pf *pf, void __user *sp_timeout)
{
	struct mce_sp_timeout sp_t;
	struct mce_hw *hw = &pf->hw;
	u32 val;

	if (copy_from_user(&sp_t, sp_timeout, sizeof(struct mce_sp_timeout)))
		return -EFAULT;
	hw->sp_timeout = sp_t.timeout;

	val = rd32(hw, N20_DMA_TC_TIMEOUT);
	MODIFY_BITFIELD(val, hw->sp_timeout, 16, 16);
	wr32(hw, N20_DMA_TC_TIMEOUT, val);

	return 0;
}

static int ioctl_setrdmapri(struct mce_pf *pf, void __user *rdma_pri)
{
	struct iidc_core_dev_info *cdev_info = pf->cdev_infos;
	struct mce_vsi *vsi = mce_get_main_vsi(pf);
	struct mce_rdma_pri r_pri;
	struct net_device *netdev;
	struct iidc_event event = {};
	u16 valid;

	if (copy_from_user(&r_pri, rdma_pri, sizeof(struct mce_rdma_pri)))
		return -EFAULT;

	netdev = mce_get_main_net_dev(pf);
	valid = r_pri.rdma_pri;

	if (valid == 0xff || valid == 0x7f)
		return -EFAULT;
	if (!cdev_info)
		return -ENODEV;

	cdev_info->valid_prio = valid & 0xff;

	vsi->valid_prio = (~cdev_info->valid_prio);

	// if mrdma insmod, should never use prio7
	if (pf->m_status == MRDMA_INSMOD)
		vsi->valid_prio &= 0x7f;

	mce_force_close_dcb(pf);

	set_bit(IIDC_EVENT_PRIO_CHNG, event.type);
	//set_bit(IIDC_EVENT_AFTER_TC_CHANGE, event.type);
	mce_send_event_to_auxs(pf, &event);
	mce_recover_dcb(pf);
	mce_reset_vf(netdev);

	return 0;
}

static int ioctl_setpriv_en(struct mce_pf *pf, void __user *priv_en)
{
	struct mce_pri_en_setup priv_s;
	struct mce_hw *hw = &pf->hw;
	struct net_device *netdev;
	struct iidc_event event = {};

	netdev = mce_get_main_net_dev(pf);

	if (copy_from_user(&priv_s, priv_en, sizeof(struct mce_pri_en_setup)))
		return -EFAULT;
	switch (priv_s.priv) {
	case DSCP_EN:
		if (priv_s.flag) {
			set_bit(MCE_DSCP_EN, pf->dcb->flags);
			mce_set_vf_dscp(netdev, true);
			set_bit(MCE_FLAG_DSCP_ENA, pf->flags);
		} else {
			clear_bit(MCE_DSCP_EN, pf->dcb->flags);
			mce_set_vf_dscp(netdev, false);
			clear_bit(MCE_FLAG_DSCP_ENA, pf->flags);
		}
		hw->ops->set_dscp(hw, pf->dcb);
		set_bit(IIDC_EVENT_PRIO_MODE_CHNG, event.type);
		mce_send_event_to_auxs(pf, &event);

	break;
	}

	return 0;
}

static u8 __iomem *region_to_ptr(struct mce_pf *pf, enum REG_REGION region,
				 int offset)
{
	struct mce_hw *hw = &pf->hw;
	u8 __iomem *base;
	int size;
	const int reg_sz = sizeof(u32);

	switch (region) {
	case REG_BAR0:
		base = hw->bar_1th;
		size = hw->bar_1th_sz;
		break;
	case REG_BAR2:
		base = hw->bar_2th;
		size = hw->bar_2th_sz;
		break;
	case REG_BAR4:
		base = hw->bar_3th;
		size = hw->bar_3th_sz;
		break;
	case REG_RDMA:
		/* RDMA window is the upper part of BAR4. */
		base = hw->rdma_bar_base;
		size = hw->bar_3th_sz - (1 * 1024 * 1024);
		break;
	case REG_RPU:
		base = hw->npu_bar_base;
		size = hw->bar_1th_sz;
		break;
	case REG_NIC:
		base = hw->eth_bar_base;
		size = hw->bar_3th_sz;
		break;
	default:
		return NULL;
	}

	/*
	 * All REG_OP accesses are 32-bit MMIO.  Reject negative, unaligned
	 * and out-of-range offsets instead of forming a pointer outside the
	 * BAR mapping.
	 */
	if (!base || size < reg_sz || offset < 0 ||
	    (offset & (reg_sz - 1)) || offset > size - reg_sz)
		return NULL;

	return base + offset;
}

static int ioctl_mbx_cmd(struct mce_pf *pf, void *uarg)
{
	struct mce_mbx_cmd req = {};
	struct mbx_resp resp = {};
	struct mbx_resp *presp = NULL;
	int  err;

	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;

	if (req.data_bytes > sizeof(req)) {
		dev_err(&pf->pdev->dev, "%s: %d > %d\n", __func__,
			req.data_bytes, (int)sizeof(req));
		return -EINVAL;
	}

	if (req.flags & 1)
		/*has resp */
		presp = &resp;

	err = mce_mbx_send_req(&pf->hw.fw_mbx, req.opcode, req.data,
			       req.data_bytes, presp, req.timeout_us);
	if (err)
		return -EIO;

	/*copy resp back to userspace*/
	if (presp) {
		memcpy(&req, &resp,
		       resp.cmd.arg_cnts * 4 + offsetof(struct mbx_resp, data));

		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
	}

	return 0;
}

static int ioctl_dma_buf_op(struct mce_cdev_ctx *ctx, void __user *uarg)
{
	struct mce_dma_buf_rw dma_buf_op;

	if (copy_from_user(&dma_buf_op, uarg, sizeof(dma_buf_op)))
		return -EFAULT;

	mutex_lock(&ctx->dma_lock);
	logd(LOG_CDEV, "%s: op:%d offset:%d sz:%d buf:%p, %p\n", __func__,
	     dma_buf_op.op, dma_buf_op.dma_offset, dma_buf_op.bytes,
	     dma_buf_op.user_buf, ctx->dma_buf);

	if (!ctx->dma_buf) {
		mutex_unlock(&ctx->dma_lock);
		return -ENOMEM;
	}

	if (dma_buf_op.bytes <= 0 || dma_buf_op.dma_offset < 0 ||
	    dma_buf_op.dma_offset >= ctx->dma_size ||
	    (size_t)dma_buf_op.dma_offset + (size_t)dma_buf_op.bytes >
	    (size_t)ctx->dma_size) {
		mutex_unlock(&ctx->dma_lock);
		return -EINVAL;
	}
	if (dma_buf_op.op == DMA_BUF_WR) {
		if (copy_from_user(ctx->dma_buf +
					   dma_buf_op.dma_offset,
				   dma_buf_op.user_buf, dma_buf_op.bytes)) {
			mutex_unlock(&ctx->dma_lock);
			return -EFAULT;
		}
	} else if (dma_buf_op.op == DMA_BUF_RD) {
		if (copy_to_user(dma_buf_op.user_buf,
				 ctx->dma_buf +
					 dma_buf_op.dma_offset,
				 dma_buf_op.bytes)) {
			mutex_unlock(&ctx->dma_lock);
			return -EFAULT;
		}
	} else {
		mutex_unlock(&ctx->dma_lock);
		return -EINVAL;
	}
	mutex_unlock(&ctx->dma_lock);

	return 0;
}

static int ioctl_dmaop(struct mce_cdev_ctx *ctx, void __user *uarg)
{
	struct mce_dma_op dmaop;

	if (copy_from_user(&dmaop, uarg, sizeof(dmaop)))
		return -EFAULT;

	if (dmaop.op != DMA_OP_FREE && dmaop.bytes <= 0)
		return -EINVAL;

	mutex_lock(&ctx->dma_lock);
	if (dmaop.op == DMA_OP_FREE) {
		if (atomic_read(&ctx->dma_map_count)) {
			mutex_unlock(&ctx->dma_lock);
			return -EBUSY;
		}
		if (ctx->dma_buf) {
			dma_free_coherent(ctx->dma_dev, ctx->dma_size,
					  ctx->dma_buf, ctx->dma_phy);
			ctx->dma_buf = NULL;
			ctx->dma_size = 0;
		}
		mutex_unlock(&ctx->dma_lock);
		return 0;
	}
	/* alloc dma */
	if (ctx->dma_buf && dmaop.bytes > ctx->dma_size &&
	    atomic_read(&ctx->dma_map_count)) {
		mutex_unlock(&ctx->dma_lock);
		return -EBUSY;
	}
	if (ctx->dma_buf && (dmaop.bytes > ctx->dma_size)) {
		/* requested dma > allocated before, free it */
		dma_free_coherent(ctx->dma_dev, ctx->dma_size,
				  ctx->dma_buf, ctx->dma_phy);
		ctx->dma_buf = NULL;
		ctx->dma_size = 0;
	}
	if (!ctx->dma_buf) {
		ctx->dma_size = dmaop.bytes;
		ctx->dma_buf =
			dma_alloc_coherent(ctx->dma_dev, dmaop.bytes,
					   &ctx->dma_phy, GFP_KERNEL);
		if (!ctx->dma_buf) {
			dev_err(ctx->dma_dev,
				"%s: dma alloc memory failed:%d\n", __func__,
				dmaop.bytes);
			mutex_unlock(&ctx->dma_lock);
			return -ENOMEM;
		}
	}

	dmaop.dma_phy_hi = (ctx->dma_phy >> 32) & 0xffffffff;
	dmaop.dma_phy_lo = ctx->dma_phy & 0xffffffff;
	dmaop.bytes = ctx->dma_size;

	if (copy_to_user(uarg, &dmaop, sizeof(dmaop))) {
		mutex_unlock(&ctx->dma_lock);
		return -EFAULT;
	}
	mutex_unlock(&ctx->dma_lock);
	return 0;
}

static int ioctl_regop(struct mce_pf *pf, void __user *uarg)
{
	struct mce_reg_op regop;
	struct mce_hw *hw = &pf->hw;
	u8 __iomem *ptr;

	if (copy_from_user(&regop, uarg, sizeof(regop)))
		return -EFAULT;

	/* soc reg read/write */
	if (regop.region == REG_SOC) {
		if (regop.op == REG_OP_RD) {
			if (mce_soc_ioread32(hw, regop.offset, &regop.value))
				return -EIO;
			if (copy_to_user(uarg, &regop, sizeof(regop)))
				return -EFAULT;
			return 0;
		}

		if (mce_soc_iowrite32(hw, regop.offset, regop.value))
			return -EIO;
		return 0;
	}

	/* bar register */
	ptr = region_to_ptr(pf, regop.region, regop.offset);
	if (!ptr)
		return -EINVAL;

	if (regop.op == REG_OP_RD) {
		regop.value = raw_rd32(ptr);
		if (copy_to_user(uarg, &regop, sizeof(regop)))
			return -EFAULT;
		return 0;
	}

	raw_wr32(regop.value, ptr);

	return 0;
}

static long mce_cdev_ioctl(struct file *filp, unsigned int cmd,
			   unsigned long arg)
{
	struct mce_cdev_ctx *ctx = filp->private_data;
	struct net_device *netdev;
	struct mce_pf *pf;
	long rv;

	if (!ctx)
		return -ENODEV;

	down_read(&ctx->op_sem);
	pf = ctx->pf;
	if (!pf || test_bit(MCE_REMOVED, pf->state)) {
		rv = -ENODEV;
		goto out;
	}

	if (!pf->vsi || !pf->vsi[0] || !pf->vsi[0]->netdev) {
		rv = -ENODEV;
		goto out;
	}
	netdev = pf->vsi[0]->netdev;

	/* if net not open, return failed */
	if (!netif_running(netdev)) {
		netdev_err(netdev, "Should up port first\n");
		rv = -EOPNOTSUPP;
		goto out;
	}

#if defined(MCE_XDP_ENABLED)
	switch (cmd) {
	case MCE_IOCTL_GETDCBINFO:
	case MCE_IOCTL_SETPFC:
	case MCE_IOCTL_SETETS:
	case MCE_IOCTL_SETDCB_STATE:
	case MCE_IOCTL_SETDSCP:
	case MCE_IOCTL_SETVLAN_TO_Q:
	case MCE_IOCTL_SETRX:
	case MCE_IOCTL_SET_RDMA_PRI:
	case MCE_IOCTL_SETPRIV_EN:
	case MCE_IOCTL_SET_DCB_TOOLS_CONTROL:
	case MCE_IOCTL_GET_DCB_TOOLS_CONTROL:
	case MCE_IOCTL_SET_TC_RATE_LIMIT:
	case MCE_IOCTL_GET_TC_RATE_LIMIT:
		rv = -EOPNOTSUPP;
		goto out;
	}
#endif
	switch (cmd) {
	case MCE_IOCTL_GET_DEVINFO:
		rv = ioctl_get_devinfo(pf, (void *)arg);
		break;
	case MCE_IOCTL_GETDCBINFO:
		rv = ioctl_getdcbinfo(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETPFC:
		rv = ioctl_setpfc(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETETS:
		rv = ioctl_setets(pf, (void *)arg);
		break;
	case MCE_IOCTL_SET_TC_RATE_LIMIT:
		rv = ioctl_set_tc_rate_limit(pf, (void __user *)arg);
		break;
	case MCE_IOCTL_GET_TC_RATE_LIMIT:
		rv = ioctl_get_tc_rate_limit(pf, (void __user *)arg);
		break;
	case MCE_IOCTL_SETDCB_STATE:
		rv = ioctl_setdcb(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETDSCP:
		rv = ioctl_setdscp(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETVLAN_TO_Q:
		rv = ioctl_setvlantoq(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETRX:
		rv = ioctl_setrxbuffer(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETPF_SPEED:
		rv = ioctl_setpfspeed(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETSP_TIMEOUT:
		rv = ioctl_setsptimeout(pf, (void *)arg);
		break;
	case MCE_IOCTL_SET_RDMA_PRI:
		rv = ioctl_setrdmapri(pf, (void *)arg);
		break;
	case MCE_IOCTL_SETPRIV_EN:
		rv = ioctl_setpriv_en(pf, (void *)arg);
		break;
	case MCE_IOCTL_SET_DCB_TOOLS_CONTROL:
		rv = ioctl_set_dcb_tools_control(pf, (void __user *)arg);
		break;
	case MCE_IOCTL_GET_DCB_TOOLS_CONTROL:
		rv = ioctl_get_dcb_tools_control(pf, (void __user *)arg);
		break;
	case MCE_IOCTL_MBX_CMD:
		rv = ioctl_mbx_cmd(pf, (void *)arg);
		break;
	case MCE_IOCTL_DMA_OP:
		rv = ioctl_dmaop(ctx, (void __user *)arg);
		break;
	case MCE_IOCTL_DMA_BUF_RW:
		rv = ioctl_dma_buf_op(ctx, (void __user *)arg);
		break;
	case MCE_IOCTL_REG_OP:
		rv = ioctl_regop(pf, (void *)arg);
		break;
	default:
		rv = -ENOTTY;
	}
out:
	up_read(&ctx->op_sem);
	return rv;
}

const struct file_operations mce_fops = {
	.owner = THIS_MODULE,
	.open = mce_cdev_open,
	.release = mce_cdev_release,
	.mmap = mce_cdev_mmap,
	.unlocked_ioctl = mce_cdev_ioctl,
};
