// SPDX-License-Identifier: GPL-2.0-only

#include <linux/idr.h>

#include "shca_driver.h"
#include "shca_types.h"
#include "shca_drv_log.h"

const char *aux_rdma_name = "shca_rdma";

static DEFINE_MUTEX(drv_core_adev_mutex);
static DEFINE_IDA(drv_core_adev_ida);

S32 drv_core_adev_idx_alloc(void)
{
#if defined(HAVE_IDA_ALLOC)
	return ida_alloc(&drv_core_adev_ida, GFP_KERNEL);
#else
	return ida_simple_get(&drv_core_adev_ida, 0, 0, GFP_KERNEL);
#endif
}

void drv_core_adev_idx_free(int idx)
{
#if defined(SHCA_HAVE_IDA_FREE)
	return ida_free(&drv_core_adev_ida, idx);
#else
	return ida_simple_remove(&drv_core_adev_ida, idx);
#endif
}

S32 drv_core_adev_init(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;
	S32 ret = 0;

	priv->adev_rdma = kzalloc(sizeof(struct shca_adev), GFP_KERNEL);
	if (priv->adev_rdma == NULL) {
		ret = -ENOMEM;
		goto out;
	}
	priv->adev_rdma->core_dev = dev;
	priv->adev_rdma->suffix = aux_rdma_name;
	priv->adev_rdma->exist = SHCA_FALSE;

out:
	return ret;
}

void drv_core_adev_cleanup(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;

	kfree(priv->adev_rdma);
	priv->adev_rdma = NULL;
}

STATIC void drv_core_adev_release(struct device *dev)
{
	struct shca_adev *adev_rdma = container_of(dev, struct shca_adev, adev.dev);
	memset(dev, 0, sizeof(*dev));
	adev_rdma->exist = SHCA_FALSE;
}

STATIC S32 drv_core_add_adev(struct shca_core_dev *dev)
{
	struct shca_adev *adev_rdma = dev->priv.adev_rdma;
	struct auxiliary_device *aux_dev = &adev_rdma->adev;
	S32 ret;

	aux_dev->id = dev->priv.adev_idx;
	aux_dev->name = adev_rdma->suffix;
	aux_dev->dev.parent = dev->dev;
	aux_dev->dev.release = drv_core_adev_release;

	ret = shca_auxiliary_device_init(aux_dev);
	if (ret) {
		adev_rdma->exist = SHCA_FALSE;
		goto out;
	}

	ret = auxiliary_device_add(aux_dev);
	if (ret) {
		shca_auxiliary_device_uninit(aux_dev);
		adev_rdma->exist = SHCA_FALSE;
		goto out;
	}

	adev_rdma->exist = SHCA_TRUE;

out:
	return ret;
}

STATIC void drv_core_del_adev(struct auxiliary_device *adev)
{
	shca_auxiliary_device_delete(adev);
	shca_auxiliary_device_uninit(adev);
}

STATIC S32 drv_core_add_drivers(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;
	S32 ret = 0;

	if (priv->adev_rdma && priv->adev_rdma->exist == SHCA_TRUE) {
		LOG_DEV_INFO(DEV_BDF(dev), "auxiliary device (%s) exist, skip add\n", priv->adev_rdma->suffix);
		goto out;
	}

	ret = drv_core_add_adev(dev);
	if (priv->adev_rdma->exist == SHCA_FALSE) {
		LOG_DEV_ERROR(DEV_BDF(dev), "auxiliary device (%s) failed to load\n", priv->adev_rdma->suffix);
		ret = -EOPNOTSUPP;
	}

out:
	return ret;
}

STATIC void drv_core_del_drivers(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;

	if (priv->adev_rdma->exist == SHCA_TRUE) {
		drv_core_del_adev(&priv->adev_rdma->adev);
		priv->adev_rdma->exist = SHCA_FALSE;
	}
}

S32 drv_core_attach_auxiliary_dev(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;
	S32 ret = 0;

	mutex_lock(&drv_core_adev_mutex);
	priv->flags &= ~SHCA_PRIV_FLAGS_DETACH;
	if (priv->adev_rdma->exist == SHCA_FALSE) {
		ret = drv_core_add_adev(dev);

		if (priv->adev_rdma->exist == SHCA_FALSE) {
			ret = -EOPNOTSUPP;
			LOG_DEV_ERROR(DEV_BDF(dev), "attach auxiliary dev failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		}
	}
	mutex_unlock(&drv_core_adev_mutex);

	return ret;
}

void drv_core_detach_auxiliary_dev(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;
	struct auxiliary_device *aux_dev = NULL;

	mutex_lock(&drv_core_adev_mutex);
	priv->flags &= ~SHCA_PRIV_FLAGS_DETACH;
	if (priv->adev_rdma->exist == SHCA_TRUE) {
		aux_dev = &priv->adev_rdma->adev;
		drv_core_del_adev(aux_dev);
		priv->adev_rdma->exist = SHCA_FALSE;
	}

	priv->flags |= SHCA_PRIV_FLAGS_DETACH;
	mutex_unlock(&drv_core_adev_mutex);
}

void drv_core_unregister_auxiliary_dev(struct shca_core_dev *dev)
{
	mutex_lock(&drv_core_adev_mutex);
	dev->priv.flags = SHCA_PRIV_FLAGS_DISABLE_ALL_ADEV;
	dev->priv.flags &= ~SHCA_PRIV_FLAGS_DETACH;
	drv_core_del_drivers(dev);
	mutex_unlock(&drv_core_adev_mutex);
}

S32 drv_core_register_auxiliary_dev(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;
	S32 ret = 0;

	mutex_lock(&drv_core_adev_mutex);
	dev->priv.flags &= ~SHCA_PRIV_FLAGS_DISABLE_ALL_ADEV;

	if (priv->flags & SHCA_PRIV_FLAGS_DETACH) {
		mutex_unlock(&drv_core_adev_mutex);
		goto out;
	}
	drv_core_del_drivers(dev);
	ret = drv_core_add_drivers(dev);
	mutex_unlock(&drv_core_adev_mutex);

	if (ret)
		drv_core_unregister_auxiliary_dev(dev);

out:
	return ret;
}

BOOL shca_drv_core_is_tph_enable(struct shca_core_dev *dev, BOOL is_user_enable, U32 *st_mode)
{
	struct pci_dev *pdev = dev->pdev;
	U16 pos = 0;
	U32 tph_control = 0;
	U32 tph_capability = 0;
	BOOL ret = SHCA_FALSE;

	pos = pci_find_ext_capability(pdev, PCI_EXT_CAP_ID_TPH);
	if (!pos) {
		ret = SHCA_FALSE;
		LOG_DEV_DEBUG(DEV_BDF(dev), "device do NOT support TPH\n");
		goto out;
	}

	pci_read_config_dword(pdev, pos + OFFSET_TPH_CAPABILITY, &tph_capability);
	if (!(tph_capability & (1 << MODE_DEVICE_SPECIFIC))) {
		ret = SHCA_FALSE;
		LOG_DEV_DEBUG(DEV_BDF(dev), "TPH capability is NOT enabled\n");
		goto out;
	}

	pci_read_config_dword(pdev, pos + OFFSET_TPH_CONTROL, &tph_control);

	if (tph_control & (1 << OFFSET_TPHENABLE_IN_TPH_CONTROL)) {
		if (is_user_enable) {
			ret = SHCA_TRUE;
			*st_mode = tph_control & 0x3;
			LOG_DEV_DEBUG(DEV_BDF(dev), "TPH capability is support, st mode is %u\n", *st_mode);
		}
	}

out:
	return ret;

}
EXPORT_SYMBOL(shca_drv_core_is_tph_enable);
