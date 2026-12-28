// SPDX-License-Identifier: GPL-2.0-only

#ifdef SHCA_SUPPORT_INJECT

#include <linux/delay.h>
#include "shca_drv_inject.h"
#include "shca_define.h"
#include "shca_types.h"
#include "shca_driver.h"
#include "shca_drv_ib_inject_reg.h"

VOID drv_ib_cq_create_inv_flags(S8 *user_data, S8 *ptr)
{
	(VOID) user_data;
	*ptr = 0;

}

VOID drv_ib_cq_attr_cq_size(S8 *user_data, S32 *cq_size)
{
	S8 *after = NULL;

	*cq_size = (S32)simple_strtol(user_data, &after, SHCA_INJECT_STRTOL_BASE);

}

S32 shca_drv_ib_cq_inject_reg(struct shca_ib_dev *dev)
{
	S32 ret;

	ret = INJECT_REG(dev->core_dev, "ib_cq_inv_flags",
					 drv_ib_cq_create_inv_flags, SHCA_INJECT_MID_CQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib cq 'inv flags' inject reg fail, ret %d\n", ret);

	ret = INJECT_REG(dev->core_dev, "ib_cq_attr_cq_size",
					 drv_ib_cq_attr_cq_size, SHCA_INJECT_MID_CQ);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib cq 'attr cq size' inject reg fail, ret %d\n", ret);

	return ret;
}

S32 shca_drv_ib_cq_inject_unreg(struct shca_ib_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev->core_dev, "ib_cq_inv_flags");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib cq 'inv flags' inject unreg fail, ret %d\n", ret);

	ret = INJECT_UNREG(dev->core_dev, "ib_cq_attr_cq_size");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib cq 'attr cq size' inject unreg fail, ret %d\n", ret);

	return ret;
}

VOID drv_ib_mr_set_mpt_accessmode(S8 *user_data, S32 *mode)
{
	S8 *after = NULL;

	*mode =
		(S32)simple_strtoull(user_data, &after, SHCA_INJECT_STRTOL_BASE);
}

S32 shca_drv_ib_mr_inject_reg(struct shca_ib_dev *dev)
{
	S32 ret;

	ret = INJECT_REG(dev->core_dev, "ib_mr_inject_mpt_accessmode",
					 drv_ib_mr_set_mpt_accessmode, SHCA_INJECT_MID_MR);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib mr 'set mpt accessmode' inject reg fail, ret %d\n", ret);

	return ret;
}

S32 shca_drv_ib_mr_inject_unreg(struct shca_ib_dev *dev)
{
	S32 ret;

	ret = INJECT_UNREG(dev->core_dev, "ib_mr_inject_mpt_accessmode");
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib mr 'set mpt accessmode' inject unreg fail, ret %d\n", ret);

	return ret;
}

S32 shca_drv_ib_inject_reg(struct shca_ib_dev *dev)
{
	S32 ret;

	ret = shca_drv_ib_cq_inject_reg(dev);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib cq inject reg fail, ret %d\n", ret);
	}

	ret = shca_drv_ib_mr_inject_reg(dev);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib mr inject reg fail, ret %d\n", ret);
	}

	return ret;
}

void shca_drv_ib_inject_unreg(struct shca_ib_dev *dev)
{
	S32 ret;

	ret = shca_drv_ib_cq_inject_unreg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib cq inject unreg fail, ret %d\n", ret);

	ret = shca_drv_ib_mr_inject_unreg(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib mr inject unreg fail, ret %d\n", ret);

}

#endif
