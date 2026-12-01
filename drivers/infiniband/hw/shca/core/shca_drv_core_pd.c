// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitmap.h>
#include "shca_drv_core_pd.h"
#include "shca_drv_log.h"
#include "shca_drv_core_icm.h"

S32 shca_drv_core_pdn_alloc(struct shca_core_dev *core_dev, U32 *pdn)
{
	S32 ret = 0;

	*pdn = shca_bitmap_alloc(&core_dev->priv.pd_bitmap);
	if (*pdn == SHCA_CORE_INVALID_BIT) {
		CMR_LOG_ERROR(DEV_BDF(core_dev), "shca_bitmap_alloc fail\n");
		ret = -ENOMEM;
	}

	return ret;
}
EXPORT_SYMBOL(shca_drv_core_pdn_alloc);

void shca_drv_core_pdn_free(struct shca_core_dev *core_dev, U32 pdn)
{
	shca_bitmap_free(core_dev, &core_dev->priv.pd_bitmap, pdn);
}
EXPORT_SYMBOL(shca_drv_core_pdn_free);

S32 shca_drv_core_pd_init(struct shca_core_dev *core_dev)
{
	return shca_bitmap_init(core_dev, &core_dev->priv.pd_bitmap,
							1 << SHCA_CAP_GEN(core_dev, log_max_pd), 0);
}

void shca_drv_core_pd_uninit(struct shca_core_dev *core_dev)
{
	shca_bitmap_cleanup(&core_dev->priv.pd_bitmap);
}
