/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_MR_H__
#define __SHCA_DRV_IB_MR_H__

#define SHCA_DRV_IB_MR_LIMIT		 (2)
#define SHCA_DRV_IB_MR_ROUND_UP_BASE (2)
#define SHCA_IB_PBL_OCTOWORD		 (16)

#define SHCA_DRV_IB_REL_TIMEOUT (1000)

enum {
	MAX_PENDING_REG_MR	   = 8,
	MAX_MR_RELEASE_TIMEOUT = (60 * 20)
};
enum {
	SHCA_DRV_IB_MPT_VALID = 0,
	SHCA_DRV_IB_MPT_INVALID = 1
};

enum {
	SHCA_CACHE_MR_THIRD_ORDER = 3,
	SHCA_CACHE_MR_FIFTH_ORDER = 5,
	SHCA_CACHE_MR_TENTH_ORDER = 10,
};

enum {
	SHCA_CACHE_MR_SEARCH_ORDER_NUM		 = 0,
	SHCA_CACHE_MR_SEARCH_ORDER_ONE_NUM	 = 1,
	SHCA_CACHE_MR_SEARCH_ORDER_TWO_NUM	 = 2,
	SHCA_CACHE_MR_SEARCH_ORDER_THREE_NUM = 3,
};

void drv_ib_remove_cache_mkey_locked(struct shca_cache_ent *ent);

S32 drv_ib_add_keys(struct shca_cache_ent *ent, U32 num);

VOID shca_mkey_cache_sysfs_init(struct shca_ib_dev *dev);

VOID shca_mkey_cache_sysfs_cleanup(struct shca_ib_dev *dev);

#endif
