/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

/*
 * mce_wrap.h - Adaptation surface for the derived (single-kernel) build.
 *
 * Companion of mce_wrap.c.  mce.h includes this header unconditionally.
 */
#ifndef _MCE_WRAP_H_
#define _MCE_WRAP_H_

#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/ethtool.h>
#include <linux/etherdevice.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/pci.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#if IS_ENABLED(CONFIG_NET_DEVLINK)
#include <net/devlink.h>
#endif
#include <net/pkt_cls.h>

static inline void mce_netif_napi_add(struct net_device *dev,
				      struct napi_struct *napi,
				      int (*poll)(struct napi_struct *, int))
{
	netif_napi_add(dev, napi, poll, NAPI_POLL_WEIGHT);
}

/* ethtool_sprintf() landed in upstream v5.13 (commit 7888fe53b706); on
 * older kernels the definition is provided by mce_wrap.c under the
 * upstream name, so call sites stay unmodified.
 */
__printf(2, 3) void ethtool_sprintf(u8 **data, const char *fmt, ...);

/* ethtool_puts() was added upstream in v6.10; on older kernels provide
 * the single-string variant under the upstream name so call sites stay
 * unmodified.
 */

static inline void ethtool_puts(u8 **data, const char *str)
{
	snprintf((char *)*data, ETH_GSTRING_LEN, "%s", str);
	*data += ETH_GSTRING_LEN;
}

#if IS_ENABLED(CONFIG_NET_DEVLINK)
/* devlink_to_dev() was added by upstream 2131463 ("devlink: Reduce
 * struct devlink exposure"); on older kernels struct devlink is fully
 * exposed, so provide the helper under the upstream name and let call
 * sites stay unmodified.
 */

static inline struct device *
devlink_to_dev(const struct devlink *devlink)
{
	return devlink->dev;
}
#endif /* NEED_DEVLINK_TO_DEV && CONFIG_NET_DEVLINK */

#endif /* _MCE_WRAP_H_ */
