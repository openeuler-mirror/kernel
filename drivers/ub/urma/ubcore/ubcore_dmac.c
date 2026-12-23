// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2026. All rights reserved.
 *
 * Description: ubcore dmac file
 * Author: Li Wenhao
 * Create: 2024-05-22
 * Note:
 * History: 2024-05-22: Create file
 */

#include <net/addrconf.h>
#include <net/arp.h>
#include <net/neighbour.h>
#include <net/route.h>
#include <net/netevent.h>
#include <net/ip6_route.h>

#include <linux/version.h>
#include <linux/etherdevice.h>
#include <net/ipv6_stubs.h>
#include <linux/netdevice.h>
#include <linux/inetdevice.h>

#include "ubcore_log.h"
#include "ubcore_dmac.h"

struct ubcore_dev_addr {
	uint8_t src_mac_addr[UBCORE_MAC_BYTES];
	uint8_t dst_mac_addr[UBCORE_MAC_BYTES];
	unsigned short dev_type;
	struct net *net;
	int bound_dev_if;
	int hoplimit;
};

/*
 * Return the ifindex that L3 lookups must be bound to. A UB netdev enslaved
 * to a bond cannot carry traffic itself, so use the bond device instead.
 * Caller must hold rcu_read_lock().
 */
static int ubcore_bound_dev_if_rcu(struct net_device *ndev)
{
	struct net_device *bond_ndev;

	if (netif_is_bond_slave(ndev)) {
		bond_ndev = netdev_master_upper_dev_get_rcu(ndev);
		if (bond_ndev)
			return bond_ndev->ifindex;
	}

	return ndev->ifindex;
}

static int ubcore_init_dev_addr_rcu(struct ubcore_device *dev,
				    struct ubcore_dev_addr *addr)
{
	struct net_device *ndev = READ_ONCE(dev->netdev);

	if (!ndev)
		return -ENODEV;

	addr->net = dev_net(ndev);
	addr->bound_dev_if = ubcore_bound_dev_if_rcu(ndev);

	return 0;
}

static int ubcore_copy_src_l2_addr_checked(struct ubcore_dev_addr *addr,
					   const struct net_device *ndev)
{
	if (!ndev->dev_addr || ndev->addr_len < UBCORE_MAC_BYTES)
		return -EADDRNOTAVAIL;

	if (!is_valid_ether_addr(ndev->dev_addr))
		return -EADDRNOTAVAIL;

	addr->dev_type = ndev->type;
	ether_addr_copy(addr->src_mac_addr, ndev->dev_addr);
	addr->bound_dev_if = ndev->ifindex;

	return 0;
}

static int ubcore_translate_ip_by_dip(const struct ubcore_net_addr *dip,
				      struct ubcore_dev_addr *addr)
{
	struct net_device *ndev = NULL;
	struct net_device *src_ndev = NULL;
	struct in6_addr daddr6;
	int ret;

	if (addr->bound_dev_if) {
		ndev = dev_get_by_index(addr->net, addr->bound_dev_if);
		if (!ndev)
			return -ENODEV;

		ret = ubcore_copy_src_l2_addr_checked(addr, ndev);
		dev_put(ndev);
		return ret;
	}

	if (dip->type == UBCORE_NET_ADDR_TYPE_IPV4) {
		src_ndev = __ip_dev_find(addr->net,
					 dip->net_addr.in4.addr, false);
	} else if (dip->type == UBCORE_NET_ADDR_TYPE_IPV6) {
		memcpy(&daddr6, dip->net_addr.raw, sizeof(daddr6));
		for_each_netdev_rcu(addr->net, ndev) {
			if (ipv6_chk_addr(addr->net, &daddr6, ndev, 1)) {
				src_ndev = ndev;
				break;
			}
		}
	} else {
		return -EAFNOSUPPORT;
	}

	if (!src_ndev)
		return -ENODEV;

	return ubcore_copy_src_l2_addr_checked(addr, src_ndev);
}

static bool ubcore_is_ip_loopback(const struct ubcore_net_addr *dip)
{
	struct in6_addr daddr6;

	if (dip->type == UBCORE_NET_ADDR_TYPE_IPV4)
		return ipv4_is_loopback(dip->net_addr.in4.addr);

	if (dip->type == UBCORE_NET_ADDR_TYPE_IPV6) {
		memcpy(&daddr6, dip->net_addr.raw, sizeof(daddr6));
		return ipv6_addr_loopback(&daddr6);
	}

	return false;
}

static int ubcore_set_src_addr_by_dst_rcu(struct ubcore_dev_addr *addr,
					  unsigned int *ndev_flags,
					  const struct ubcore_net_addr *dip,
					  const struct dst_entry *dst)
{
	struct net_device *ndev = READ_ONCE(dst->dev);

	if (!ndev)
		return -EINVAL;

	*ndev_flags = ndev->flags;
	if (ndev->flags & IFF_LOOPBACK)
		return ubcore_translate_ip_by_dip(dip, addr);

	return ubcore_copy_src_l2_addr_checked(addr, ndev);
}

static int ubcore_dst_fetch_ha(const struct dst_entry *dst_ety,
	struct ubcore_dev_addr *dev_addr, const void *dst_addr)
{
	struct neighbour *neigh;
	int result = 0;

	neigh = dst_neigh_lookup(dst_ety, dst_addr);
	if (!neigh)
		return -ENODATA;

	if (!(neigh->nud_state & NUD_VALID)) {
		neigh_event_send(neigh, NULL);
		result = -ENODATA;
	} else {
		neigh_ha_snapshot(dev_addr->dst_mac_addr, neigh, dst_ety->dev);
	}
	neigh_release(neigh);

	return result;
}

static int ubcore_fetch_ha(const struct dst_entry *dst, struct ubcore_dev_addr *dev_addr,
	const struct ubcore_net_addr *dip)
{
	const void *daddr = (dip->type == UBCORE_NET_ADDR_TYPE_IPV4) ?
		(const void *)&dip->net_addr.in4.addr :
		(const void *)&dip->net_addr;

	might_sleep();
	return ubcore_dst_fetch_ha(dst, dev_addr, daddr);
}

static int ubcore_addr_resolve_neigh(const struct dst_entry *dst, const struct ubcore_net_addr *dip,
	struct ubcore_dev_addr *addr, unsigned int ndev_flags)
{
	int ret = 0;

	if (ndev_flags & IFF_LOOPBACK) {
		memcpy(addr->dst_mac_addr, addr->src_mac_addr, UBCORE_MAC_BYTES);
	} else {
		if ((ndev_flags & IFF_NOARP)) {
			ubcore_log_err_rl("the device do ARP internally\n");
			return -1;
		}
		ret = ubcore_fetch_ha(dst, addr, dip);
	}
	return ret;
}

static int ubcore_addr6_resolve(struct ubcore_net_addr *sip, const struct ubcore_net_addr *dip,
	struct ubcore_dev_addr *dev_addr, struct dst_entry **pdst)
{
	struct in6_addr sin6_addr;
	struct in6_addr din6_addr;
	struct dst_entry *dst;
	struct flowi6 fl6;
	int ret;

	memcpy(&sin6_addr, &sip->net_addr, sizeof(struct in6_addr));
	memcpy(&din6_addr, &dip->net_addr, sizeof(struct in6_addr));
	memset(&fl6, 0, sizeof(fl6));
	fl6.daddr = din6_addr;
	fl6.saddr = sin6_addr;
	fl6.flowi6_oif = dev_addr->bound_dev_if;
	ret = ip6_dst_lookup(dev_addr->net, NULL, &dst, &fl6);
	if (ret != 0) {
		ubcore_log_err_rl("Failed to perform route lookup on flow\n");
		return ret;
	}
	dst = xfrm_lookup_route(dev_addr->net, dst, flowi6_to_flowi(&fl6), NULL, 0);
	if (IS_ERR(dst)) {
		ubcore_log_err_rl("Failed to find dst\n");
		return PTR_ERR(dst);
	}
	if (ipv6_addr_any(&sin6_addr))
		sin6_addr = fl6.saddr;
	dev_addr->hoplimit = ip6_dst_hoplimit(dst);

	*pdst = dst;
	return 0;
}

static int ubcore_addr4_resolve(struct ubcore_net_addr *sip, const struct ubcore_net_addr *dip,
	struct ubcore_dev_addr *dev_addr, struct rtable **prt)
{
	__be32 src_ip = sip->net_addr.in4.addr;
	__be32 dst_ip = dip->net_addr.in4.addr;
	struct rtable *rt;
	struct flowi4 fl4;
	int ret;

	memset(&fl4, 0, sizeof(fl4));
	fl4.daddr = dst_ip;
	fl4.saddr = src_ip;
	fl4.flowi4_oif = dev_addr->bound_dev_if;
	rt = ip_route_output_key(dev_addr->net, &fl4);
	ret = PTR_ERR_OR_ZERO(rt);
	if (ret)
		return ret;

	sip->net_addr.in4.addr = fl4.saddr;
	dev_addr->hoplimit = ip4_dst_hoplimit(&rt->dst);
	*prt = rt;
	return 0;
}

int ubcore_get_dmac_by_ip(struct ubcore_device *dev,
	const struct ubcore_net_addr *net_addr, uint8_t *mac)
{
	struct ubcore_dev_addr dev_addr = {0};
	struct ubcore_net_addr sip = {0};
	struct dst_entry *dst = NULL;
	unsigned int ndev_flags = 0;
	struct rtable *rt = NULL;
	int ret;

	eth_zero_addr(mac);
	if (net_addr->type != UBCORE_NET_ADDR_TYPE_IPV4 &&
	    net_addr->type != UBCORE_NET_ADDR_TYPE_IPV6)
		return -EAFNOSUPPORT;

	rcu_read_lock();
	ret = ubcore_init_dev_addr_rcu(dev, &dev_addr);
	if (ret) {
		rcu_read_unlock();
		ubcore_log_err_rl("Failed to get dmac, no net_dev available!\n");
		return ret;
	}

	if (ubcore_is_ip_loopback(net_addr)) {
		ret = ubcore_copy_src_l2_addr_checked(&dev_addr,
						      READ_ONCE(dev->netdev));
		if (!ret)
			ether_addr_copy(mac, dev_addr.src_mac_addr);
		rcu_read_unlock();
		return ret;
	}

	if (net_addr->type == UBCORE_NET_ADDR_TYPE_IPV4) {
		ret = ubcore_addr4_resolve(&sip, net_addr, &dev_addr, &rt);
		dst = &rt->dst;
	} else
		ret = ubcore_addr6_resolve(&sip, net_addr, &dev_addr, &dst);
	if (ret) {
		rcu_read_unlock();
		ubcore_log_err_rl("Failed to find dst, ret is %d\n", ret);
		return ret;
	}

	ret = ubcore_set_src_addr_by_dst_rcu(&dev_addr, &ndev_flags, net_addr,
					     dst);
	rcu_read_unlock();
	if (ret) {
		ubcore_log_err_rl("Failed to resolve source L2 address, ret is %d\n",
				  ret);
		goto free_rt;
	}
	ret = ubcore_addr_resolve_neigh(dst, net_addr, &dev_addr, ndev_flags);
	if (!ret && is_zero_ether_addr(dev_addr.dst_mac_addr))
		ret = -EADDRNOTAVAIL;

	if (!ret)
		ether_addr_copy(mac, dev_addr.dst_mac_addr);

free_rt:
	if (net_addr->type == UBCORE_NET_ADDR_TYPE_IPV4)
		ip_rt_put(rt);
	else
		dst_release(dst);
	return ret;
}
