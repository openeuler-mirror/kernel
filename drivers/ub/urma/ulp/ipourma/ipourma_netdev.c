// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
 *
 * Description: ipourma netdev operations
 */

#include <net/addrconf.h>
#include <net/pkt_sched.h>
#include <net/net_namespace.h>
#include <net/ip_fib.h>
#include <net/route.h>
#include <linux/version.h>
#include <linux/netdevice.h>
#include <linux/mutex.h>
#include <linux/ipv6.h>
#include <linux/in6.h>
#include <linux/if_ether.h>
#include <linux/if_arp.h>
#include <linux/interrupt.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/ethtool.h>
#include <linux/idr.h>

#include "ipourma_res.h"
#include "ipourma_ub.h"
#include "ipourma_main.h"
#include "ipourma_ip.h"
#include "ipourma_err.h"
#include "ipourma_utils.h"
#include "ipourma_addr_res.h"
#include "ipourma_ethtool.h"
#include "ipourma_netlink.h"
#include "ipourma_sysfs.h"
#include "ub/urma/ubcore_uapi.h"
#include "ipourma_netdev.h"

#define IN6_ADDR_BITS   (sizeof(struct in6_addr) * 8)

/* 252..255 are RT_TABLE_COMPAT/_DEFAULT/_MAIN/_LOCAL */
#define IPOURMA_ROUTE_TBL_MIN	100
#define IPOURMA_ROUTE_TBL_MAX	251

static DEFINE_IDA(g_route_tbl_ida);
static DEFINE_MUTEX(g_route_tbl_lock);

static int ipourma_alloc_route_tbl_idx(struct ipourma_dev_priv *priv)
{
	int tbl;

	mutex_lock(&g_route_tbl_lock);
	if (priv->route_tbl_idx) {
		mutex_unlock(&g_route_tbl_lock);
		return priv->route_tbl_idx;
	}
	tbl = ida_alloc_range(&g_route_tbl_ida, IPOURMA_ROUTE_TBL_MIN,
			      IPOURMA_ROUTE_TBL_MAX, GFP_KERNEL);
	if (tbl >= 0)
		priv->route_tbl_idx = (u8)tbl;
	mutex_unlock(&g_route_tbl_lock);

	return tbl;
}

static int prepare_route_rule(struct ipourma_dev_priv *priv, struct sk_buff *skb, int type,
							  struct in6_addr *src_ipv6)
{
	struct fib_rule_hdr *frh;
	struct nlmsghdr *nlh;
	int nlmsg_flags;
	int tbl;

	NETLINK_CB(skb).portid = 0;
	NETLINK_CB(skb).dst_group = 0;
	NETLINK_CB(skb).flags = NETLINK_SKB_DST;

	if (type == RTM_NEWRULE)
		nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE;
	else
		nlmsg_flags = NLM_F_REQUEST;

	nlh = nlmsg_put(skb, 0, 0, type,
		sizeof(struct fib_rule_hdr), nlmsg_flags);
	if (IS_ERR_OR_NULL(nlh))
		return -EMSGSIZE;

	frh = nlmsg_data(nlh);
	memset(frh, 0, sizeof(*frh));
	frh->family = AF_INET6;
	frh->action = FR_ACT_TO_TBL;
	frh->src_len = (u8)IN6_ADDR_BITS;
	if (priv->route_tbl_idx) {
		frh->table = priv->route_tbl_idx;
	} else {
		tbl = ipourma_alloc_route_tbl_idx(priv);
		if (tbl < 0)
			return tbl;
		frh->table = (u8)tbl;
	}

	if (nla_put(skb, FRA_SRC, sizeof(struct in6_addr), src_ipv6))
		return -EMSGSIZE;

	nlmsg_end(skb, nlh);

	return 0;
}

static int ipourma_add_route_rule(struct ipourma_dev_priv *priv, union ubcore_eid *eid,
				 struct net *net)
{
	struct in6_addr addr;
	struct sk_buff *skb;
	int ret;

	if (IS_ERR_OR_NULL(priv) || IS_ERR_OR_NULL(eid))
		return -EINVAL;

	ret = ipourma_resolve_ipaddr(priv->dev, ETH_P_IPV6, eid, &addr);
	if (ret != 0) {
		netdev_err(priv->dev, "Faile to resolve eid "EID_FMT"\n", EID_ARGS(*eid));
		return ret;
	}

	skb = nlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (IS_ERR_OR_NULL(skb)) {
		netdev_err(priv->dev, "Failed to alloc skb\n");
		return -ENOMEM;
	}

	ret = prepare_route_rule(priv, skb, RTM_NEWRULE, &addr);
	if (ret != 0) {
		netdev_err(priv->dev, "Failed to prepare rule, ret = %d\n", ret);
		kfree_skb(skb);
		return ret;
	}

	ret = rtnl_unicast(skb, net, 0);
	if (ret)
		netdev_err(priv->dev, "Failed to new route\n");

	return ret;
}

/* Delete the fib rule of one eid in the caller-supplied net. */
static int ipourma_del_route_rule(struct ipourma_dev_priv *priv, union ubcore_eid *eid,
				 struct net *net)
{
	struct in6_addr addr;
	struct sk_buff *skb;
	int ret;

	if (IS_ERR_OR_NULL(priv) || IS_ERR_OR_NULL(eid))
		return -EINVAL;

	/* No rule was ever created for this device: nothing to delete. */
	if (!priv->route_tbl_idx)
		return 0;

	ret = ipourma_resolve_ipaddr(priv->dev, ETH_P_IPV6, eid, &addr);
	if (ret != 0)
		return ret;

	skb = nlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (IS_ERR_OR_NULL(skb))
		return -ENOMEM;

	if (prepare_route_rule(priv, skb, RTM_DELRULE, &addr)) {
		kfree_skb(skb);
		return -EMSGSIZE;
	}

	ret = rtnl_unicast(skb, net, 0);
	if (ret)
		netdev_err(priv->dev, "Failed to del route rule\n");

	return ret;
}

static int prepare_route_entry(struct ipourma_dev_priv *priv, struct sk_buff *skb,
			       int type, int oif)
{
	struct nlmsghdr *nlh;
	struct rtmsg *rtm;
	int nlmsg_flags;

	NETLINK_CB(skb).portid = 0;
	NETLINK_CB(skb).dst_group = 0;
	NETLINK_CB(skb).flags = NETLINK_SKB_DST;

	if (type == RTM_NEWROUTE)
		nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE;
	else
		nlmsg_flags = NLM_F_REQUEST;

	nlh = nlmsg_put(skb, 0, 0, type,
		sizeof(struct fib_rule_hdr), nlmsg_flags);
	if (IS_ERR_OR_NULL(nlh))
		return -EMSGSIZE;

	rtm = nlmsg_data(nlh);
	rtm->rtm_family = AF_INET6;
	rtm->rtm_dst_len = 0;
	rtm->rtm_src_len = 0;
	rtm->rtm_protocol = RTPROT_STATIC;
	rtm->rtm_scope = RT_SCOPE_UNIVERSE;
	rtm->rtm_type = RTN_UNICAST;
	rtm->rtm_table = priv->route_tbl_idx;

	if (nla_put_u32(skb, RTA_OIF, oif))
		return -EMSGSIZE;

	nlmsg_end(skb, nlh);

	return 0;
}

static void ipourma_add_route_entry(struct work_struct *work)
{
	struct ipourma_dev_priv *priv;
	struct sk_buff *skb;
	struct net *net;
	int ret;

	priv = container_of(work, struct ipourma_dev_priv, set_route_entry);

	net = maybe_get_net(dev_net(priv->dev));
	if (!net)
		return;

	skb = nlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (IS_ERR_OR_NULL(skb)) {
		netdev_err(priv->dev, "Failed to alloc skb\n");
		put_net(net);
		return;
	}

	if (prepare_route_entry(priv, skb, RTM_NEWROUTE, priv->dev->ifindex)) {
		netdev_err(priv->dev, "Failed to prepare route entry\n");
		nlmsg_free(skb);
		put_net(net);
		return;
	}

	ret = rtnl_unicast(skb, net, 0);
	if (ret)
		netdev_err(priv->dev, "Failed to new route\n");
	put_net(net);
}

/* Delete the route entry against the caller-supplied net/oif. */
static int ipourma_del_route_entry(struct ipourma_dev_priv *priv, struct net *net, int oif)
{
	struct sk_buff *skb;
	int ret;

	if (IS_ERR_OR_NULL(priv))
		return -EINVAL;

	skb = nlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (IS_ERR_OR_NULL(skb))
		return -ENOMEM;

	if (prepare_route_entry(priv, skb, RTM_DELROUTE, oif)) {
		kfree_skb(skb);
		return -EMSGSIZE;
	}

	ret = rtnl_unicast(skb, net, 0);
	if (ret)
		netdev_err(priv->dev, "Failed to del route entry\n");

	return ret;
}

void ipourma_add_route(struct work_struct *work)
{
	struct ipourma_dev_priv *priv;
	struct net *net;
	int i;
	int ret = -1;
	bool flag = false;

	priv = container_of(work, struct ipourma_dev_priv, set_route);

	net = maybe_get_net(dev_net(priv->dev));
	if (!net)
		return;

	for (i = 0; i < UBCORE_MAX_SIP; i++) {
		if (eid_is_empty(&priv->eid_info[i].eid)
				|| priv->eid_info[i].eid_index != i)
			continue;
		ret = ipourma_add_route_rule(priv, &(priv->eid_info[i].eid), net);
		flag = true;
		if (ret != 0)
			goto ROUTE_ERR;
	}
	if (flag)
		queue_work(priv->net_config_wq, &(priv->set_route_entry));
	put_net(net);
	return;

ROUTE_ERR:
	for (i--; i >= 0; i--)
		ipourma_del_route_rule(priv, &(priv->eid_info[i].eid), net);
	put_net(net);
}

/* Delete the route entry and per-eid rules against the captured old net/oif. */
static void ipourma_del_route(struct ipourma_dev_priv *priv, struct net *net, int oif)
{
	int ret;
	int i;

	ipourma_del_route_entry(priv, net, oif);
	if (!IS_ERR_OR_NULL(priv->eid_info)) {
		for (i = 0; i < UBCORE_MAX_SIP; i++) {
			if (eid_is_empty(&priv->eid_info[i].eid)
					|| priv->eid_info[i].eid_index != i)
				continue;
			ret = ipourma_del_route_rule(priv, &priv->eid_info[i].eid, net);
			if (ret != 0)
				netdev_err(priv->dev, "Failed to del route rule for eid index %d, ret = %d\n",
					   i, ret);
		}
	}
}

static int ipourma_ndo_init(struct net_device *dev)
{
	int ret = 0;

	if (IS_ERR_OR_NULL(dev))
		return -EINVAL;
	/* HW DO NOT support TSO */
	dev->hw_features &= ~NETIF_F_FRAGLIST;

	ret = ipourma_urma_dev_init(dev);

	return ret;
}

static void ipourma_ndo_uninit(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	bool unregister_handler;

	/* Detach from ubcore on every destruction path (also `ip link del`).
	 * Runs under rtnl_lock. */
	mutex_lock(&priv->evt_lock);
	priv->eid_dying = true;
	unregister_handler = priv->eid_handler_registered;
	priv->eid_handler_registered = false;
	if (priv->sysfs_registered) {
		ipourma_unregister_sysfs(priv);
		priv->sysfs_registered = false;
	}
	mutex_unlock(&priv->evt_lock);

	/* Outside evt_lock: the handler takes evt_lock under the event rwsem
	 * read side, so the write side here would deadlock. */
	if (unregister_handler)
		ubcore_unregister_event_handler(priv->urma_dev, &priv->eid_change_handler);

	atomic_set(&priv->need_set_ip, 0);
}

static inline void ipourma_napi_enable(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	napi_enable(&priv->napi_send);
	napi_enable(&priv->napi_recv);
}

static inline void ipourma_rearm_jfc(struct ipourma_dev_priv *priv)
{
	if (IS_ERR_OR_NULL(priv->rx_jfc) || ubcore_rearm_jfc(priv->rx_jfc, false) != 0) {
		netdev_dbg(priv->dev, "%s\n", ipourma_err_desc(IPOURMA_REARM_JFC_FAILED));
		priv->runtime_stats.rx_stats.rearm_failed++;
	} else
		priv->runtime_stats.rx_stats.rearm_success++;
	if (IS_ERR_OR_NULL(priv->tx_jfc) || ubcore_rearm_jfc(priv->tx_jfc, false) != 0) {
		netdev_dbg(priv->dev, "%s\n", ipourma_err_desc(IPOURMA_REARM_JFC_FAILED));
		priv->runtime_stats.tx_stats.rearm_failed++;
	} else
		priv->runtime_stats.tx_stats.rearm_success++;
}

static int ipourma_open(struct net_device *dev)
{
	struct ipourma_dev_priv *priv;
	int ret = 0;

	if (IS_ERR_OR_NULL(dev))
		return -EINVAL;
	priv = netdev_priv(dev);

	/* Serialize with the eid handler and the register work (evt_lock). */
	mutex_lock(&priv->evt_lock);
	ret = ipourma_restart_rings(priv);
	mutex_unlock(&priv->evt_lock);
	if (ret != 0) {
		netdev_err(dev, "Device opened failed. ret = %d\n", ret);
		return ret;
	}

	ipourma_napi_enable(dev);
	netif_start_queue(dev);
	dev->flags |= IFF_RUNNING;
	netif_carrier_on(dev);
	set_bit(IPOURMA_DEV_ADMIN_UP, &priv->flags);
	ipourma_rearm_jfc(priv);
	netdev_info(dev, "Device opened.\n");

	return 0;
}

static inline void ipourma_napi_disable(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	napi_disable(&priv->napi_send);
	napi_disable(&priv->napi_recv);
}

/* Runs outside rtnl_lock so rtnl_unicast() can take it. */
static void ipourma_netns_cleanup_work(struct work_struct *work)
{
	struct ipourma_netns_cleanup *cleanup =
		container_of(work, struct ipourma_netns_cleanup, work);
	struct ipourma_dev_priv *priv = cleanup->priv;

	ipourma_del_route(priv, cleanup->net, cleanup->ifindex);
	ipourma_unset_ipv6_addr_n(priv, cleanup->net, cleanup->ifindex);
	put_net(cleanup->net);
	kfree(cleanup);
}

static int ipourma_stop(struct net_device *dev)
{
	struct ipourma_dev_priv *priv;
	struct ipourma_netns_cleanup *cleanup;
	struct net *net;

	if (IS_ERR_OR_NULL(dev))
		return -EINVAL;
	priv = netdev_priv(dev);

	ipourma_napi_disable(dev);
	clear_bit(IPOURMA_DEV_ADMIN_UP, &priv->flags);
	netif_stop_queue(dev);
	if (!IS_ERR_OR_NULL(priv->tjetty_lru.import_wq))
		flush_workqueue(priv->tjetty_lru.import_wq);
	if (!IS_ERR_OR_NULL(priv->rx_wq))
		flush_workqueue(priv->rx_wq);
	/* Serialize with the eid handler and the register work (evt_lock). */
	mutex_lock(&priv->evt_lock);
	priv->anchor_eid_idx = -1;
	ipourma_reset_rings(priv);
	ipourma_lru_clear(&priv->tjetty_lru);
	mutex_unlock(&priv->evt_lock);
	netif_carrier_off(dev);
	dev->flags &= ~IFF_RUNNING;

	/* Defer the deletion (rtnl_unicast() cannot run under rtnl_lock)
	 * against the pre-move net/ifindex captured here. maybe_get_net()
	 * skips a dying namespace, whose FIB dies with it. */
	net = maybe_get_net(dev_net(dev));
	if (net && !IS_ERR_OR_NULL(priv->eid_info) &&
			!IS_ERR_OR_NULL(priv->net_config_wq)) {
		cleanup = kzalloc(sizeof(*cleanup), GFP_KERNEL);
		if (!IS_ERR_OR_NULL(cleanup)) {
			INIT_WORK(&cleanup->work, ipourma_netns_cleanup_work);
			cleanup->priv = priv;
			cleanup->net = net;
			cleanup->ifindex = dev->ifindex;
			queue_work(priv->net_config_wq, &cleanup->work);
			net = NULL; /* reference transferred to the work */
		} else {
			netdev_err(dev, "Failed to alloc netns cleanup work\n");
		}
	}
	if (net)
		put_net(net);

	netdev_info(dev, "Device closed.\n");

	return 0;
}

static int ipourma_change_mtu(struct net_device *dev, int mtu)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);
	bool flag;

	if (IS_ERR_OR_NULL(dev))
		return -EINVAL;

	/* if device is running, then user should not change the mtu */
	if (netif_running(dev)) {
		pr_err("cannot change mtu when device is running\n");
		return -EINVAL;
	}

	/* check ranges */
	if ((mtu < IPOURMA_MIN_MTU) ||
	    (mtu > (int)(priv->urma_mtu - IPOURMA_HARD_LEN)))
		return -EINVAL;

	flag = netif_carrier_ok(dev);
	netif_carrier_off(dev);
	dev->mtu = (uint32_t)mtu;
	if (flag)
		netif_carrier_on(dev);
	pr_info("change mtu to %d success!\n", dev->mtu);
	return 0;
}

static netdev_features_t ipourma_fix_features(struct net_device *dev,
	netdev_features_t features)
{
	if (IS_ERR_OR_NULL(dev))
		return -EINVAL;

	return features & (~(NETIF_F_GSO | NETIF_F_TSO | NETIF_F_SG));
}

static netdev_tx_t ipourma_start_xmit(struct sk_buff *skb, struct net_device *dev)
{
	union ubcore_eid src_eid, dst_eid;
	struct ipourma_dev_priv *priv;
	u16 proto;
	int ret;

	if (IS_ERR_OR_NULL(dev) || IS_ERR_OR_NULL(skb) ||
		IS_ERR_OR_NULL(skb->head) || IS_ERR_OR_NULL(skb->data))
		return -EINVAL;

	priv  = netdev_priv(dev);
	priv->runtime_stats.tx_stats.num_recv_pkts_from_kernel++;
	proto = ntohs(skb->protocol);

	pr_skb_head_plus_linear(skb, "start xmit");
	/* only support IPv6 */
	if (proto != ETH_P_IPV6) {
		priv->runtime_stats.tx_stats.not_ipv6_proto++;
		netdev_dbg(dev, "Unsupported ether type: %u", proto);
		goto drop_out;
	}
	/* check skb */
	ret = ipourma_check_skb(dev, skb);
	if (ret != IPOURMA_OK)
		goto drop_out;

	ipourma_resolve_eids(dev, skb, proto, &src_eid, &dst_eid);

	ret = ipourma_xmit(dev, skb, &src_eid, &dst_eid);
	if (ret != IPOURMA_OK)
		goto err_out;

	return NETDEV_TX_OK;

drop_out:
	dev->stats.tx_dropped++;
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
err_out:
	dev->stats.tx_errors++;
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static void ipourma_timeout(struct net_device *dev, unsigned int txqueue)
{
	struct ipourma_dev_priv *priv;

	if (IS_ERR_OR_NULL(dev))
		return;

	priv = netdev_priv(dev);
	netdev_err(dev, "Transmit timeout at %ld, latency %d\n",
		jiffies, jiffies_to_msecs(jiffies - dev_trans_start(dev)));
	if (IS_ERR_OR_NULL(priv->tx_ring))
		return;
	for (int i = 0; i < (int)priv->jetty_cnt; i++) {
		if (IS_ERR_OR_NULL(priv->tx_ring[i]))
			continue;
		netdev_err(dev, "queue stopped %d, tx_head %u, tx_tail %u\n",
			netif_queue_stopped(dev), priv->tx_head[i], priv->tx_tail[i]);
	}
}

/*
 * for real net device, return 0.
 */
static int ipourma_get_iflink(const struct net_device *dev)
{
	return 0;
}

static void ipourma_get_stats(struct net_device *dev, struct rtnl_link_stats64 *stats)
{
	// fill in stats
	if (IS_ERR_OR_NULL(dev) || IS_ERR_OR_NULL(stats))
		return;
	netdev_stats_to_stats64(stats, &dev->stats);
}

static int ipourma_ioctl(struct net_device *dev, struct ifreq *ifr, int cmd)
{
	/* if ipourma has some private functions in the future, ioctl will call them here. */
	return 0;
}

static const struct net_device_ops ipourma_netdev_ops = {
	.ndo_init		 = ipourma_ndo_init,
	.ndo_uninit		 = ipourma_ndo_uninit,
	.ndo_open		 = ipourma_open,
	.ndo_stop		 = ipourma_stop,
	.ndo_change_mtu		 = ipourma_change_mtu,
	.ndo_fix_features	 = ipourma_fix_features,
	.ndo_start_xmit		 = ipourma_start_xmit,
	.ndo_tx_timeout		 = ipourma_timeout,
	.ndo_get_iflink		 = ipourma_get_iflink,
	.ndo_get_stats64	 = ipourma_get_stats,
	.ndo_eth_ioctl		 = ipourma_ioctl,
};

static void ipourma_netdev_destructor(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	complete(&priv->todo_done);
}

static void ipourma_netdev_setup(struct net_device *dev)
{
	dev->netdev_ops        = &ipourma_netdev_ops;

	ipourma_set_ethtool_ops(dev);
	ipourma_set_rtnl_link_ops(dev);

	dev->type              = ARPHRD_NONE;
	dev->hard_header_len   = 0;
	dev->min_header_len    = 0;
	dev->needed_headroom   = IPOURMA_HARD_LEN;
	dev->addr_len          = 0;
	dev->tx_queue_len      = DEFAULT_TX_QUEUE_LEN;
	dev->needs_free_netdev = false;
	dev->priv_destructor   = ipourma_netdev_destructor;
	dev->mtu               = IPOURMA_DEFAULT_MTU;
	dev->flags            |= IFF_NOARP;
	dev->features         |= NETIF_F_HIGHDMA |
								NETIF_F_GRO;
	dev->features         &= ~(NETIF_F_SG | NETIF_F_TSO | NETIF_F_GSO);
	dev->num_rx_queues     = 1;
	dev->num_tx_queues     = 1;
	dev->watchdog_timeo    = HZ;
	dev->priv_flags |= IFF_NO_ADDRCONF;

	netif_keep_dst(dev);
}

static inline void ipourma_open_dev(struct work_struct *work)
{
	struct ipourma_dev_priv *priv = container_of(work, struct ipourma_dev_priv, set_dev_up);
	struct net_device *dev = priv->dev;

	if (priv->unregistering)
		return;
	rtnl_lock();
	/* The device may be gone after waiting for rtnl_lock. */
	if (!priv->unregistering && dev->reg_state == NETREG_REGISTERED)
		dev_change_flags(dev, dev->flags | IFF_UP, NULL);
	rtnl_unlock();
}

static inline void ipourma_close_dev(struct work_struct *work)
{
	struct ipourma_dev_priv *priv = container_of(work, struct ipourma_dev_priv,
						     set_dev_down);
	struct net_device *dev = priv->dev;

	rtnl_lock();
	if (netif_running(dev))
		dev_change_flags(dev, dev->flags & ~IFF_UP, NULL);
	rtnl_unlock();
}

static inline void ipourma_init_stats(struct ipourma_dev_priv *priv)
{
	memset(&(priv->runtime_stats.tx_stats), 0, sizeof(priv->runtime_stats.tx_stats));
	memset(&(priv->runtime_stats.rx_stats), 0, sizeof(priv->runtime_stats.rx_stats));
	spin_lock_init(&(priv->runtime_stats.lock));
}

static u32 ipourma_mtu_to_bytes(enum ubcore_mtu mtu)
{
	switch (mtu) {
	case UBCORE_MTU_256:
		return 256;
	case UBCORE_MTU_512:
		return 512;
	case UBCORE_MTU_1024:
		return 1024;
	case UBCORE_MTU_2048:
		return 2048;
	case UBCORE_MTU_4096:
		return 4096;
	case UBCORE_MTU_8192:
		return 8192;
	default:
		return IPOURMA_URMA_MAX_MTU;
	}
}

static int ipourma_priv_base_init(struct net_device *dev,
	struct ubcore_device *urma_dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	mutex_init(&priv->evt_lock);
	init_completion(&priv->todo_done);
	priv->urma_dev = urma_dev;
	priv->dev = dev;
	priv->urma_mtu = ipourma_mtu_to_bytes(urma_dev->attr.port_attr[0].max_mtu);
	if (priv->urma_mtu - IPOURMA_HARD_LEN < IPOURMA_MIN_MTU) {
		netdev_err(dev, "device mtu %u too small, min %u required (urma_mtu - header >= %u)\n",
			   priv->urma_mtu, IPOURMA_MIN_MTU + IPOURMA_HARD_LEN, IPOURMA_MIN_MTU);
		return -1;
	}
	dev->mtu = priv->urma_mtu - IPOURMA_HARD_LEN;
	priv->parent = NULL;
	priv->eid_info = NULL;
	priv->eid_info_exist = NULL;
	priv->eid_count = 0;
	priv->tjetty_lru.count = 0;
	priv->tjetty_lru.pending_cnt = 0;
	priv->need_restart_ring = false;
	priv->unregistering = false;
	priv->netdev_registered = false;
	priv->tjetty_lru.tjetty_capacity = IPOURMA_DEFAULT_TJETTY_CAP;

	ipourma_init_stats(priv);
	INIT_WORK(&(priv->set_dev_up), ipourma_open_dev);
	INIT_WORK(&(priv->set_dev_down), ipourma_close_dev);
	INIT_WORK(&(priv->set_ip), ipourma_init_ipv6_addr);
	INIT_WORK(&(priv->set_route), ipourma_add_route);
	INIT_WORK(&(priv->set_route_entry), ipourma_add_route_entry);
	INIT_WORK(&(priv->rx_cr_event), ipourma_rx_cr_event);
	INIT_WORK(&(priv->register_netdev), ipourma_register_netdev);
	atomic_set(&priv->rx_jfr_ref, 0);
	atomic_set(&priv->tx_ring_blocked, 0);
	atomic_set(&priv->need_set_ip, 1);
	atomic_set(&priv->need_anchor, 0);
	priv->anchor_eid_idx = -1;
	spin_lock_init(&priv->tjetty_lru.lock);
	spin_lock_init(&priv->set_ip_lock);
	spin_lock_init(&priv->anchor_lock);
	INIT_LIST_HEAD(&priv->tjetty_lru.list);
	INIT_LIST_HEAD(&priv->tjetty_lru.pending_list);
	INIT_LIST_HEAD(&priv->set_ip_list);

	priv->register_wq = alloc_workqueue("ipourma_register_wq", WQ_MEM_RECLAIM, 0);
	if (IS_ERR_OR_NULL(priv->register_wq))
		return -1;
	return IPOURMA_OK;
}

struct net_device *ipourma_alloc_netdev(struct ubcore_device *urma_dev)
{
	struct ipourma_dev_priv *priv;
	struct net_device *dev;

	pr_debug("alloc_netdev\n");
	dev = alloc_netdev(sizeof(struct ipourma_dev_priv), "ipourma%d",
					   NET_NAME_PREDICTABLE, ipourma_netdev_setup);
	if (IS_ERR_OR_NULL(dev)) {
		pr_err("Failed to allocate net_device\n");
		return NULL;
	}
	priv = netdev_priv(dev);
	if (unlikely(ipourma_priv_base_init(dev, urma_dev) != IPOURMA_OK)) {
		free_netdev(dev);
		return NULL;
	}
	if (unlikely(ipourma_init_tjetty_hmap(dev) != IPOURMA_OK)) {
		/* free netdev which has been alloced before eid_init */
		destroy_workqueue(priv->register_wq);
		free_netdev(dev);
		return NULL;
	}
	/* bind netdev under udma device so
	 * /sys/class/ubcore/<udmaXX>/device/net/ipourmaX is available */
	if (urma_dev->dev.parent != NULL)
		SET_NETDEV_DEV(dev, urma_dev->dev.parent);
	pr_debug("alloc_netdev completed.\n");

	return dev;
}

static inline void ipourma_priv_eid_uninit(struct ipourma_dev_priv *priv)
{
	kfree(priv->eid_info);
	priv->eid_info = NULL;
	kfree(priv->eid_info_exist);
	priv->eid_info_exist = NULL;
	kfree(priv->tx_ring_is_full);
	priv->tx_ring_is_full = NULL;
	priv->eid_count = 0;
}

int ipourma_unalloc_netdev(struct net_device *dev)
{
	struct ipourma_dev_priv *priv = netdev_priv(dev);

	if (priv->eid_info)
		ipourma_priv_eid_uninit(priv);

	if (priv->route_tbl_idx) {
		ida_free(&g_route_tbl_ida, priv->route_tbl_idx);
		priv->route_tbl_idx = 0;
	}
	mutex_destroy(&priv->evt_lock);
	free_netdev(dev);
	return 0;
}

void ipourma_route_tbl_uninit(void)
{
	ida_destroy(&g_route_tbl_ida);
}

static void set_ip_callback(struct work_struct *work)
{
	struct delayed_work *d_work = container_of(work, struct delayed_work, work);
	struct ipourma_set_ip_work *set_ip_work =
					container_of(d_work, struct ipourma_set_ip_work, d_work);
	struct ipourma_dev_priv *priv = set_ip_work->priv;
	struct net *net;
	int eid_idx = set_ip_work->eid_idx;
	int ret = IPOURMA_OK;

	if (atomic_read(&priv->need_set_ip) == 0)
		return;
	if (!netif_running(priv->dev)) {
		schedule_delayed_work(d_work, msecs_to_jiffies(MSEC_PER_SEC));
		return;
	}
	net = maybe_get_net(dev_net(priv->dev));
	if (!net)
		return;
	ret = ipourma_send_ipv6_netlink(priv->dev, &(priv->eid_info[eid_idx].eid), RTM_NEWADDR,
					net);
	if (ret != 0) {
		put_net(net);
		return;
	}

	ret = ipourma_add_route_rule(priv, &(priv->eid_info[eid_idx].eid), net);
	if (ret != 0) {
		ret = ipourma_send_ipv6_netlink(priv->dev,
						&(priv->eid_info[eid_idx].eid),
						RTM_DELADDR, net);
		put_net(net);
		return;
	}
	ipourma_add_route_entry(&(priv->set_route_entry));
	put_net(net);
}

static void ipourma_init_set_ip_work(struct ipourma_dev_priv *priv, u32 eid_idx)
{
	struct ipourma_set_ip_work *set_ip_work = NULL;
	struct delayed_work *d_work = NULL;

	set_ip_work = kzalloc(sizeof(struct ipourma_set_ip_work), GFP_KERNEL);
	if (IS_ERR_OR_NULL(set_ip_work)) {
		netdev_err(priv->dev, "kzalloc set_ip_work_failed, eid_idx = %u", eid_idx);
		return;
	}
	set_ip_work->priv = priv;
	set_ip_work->eid_idx = eid_idx;
	d_work = &set_ip_work->d_work;
	INIT_DELAYED_WORK(d_work, set_ip_callback);
	spin_lock(&priv->set_ip_lock);
		if (atomic_read(&priv->need_set_ip) == 0) {
			spin_unlock(&priv->set_ip_lock);
			kfree(set_ip_work);
			return;
		}
		list_add(&set_ip_work->list, &priv->set_ip_list);
	spin_unlock(&priv->set_ip_lock);
	schedule_delayed_work(d_work, msecs_to_jiffies(MSEC_PER_SEC));
}

int ipourma_create_new_eid(struct ipourma_dev_priv *priv, u32 eid_idx)
{
	bool is_first = false;
	int ret;

	spin_lock(&priv->anchor_lock);
	if (atomic_read(&priv->need_anchor) == 0) {
		atomic_set(&priv->need_anchor, 1);
		priv->anchor_eid_idx = (int)eid_idx;
		is_first = true;
	}
	spin_unlock(&priv->anchor_lock);

	if (is_first) {
		for (u32 i = 0; i < priv->jetty_cnt; i++) {
			ret = ipourma_urma_init_by_jetty(priv, i);
			if (ret != IPOURMA_OK) {
				netdev_err(priv->dev,
					"init urma resources failed on eid %u jetty %u, closing device\n",
					eid_idx, i);
				if (!IS_ERR_OR_NULL(priv->net_config_wq))
					queue_work(priv->net_config_wq, &priv->set_dev_down);
				return ret;
			}
		}
	}
	ipourma_init_set_ip_work(priv, eid_idx);
	return IPOURMA_OK;
}
