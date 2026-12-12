// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
 *
 * Description: ipourma ip configuration support
 */

#include <net/netlink.h>
#include <linux/skbuff.h>
#include <linux/rtnetlink.h>
#include <linux/inet.h>
#include "ipourma_addr_res.h"
#include "ipourma_ip.h"

#define IPV6_PREFIX_LEN 64

/* Same as ipourma_send_ipv6_netlink(), but targets the given net/ifindex. */
static int ipourma_send_ipv6_netlink_n(struct net_device *dev, union ubcore_eid *eid, int msg_type,
				struct net *net, int ifindex)
{
	struct sk_buff *skb;
	struct nlmsghdr *nlh;
	struct ifaddrmsg *ifa;
	struct in6_addr addr;
	int nlmsg_flags;
	int ret;

	ret = ipourma_resolve_ipaddr(dev, ETH_P_IPV6, eid, &addr);
	if (ret != 0)
		return ret;

	size_t msg_size = NLMSG_SPACE(sizeof(struct ifaddrmsg))
					+ (uint32_t)nla_total_size(sizeof(struct in6_addr));
	skb = nlmsg_new(msg_size, GFP_KERNEL);
	if (IS_ERR_OR_NULL(skb)) {
		pr_err("send_ipv6_netlink:alloc skb failed\n");
		return -ENOMEM;
	}

	if (msg_type == RTM_NEWADDR)
		nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
	else
		nlmsg_flags = NLM_F_REQUEST;

	nlh = nlmsg_put(skb, 0, 0, msg_type, sizeof(struct ifaddrmsg), nlmsg_flags);
	if (IS_ERR_OR_NULL(nlh)) {
		kfree_skb(skb);
		pr_err("send_ipv6_netlink:construct netlink msg failed\n");
		return -IPOURMA_NLMSG_ERR;
	}

	NETLINK_CB(skb).portid = 0;
	NETLINK_CB(skb).dst_group = 0;
	NETLINK_CB(skb).flags = NETLINK_SKB_DST;

	ifa = nlmsg_data(nlh);
	ifa->ifa_family = AF_INET6;
	ifa->ifa_prefixlen = IPV6_PREFIX_LEN;
	ifa->ifa_index = (uint32_t)ifindex;
	ifa->ifa_scope = RT_SCOPE_UNIVERSE;
	ifa->ifa_flags = IFA_F_PERMANENT;

	ret = nla_put(skb, IFA_ADDRESS, sizeof(struct in6_addr), &addr);
	if (ret != 0) {
		kfree_skb(skb);
		pr_err("send_ipv6_netlink:construct netlink data failed: %d\n", ret);
		return -IPOURMA_NLDATA_ERR;
	}
	nlmsg_end(skb, nlh);

	/*
	 * send a netlink message to the kernel to simulate the ${ip addr add} command
	 * in the user space and trigger the
	 * kernel to invoke the private function ipv6_add_addr.
	 */
	/*
	 * rtnl_unicast() consumes skb on both success and failure (it frees it
	 * itself on error), so skb must not be freed here on the error path.
	 */
	ret = rtnl_unicast(skb, net, 0);
	if (ret != 0) {
		pr_err("send_ipv6_netlink:send netlink msg failed: %d\n", ret);
		return -IPOURMA_NL_SEND_ERR;
	}
	pr_debug("send_ipv6_netlink success\n");
	return 0;
}

/* send ipv6 address by netlink */
int ipourma_send_ipv6_netlink(struct net_device *dev, union ubcore_eid *eid, int msg_type,
			      struct net *net)
{
	return ipourma_send_ipv6_netlink_n(dev, eid, msg_type, net, dev->ifindex);
}

void ipourma_init_ipv6_addr(struct work_struct *work)
{
	struct ipourma_dev_priv *priv;
	struct net_device *dev;
	struct net *net;
	int ret = 0;
	int i;

	priv = container_of(work, struct ipourma_dev_priv, set_ip);
	dev = priv->dev;

	net = maybe_get_net(dev_net(dev));
	if (!net)
		return;

	for (i = 0; i < UBCORE_MAX_SIP; i++) {
		if (eid_is_empty(&priv->eid_info[i].eid)
				|| priv->eid_info[i].eid_index != i)
			continue;
		ret = ipourma_send_ipv6_netlink(dev, &(priv->eid_info[i].eid), RTM_NEWADDR, net);
		if (ret != 0)
			goto ipv6_uninit;
	}

	pr_debug("init_ipv6_addr success\n");
	put_net(net);
	return;

ipv6_uninit:
	for (i--; i >= 0; i--)
		ipourma_send_ipv6_netlink(dev, &(priv->eid_info[i].eid), RTM_DELADDR, net);

	put_net(net);
	pr_err("init_ipv6_addr failed\n");
}

/* Delete per-EID ipv6 addrs against the captured old net/ifindex. */
void ipourma_unset_ipv6_addr_n(struct ipourma_dev_priv *priv, struct net *net, int ifindex)
{
	int i;

	for (i = 0; i < UBCORE_MAX_SIP; i++) {
		if (eid_is_empty(&priv->eid_info[i].eid)
				|| priv->eid_info[i].eid_index != i)
			continue;
		ipourma_send_ipv6_netlink_n(priv->dev, &(priv->eid_info[i].eid),
					    RTM_DELADDR, net, ifindex);
	}
}
