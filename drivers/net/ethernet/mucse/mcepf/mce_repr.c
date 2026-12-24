// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#include "mce.h"
#include "mce_eswitch.h"
#if IS_ENABLED(CONFIG_NET_DEVLINK)
#include "mce_devlink.h"
#endif /* CONFIG_NET_DEVLINK */
#include "mce_sriov.h"
#include "mce_tc_lib.h"
#include "mce_lib.h"
#include "mce_repr.h"
#include "mce_txrx_lib.h"
#include <linux/bpf_trace.h>
#include <net/xdp.h>

int mce_repr_poll(struct napi_struct *napi, int weight)
{
#if IS_ENABLED(CONFIG_NET_DEVLINK)
	struct mce_q_vector *q_vector = NULL;
	struct sk_buff *skb;
	struct mce_repr *repr;
	struct list_head head;
	bool need_resched;
	int spent = 0;
	u64 read_index;

	q_vector = container_of(napi, struct mce_q_vector, napi);
	repr = q_vector->repr;
	INIT_LIST_HEAD(&head);
	spin_lock_bh(&repr->rx_lock);
	read_index = repr->write_index;
	while (spent < weight && !list_empty(&repr->rx_list)) {
		skb = list_first_entry(&repr->rx_list, struct sk_buff,
				       list);
		list_del(&skb->list);
		list_add_tail(&skb->list, &head);
		spent++;
	}
	spin_unlock_bh(&repr->rx_lock);

	/* Receive all skb */
	netif_receive_skb_list(&head);
	if (spent < weight)
		if (napi_complete_done(napi, spent)) {
			spin_lock_bh(&repr->rx_lock);
			repr->read_index = read_index;
			/* If write_index advanced while we were doing the
			 * RX, then storing our read_index won't re-prime the
			 * fake-interrupt.  In that case, we need to schedule
			 * NAPI again to consume the additional packet(s).
			 */
			need_resched = repr->write_index != read_index;
			spin_unlock_bh(&repr->rx_lock);
			if (need_resched)
				napi_schedule(&repr->q_vector->napi);
		}
	return spent;
#endif /* HAVE_SKB_LIST */
	return weight;
}

#if IS_ENABLED(CONFIG_NET_DEVLINK)
static netdev_tx_t mce_repr_port_start_xmit(struct sk_buff *skb,
					    struct net_device *dev)
{
	struct mce_netdev_priv *np = netdev_priv(dev);
	struct mce_repr *repr = np->repr;
	struct mce_pf *pf = repr->vfinfo->pf;
	struct mce_vsi *vsi = mce_get_main_vsi(pf);
	netdev_tx_t rc;

	netif_tx_lock(vsi->netdev);
	rc = __mce_hard_start_xmit(skb, vsi->netdev, repr);
	netif_tx_unlock(vsi->netdev);
	return rc;
}
#endif /* CONFIG_NET_DEVLINK */

static void __maybe_unused mce_repr_rx_hash(struct mce_repr *repr,
					    struct mce_rx_desc_up *rx_desc,
					    struct sk_buff *skb)
{
	enum pkt_hash_types hash_type = PKT_HASH_TYPE_NONE;
	u32 hash = 0;

	if (!(repr->netdev->features & NETIF_F_RXHASH))
		return;

	hash = le32_to_cpu(rx_desc->rss_hash);

	switch (GET_RD_O_L3_TYPE(rx_desc->cmd)) {
	case L3TYPE_IPv4:
	case L3TYPE_IPv6:
		hash_type = PKT_HASH_TYPE_L3;
	default:
		break;
	}

	switch (GET_RD_O_L4_TYPE(rx_desc->cmd)) {
	case L4TYPE_UDP:
	case L4TYPE_TCP:
	case L4TYPE_SCTP:
		hash_type = PKT_HASH_TYPE_L4;
		break;
	default:
		break;
	}

	skb_set_hash(skb, hash, hash_type);
}

static void __maybe_unused
mce_repr_process_rx_csum(struct mce_repr *repr, struct mce_rx_desc_up *rx_desc,
			 struct sk_buff *skb)
{
	/* Start with CHECKSUM_NONE and by default csum_level = 0 */
	skb->ip_summed = CHECKSUM_NONE;
	skb_checksum_none_assert(skb);

	/* check if Rx checksum is enabled */
	if ((!(repr->netdev->features & NETIF_F_RXCSUM)) ||
	    (repr->netdev->flags & IFF_PROMISC) ||
	    (repr->netdev->features & NETIF_F_RXALL)) {
		return;
	}

	if (GET_RD_ERR(rx_desc->err_cmd)) {
		repr->stats.rx_csum_err++;
		return;
	}

	switch (GET_RD_TUNNEL_TYPE(rx_desc->cmd)) {
	case INNER_VXLAN:
	case INNER_GRE:
	case INNER_GENEVE:
		skb->csum_level = 1;
		break;
	default:
		break;
	}

	switch (GET_RD_O_L4_TYPE(rx_desc->cmd)) {
	case L4TYPE_UDP:
	case L4TYPE_TCP:
	case L4TYPE_SCTP:
		skb->ip_summed = CHECKSUM_UNNECESSARY;
		return;
	default:
		break;
	}
}

static void __maybe_unused mce_process_rx_vlan(struct mce_pf *pf,
					       struct mce_repr *repr,
					       struct mce_rx_desc_up *rx_desc,
					       struct sk_buff *skb)
{
	// struct net_device *netdev = repr->netdev;
	u8 vlan_valid = GET_RD_VLAN_VALID(rx_desc->cmd);
	u8 vlan_strip = GET_RD_VLAN_STRIP(rx_desc->err_cmd);
	u16 proto;
	bool ret = true;

	if (!vlan_valid || !vlan_strip)
		return;

	if (MCE_INSERT_VLAN_CNT(pf))
		return;

	switch (vlan_strip) {
	case 1:
		if (GET_RD_VLAN_TPID_OUTER_TYPE(rx_desc->vlan_tpid) ==
		    MCE_VLAN_TYPE_8100)
			__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q),
					       rx_desc->vlan_tag0);
		else
			__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021AD),
					       rx_desc->vlan_tag0);
		break;
	case 2:
		if (GET_RD_VLAN_TPID_MIDDLE_TYPE(rx_desc->vlan_tpid) ==
		    MCE_VLAN_TYPE_8100)
			proto = htons(ETH_P_8021Q);
		else
			proto = htons(ETH_P_8021AD);
		skb = vlan_insert_tag_set_proto(skb, proto,
						rx_desc->vlan_tag1);
		if (!skb) {
			net_err_ratelimited("strip:2 failed to insert middle VLAN tag\n");
			ret = false;
			break;
		}

		if (GET_RD_VLAN_TPID_OUTER_TYPE(rx_desc->vlan_tpid) ==
		    MCE_VLAN_TYPE_8100)
			__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q),
					       rx_desc->vlan_tag0);
		else
			__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021AD),
					       rx_desc->vlan_tag0);
		break;
	default:
		ret = false;
		break;
	}
}

#if IS_ENABLED(CONFIG_NET_DEVLINK)
void mce_repr_rx_packet(struct mce_pf *pf, int repr_port,
			struct mce_ring *rx_ring,
			struct mce_rx_desc_up *rx_desc,
			struct sk_buff *skb)
{
	struct mce_vf *vf = mce_pf_to_vf(pf);
	struct vf_info *vfinfo = &vf->vfinfo[repr_port];
	struct mce_repr *repr = vfinfo->repr;
	bool primed;

	if (!(repr->netdev->flags & IFF_UP))
		return;

	if (repr->write_index - READ_ONCE(repr->read_index) >
	    repr->rx_pring_size) {
		repr->stats.rx_dropped++;
		if (net_ratelimit())
			netdev_info(repr->netdev,
				    "nodesc-dropped packet of length %u\n",
				    skb->len);
		return;
	}

	mce_repr_rx_hash(repr, rx_desc, skb);
	mce_repr_process_rx_csum(repr, rx_desc, skb);
	mce_process_rx_vlan(pf, repr, rx_desc, skb);
	/* modifies the skb - consumes the enet header */
	skb->protocol = eth_type_trans(skb, repr->netdev);

	spin_lock_bh(&repr->rx_lock);
	primed = repr->read_index == repr->write_index;
	list_add_tail(&skb->list, &repr->rx_list);
	repr->write_index++;
	spin_unlock_bh(&repr->rx_lock);

	repr->stats.rx_bytes += skb->len;
	repr->stats.rx_packets++;
	if (primed)
		napi_schedule(&repr->q_vector->napi);
}
#endif /* CONFIG_NET_DEVLINK */

/**
 * mce_repr_get_sw_port_id - get port ID associated with representor
 * @repr: pointer to port representor
 */
static int mce_repr_get_sw_port_id(struct mce_repr *repr)
{
	return repr->vfinfo->pf->hw.port_info->lport;
}

/**
 * mce_repr_get_phys_port_name - get phys port name
 * @netdev: pointer to port representor netdev
 * @buf: write here port name
 * @len: max length of buf
 */
static int mce_repr_get_phys_port_name(struct net_device *netdev,
				       char *buf, size_t len)
{
	struct mce_netdev_priv *np = netdev_priv(netdev);
	struct mce_repr *repr = np->repr;
	int res;

#if IS_ENABLED(CONFIG_NET_DEVLINK)
	/* Devlink port is registered and devlink core is taking care of name formatting. */
	if (repr->vfinfo->devlink_port.devlink)
		return -EOPNOTSUPP;
#endif /* CONFIG_NET_DEVLINK */

	res = snprintf(buf, len, "pf%dvfr%d",
		       mce_repr_get_sw_port_id(repr),
		       repr->vfinfo->lan_vsi_idx);
	if (res <= 0)
		return -EOPNOTSUPP;
	return 0;
}

static int mce_repr_open(struct net_device *netdev)
{
	netif_carrier_on(netdev);
	netif_tx_start_all_queues(netdev);
	netdev_info(netdev, "open\n");
	return 0;
}

static int mce_repr_stop(struct net_device *netdev)
{
	netif_carrier_off(netdev);
	netif_tx_stop_all_queues(netdev);
	netdev_info(netdev, "down\n");
	return 0;
}

/**
 * mce_netdev_to_repr - Get port representor for given netdevice
 * @netdev: pointer to port representor netdev
 */
struct mce_repr *mce_netdev_to_repr(struct net_device *netdev)
{
	struct mce_netdev_priv *np = netdev_priv(netdev);

	return np->repr;
}

#if IS_ENABLED(CONFIG_NET_DEVLINK)
static struct devlink_port __maybe_unused *
mce_repr_get_devlink_port(struct net_device *netdev)
{
	struct mce_repr *repr = mce_netdev_to_repr(netdev);

	return &repr->vfinfo->devlink_port;
}
#endif /* CONFIG_NET_DEVLINK && HAVE_DEVLINK_PORT_ATTR_PCI_VF */

static int mce_repr_get_phys_port_id(struct net_device *net_dev,
				     struct netdev_phys_item_id *ppid)
{
	return -EOPNOTSUPP;
}

static
	void mce_repr_get_stats64(struct net_device *dev,
				  struct rtnl_link_stats64 *stats)
{
	struct mce_netdev_priv *np = netdev_priv(dev);
	struct mce_repr *repr = np->repr;

	stats->rx_packets = repr->stats.rx_packets;
	stats->tx_packets = repr->stats.tx_packets;
	stats->rx_bytes = repr->stats.rx_bytes;
	stats->tx_bytes = repr->stats.tx_bytes;
	stats->rx_dropped = repr->stats.rx_dropped;
	stats->tx_errors = repr->stats.tx_errors;
}

static int __maybe_unused mce_repr_setup_tc_cls_flower(struct mce_repr *repr,
						       struct flow_cls_offload *flower)
{
	switch (flower->command) {
	case FLOW_CLS_REPLACE:
		return mce_add_cls_flower(repr->netdev, repr->src_vsi,
					  flower);
	case FLOW_CLS_DESTROY:
		return mce_del_cls_flower(repr->src_vsi, flower);
	default:
		return -EINVAL;
	}
}

static int __maybe_unused mce_repr_setup_tc_block_cb(enum tc_setup_type type,
						     void *type_data,
						     void *cb_priv)
{
	struct flow_cls_offload *flower = type_data;
	struct mce_netdev_priv *np = cb_priv;

	switch (type) {
	case TC_SETUP_CLSFLOWER:
		return mce_repr_setup_tc_cls_flower(np->repr, flower);
	default:
		return -EOPNOTSUPP;
	}
}

static LIST_HEAD(mce_repr_block_cb_list);

#if IS_ENABLED(CONFIG_NET_DEVLINK)
static int
mce_repr_setup_tc(struct net_device *netdev, enum tc_setup_type type,
		  void *type_data)
{
	struct mce_netdev_priv *np = netdev_priv(netdev);

	switch (type) {
	case TC_SETUP_BLOCK:
		return flow_block_cb_setup_simple((struct flow_block_offload *)type_data,
						 &mce_repr_block_cb_list,
			mce_repr_setup_tc_block_cb, np, np, true);
	default:
		return -EOPNOTSUPP;
	}
}
#endif

static const struct net_device_ops mce_repr_netdev_ops = {
	.ndo_get_phys_port_id = mce_repr_get_phys_port_id,
	.ndo_get_phys_port_name = mce_repr_get_phys_port_name,
	.ndo_get_stats64 = mce_repr_get_stats64,
	.ndo_open = mce_repr_open,
	.ndo_stop = mce_repr_stop,
#if IS_ENABLED(CONFIG_NET_DEVLINK)
	.ndo_start_xmit = mce_repr_port_start_xmit,
	.ndo_get_devlink_port = mce_repr_get_devlink_port,
	.ndo_setup_tc = mce_repr_setup_tc,
#endif /* CONFIG_NET_DEVLINK */
// .ndo_has_offload_stats = mce_repr_ndo_has_offload_stats,
// .ndo_get_offload_stats = mce_repr_ndo_get_offload_stats,
};

/**
 * mce_is_port_repr_netdev - Check if a given netdevice is a port representor
 * netdev
 * @netdev: pointer to netdev
 */
bool mce_is_port_repr_netdev(struct net_device *netdev)
{
	return netdev && (netdev->netdev_ops == &mce_repr_netdev_ops);
}

/**
 * mce_repr_reg_netdev - register port representor netdev
 * @netdev: pointer to port representor netdev
 */
static int mce_repr_reg_netdev(struct mce_repr *repr)
{
	struct net_device *netdev = repr->netdev;
	struct vf_info *vfinfo = repr->vfinfo;

	if (is_valid_ether_addr(vfinfo->vf_mac_addr)) {
		eth_hw_addr_random(netdev);
		//eth_hw_addr_set(netdev, vfinfo->vf_mac_addr);
		//ether_addr_copy(netdev->perm_addr, vfinfo->vf_mac_addr);
	} else {
		netdev_warn(netdev,
			    "vf id:%d Invalid MAC address in list; "
			    "using random MAC",
			    repr->vfid);
		eth_hw_addr_random(netdev);
	}

	netdev->netdev_ops = &mce_repr_netdev_ops;
	mce_set_ethtool_repr_ops(netdev);

	netdev->hw_features |= NETIF_F_HW_TC;

	netif_carrier_off(netdev);
	netif_tx_stop_all_queues(netdev);

	return register_netdev(netdev);
}

static int mce_repr_add(struct mce_pf *pf, int vfid)
{
	struct mce_vf *vf = mce_pf_to_vf(pf);
	struct mce_q_vector *q_vector;
	struct mce_netdev_priv *np;
	struct mce_repr *repr;
	struct mce_vsi *vsi;
	struct vf_info *vfinfo;
	int err = 0;

	vsi = mce_get_vf_vsi(pf, vfid);

	if (!vsi)
		return -EINVAL;

	vfinfo = &vf->vfinfo[vfid];
	repr = kzalloc(sizeof(*repr), GFP_KERNEL);
	if (!repr)
		return -ENOMEM;

	repr->netdev = alloc_etherdev(sizeof(struct mce_netdev_priv));
	if (!repr->netdev) {
		err = -ENOMEM;
		goto err_alloc;
	}
	vsi->netdev = repr->netdev;
	repr->src_vsi = vsi;
	repr->vfinfo = vfinfo;
	repr->vfid = vfid;
	repr->dft_ring_id = vfid * pf->max_pf_txqs;
	vfinfo->repr = repr;
	vfinfo->pf = pf;
	np = netdev_priv(repr->netdev);
	np->repr = repr;
	q_vector = kzalloc(sizeof(*q_vector), GFP_KERNEL);
	if (!q_vector) {
		err = -ENOMEM;
		goto err_alloc_q_vector;
	}
	repr->q_vector = q_vector;
	q_vector->repr = repr;
	repr->rx_pring_size = MCE_REP_DEFAULT_PSEUDO_RING_SIZE;
	INIT_LIST_HEAD(&repr->rx_list);
	spin_lock_init(&repr->rx_lock);
#if IS_ENABLED(CONFIG_NET_DEVLINK)
	err = mce_devlink_create_vf_port(pf, vfid);
	if (err)
		goto err_devlink;
	repr->netdev->min_mtu = ETH_MIN_MTU;
	repr->netdev->max_mtu = MCE_MAX_MTU;
#endif /* CONFIG_NET_DEVLINK */
	SET_NETDEV_DEV(repr->netdev, mce_pf_to_dev(pf));
#if IS_ENABLED(CONFIG_NET_DEVLINK)
#endif /* CONFIG_NET_DEVLINK */
	err = mce_repr_reg_netdev(repr);
	if (err)
		goto err_netdev;
#if IS_ENABLED(CONFIG_NET_DEVLINK)
	devlink_port_type_eth_set(&vfinfo->devlink_port, repr->netdev);
#endif /* CONFIG_NET_DEVLINK */
	return 0;
err_netdev:
#if IS_ENABLED(CONFIG_NET_DEVLINK)
	mce_devlink_destroy_vf_port(pf, vfid);
err_devlink:
#endif /* CONFIG_NET_DEVLINK */
	kfree(repr->q_vector);
	vfinfo->repr->q_vector = NULL;
err_alloc_q_vector:
	free_netdev(repr->netdev);
	repr->netdev = NULL;
err_alloc:
	kfree(repr);
	repr = NULL;
	return err;
}

/**
 * mce_repr_rem - remove representor from VF
 * @vf: pointer to VF structure
 */
static void mce_repr_rem(struct mce_pf *pf, int vfid)
{
	struct mce_vf *vf = mce_pf_to_vf(pf);
	struct vf_info *vfinfo;

	vfinfo = &vf->vfinfo[vfid];
	if (!vfinfo->repr)
		return;

	kfree(vfinfo->repr->q_vector);
	vfinfo->repr->q_vector = NULL;
	unregister_netdev(vfinfo->repr->netdev);
#if IS_ENABLED(CONFIG_NET_DEVLINK)
	mce_devlink_destroy_vf_port(pf, vfid);
#endif /* CONFIG_NET_DEVLINK */
	free_netdev(vfinfo->repr->netdev);
	vfinfo->repr->netdev = NULL;
	kfree(vfinfo->repr);
	vfinfo->repr = NULL;
}

/**
 * mce_repr_rem_from_all_vfs - remove port representor for all VFs
 * @pf: pointer to PF structure
 */
void mce_repr_rem_from_all_vfs(struct mce_pf *pf)
{
	int i = 0;

	// lockdep_assert_held(&pf->vfs.table_lock);
	mce_for_each_vf_id(pf, i)
		mce_repr_rem(pf, i);

}

/**
 * mce_repr_add_for_all_vfs - add port representor for all VFs
 * @pf: pointer to PF structure
 */
int mce_repr_add_for_all_vfs(struct mce_pf *pf)
{
	int err, i = 0;

	// lockdep_assert_held(&pf->vfs.table_lock);
	mce_for_each_vf_id(pf, i) {
		err = mce_repr_add(pf, i);
		if (err)
			goto err;
	}

	return 0;
err:
	mce_repr_rem_from_all_vfs(pf);
	return err;
}
