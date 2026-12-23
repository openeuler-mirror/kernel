// SPDX-License-Identifier: GPL-2.0-only
#include "mcevf.h"
#include "mcevf_fltr.h"

/* A unicast filter update queued by the __dev_uc_sync() callback. */
struct mcevf_uc_filter_req {
	struct list_head list;
	u8 addr[ETH_ALEN];
	bool add;
};

/*
 * The callbacks below run with netif_addr_lock_bh() held, so they must not
 * touch the mailbox: mcevf_mbx_send_req() takes a mutex and may sleep.
 * Queue the update instead; mcevf_apply_uc_filters() pushes it to the HW
 * once mcevf_vsi_sync_fltr() has dropped the address list lock.
 */
static int mcevf_queue_uc_filter(struct net_device *netdev, const u8 *addr,
				 bool add)
{
	struct mcevf_netdev_priv *np = netdev_priv(netdev);
	struct mcevf_vsi *vsi = np->vsi;
	struct mcevf_uc_filter_req *req;

	req = kmalloc(sizeof(*req), GFP_ATOMIC);
	if (!req)
		return -ENOMEM;

	ether_addr_copy(req->addr, addr);
	req->add = add;
	list_add_tail(&req->list, &vsi->tmp_uc_filter_list);

	return 0;
}

/**
 * mcevf_add_uc_filter - Add an address for unicast filtering
 * @netdev: the net device on which the sync is happening
 * @addr: MAC address to sync
 */
int mcevf_add_uc_filter(struct net_device *netdev, const u8 *addr)
{
	struct mcevf_netdev_priv *np = netdev_priv(netdev);
	struct mcevf_vsi *vsi = np->vsi;
	struct mcevf_pf *pf = vsi->back;

	if (test_bit(MCEVF_FLAG_SPOOF_ON, pf->flags))
		dev_err(pf->hw.dev, "mac vlan cannot used until pf set spoof off for you\n");

	return mcevf_queue_uc_filter(netdev, addr, true);
}

/**
 * mcevf_del_uc_filter - Del an address for unicast filtering
 * @netdev: the net device on which the sync is happening
 * @addr: MAC address to sync
 */
int mcevf_del_uc_filter(struct net_device *netdev, const u8 *addr)
{
	return mcevf_queue_uc_filter(netdev, addr, false);
}

/**
 * mcevf_apply_uc_filters - Push queued unicast filter updates to the HW
 * @vsi: the VSI the updates belong to
 *
 * Must be called without netif_addr_lock held, since the mailbox paths can
 * sleep.
 */
void mcevf_apply_uc_filters(struct mcevf_vsi *vsi)
{
	struct mcevf_hw *hw = &vsi->back->hw;
	struct mcevf_uc_filter_req *req, *tmp;

	list_for_each_entry_safe(req, tmp, &vsi->tmp_uc_filter_list, list) {
		list_del(&req->list);

		if (req->add) {
			if (hw->ops->add_uc_filter(hw, req->addr)) {
				dev_err(hw->dev, "hw add uc addr %02x:%02x:%02x:%02x:%02x:%02x error\n",
					(u32)req->addr[0], (u32)req->addr[1],
					(u32)req->addr[2], (u32)req->addr[3],
					(u32)req->addr[4], (u32)req->addr[5]);
				dev_err(hw->dev, "it can not used\n");
			} else {
				dev_dbg(hw->dev, "hw add uc addr %02x:%02x:%02x:%02x:%02x:%02x\n",
					(u32)req->addr[0], (u32)req->addr[1],
					(u32)req->addr[2], (u32)req->addr[3],
					(u32)req->addr[4], (u32)req->addr[5]);
			}
		} else {
			hw->ops->del_uc_filter(hw, req->addr);
		}

		kfree(req);
	}
}

/**
 * mcevf_add_mc_filter - Add an address for multicast filtering
 * @netdev: the net device on which the sync is happening
 * @addr: MAC address to sync
 */
int mcevf_add_mc_filter(struct net_device *netdev, const u8 *addr)
{
	struct mcevf_netdev_priv *np = netdev_priv(netdev);
	struct mcevf_vsi *vsi = np->vsi;
	struct mcevf_hw *hw = &vsi->back->hw;

	hw->ops->add_mc_filter(hw, addr);

	return 0;
}

/**
 * mcevf_del_mc_filter - Del an address for multicast filtering
 * @netdev: the net device on which the sync is happening
 * @addr: MAC address to sync
 */
int mcevf_del_mc_filter(struct net_device *netdev, const u8 *addr)
{
	struct mcevf_netdev_priv *np = netdev_priv(netdev);
	struct mcevf_vsi *vsi = np->vsi;
	struct mcevf_hw *hw = &vsi->back->hw;

	hw->ops->del_mc_filter(hw, addr);
	return 0;
}
