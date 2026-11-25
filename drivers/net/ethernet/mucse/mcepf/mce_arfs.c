// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#include "mce.h"
#include "mce_base.h"
#include "mce_lib.h"
#include "mce_sriov.h"
#include "mce_irq.h"
#include "mce_n20/mce_hw_n20.h"
#include "mce_arfs.h"

/**
 * mce_is_arfs_active - helper to check is aRFS is active
 * @vsi: VSI to check
 */
static bool mce_is_arfs_active(struct mce_vsi *vsi)
{
	return !!vsi->arfs_fltr_list;
}

static int mce_arfs_fdir_del_fltr(struct mce_pf *pf, struct mce_arfs_entry *e)
{
	struct mce_tc_flower_fltr *fltr = &e->fltr_info;

	pf->flow_engine[MCE_FLOW_FDIR]->destroy(pf, fltr->filter, fltr);
	return 0;
}

static int mce_arfs_fdir_add_fltr(struct mce_pf *pf, struct mce_arfs_entry *e)
{
	struct mce_tc_flower_fltr *fltr_info = &e->fltr_info;
	struct mce_field_bitmask_info *mask_info = NULL;
	union mce_fdir_pattern *lkup_pattern;
	struct mce_lkup_meta *meta = e->meta;
	struct mce_fdir_filter *filter;
	int field_bitmask_num = 0;
	int meta_num = 0;
	int i;

	for (i = 0; i < MCE_META_TYPE_MAX; i++) {
		if (meta[i].type == MCE_META_TYPE_MAX)
			break;
		meta_num++;
		field_bitmask_num += mce_check_field_bitmask_valid(meta);
	}

	if (field_bitmask_num) {
		int block_size;

		mask_info = kzalloc(sizeof(*mask_info), GFP_KERNEL);
		block_size = sizeof(struct mce_field_bitmask_block) *
			     field_bitmask_num;
		mask_info->field_bitmask = kzalloc(block_size, GFP_KERNEL);
		meta = e->meta;
		mce_fdir_field_mask_init(meta, meta_num, mask_info);
	}

	filter = fltr_info->filter;
	filter->mask_info = mask_info;

	lkup_pattern = &filter->lkup_pattern;
	for (i = 0; i < MCE_META_TYPE_MAX; i++) {
		if (meta[i].type == MCE_META_TYPE_MAX)
			break;
		switch (meta->type) {
		case MCE_ETH_META:
			lkup_pattern->formatted.ether_type =
				meta->hdr.eth_meta.ethtype_id;
			break;
		case MCE_IPV4_META:
			lkup_pattern->formatted.src_addr[0] =
				meta->hdr.ipv4_meta.src_addr;
			lkup_pattern->formatted.dst_addr[0] =
				meta->hdr.ipv4_meta.dst_addr;
			lkup_pattern->formatted.protocol =
				meta->hdr.ipv4_meta.protocol;
			lkup_pattern->formatted.protocol =
				meta->hdr.ipv4_meta.protocol;
			break;
		case MCE_IPV6_META:
			lkup_pattern->formatted.src_addr[0] =
				meta->hdr.ipv6_meta.src_addr[0];
			lkup_pattern->formatted.src_addr[1] =
				meta->hdr.ipv6_meta.src_addr[1];
			lkup_pattern->formatted.src_addr[2] =
				meta->hdr.ipv6_meta.src_addr[2];
			lkup_pattern->formatted.src_addr[3] =
				meta->hdr.ipv6_meta.src_addr[3];
			lkup_pattern->formatted.dst_addr[0] =
				meta->hdr.ipv6_meta.dst_addr[0];
			lkup_pattern->formatted.dst_addr[1] =
				meta->hdr.ipv6_meta.dst_addr[1];
			lkup_pattern->formatted.dst_addr[2] =
				meta->hdr.ipv6_meta.dst_addr[2];
			lkup_pattern->formatted.dst_addr[3] =
				meta->hdr.ipv6_meta.dst_addr[3];
			lkup_pattern->formatted.protocol =
				meta->hdr.ipv6_meta.protocol;
			/* set filter ipv6 flag */
			filter->is_ipv6 = true;
			break;
		case MCE_UDP_META:
			lkup_pattern->formatted.l4_dport =
				meta->hdr.udp_meta.dst_port;
			lkup_pattern->formatted.l4_sport =
				meta->hdr.udp_meta.src_port;
			break;
		case MCE_TCP_META:
			lkup_pattern->formatted.l4_dport =
				meta->hdr.tcp_meta.dst_port;
			lkup_pattern->formatted.l4_sport =
				meta->hdr.tcp_meta.src_port;
			break;
		default:
			dev_err(mce_pf_to_dev(pf),
				"%s the rule type:0x%xis not exist option.\n",
				__func__, meta->type);
			break;
		}
	}

	pf->flow_engine[MCE_FLOW_FDIR]->create(pf, filter, fltr_info);

	return 0;
}

static void mce_arfs_update_active_fltr_cntrs(struct mce_vsi *vsi,
					      struct mce_arfs_entry *entry,
					      bool add)
{
}

/**
 * mce_arfs_del_flow_rules - delete the rules passed in from HW
 * @vsi: VSI for the flow rules that need to be deleted
 * @del_list_head: head of the list of mce_arfs_entry(s) for rule deletion
 *
 * Loop through the delete list passed in and remove the rules from HW. After
 * each rule is deleted, disconnect and free the mce_arfs_entry because it is no
 * longer being referenced by the aRFS hash table.
 */
static void mce_arfs_del_flow_rules(struct mce_vsi *vsi,
				    struct hlist_head *del_list_head)
{
	struct mce_arfs_entry *e;
	struct hlist_node *n;
	struct device *dev;

	dev = mce_pf_to_dev(vsi->back);

	hlist_for_each_entry_safe(e, n, del_list_head, list_entry) {
		int result;

		result = mce_arfs_fdir_del_fltr(vsi->back, e);
		if (!result)
			mce_arfs_update_active_fltr_cntrs(vsi, e, false);
		else
			dev_dbg(dev,
				"Unable to delete aRFS entry, err %d fltr_state %d fltr_id %d flow_id %d Q %d\n",
				result, e->fltr_state, e->fltr_info.fltr_id,
				e->flow_id, e->fltr_info.q_index);

		/* The aRFS hash table is no longer referencing this entry */
		hlist_del(&e->list_entry);
		devm_kfree(dev, e);
	}
}

/**
 * mce_arfs_add_flow_rules - add the rules passed in from HW
 * @vsi: VSI for the flow rules that need to be added
 * @add_list_head: head of the list of mce_arfs_entry_ptr(s) for rule addition
 *
 * Loop through the add list passed in and remove the rules from HW. After each
 * rule is added, disconnect and free the mce_arfs_entry_ptr node. Don't free
 * the mce_arfs_entry(s) because they are still being referenced in the aRFS
 * hash table.
 */
static void mce_arfs_add_flow_rules(struct mce_vsi *vsi,
				    struct hlist_head *add_list_head)
{
	struct mce_arfs_entry_ptr *ep;
	struct hlist_node *n;
	struct device *dev;

	dev = mce_pf_to_dev(vsi->back);

	hlist_for_each_entry_safe(ep, n, add_list_head, list_entry) {
		int result;

		result = mce_arfs_fdir_add_fltr(vsi->back, ep->arfs_entry);
		if (!result)
			mce_arfs_update_active_fltr_cntrs(vsi, ep->arfs_entry,
							  true);
		else
			dev_dbg(dev,
				"Unable to add aRFS entry, err %d fltr_state %d fltr_id %d flow_id %d Q %d\n",
				result, ep->arfs_entry->fltr_state,
				ep->arfs_entry->fltr_info.fltr_id,
				ep->arfs_entry->flow_id,
				ep->arfs_entry->fltr_info.q_index);

		hlist_del(&ep->list_entry);
		devm_kfree(dev, ep);
	}
}

/**
 * mce_arfs_is_flow_expired - check if the aRFS entry has expired
 * @vsi: VSI containing the aRFS entry
 * @arfs_entry: aRFS entry that's being checked for expiration
 *
 * Return true if the flow has expired, else false. This function should be used
 * to determine whether or not an aRFS entry should be removed from the hardware
 * and software structures.
 */
static bool mce_arfs_is_flow_expired(struct mce_vsi *vsi,
				     struct mce_arfs_entry *arfs_entry)
{
	u16 prof_id = arfs_entry->fltr_info.filter->profile_id;

#define MCE_ARFS_TIME_DELTA_EXPIRATION msecs_to_jiffies(5000)
	if (rps_may_expire_flow(vsi->netdev, arfs_entry->fltr_info.q_index,
				arfs_entry->flow_id,
				arfs_entry->fltr_info.fltr_id))
		return true;

	/* expiration timer only used for UDP filters */
	if (prof_id != MCE_PTYPE_IPV6_UDP || prof_id != MCE_PTYPE_IPV4_UDP)
		return false;

	return time_in_range64(arfs_entry->time_activated +
				       MCE_ARFS_TIME_DELTA_EXPIRATION,
			       arfs_entry->time_activated, get_jiffies_64());
}

/**
 * mce_arfs_update_flow_rules - add/delete aRFS rules in HW
 * @vsi: the VSI to be forwarded to
 * @idx: index into the table of aRFS filter lists. Obtained from skb->hash
 * @add_list: list to populate with filters to be added to Flow Director
 * @del_list: list to populate with filters to be deleted from Flow Director
 *
 * Iterate over the hlist at the index given in the aRFS hash table and
 * determine if there are any aRFS entries that need to be either added or
 * deleted in the HW. If the aRFS entry is marked as MCE_ARFS_INACTIVE the
 * filter needs to be added to HW, else if it's marked as MCE_ARFS_ACTIVE and
 * the flow has expired delete the filter from HW. The caller of this function
 * is expected to add/delete rules on the add_list/del_list respectively.
 */
static void mce_arfs_update_flow_rules(struct mce_vsi *vsi, u16 idx,
				       struct hlist_head *add_list,
				       struct hlist_head *del_list)
{
	struct mce_arfs_entry *e;
	struct hlist_node *n;
	struct device *dev;

	dev = mce_pf_to_dev(vsi->back);

	/* go through the aRFS hlist at this idx and check for needed updates */
	hlist_for_each_entry_safe(e, n, &vsi->arfs_fltr_list[idx], list_entry)
		/* check if filter needs to be added to HW */
		if (e->fltr_state == MCE_ARFS_INACTIVE) {
			u16 prof_id = e->fltr_info.filter->profile_id;
			struct mce_arfs_entry_ptr *ep =
				devm_kzalloc(dev, sizeof(*ep), GFP_ATOMIC);

			if (!ep)
				continue;
			INIT_HLIST_NODE(&ep->list_entry);
			/* reference aRFS entry to add HW filter */
			ep->arfs_entry = e;
			hlist_add_head(&ep->list_entry, add_list);
			e->fltr_state = MCE_ARFS_ACTIVE;
			/* expiration timer only used for UDP flows */
			if (prof_id == MCE_PTYPE_IPV6_UDP ||
			    prof_id == MCE_PTYPE_IPV4_UDP)
				e->time_activated = get_jiffies_64();
		} else if (e->fltr_state == MCE_ARFS_ACTIVE) {
			/* check if filter needs to be removed from HW */
			if (mce_arfs_is_flow_expired(vsi, e)) {
				/* remove aRFS entry from hash table for delete
				 * and to prevent referencing it the next time
				 * through this hlist index
				 */
				hlist_del(&e->list_entry);
				e->fltr_state = MCE_ARFS_TODEL;
				/* save reference to aRFS entry for delete */
				hlist_add_head(&e->list_entry, del_list);
			}
		}
}

void mce_sync_arfs_fltrs(struct mce_pf *pf)
{
	HLIST_HEAD(tmp_del_list);
	HLIST_HEAD(tmp_add_list);
	struct mce_vsi *pf_vsi;
	unsigned int i;

	pf_vsi = mce_get_main_vsi(pf);
	if (!pf_vsi)
		return;

	if (mce_is_arfs_active(pf_vsi))
		return;

	spin_lock_bh(&pf_vsi->arfs_lock);
	/* Once we process aRFS for the PF VSI get out */
	for (i = 0; i < MCE_MAX_ARFS_LIST; i++)
		mce_arfs_update_flow_rules(pf_vsi, i, &tmp_add_list,
					   &tmp_del_list);
	spin_unlock_bh(&pf_vsi->arfs_lock);

	/* use list of mce_arfs_entry(s) for delete */
	mce_arfs_del_flow_rules(pf_vsi, &tmp_del_list);

	/* use list of mce_arfs_entry_ptr(s) for add */
	mce_arfs_add_flow_rules(pf_vsi, &tmp_add_list);
}

/**
 * mce_arfs_cmp - compare flow to a saved ARFS entry's filter info
 * @fltr_info: filter info of the saved ARFS entry
 * @fk: flow dissector keys
 *
 * Caller must hold all appropriate locks
 */
static bool mce_arfs_cmp(struct mce_tc_flower_fltr *fltr_info,
			 const struct flow_keys *fk)
{
	struct mce_fdir_filter *fltr = fltr_info->filter;
	union mce_fdir_pattern *pattern;
	__be16 n_proto;
	bool is_ipv6;
	u8 ip_proto;

	pattern = &fltr->lkup_pattern;
	is_ipv6 = fltr->is_ipv6;

	n_proto = fk->basic.n_proto;
	ip_proto = fk->basic.ip_proto;

	if (n_proto == htons(ETH_P_IP)) {
		if (is_ipv6)
			return false;
		if (pattern->formatted.src_addr[0] != fk->addrs.v4addrs.src ||
		    pattern->formatted.dst_addr[0] != fk->addrs.v4addrs.dst)
			return false;

	} else {
		if (!is_ipv6)
			return false;
		if (!memcmp(pattern->formatted.src_addr, &fk->addrs.v6addrs.src,
			    sizeof(struct in6_addr)) &&
		    !memcmp(pattern->formatted.dst_addr, &fk->addrs.v6addrs.dst,
			    sizeof(struct in6_addr)))
			return false;
	}

	if (pattern->formatted.protocol != ip_proto)
		return false;

	if (pattern->formatted.l4_dport != fk->ports.dst ||
	    pattern->formatted.l4_sport != fk->ports.src)
		return false;

	return true;
}

/**
 * mce_arfs_build_entry - builds an aRFS entry based on input
 * @vsi: destination VSI for this flow
 * @fk: flow dissector keys for creating the tuple
 * @rxq_idx: Rx queue to steer this flow to
 * @flow_id: passed down from the stack and saved for flow expiration
 *
 * returns an aRFS entry on success and NULL on failure
 */
static struct mce_arfs_entry *mce_arfs_build_entry(struct mce_vsi *vsi,
						   const struct flow_keys *fk,
						   u16 rxq_idx, u32 flow_id)
{
	u8 compose[MCE_FLOW_ITEM_TYPE_MAX_NUM];
	struct mce_tc_flower_fltr *tc_fltr;
	struct mce_arfs_entry *arfs_entry;
	struct mce_fdir_filter *filter;
	struct mce_pf *pf = vsi->back;
	struct mce_lkup_meta *meta;
	u16 prof_id = 0;
	u64 inset = 0;
	u64 lk_lists;
	int ret;
	int i;

	arfs_entry = devm_kzalloc(mce_pf_to_dev(pf), sizeof(*arfs_entry),
				  GFP_ATOMIC | __GFP_NOWARN);
	if (!arfs_entry)
		return NULL;

	filter = kzalloc(sizeof(*filter), GFP_KERNEL);
	if (!filter) {
		devm_kfree(mce_pf_to_dev(pf), arfs_entry);
		return NULL;
	}
	tc_fltr = &arfs_entry->fltr_info;
	tc_fltr->filter = filter;
	tc_fltr->action.fwd.q.queue = rxq_idx;
	tc_fltr->action.fltr_act = MCE_FWD_TO_Q;
	meta = arfs_entry->meta;
	memset(meta, 0, sizeof(struct mce_lkup_meta) * MCE_META_TYPE_MAX);
	for (i = 0; i < MCE_META_TYPE_MAX; i++)
		meta[i].type = MCE_META_TYPE_MAX;
	memset(compose, 0, sizeof(compose));

	ret = -1;
	lk_lists = MCE_PARSE_ARFS_FLOW_ITERM_LOOKUP_LISTS;
	for (i = 0; i < MCE_FLOW_ITEM_TYPE_MAX_NUM; i++) {
		/* if ok, get next meta from database */
		if (!ret)
			meta++;

		switch (lk_lists & BIT_ULL(i)) {
		case BIT_ULL(MCE_FLOW_ITEM_TYPE_ETH):
			ret = mce_parse_arfs_eth(meta, fk, &inset, compose);
			break;
		case BIT_ULL(MCE_FLOW_ITEM_TYPE_IPV4):
			ret = mce_parse_arfs_ip4(meta, fk, &inset, compose);
			break;
		case BIT_ULL(MCE_FLOW_ITEM_TYPE_IPV6):
			ret = mce_parse_arfs_ip6(meta, fk, &inset, compose);
			break;
		case BIT_ULL(MCE_FLOW_ITEM_TYPE_UDP):
			ret = mce_parse_arfs_udp(meta, fk, &inset, compose);
			break;
		case BIT_ULL(MCE_FLOW_ITEM_TYPE_TCP):
			ret = mce_parse_arfs_tcp(meta, fk, &inset, compose);
			break;
		default:
			ret = -1;
			break;
		}
	}

	filter->options = inset;
	if (mce_fdir_find_prof_id(pf, compose, &prof_id, tc_fltr)) {
		dev_err(mce_pf_to_dev(pf), "arfs cannot find profile id\n");
		goto err_exit;
	}
	filter->profile_id = prof_id;
	tc_fltr->tunnel_sw_type = MCE_SW_NON_TUN;
	arfs_entry->flow_id = flow_id;
	tc_fltr->fltr_id =
		atomic_inc_return(vsi->arfs_last_fltr_id) % RPS_NO_FILTER;
	return arfs_entry;

err_exit:
	kfree(filter);
	filter = NULL;
	devm_kfree(mce_pf_to_dev(pf), arfs_entry);
	return NULL;
}

int mce_rx_flow_steer(struct net_device *netdev, const struct sk_buff *skb,
		      u16 rxq_idx, u32 flow_id)
{
	struct mce_netdev_priv *np = netdev_priv(netdev);
	struct mce_arfs_entry *arfs_entry;
	struct mce_vsi *vsi = np->vsi;
	struct mce_pf *pf = vsi->back;
	struct flow_keys fk;
	__be16 n_proto;
	u8 ip_proto;
	u16 idx;
	int ret;

	if (skb->encapsulation)
		return -EPROTONOSUPPORT;

	if (!skb_flow_dissect_flow_keys(skb, &fk, 0))
		return -EPROTONOSUPPORT;

	n_proto = fk.basic.n_proto;
	/* Support only IPV4 and IPV6 */
	if ((n_proto == htons(ETH_P_IP) && !ip_is_fragment(ip_hdr(skb))) ||
	    n_proto == htons(ETH_P_IPV6))
		ip_proto = fk.basic.ip_proto;
	else
		return -EPROTONOSUPPORT;

	/* Support only TCP and UDP */
	if (ip_proto != IPPROTO_TCP && ip_proto != IPPROTO_UDP)
		return -EPROTONOSUPPORT;

	/* choose the aRFS list bucket based on skb hash */
	idx = skb_get_hash_raw(skb) & MCE_ARFS_LST_MASK;

	/* search for entry in the bucket */
	spin_lock_bh(&vsi->arfs_lock);
	hlist_for_each_entry(arfs_entry, &vsi->arfs_fltr_list[idx],
			     list_entry) {
		struct mce_tc_flower_fltr *fltr_info = &arfs_entry->fltr_info;

		/* keep searching for the already existing arfs_entry flow */
		if (!mce_arfs_cmp(fltr_info, &fk))
			continue;

		ret = fltr_info->fltr_id;

		if (fltr_info->q_index == rxq_idx ||
		    arfs_entry->fltr_state != MCE_ARFS_ACTIVE)
			goto out;
		/* update the queue to forward to on an already existing flow */
		fltr_info->q_index = rxq_idx;
		arfs_entry->fltr_state = MCE_ARFS_INACTIVE;
		mce_arfs_update_active_fltr_cntrs(vsi, arfs_entry, false);
		goto out_schedule_service_task;
	}

	arfs_entry = mce_arfs_build_entry(vsi, &fk, rxq_idx, flow_id);
	if (!arfs_entry) {
		ret = -ENOMEM;
		goto out;
	}

	ret = arfs_entry->fltr_info.fltr_id;
	INIT_HLIST_NODE(&arfs_entry->list_entry);
	hlist_add_head(&arfs_entry->list_entry, &vsi->arfs_fltr_list[idx]);
out_schedule_service_task:
	mce_service_task_schedule(pf);
out:
	spin_unlock_bh(&vsi->arfs_lock);
	return ret;
}

/**
 * mce_init_arfs_cntrs - initialize aRFS counter values
 * @vsi: VSI that aRFS counters need to be initialized on
 */
static int mce_init_arfs_cntrs(struct mce_vsi *vsi)
{
	if (!vsi || vsi->type != MCE_VSI_PF)
		return -EINVAL;

	vsi->arfs_fltr_cntrs =
		kzalloc(sizeof(*vsi->arfs_fltr_cntrs), GFP_KERNEL);
	if (!vsi->arfs_fltr_cntrs)
		return -ENOMEM;

	vsi->arfs_last_fltr_id =
		kzalloc(sizeof(*vsi->arfs_last_fltr_id), GFP_KERNEL);
	if (!vsi->arfs_last_fltr_id) {
		kfree(vsi->arfs_fltr_cntrs);
		vsi->arfs_fltr_cntrs = NULL;
		return -ENOMEM;
	}

	return 0;
}

/**
 * mce_init_arfs - initialize aRFS resources
 * @vsi: the VSI to be forwarded to
 */
void mce_init_arfs(struct mce_vsi *vsi)
{
	struct hlist_head *arfs_fltr_list;
	unsigned int i;

	if (!vsi || vsi->type != MCE_VSI_PF || vsi->arfs_fltr_list)
		return;

	arfs_fltr_list =
		kcalloc(MCE_MAX_ARFS_LIST, sizeof(*arfs_fltr_list), GFP_KERNEL);
	if (!arfs_fltr_list)
		return;

	if (mce_init_arfs_cntrs(vsi))
		goto free_arfs_fltr_list;

	for (i = 0; i < MCE_MAX_ARFS_LIST; i++)
		INIT_HLIST_HEAD(&arfs_fltr_list[i]);

	spin_lock_init(&vsi->arfs_lock);

	vsi->arfs_fltr_list = arfs_fltr_list;

	return;

free_arfs_fltr_list:
	kfree(arfs_fltr_list);
}

/**
 * mce_clear_arfs - clear the aRFS hash table and any memory used for aRFS
 * @vsi: the VSI to be forwarded to
 */
void mce_clear_arfs(struct mce_vsi *vsi)
{
	struct device *dev;
	unsigned int i;

	if (!vsi || vsi->type != MCE_VSI_PF || !vsi->back ||
	    !vsi->arfs_fltr_list)
		return;

	dev = mce_pf_to_dev(vsi->back);
	for (i = 0; i < MCE_MAX_ARFS_LIST; i++) {
		struct mce_arfs_entry *r;
		struct hlist_node *n;

		spin_lock_bh(&vsi->arfs_lock);
		hlist_for_each_entry_safe(r, n, &vsi->arfs_fltr_list[i],
					  list_entry) {
			hlist_del(&r->list_entry);
			devm_kfree(dev, r);
			// kfree(r->fltr_info->filter);
		}
		spin_unlock_bh(&vsi->arfs_lock);
	}

	kfree(vsi->arfs_fltr_list);
	vsi->arfs_fltr_list = NULL;
	kfree(vsi->arfs_last_fltr_id);
	vsi->arfs_last_fltr_id = NULL;
	kfree(vsi->arfs_fltr_cntrs);
	vsi->arfs_fltr_cntrs = NULL;
}

/**
 * mce_free_cpu_rx_rmap - free setup CPU reverse map
 * @vsi: the VSI to be forwarded to
 */
void __maybe_unused mce_free_cpu_rx_rmap(struct mce_vsi *vsi)
{
	struct net_device *netdev;

	if (!vsi || vsi->type != MCE_VSI_PF)
		return;

	netdev = vsi->netdev;
	if (!netdev || !netdev->rx_cpu_rmap)
		return;

	free_irq_cpu_rmap(netdev->rx_cpu_rmap);
	netdev->rx_cpu_rmap = NULL;
}

/**
 * mce_set_cpu_rx_rmap - setup CPU reverse map for each queue
 * @vsi: the VSI to be forwarded to
 */
int __maybe_unused mce_set_cpu_rx_rmap(struct mce_vsi *vsi)
{
	struct net_device *netdev;
	int i;

	if (!vsi || vsi->type != MCE_VSI_PF)
		return 0;

	netdev = vsi->netdev;
	if (!vsi->back || !netdev || !vsi->num_q_vectors)
		return -EINVAL;

	netdev_dbg(netdev,
		   "Setup CPU RMAP: vsi type 0x%x, ifname %s, q_vectors %d\n",
		   vsi->type, netdev->name, vsi->num_q_vectors);

	netdev->rx_cpu_rmap = alloc_irq_cpu_rmap(vsi->num_q_vectors);
	if (unlikely(!netdev->rx_cpu_rmap))
		return -EINVAL;

	mce_for_each_q_vector(vsi, i)
		if (irq_cpu_rmap_add(netdev->rx_cpu_rmap,
				     mce_get_irq_num(vsi->back,
						     vsi->base_vector + i))) {
			mce_free_cpu_rx_rmap(vsi);
			return -EINVAL;
		}

	return 0;
}

/**
 * mce_remove_arfs - remove/clear all aRFS resources
 * @pf: device private structure
 */
void mce_remove_arfs(struct mce_pf *pf)
{
	struct mce_vsi *pf_vsi;

	pf_vsi = mce_get_main_vsi(pf);
	if (!pf_vsi)
		return;

	mce_clear_arfs(pf_vsi);
}

/**
 * mce_rebuild_arfs - remove/clear all aRFS resources and rebuild after reset
 * @pf: device private structure
 */
void mce_rebuild_arfs(struct mce_pf *pf)
{
	struct mce_vsi *pf_vsi;

	pf_vsi = mce_get_main_vsi(pf);
	if (!pf_vsi)
		return;

	mce_remove_arfs(pf);
	mce_init_arfs(pf_vsi);
}

