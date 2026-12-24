/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#ifndef _MCE_ARFS_H_
#define _MCE_ARFS_H_

#include "mce_tc_lib.h"

enum mce_arfs_fltr_state {
	MCE_ARFS_INACTIVE,
	MCE_ARFS_ACTIVE,
	MCE_ARFS_TODEL,
};

struct mce_arfs_entry {
	struct mce_tc_flower_fltr fltr_info;
	struct hlist_node list_entry;
	struct mce_lkup_meta meta[MCE_META_TYPE_MAX];
	u64 time_activated; /* only valid for UDP flows */
	u32 flow_id;
	/* fltr_state = 0 - MCE_ARFS_INACTIVE:
	 *	filter needs to be updated or programmed in HW.
	 * fltr_state = 1 - MCE_ARFS_ACTIVE:
	 *	filter is active and programmed in HW.
	 * fltr_state = 2 - MCE_ARFS_TODEL:
	 *	filter has been deleted from HW and needs to be removed from
	 *	the aRFS hash table.
	 */
	u8 fltr_state;
};

struct mce_arfs_entry_ptr {
	struct mce_arfs_entry *arfs_entry;
	struct hlist_node list_entry;
};

struct mce_arfs_active_fltr_cntrs {
	atomic_t active_tcpv4_cnt;
	atomic_t active_tcpv6_cnt;
	atomic_t active_udpv4_cnt;
	atomic_t active_udpv6_cnt;
};

int mce_rx_flow_steer(struct net_device *netdev, const struct sk_buff *skb,
		      u16 rxq_idx, u32 flow_id);
void mce_clear_arfs(struct mce_vsi *vsi);
void mce_free_cpu_rx_rmap(struct mce_vsi *vsi);
void mce_init_arfs(struct mce_vsi *vsi);
void mce_sync_arfs_fltrs(struct mce_pf *pf);
int mce_set_cpu_rx_rmap(struct mce_vsi *vsi);
void mce_remove_arfs(struct mce_pf *pf);
void mce_rebuild_arfs(struct mce_pf *pf);

#endif /* _MCE_ARFS_H_ */
