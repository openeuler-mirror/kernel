/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _MCEVF_FLTR_H_
#define _MCEVF_FLTR_H_

struct mcevf_vsi;

int mcevf_add_uc_filter(struct net_device *netdev, const u8 *addr);
int mcevf_del_uc_filter(struct net_device *netdev, const u8 *addr);
int mcevf_add_mc_filter(struct net_device *netdev, const u8 *addr);
int mcevf_del_mc_filter(struct net_device *netdev, const u8 *addr);
void mcevf_apply_uc_filters(struct mcevf_vsi *vsi);

#endif /* _MCEVF_FLTR_H_ */
