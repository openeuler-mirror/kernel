/* SPDX-License-Identifier: GPL-2.0 */
#include "shca_ib_mad_types.h"
#include "shca_mad_parse_str_def.h"

static inline int  shca_mad_parse_dump_data(uint8_t *data, int size, char *out, int outSize)
{
	int len = 0;
	int i;

	len += snprintf(out + len, outSize - len, "------------------Data------------------\n");
	for (i = 0; i < size; i++) {
		if ((i % 32) == 0)
			len += snprintf(out + len, outSize - len, "0x%04x - 0x%04x : ", i, (i + 31));

		len += snprintf(out + len, outSize - len, "%02x", data[i]);

		if (((i + 1) % 4) == 0)
			len += snprintf(out + len, outSize - len, " ");

		if (((i + 1) % 32) == 0)
			len += snprintf(out + len, outSize - len, "\n");
	}

	return len;
}

static inline int mp_get_pi_capabilities_str(char *buff, int size, const struct ib_port_info_t *pi)
{
	int len = 0;

	if (pi->capability_mask & IB_PORT_CAP_RESV0)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_RESV0\n");
	if (pi->capability_mask & IB_PORT_CAP_IS_SM)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_IS_SM\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_NOTICE)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_NOTICE\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_TRAP)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_TRAP\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_IPD)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_IPD\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_AUTO_MIG)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_AUTO_MIG\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_SL_MAP)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_SL_MAP\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_NV_MKEY)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_NV_MKEY\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_NV_PKEY)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_NV_PKEY\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_LED_INFO)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_LED_INFO\n");
	if (pi->capability_mask & IB_PORT_CAP_SM_DISAB)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_SM_DISAB\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_SYS_IMG_GUID)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_SYS_IMG_GUID\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_PKEY_SW_EXT_PORT_TRAP)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_PKEY_SW_EXT_PORT_TRAP\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_CABLE_INFO)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_CABLE_INFO\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_EXT_SPEEDS)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_EXT_SPEEDS\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_CAP_MASK2)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_CAP_MASK2\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_COM_MGT)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_COM_MGT\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_SNMP)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_SNMP\n");
	if (pi->capability_mask & IB_PORT_CAP_REINIT)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_REINIT\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_DEV_MGT)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_DEV_MGT\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_VEND_CLS)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_VEND_CLS\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_DR_NTC)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_DR_NTC\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_CAP_NTC)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_CAP_NTC\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_BM)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_BM\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_LINK_RT_LATENCY)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_LINK_RT_LATENCY\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_CLIENT_REREG)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_CLIENT_REREG\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_OTHER_LOCAL_CHANGES_NTC)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_OTHER_LOCAL_CHANGES_NTC\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_LINK_SPEED_WIDTH_PAIRS_TBL)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_LINK_SPEED_WIDTH_PAIRS_TBL\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_VEND_MADS)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_VEND_MADS\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_MCAST_PKEY_TRAP_SUPPRESS)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_MCAST_PKEY_TRAP_SUPPRESS\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_MCAST_FDB_TOP)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_MCAST_FDB_TOP\n");
	if (pi->capability_mask & IB_PORT_CAP_HAS_HIER_INFO)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP_HAS_MCAST_FDB_TOP\n");

	return len;
}

static int mp_get_pi_capabilities2_str(char *buff, int size, const struct ib_port_info_t *pi)
{
	int len = 0;

	if (pi->capability_mask2 & IB_PORT_CAP2_IS_SET_NODE_DESC_SUPPORTED)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP2_IS_SET_NODE_DESC_SUPPORTED\n");
	if (pi->capability_mask2 & IB_PORT_CAP2_IS_PORT_INFO_EXT_SUPPORTED)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP2_IS_PORT_INFO_EXT_SUPPORTED\n");
	if (pi->capability_mask2 & IB_PORT_CAP2_IS_VIRT_SUPPORTED)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP2_IS_VIRT_SUPPORTED\n");
	if (pi->capability_mask2 & IB_PORT_CAP2_IS_SWITCH_PORT_STATE_TBL_SUPP)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP2_IS_SWITCH_PORT_STATE_TBL_SUPP\n");
	if (pi->capability_mask2 & IB_PORT_CAP2_IS_LINK_WIDTH_2X_SUPPORTED)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP2_IS_LINK_WIDTH_2X_SUPPORTED\n");
	if (pi->capability_mask2 & IB_PORT_CAP2_IS_LINK_SPEED_HDR_SUPPORTED)
		len += snprintf(buff + len, size - len, "\t\t\t\t\tIB_PORT_CAP2_IS_LINK_SPEED_HDR_SUPPORTED\n");

	return len;
}

static inline int  shca_mad_parse_node_desc(uint8_t *data, char *out, int outSize)
{
	int             len         = 0;
	struct ib_node_desc_t *nodeDesc    = (struct ib_node_desc_t *)data;
	char *description = (char *)nodeDesc->description;

	if (strlen(description))
		len += snprintf(out + len, outSize - len, "node_desc...................%s\n", description);
	else
		len += snprintf(out + len, outSize - len, "node_desc...................NA\n");

	return len;
}

static inline int  shca_mad_parse_node_info(uint8_t *data, char *out, int outSize)
{
	int             len       = 0;
	struct ib_node_info_t *node_info = (struct ib_node_info_t *)data;
	uint32_t        vendor_id = node_info->port_num_vendor_id & 0x00FFFFFF;

	len += snprintf(out + len, outSize - len, "-----------------Node Info----------------\n");
	len += snprintf(out + len, outSize - len, "base_version................0x%x\n", node_info->base_version);
	len += snprintf(out + len, outSize - len, "class_version...............0x%x\n", node_info->class_version);
	len += snprintf(out + len, outSize - len, "node_type...................%u(%s)\n", node_info->node_type,
		    mad_get_node_type_str(node_info->node_type));
	len += snprintf(out + len, outSize - len, "num_ports...................%u\n", node_info->num_ports);
	len += snprintf(out + len, outSize - len, "sys_guid....................0x%016llx\n",
									SHCA_BE_64_TO_HOST(node_info->sys_guid));
	len += snprintf(out + len, outSize - len, "node_guid...................0x%016llx\n",
		    SHCA_BE_64_TO_HOST(node_info->node_guid));
	len += snprintf(out + len, outSize - len, "port_guid...................0x%016llx\n",
		    SHCA_BE_64_TO_HOST(node_info->port_guid));
	len += snprintf(out + len, outSize - len, "device_id...................0x%x\n",
									SHCA_BE_16_TO_HOST(node_info->device_id));
	len += snprintf(out + len, outSize - len, "local_port_num..............%u\n",
		    node_info->port_num_vendor_id >> 24);
	len += snprintf(out + len, outSize - len, "vendor_id...................0x%x\n",
									SHCA_BE_32_TO_HOST(vendor_id));

	return len;
}

static inline int  shca_mad_parse_switch_info(uint8_t *data, char *out, int outSize)
{
	int             len       = 0;
	struct ib_switch_info_t *switch_info = (struct ib_switch_info_t *)data;

	len += snprintf(out + len, outSize - len, "----------------Switch Info---------------\n");
	len += snprintf(out + len, outSize - len, "lin_cap.....................0x%x\n",
										SHCA_BE_16_TO_HOST(switch_info->lin_cap));
	len += snprintf(out + len, outSize - len, "rand_cap....................0x%x\n",
										SHCA_BE_16_TO_HOST(switch_info->rand_cap));
	len += snprintf(out + len, outSize - len, "mcast_cap...................0x%x\n",
										SHCA_BE_16_TO_HOST(switch_info->mcast_cap));
	len += snprintf(out + len, outSize - len, "lin_top.....................0x%x\n",
										SHCA_BE_16_TO_HOST(switch_info->lin_top));
	len += snprintf(out + len, outSize - len, "def_port....................0x%x\n",
									switch_info->def_port);
	len += snprintf(out + len, outSize - len, "def_mcast_pri_port..........0x%x\n",
									switch_info->def_mcast_pri_port);
	len += snprintf(out + len, outSize - len, "def_mcast_not_port..........0x%x\n",
									switch_info->def_mcast_not_port);
	len += snprintf(out + len, outSize - len, "life_time...................0x%x\n",
									switch_info->life_state >> 3);
	len += snprintf(out + len, outSize - len, "port_state_change...........0x%x\n",
									(switch_info->life_state >> 2) & 0x01);
	len += snprintf(out + len, outSize - len, "optmz_sl2vlmap_program......0x%x\n",
									switch_info->life_state & 0x03);
	len += snprintf(out + len, outSize - len, "lids_per_port...............0x%x\n",
										SHCA_BE_16_TO_HOST(switch_info->lids_per_port));
	len += snprintf(out + len, outSize - len, "enforce_cap.................0x%x\n",
										SHCA_BE_16_TO_HOST(switch_info->enforce_cap));
	len += snprintf(out + len, outSize - len, "flags.......................0x%x\n", switch_info->flags);
	len += snprintf(out + len, outSize - len, "mcast_top...................0x%x\n",
										SHCA_BE_16_TO_HOST(switch_info->mcast_top));

	return len;
}

static inline int  shca_mad_parse_port_info(uint8_t *data, char *out, int outSize)
{
	int             len           = 0;
	struct ib_port_info_t *portInfo      = (struct ib_port_info_t *)data;
	uint8_t         portState     = portInfo->state_info1 & 0x0F;
	uint8_t         portPhysState = (portInfo->state_info2 & 0xF0) >> 4;
	uint8_t         mtu           = portInfo->mtu_smsl >> 4;
	uint8_t         smsl          = portInfo->mtu_smsl & 0x0F;

	len += snprintf(out + len, outSize - len, "-----------------Port Info----------------\n");
	len += snprintf(out + len, outSize - len, "m_key.......................0x%016llx\n",
										SHCA_BE_64_TO_HOST(portInfo->m_key));
	len += snprintf(out + len, outSize - len, "subnet_prefix...............0x%016llx\n",
		    SHCA_BE_64_TO_HOST(portInfo->subnet_prefix));
	len += snprintf(out + len, outSize - len, "base_lid....................%u\n",
										SHCA_BE_16_TO_HOST(portInfo->base_lid));
	len += snprintf(out + len, outSize - len, "master_sm_base_lid..........0x%x\n",
		    SHCA_BE_16_TO_HOST(portInfo->master_sm_base_lid));
	len += snprintf(out + len, outSize - len, "capability_mask.............0x%x\n",
		    SHCA_BE_32_TO_HOST(portInfo->capability_mask));
	len += mp_get_pi_capabilities_str(out + len, outSize - len, portInfo);
	len += snprintf(out + len, outSize - len, "diag_code...................0x%x\n",
										SHCA_BE_16_TO_HOST(portInfo->diag_code));
	len += snprintf(out + len, outSize - len, "m_key_lease_period..........0x%x\n",
		    SHCA_BE_16_TO_HOST(portInfo->m_key_lease_period));
	len += snprintf(out + len, outSize - len, "master_sm_base_lid..........%u\n",
		    SHCA_BE_16_TO_HOST(portInfo->master_sm_base_lid));
	len += snprintf(out + len, outSize - len, "local_port_num..............%u\n", portInfo->local_port_num);
	len += snprintf(out + len, outSize - len, "link_width_enabled..........0x%x\n", portInfo->link_width_enabled);
	len +=
	snprintf(out + len, outSize - len, "link_width_supported........0x%x\n", portInfo->link_width_supported);
	len += snprintf(out + len, outSize - len, "link_width_active...........0x%x\n", portInfo->link_width_active);
	len += snprintf(out + len, outSize - len, "link_speed_supported........0x%x\n", portInfo->state_info2 >> 4);
	len += snprintf(out + len, outSize - len, "port_state..................0x%x(%s)\n", portState,
		    mad_get_port_state_str(portState));
	len += snprintf(out + len, outSize - len, "port_phys_state.............0x%x\n", portPhysState);
	len += snprintf(out + len, outSize - len, "link_down_def_state.........0x%x\n", portInfo->state_info2 & 0x0F);
	len += snprintf(out + len, outSize - len, "mkey_lmc....................0x%x\n", portInfo->mkey_lmc);
	len += snprintf(out + len, outSize - len, "link_speed..................0x%x\n", portInfo->link_speed);
	len += snprintf(out + len, outSize - len, "mtu.........................0x%x(%s)\n", mtu, mad_get_mtu_str(mtu));
	len += snprintf(out + len, outSize - len, "smsl........................%u\n", smsl);
	len += snprintf(out + len, outSize - len, "vl_cap......................0x%x\n", portInfo->vl_cap);
	len += snprintf(out + len, outSize - len, "vl_high_limit...............0x%x\n", portInfo->vl_high_limit);
	len += snprintf(out + len, outSize - len, "vl_arb_high_cap.............0x%x\n", portInfo->vl_arb_high_cap);
	len += snprintf(out + len, outSize - len, "vl_arb_low_cap..............0x%x\n", portInfo->vl_arb_low_cap);
	len += snprintf(out + len, outSize - len, "mtu_cap.....................0x%x\n", portInfo->mtu_cap);
	len += snprintf(out + len, outSize - len, "vl_stall_life...............0x%x\n", portInfo->vl_stall_life);
	len += snprintf(out + len, outSize - len, "vl_enforce..................0x%x\n", portInfo->vl_enforce);
	len += snprintf(out + len, outSize - len, "m_key_violations............0x%x\n",
		    SHCA_BE_16_TO_HOST(portInfo->m_key_violations));
	len += snprintf(out + len, outSize - len, "p_key_violations............0x%x\n",
		    SHCA_BE_16_TO_HOST(portInfo->p_key_violations));
	len += snprintf(out + len, outSize - len, "q_key_violations............0x%x\n",
		    SHCA_BE_16_TO_HOST(portInfo->q_key_violations));
	len += snprintf(out + len, outSize - len, "guid_cap....................0x%x\n", portInfo->guid_cap);
	len += snprintf(out + len, outSize - len, "subnet_timeout..............0x%x\n", portInfo->subnet_timeout);
	len += snprintf(out + len, outSize - len, "resp_time_value.............0x%x\n", portInfo->resp_time_value);
	len += snprintf(out + len, outSize - len, "error_threshold.............0x%x\n", portInfo->error_threshold);
	len += snprintf(out + len, outSize - len, "max_credit_hint.............0x%x\n",
		    SHCA_BE_16_TO_HOST(portInfo->max_credit_hint));
	len += snprintf(out + len, outSize - len, "link_rt_latency.............0x%x\n",
		    SHCA_BE_32_TO_HOST(portInfo->link_rt_latency));
	len += snprintf(out + len, outSize - len, "capability_mask2............0x%x\n",
		    SHCA_BE_16_TO_HOST(portInfo->capability_mask2));
	len += mp_get_pi_capabilities2_str(out + len, outSize - len, portInfo);
	len += snprintf(out + len, outSize - len, "link_speed_ext..............0x%x\n", portInfo->link_speed_ext);
	len +=
	snprintf(out + len, outSize - len, "link_speed_ext_enabled......0x%x\n", portInfo->link_speed_ext_enabled);

	return len;
}

static inline int  shca_mad_parse_pkey_table(uint8_t *data, char *out, int outSize)
{
	int i;
	int len = 0;

	struct ib_pkey_table_t *pkey_table = (struct ib_pkey_table_t *)data;

	len += snprintf(out + len, outSize - len, "-----------------Pkey Table---------------\n");
	for (i = 0; i < IB_NUM_PKEY_ELEMENTS_IN_BLOCK; i++) {
		len += snprintf(out + len, outSize - len, "%04x ", SHCA_BE_16_TO_HOST(pkey_table->pkey_entry[i]));
		if (((i + 1) % 8) == 0)
			len += snprintf(out + len, outSize - len, "\n");
	}

	return len;
}

static inline int  shca_mad_parse_sm_info(uint8_t *data, char *out, int outSize)
{
	int           len     = 0;
	struct ib_sm_info_t *smInfo  = (struct ib_sm_info_t *)data;
	uint8_t       smState = ib_sminfo_get_state(smInfo);

	len += snprintf(out + len, outSize - len, "------------------SM Info-----------------\n");
	len += snprintf(out + len, outSize - len, "guid........................0x%016llx\n",
									SHCA_BE_64_TO_HOST(smInfo->guid));
	len += snprintf(out + len, outSize - len, "sm_key......................0x%016llx\n",
									SHCA_BE_64_TO_HOST(smInfo->sm_key));
	len +=
	snprintf(out + len, outSize - len, "priority....................0x%x\n", ib_sminfo_get_priority(smInfo));
	len += snprintf(out + len, outSize - len, "sm_state....................0x%x(%s)\n", smState,
		    mad_get_sm_state_str(smState));

	return len;
}

static inline int  shca_mad_parse_gid(union ib_gid_t *gid, char *out, int outSize)
{
	int i;
	int len = 0;

	for (i = 0; i < 16; i++)
		len += snprintf(out + len, outSize - len, "%02x", gid->raw[i]);
	len += snprintf(out + len, outSize - len, "\n");

	return len;
}

static inline int shca_mad_parse_class_port_info(uint8_t *data, char *out, int outSize)
{
	int                   len = 0;
	struct ib_class_port_info_t *cpi = (struct ib_class_port_info_t *)data;

	len += snprintf(out + len, outSize - len, "--------------Class Port Info-------------\n");
	len += snprintf(out + len, outSize - len, "base_ver....................0x%x\n", cpi->base_ver);
	len += snprintf(out + len, outSize - len, "class_ver...................0x%x\n", cpi->class_ver);
	len += snprintf(out + len, outSize - len, "cap_mask....................0x%x\n", SHCA_BE_16_TO_HOST(cpi->cap_mask));
	len += snprintf(out + len, outSize - len, "cap_mask2...................0x%x\n", ib_class_cap_mask2(cpi));
	len += snprintf(out + len, outSize - len, "resp_time...................0x%x\n", ib_class_resp_time_val(cpi));
	len += snprintf(out + len, outSize - len, "redir_gid...................0x");
	len += shca_mad_parse_gid(&cpi->redir_gid, out + len, outSize - len);
	len += snprintf(out + len, outSize - len, "redir_tc....................0x%x\n",
			SHCA_BE_32_TO_HOST(cpi->redir_tc_sl_fl) >> 24);
	len += snprintf(out + len, outSize - len, "redir_sl....................0x%x\n",
			(SHCA_BE_32_TO_HOST(cpi->redir_tc_sl_fl) >> 20) & 0xF);
	len += snprintf(out + len, outSize - len, "redir_fl....................0x%x\n",
				SHCA_BE_32_TO_HOST(cpi->redir_tc_sl_fl) & 0xFFFFF);
	len += snprintf(out + len, outSize - len, "redir_lid...................0x%x\n",
									SHCA_BE_16_TO_HOST(cpi->redir_lid));
	len += snprintf(out + len, outSize - len, "redir_pkey..................0x%x\n",
									SHCA_BE_16_TO_HOST(cpi->redir_pkey));
	len += snprintf(out + len, outSize - len, "redir_qp....................0x%x\n",
		    SHCA_BE_32_TO_HOST(cpi->redir_qp) & 0x00FFFFFF);
	len += snprintf(out + len, outSize - len, "redir_qkey..................0x%x\n",
									SHCA_BE_32_TO_HOST(cpi->redir_qkey));
	len += snprintf(out + len, outSize - len, "trap_gid....................0x");
	len += shca_mad_parse_gid(&cpi->trap_gid, out + len, outSize - len);
	len += snprintf(out + len, outSize - len, "trap_tc.....................0x%x\n",
		    SHCA_BE_32_TO_HOST(cpi->trap_tc_sl_fl) >> 24);
	len += snprintf(out + len, outSize - len, "trap_sl.....................0x%x\n",
		    (SHCA_BE_32_TO_HOST(cpi->trap_tc_sl_fl) >> 20) & 0xF);
	len += snprintf(out + len, outSize - len, "trap_fl.....................0x%x\n",
		    SHCA_BE_32_TO_HOST(cpi->trap_tc_sl_fl) & 0xFFFFF);
	len += snprintf(out + len, outSize - len, "trap_lid....................0x%x\n",
								SHCA_BE_16_TO_HOST(cpi->trap_lid));
	len += snprintf(out + len, outSize - len, "trap_pkey...................0x%x\n",
								SHCA_BE_16_TO_HOST(cpi->trap_pkey));
	len += snprintf(out + len, outSize - len, "trap_hop_limit..............0x%x\n",
		    SHCA_BE_32_TO_HOST(cpi->trap_hop_qp) >> 24);
	len += snprintf(out + len, outSize - len, "trap_qp.....................0x%x\n",
		    SHCA_BE_32_TO_HOST(cpi->trap_hop_qp) & 0x00FFFFFF);
	len += snprintf(out + len, outSize - len, "trap_qkey...................0x%x\n",
								SHCA_BE_32_TO_HOST(cpi->trap_qkey));

	return len;
}

static inline int shca_mad_parse_node_record(uint8_t *data, char *out, int outSize)
{
	int               len        = 0;
	struct ib_node_record_t *nodeRecord = (struct ib_node_record_t *)data;

	len += snprintf(out + len, outSize - len, "----------------Node Record---------------\n");
	len += snprintf(out + len, outSize - len, "lid.........................0x%x\n",
								SHCA_BE_16_TO_HOST(nodeRecord->lid));

	len += shca_mad_parse_node_desc((uint8_t *)&nodeRecord->node_desc, out + len, outSize - len);
	len += shca_mad_parse_node_info((uint8_t *)&nodeRecord->node_info, out + len, outSize - len);

	return len;
}

static inline int shca_mad_parse_port_record(uint8_t *data, char *out, int outSize)
{
	int                   len        = 0;
	struct ib_portinfo_record_t *portRecord = (struct ib_portinfo_record_t *)data;

	len += snprintf(out + len, outSize - len, "--------------Port Info Record------------\n");
	len += snprintf(out + len, outSize - len, "lid.........................0x%x\n",
										SHCA_BE_16_TO_HOST(portRecord->lid));
	len += snprintf(out + len, outSize - len, "port_num....................%u\n", portRecord->port_num);
	len += snprintf(out + len, outSize - len, "options.....................0x%x\n", portRecord->options);

	len += shca_mad_parse_port_info((uint8_t *)&portRecord->port_info, out + len, outSize - len);

	return len;
}

enum trap_mask {
	MASK_CAPABILITY_MASK2_CHANGE = 0x2000,
	HIERARCHY_INFO_CHANGE = 0x1000,
	LINK_SPEED_ENABLE_CHANGE = 0x400,
	LINK_WIDTH_ENABLE_CHANGE = 0x200,
	NODE_DESCRIPTION_CHANGE = 0x100,
	SM_PRIORITY_CHANGE = 0x800,
};

static inline int shca_mad_parse_trap_64_67(uint8_t *mad, char *out, int outSize)
{
	int len = 0;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;
	struct _ntc_64_67 *trap64to67        = &(notice->data_details.ntc_64_67);

	len += snprintf(out + len, outSize - len, "gidPrefix................%llx\n",
		SHCA_BE_64_TO_HOST(trap64to67->gid.unicast.prefix));
	len += snprintf(out + len, outSize - len, "portGuid.................%llx\n",
		SHCA_BE_64_TO_HOST(trap64to67->gid.unicast.interface_id));

	return len;
}

static inline int shca_mad_parse_trap_129_130(uint8_t *mad, char *out, int outSize)
{
	int len = 0;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;
	struct _ntc_129_131 *trap129to131 = &notice->data_details.ntc_129_131;

	len += snprintf(out + len, outSize - len, "base_lid.................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_129_131.lid));
	len += snprintf(out + len, outSize - len, "height_lid...............%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_129_131.pad));
	len += snprintf(out + len, outSize - len, "port_num...............%u\n",
		trap129to131->port_num);

	return len;
}

static inline int shca_mad_parse_trap_144(uint8_t *mad, char *out, int outSize)
{
	int                   len        = 0;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;
	struct _ntc_144 *trap144 = &(notice->data_details.ntc_144);

	len += snprintf(out + len, outSize - len, "base_lid.................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_144.lid));
	len += snprintf(out + len, outSize - len, "height_lid...............%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_144.pad1));

	if (trap144->local_changes == TRAP_144_MASK_CAPABILITY_MASK_CHANGES) {
		len += snprintf(out + len, outSize - len, "local_changes............TRAP_144_MASK_CAPABILITY_MASK_CHANGES\n");
		len += snprintf(out + len, outSize - len, "new_cap_mask.............%u\n",
		SHCA_BE_16_TO_HOST(trap144->new_cap_mask));
	} else if (trap144->local_changes == TRAP_144_MASK_OTHER_LOCAL_CHANGES) {
		switch ((U32)trap144->change_flgs) {
		case MASK_CAPABILITY_MASK2_CHANGE:
			len += snprintf(out + len, outSize - len, "local_changes............TRAP_144_MASK_OTHER_LOCAL_CHANGES\n");
			len += snprintf(out + len, outSize - len, "change_flgs..............TRAP_144_MASK_CAPABILITY_MASK2_CHANGE\n");
			len += snprintf(out + len, outSize - len, "cap_mask2................%u\n",
			    SHCA_BE_16_TO_HOST(trap144->cap_mask2));
			break;

		case HIERARCHY_INFO_CHANGE:
			len += snprintf(out + len, outSize - len, "local_changes............TRAP_144_MASK_OTHER_LOCAL_CHANGES\n");
			len += snprintf(out + len, outSize - len, "change_flgs..............TRAP_144_MASK_HIERARCHY_INFO_CHANGE\n");
			break;

		case LINK_SPEED_ENABLE_CHANGE:
			len += snprintf(out + len, outSize - len, "local_changes............TRAP_144_MASK_OTHER_LOCAL_CHANGES\n");
			len += snprintf(out + len, outSize - len, "change_flgs..............TRAP_144_MASK_LINK_SPEED_ENABLE_CHANGE\n");
			break;

		case LINK_WIDTH_ENABLE_CHANGE:
			len += snprintf(out + len, outSize - len, "local_changes............TRAP_144_MASK_OTHER_LOCAL_CHANGES\n");
			len += snprintf(out + len, outSize - len, "change_flgs..............TRAP_144_MASK_LINK_WIDTH_ENABLE_CHANGE\n");
			break;

		case NODE_DESCRIPTION_CHANGE:
			len += snprintf(out + len, outSize - len, "local_changes............TRAP_144_MASK_OTHER_LOCAL_CHANGES\n");
			len += snprintf(out + len, outSize - len, "change_flgs..............TRAP_144_MASK_NODE_DESCRIPTION_CHANGE\n");
			break;

		case SM_PRIORITY_CHANGE:
			len += snprintf(out + len, outSize - len, "local_changes............TRAP_144_MASK_OTHER_LOCAL_CHANGES\n");
			len += snprintf(out + len, outSize - len, "change_flgs..............TRAP_144_MASK_SM_PRIORITY_CHANGE\n");
			len += snprintf(out + len, outSize - len, "port_info_ext_changes....TRAP_144_MASK_PORT_INFO_EXT_CHANGE\n");
			break;
		}
	}

	return len;
}

static inline int shca_mad_parse_trap_145(uint8_t *mad, char *out, int outSize)
{
	int len = 0;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;
	struct _ntc_145 *trap145 = &notice->data_details.ntc_145;

	len += snprintf(out + len, outSize - len, "base_lid.................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_145.lid));
	len += snprintf(out + len, outSize - len, "height_lid...............%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_145.pad1));
	len += snprintf(out + len, outSize - len, "new_sys_guid.............%llu\n",
		SHCA_BE_64_TO_HOST(trap145->new_sys_guid));

	return len;
}

static inline int shca_mad_parse_trap_256(uint8_t *mad, char *out, int outSize)
{
	int len = 0;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;
	struct _ntc_256 *trap256 = &notice->data_details.ntc_256;

	len += snprintf(out + len, outSize - len, "base_lid.................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.lid));
	len += snprintf(out + len, outSize - len, "pad......................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.pad1));
	len += snprintf(out + len, outSize - len, "method...................%u\n",
		trap256->method);
	len += snprintf(out + len, outSize - len, "attr_id..................%u\n",
		SHCA_BE_16_TO_HOST(trap256->attr_id));
	len += snprintf(out + len, outSize - len, "attr_mod.................%u\n",
		SHCA_BE_32_TO_HOST(trap256->attr_mod));
	len += snprintf(out + len, outSize - len, "mkey.....................%llu\n",
		SHCA_BE_64_TO_HOST(trap256->mkey));

	return len;
}

static inline int shca_mad_parse_trap_257(uint8_t *mad, char *out, int outSize)
{
	int len = 0;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;
	struct _ntc_257_258 *trap257 = &notice->data_details.ntc_257_258;

	len += snprintf(out + len, outSize - len, "slid.....................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.lid1));
	len += snprintf(out + len, outSize - len, "pad......................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1));
	len += snprintf(out + len, outSize - len, "dlid.....................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.lid2));
	len += snprintf(out + len, outSize - len, "pad......................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1));
	len += snprintf(out + len, outSize - len, "pkey......................%u\n",
		SHCA_BE_32_TO_HOST(trap257->key));
	len += snprintf(out + len, outSize - len, "sqp......................%u\n",
		SHCA_BE_32_TO_HOST(trap257->qp1));
	len += snprintf(out + len, outSize - len, "dqp......................%u\n",
		SHCA_BE_32_TO_HOST(trap257->qp2));
	len += snprintf(out + len, outSize - len, "sGidPrefix...............%llu\n",
		SHCA_BE_64_TO_HOST(trap257->gid1.unicast.prefix));
	len += snprintf(out + len, outSize - len, "sGidId...................%llu\n",
		SHCA_BE_64_TO_HOST(trap257->gid1.unicast.interface_id));
	len += snprintf(out + len, outSize - len, "dGidPrefix...............%llu\n",
		SHCA_BE_64_TO_HOST(trap257->gid2.unicast.prefix));
	len += snprintf(out + len, outSize - len, "dGidId...................%llu\n",
		SHCA_BE_64_TO_HOST(trap257->gid2.unicast.interface_id));

	return len;
}

static inline int shca_mad_parse_trap_258(uint8_t *mad, char *out, int outSize)
{
	int len = 0;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;
	struct _ntc_257_258 *trap258 = &notice->data_details.ntc_257_258;

	len += snprintf(out + len, outSize - len, "slid.....................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.lid1));
	len += snprintf(out + len, outSize - len, "pad......................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1));
	len += snprintf(out + len, outSize - len, "dlid.....................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.lid2));
	len += snprintf(out + len, outSize - len, "pad......................%u\n",
		SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1));
	len += snprintf(out + len, outSize - len, "qkey......................%u\n",
		SHCA_BE_32_TO_HOST(trap258->key));
	len += snprintf(out + len, outSize - len, "sqp......................%u\n",
		SHCA_BE_32_TO_HOST(trap258->qp1));
	len += snprintf(out + len, outSize - len, "dqp......................%u\n",
		SHCA_BE_32_TO_HOST(trap258->qp2));
	len += snprintf(out + len, outSize - len, "sGidPrefix...............%llu\n",
		SHCA_BE_64_TO_HOST(trap258->gid1.unicast.prefix));
	len += snprintf(out + len, outSize - len, "sGidId...................%llu\n",
		SHCA_BE_64_TO_HOST(trap258->gid1.unicast.interface_id));
	len += snprintf(out + len, outSize - len, "dGidPrefix...............%llu\n",
		SHCA_BE_64_TO_HOST(trap258->gid2.unicast.prefix));
	len += snprintf(out + len, outSize - len, "dGidId...................%llu\n",
		SHCA_BE_64_TO_HOST(trap258->gid2.unicast.interface_id));
	return len;
}

static inline int shca_mad_parse_trap(uint8_t *mad, char *out, int outSize)
{
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	int       len = 0;

	if (smp->method == IB_MAD_METHOD_TRAP) {
		struct ib_mad_notice_attr_t *notice = (struct ib_mad_notice_attr_t *)smp->data;

		int trap_num = SHCA_BE_16_TO_HOST(notice->g_or_v.generic.trap_num);

		len += snprintf(out + len, outSize - len, "-----------------Mad Trap-----------------\n");
		switch (trap_num) {
		case SM_GID_IN_SERVICE_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_GID_IN_SERVICE_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_INFO\n");
			len += shca_mad_parse_trap_64_67(mad, out + len, outSize - len);
			break;
		case SM_GID_OUT_OF_SERVICE_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_GID_OUT_OF_SERVICE_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_INFO\n");
			len += shca_mad_parse_trap_64_67(mad, out + len, outSize - len);
			break;
		case SM_MGID_CREATED_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_MGID_CREATED_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_INFO\n");
			len += shca_mad_parse_trap_64_67(mad, out + len, outSize - len);
			break;
		case SM_MGID_DESTROYED_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_MGID_DESTROYED_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_INFO\n");
			len += shca_mad_parse_trap_64_67(mad, out + len, outSize - len);
			break;
		case SM_UNPATH_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_UNPATH_TRAP\n");
			break;
		case SM_REPATH_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_REPATH_TRAP\n");
			break;
		case SM_LINK_STATE_CHANGED_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_LINK_STATE_CHANGED_TRAP\n");
			break;
		case SM_LINK_INTEGRITY_THRESHOLD_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_LINK_INTEGRITY_THRESHOLD_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_URGENT\n");
			len += shca_mad_parse_trap_129_130(mad, out + len, outSize - len);
			break;
		case SM_BUFFER_OVERRUN_THRESHOLD_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_BUFFER_OVERRUN_THRESHOLD_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_URGENT\n");
			len += shca_mad_parse_trap_129_130(mad, out + len, outSize - len);
			break;
		case SM_WATCHDOG_TIMER_EXPIRED_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_WATCHDOG_TIMER_EXPIRED_TRAP\n");
			break;
		case SM_LOCAL_CHANGES_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_LOCAL_CHANGES_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_INFO\n");
			len += shca_mad_parse_trap_144(mad, out + len, outSize - len);
			break;
		case SM_SYS_IMG_GUID_CHANGED_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_SYS_IMG_GUID_CHANGED_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_SECURITY\n");
			len += shca_mad_parse_trap_145(mad, out + len, outSize - len);
			break;
		case SM_BAD_MKEY_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_BAD_MKEY_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_SECURITY\n");
			len += shca_mad_parse_trap_256(mad, out + len, outSize - len);
			break;
		case SM_BAD_PKEY_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_BAD_PKEY_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_SECURITY\n");
			len += shca_mad_parse_trap_257(mad, out + len, outSize - len);
			break;
		case SM_BAD_QKEY_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_BAD_QKEY_TRAP\n");
			len += snprintf(out + len, outSize - len, "generic_type.............MAD_NOTICE_TYPE_SECURITY\n");
			len += shca_mad_parse_trap_258(mad, out + len, outSize - len);
			break;
		case SM_BAD_SWITCH_PKEY_TRAP:
			len += snprintf(out + len, outSize - len, "trap_type................SM_BAD_SWITCH_PKEY_TRAP\n");
			break;
		}
	}

	return len;
}

static inline int shca_mad_parse_smp(uint8_t *mad, char *out, int outSize)
{
	int i;
	uint16_t attr_id;
	struct ib_smp_t *smp = (struct ib_smp_t *)mad;
	int       len = 0;

	if (smp->method == IB_MAD_METHOD_TRAP) {
		len += shca_mad_parse_trap(mad, out + len, outSize - len);
		return len;
	}

	len += snprintf(out + len, outSize - len, "-----------------Mad Smp------------------\n");
	len += snprintf(out + len, outSize - len, "base_ver....................0x%x\n", smp->base_ver);
	len += snprintf(out + len, outSize - len, "mgmt_class..................0x%x(%s)\n", smp->mgmt_class,
		    mad_get_mgmt_class_str(smp->mgmt_class));
	len += snprintf(out + len, outSize - len, "class_ver...................0x%x\n", smp->class_ver);
	len += snprintf(out + len, outSize - len, "method......................0x%x(%s)\n", smp->method,
		    mad_get_method_str(smp->method));
	len += snprintf(out + len, outSize - len, "status......................0x%x\n",
									SHCA_BE_16_TO_HOST(smp->status));
	len += snprintf(out + len, outSize - len, "trans_id....................0x%016llx\n",
									SHCA_BE_64_TO_HOST(smp->trans_id));
	len += snprintf(out + len, outSize - len, "hop_ptr.....................0x%x\n", smp->hop_ptr);
	len += snprintf(out + len, outSize - len, "hop_count...................0x%x\n", smp->hop_count);
	len += snprintf(out + len, outSize - len, "attr_id.....................0x%x(%s)\n",
									SHCA_BE_16_TO_HOST(smp->attr_id),
		    mad_get_sm_attr_str(smp->attr_id));
	len += snprintf(out + len, outSize - len, "attr_mod....................0x%x\n",
									SHCA_BE_32_TO_HOST(smp->attr_mod));
	len += snprintf(out + len, outSize - len, "m_key.......................0x%016llx\n",
									SHCA_BE_64_TO_HOST(smp->m_key));
	len += snprintf(out + len, outSize - len, "dr_slid.....................%u\n",
									SHCA_BE_16_TO_HOST(smp->dr_slid));
	len += snprintf(out + len, outSize - len, "dr_dlid.....................%u\n",
									SHCA_BE_16_TO_HOST(smp->dr_dlid));

	len += snprintf(out + len, outSize - len, "initial_path................");
	for (i = 0; i < 8; i++)
		len += snprintf(out + len, outSize - len, "%02u ", smp->initial_path[i]);
	len += snprintf(out + len, outSize - len, "\n");

	len += snprintf(out + len, outSize - len, "return_path.................");
	for (i = 0; i < 8; i++)
		len += snprintf(out + len, outSize - len, "%02u ", smp->return_path[i]);
	len += snprintf(out + len, outSize - len, "\n");

	attr_id = SHCA_BE_16_TO_HOST(smp->attr_id);
	switch (attr_id) {
	case IB_MAD_ATTR_NOTICE:
		break;
	case IB_MAD_ATTR_NODE_DESC:
		len += snprintf(out + len, outSize - len, "-------------Node Descripiton-------------\n");
		len += shca_mad_parse_node_desc(smp->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_NODE_INFO:
		len += shca_mad_parse_node_info(smp->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_SWITCH_INFO:
		len += shca_mad_parse_switch_info(smp->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_GUID_INFO:
		break;
	case IB_MAD_ATTR_PORT_INFO:
		len += shca_mad_parse_port_info(smp->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_P_KEY_TABLE:
		len += shca_mad_parse_pkey_table(smp->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_SLVL_TABLE:
		break;
	case IB_MAD_ATTR_VL_ARBITRATION:
		break;
	case IB_MAD_ATTR_SM_INFO:
		len += shca_mad_parse_sm_info(smp->data, out + len, outSize - len);
		break;
	default:
		len += shca_mad_parse_dump_data(smp->data, IB_SMP_DATA_SIZE, out + len, outSize - len);
		break;
	}

	return len;
}

static inline int shca_mad_parse_sa(uint8_t *mad, char *out, int outSize)
{
	uint16_t attr_id;
	struct ib_sa_mad_t *saMad = (struct ib_sa_mad_t *)mad;
	int          len   = 0;

	len += snprintf(out + len, outSize - len, "------------------Mad SA------------------\n");
	len += snprintf(out + len, outSize - len, "base_ver....................0x%x\n", saMad->base_ver);
	len += snprintf(out + len, outSize - len, "mgmt_class..................0x%x(%s)\n", saMad->mgmt_class,
		    mad_get_mgmt_class_str(saMad->mgmt_class));
	len += snprintf(out + len, outSize - len, "class_ver...................0x%x\n", saMad->class_ver);
	len += snprintf(out + len, outSize - len, "method......................0x%x(%s)\n", saMad->method,
		    mad_get_sa_method_str(saMad->method));
	len += snprintf(out + len, outSize - len, "status......................0x%x\n",
										SHCA_BE_16_TO_HOST(saMad->status));
	len += snprintf(out + len, outSize - len, "trans_id....................0x%016llx\n",
										SHCA_BE_64_TO_HOST(saMad->trans_id));
	len += snprintf(out + len, outSize - len, "attr_id.....................0x%x(%s)\n",
										SHCA_BE_16_TO_HOST(saMad->attr_id),
										mad_get_sa_attr_str(saMad->attr_id));
	len += snprintf(out + len, outSize - len, "attr_mod....................0x%x\n",
										SHCA_BE_16_TO_HOST(saMad->attr_mod));
	len += snprintf(out + len, outSize - len, "rmpp_version................0x%x\n", saMad->rmpp_version);
	len += snprintf(out + len, outSize - len, "rmpp_type...................0x%x\n", saMad->rmpp_type);
	len += snprintf(out + len, outSize - len, "rmpp_flags..................0x%x\n", saMad->rmpp_flags);
	len += snprintf(out + len, outSize - len, "rmpp_status.................0x%x\n", saMad->rmpp_status);
	len += snprintf(out + len, outSize - len, "seg_num.....................0x%x\n",
										SHCA_BE_32_TO_HOST(saMad->seg_num));
	len += snprintf(out + len, outSize - len, "paylen_newwin...............0x%x\n",
										SHCA_BE_32_TO_HOST(saMad->paylen_newwin));
	len += snprintf(out + len, outSize - len, "sm_key......................0x%016llx\n",
										SHCA_BE_64_TO_HOST(saMad->sm_key));
	len += snprintf(out + len, outSize - len, "attr_offset.................0x%x\n",
										SHCA_BE_16_TO_HOST(saMad->attr_offset));
	len += snprintf(out + len, outSize - len, "comp_mask...................0x%016llx\n",
										SHCA_BE_64_TO_HOST(saMad->comp_mask));

	attr_id = SHCA_BE_16_TO_HOST(saMad->attr_id);
	switch (attr_id) {
	case IB_MAD_ATTR_CLASS_PORT_INFO:
		len += shca_mad_parse_class_port_info(saMad->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_NODE_RECORD:
		len += shca_mad_parse_node_record(saMad->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_PORTINFO_RECORD:
		len += shca_mad_parse_port_record(saMad->data, out + len, outSize - len);
		break;
	case IB_MAD_ATTR_SWITCH_INFO_RECORD:
		break;
	case IB_MAD_ATTR_LINK_RECORD:
		break;
	case IB_MAD_ATTR_SMINFO_RECORD:
		break;
	case IB_MAD_ATTR_GUIDINFO_RECORD:
		break;
	case IB_MAD_ATTR_LFT_RECORD:
		break;
	case IB_MAD_ATTR_PKEY_TBL_RECORD:
		break;
	case IB_MAD_ATTR_PATH_RECORD:
		break;
	case IB_MAD_ATTR_INFORM_INFO_RECORD:
		break;
	default:
		len += shca_mad_parse_dump_data(saMad->data, IB_SA_DATA_SIZE, out + len, outSize - len);
		break;
	}

	return len;
}

static inline int shca_mad_parse(uint8_t *mad, char *out, int outSize)
{
	int       len    = 0;
	struct ib_mad_t *madHdr = (struct ib_mad_t *)mad;
	uint8_t *data   = (uint8_t *)(madHdr + 1);

	switch (madHdr->mgmt_class) {
	case IB_MCLASS_SUBN_DIR:
	case IB_MCLASS_SUBN_LID:
		len += shca_mad_parse_smp(mad, out + len, outSize - len);
		break;
	case IB_MCLASS_SUBN_ADM:
		len += shca_mad_parse_sa(mad, out + len, outSize - len);
		break;
	case IB_MCLASS_PERF:
		len += shca_mad_parse_smp(mad, out + len, outSize - len);
		break;
	case IB_SHCA_VENDOR_CLASS:
		break;
	default:
		len += snprintf(out + len, outSize - len, "Unknown class, 0x%02x\n", madHdr->mgmt_class);
		len += shca_mad_parse_dump_data(data, MAD_BLOCK_SIZE - sizeof(*madHdr), out + len, outSize - len);
		break;
	}

	return len;
}
