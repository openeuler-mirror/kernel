// SPDX-License-Identifier: GPL-2.0-only

#include <linux/types.h>
#include <rdma/ib_mad.h>
#include <rdma/ib_smi.h>
#include "shca_drv_ib.h"
#include "shca_ifc_fw.h"
#include "shca_drv_log.h"
#include <linux/byteorder/generic.h>

#define SHCA_IB_MAD_SIZE 256

#define IB_SHCA_VENDOR_CLASS 0x0b

static ULong g_lock_flags;

STATIC S32 drv_ib_cmd_mad_ifc(struct shca_ib_dev *shca_dev, const void *in_data,
				U32 in_len, void *out_data, U32 out_len, U16 opmod)
{
	S32 err = -ENOMEM;

	struct shca_core_dev *dev = shca_dev->core_dev;

	struct shca_mad_cmd_in  *cmd_in = NULL;
	struct shca_mad_cmd_out *cmd_out = NULL;

	S32 cmd_in_len  = SIZEOF(*cmd_in);
	S32 cmd_out_len = SIZEOF(*cmd_out);

	cmd_in = kmalloc(cmd_in_len, GFP_KERNEL);
	if (cmd_in == NULL) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "cmd in alloc failed.\n");
		goto out;
	}
	cmd_out = kmalloc(cmd_out_len, GFP_KERNEL);
	if (cmd_out == NULL) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "cmd out alloc failed.\n");
		goto out;
	}

	memset(cmd_in, 0, cmd_in_len);
	memset(cmd_out, 0, cmd_out_len);

	cmd_in->in_header.opcode = SHCA_CMD_OP_MAD_IFC;
	cmd_in->in_header.op_mod = opmod;

	if (opmod == SHCA_CMD_MAD_SUB_OP_PKT_PROCESS)
		cmd_in->in_header.level = HIGH_LEVEL_CMD;

	if (in_len > MAD_CMD_SIZE || out_len > MAD_CMD_SIZE) {
		LOG_DEV_DEBUG(DEV_BDF(dev),
			"mad ifc warn, opmod: %d in_len: %u or out_len: %u cross\n", opmod,
			in_len, out_len);
	}

	if (in_data)
		memcpy((void *)(cmd_in->data), in_data, in_len < MAD_CMD_SIZE ? in_len : MAD_CMD_SIZE);
	err = shca_drv_core_cmd_exec(dev, cmd_in, cmd_in_len, cmd_out, cmd_out_len);
	if (err) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "opmod: %d mad ifc err: %d\n", opmod, err);
		goto out;
	}

	if (out_data)
		memcpy(out_data, (void *)(cmd_out->data), out_len < MAD_CMD_SIZE ? out_len : MAD_CMD_SIZE);

out:
	kfree(cmd_in);
	kfree(cmd_out);
	return err;
}

S32 shca_drv_ib_query_mad_ifc_system_image_guid(struct ib_device *ibdev,
						__be64 *sys_image_guid)
{
	S32 err = -ENOMEM;

	struct shca_ib_dev *dev = to_dev(ibdev);

	struct query_node_attr node_attr;

	memset(&node_attr, 0, SIZEOF(node_attr));
	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(dev, NULL, 0, &node_attr, SIZEOF(node_attr),
				SHCA_CMD_MAD_SUB_OP_QUERY_NODE);
	if (err) {
		LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] query system image guid error, ret: %d\n", err);
		goto out;
	}

	*sys_image_guid = cpu_to_be64(node_attr.image_guid);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev),
		 "[mad] query system image guid, guid: 0x%llx\n",
		 node_attr.image_guid);
out:
	return err;
}

S32 shca_drv_ib_query_mad_ifc_max_pkeys(struct ib_device *ibdev, U16 *max_pkeys)
{
	S32 err = -ENOMEM;

	struct shca_ib_dev *shca_dev = to_dev(ibdev);

	struct query_node_attr node_attr;

	memset(&node_attr, 0, SIZEOF(node_attr));
	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(shca_dev, NULL, 0, &node_attr, SIZEOF(node_attr),
				SHCA_CMD_MAD_SUB_OP_QUERY_NODE);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[mad] query pkey cap error, ret: %d\n", err);
		goto out;
	}

	*max_pkeys = node_attr.partition_cap;

	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] query pkey cap, cap: %u\n", node_attr.partition_cap);
out:
	return err;
}

S32 shca_drv_ib_query_mad_ifc_vendor_id(struct ib_device *ibdev, U32 *vendor_id)
{
	S32 err = -ENOMEM;

	struct shca_ib_dev *dev = to_dev(ibdev);

	struct query_node_attr node_attr;

	memset(&node_attr, 0, SIZEOF(node_attr));
	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(dev, NULL, 0, &node_attr, SIZEOF(node_attr),
				SHCA_CMD_MAD_SUB_OP_QUERY_NODE);
	if (err) {
		LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] query vendor_id error, ret: %d\n", err);
		goto out;
	}

	*vendor_id = node_attr.vendor_id;

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] query vendor_id, id: %d\n", node_attr.vendor_id);
out:
	return err;
}

S32 shca_drv_ib_query_mad_ifc_node_guid(struct shca_ib_dev *dev,
					__be64 *node_guid)
{
	S32 err = -ENOMEM;

	struct query_node_attr node_attr;

	memset(&node_attr, 0, SIZEOF(node_attr));
	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(dev, NULL, 0, &node_attr, SIZEOF(node_attr),
				SHCA_CMD_MAD_SUB_OP_QUERY_NODE);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev->core_dev), "[mad] query guid error, ret: %d\n", err);
		goto out;
	}

	*node_guid = cpu_to_be64(node_attr.node_guid);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] query guid, guid: 0x%llx\n", node_attr.node_guid);
out:
	return err;
}

S32 shca_drv_ib_query_mad_ifc_node_desc(struct shca_ib_dev *dev, S8 *node_desc)
{
	S32 err = -ENOMEM;

	struct query_node_desc node_description;

	memset(&node_description, 0, SIZEOF(node_description));

	drv_ib_cmr_trace_id_gen();

	err = drv_ib_cmd_mad_ifc(dev, NULL, 0, &node_description,
				SIZEOF(node_description),
				SHCA_CMD_MAD_SUB_OP_QUERY_NODE_DESC);
	if (err) {
		LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] query node desc error, ret: %d\n", err);
		goto out;
	}

	memcpy(node_desc, (void *)(node_description.node_desc), SHCA_IB_NODE_DESC_MAX);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] query node desc\n");
out:
	return err;
}

S32 shca_ib_update_port_pkey_table(struct shca_ib_dev *shca_dev, U32 port_num)
{
	S32 err = 0;

	struct shca_ib_port *shca_port = shca_dev->port;

	struct query_pkey_info pkey_info;
	struct query_pkey_attr pkey_attr;

	U16 pkey_cap = shca_port->pkey_cap;
	U16 pkey_nums = 0;

	U16 pkey_block_nums = (pkey_cap + SHCA_IB_PKEY_BLOCK_SIZE - 1) / SHCA_IB_PKEY_BLOCK_SIZE;
	U16 pkey_block = 0;
	U16 *curr_pkey = shca_port->pkey_tbl;

	if (pkey_cap == 0) {
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] updata pkey table err, pkey_cap is 0\n");
		err = -ENOMEM;
		goto out;
	}

	for (pkey_block = 0; pkey_block < pkey_block_nums; pkey_block++) {
		memset(&pkey_info, 0, SIZEOF(pkey_info));
		memset(&pkey_attr, 0, SIZEOF(pkey_attr));

		pkey_info.pkey_block = pkey_block;
		drv_ib_cmr_trace_id_gen();
		err = drv_ib_cmd_mad_ifc(shca_dev, &pkey_info, SIZEOF(pkey_info), &pkey_attr,
				SIZEOF(pkey_attr), SHCA_CMD_MAD_SUB_OP_QUERY_PKEY);
		if (err) {
			LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] updata pkey table err, ret: %d\n", err);
			goto out;
		}

		pkey_nums = pkey_cap < SHCA_IB_PKEY_BLOCK_SIZE ? pkey_cap : SHCA_IB_PKEY_BLOCK_SIZE;

		write_lock_irqsave(&shca_port->lock, g_lock_flags);
		memcpy(curr_pkey, pkey_attr.pkey_table, pkey_nums * sizeof(U16));
		write_unlock_irqrestore(&shca_port->lock, g_lock_flags);

		curr_pkey += pkey_nums;

		if (pkey_cap > SHCA_IB_PKEY_BLOCK_SIZE)
			pkey_cap -= SHCA_IB_PKEY_BLOCK_SIZE;
	}
	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] port: %u updata pkey table\n", port_num);
out:
	return err;
}

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_query_pkey(struct ib_device *ibdev, U32 port, U16 index, U16 *pkey)
#else
S32 shca_ib_query_pkey(struct ib_device *ibdev, U8 port, U16 index, U16 *pkey)
#endif
{
	S32 err = 0;

	struct shca_ib_dev *shca_dev = to_dev(ibdev);
	struct shca_ib_port *shca_port = shca_dev->port + (port - 1);

	if (index < shca_port->pkey_cap) {
		read_lock_irqsave(&shca_port->lock, g_lock_flags);
		*pkey = shca_port->pkey_tbl[index];
		read_unlock_irqrestore(&shca_port->lock, g_lock_flags);
	} else {
		err = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[mad] query pkey error, ret: %d\n", err);
		goto out;
	}

out:
	return err;
}

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_query_gid(struct ib_device *ibdev, U32 port, S32 index,
			union ib_gid *gid)
#else
S32 shca_ib_query_gid(struct ib_device *ibdev, U8 port, S32 index,
			union ib_gid *gid)
#endif
{
	int err = 0;

	struct shca_ib_dev  *shca_dev = to_dev(ibdev);
	struct shca_ib_port *shca_port = shca_dev->port;

	U32 gid_idx = index;

	if (gid_idx < shca_port->gid_cap) {
		read_lock_irqsave(&shca_port->lock, g_lock_flags);
		gid->global.subnet_prefix = cpu_to_be64(shca_port->prefix);
		gid->global.interface_id  = cpu_to_be64(shca_port->gid_tbl[gid_idx]);
		read_unlock_irqrestore(&shca_port->lock, g_lock_flags);
	} else {
		err = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[mad] query gid error port: %u, ret: %d\n", port, err);
		goto out;
	}

out:
	return err;
}

S32 shca_ib_update_port_gid_table(struct shca_ib_dev *shca_dev, U32 port_num)
{
	int err = 0;

	struct shca_ib_port *shca_port = shca_dev->port + (port_num - 1);

	U32 gid_cap = shca_port->gid_cap;

	U32 gid_block_nums = (gid_cap + SHCA_IB_GID_BLOCK_SIZE - 1) / SHCA_IB_GID_BLOCK_SIZE;
	U32 gid_block = 0;

	U32  gid_nums = 0;
	U64 *curr_gid = shca_port->gid_tbl;

	struct query_gid_info gid_info;
	struct query_gid_attr gid_attr;

	memset(&gid_info, 0, SIZEOF(gid_info));
	memset(&gid_attr, 0, SIZEOF(gid_attr));

	if (gid_cap == 0) {
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] updata gid table err, gid_cap is 0\n");
		err = -ENOMEM;
		goto out;
	}

	for (gid_block = 0; gid_block < gid_block_nums; gid_block++) {
		memset(&gid_info, 0, SIZEOF(gid_info));
		memset(&gid_attr, 0, SIZEOF(gid_attr));

		gid_info.gid_block = gid_block;
		drv_ib_cmr_trace_id_gen();
		err = drv_ib_cmd_mad_ifc(shca_dev, &gid_info, SIZEOF(gid_info), &gid_attr,
				SIZEOF(gid_attr), SHCA_CMD_MAD_SUB_OP_QUERY_GID);
		if (err) {
			LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] updata gid table err, ret: %d\n", err);
			goto out;
		}

		gid_nums = gid_cap < SHCA_IB_GID_BLOCK_SIZE ? gid_cap : SHCA_IB_GID_BLOCK_SIZE;

		write_lock_irqsave(&shca_port->lock, g_lock_flags);
		memcpy(curr_gid, gid_attr.gid_arr, gid_nums * sizeof(*curr_gid));
		write_unlock_irqrestore(&shca_port->lock, g_lock_flags);

		curr_gid += gid_nums;

		if (gid_cap > SHCA_IB_GID_BLOCK_SIZE)
			gid_cap -= SHCA_IB_GID_BLOCK_SIZE;
	}
	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] updata gid table\n");
out:
	return err;
}

S32 shca_ib_update_port_prefix(struct shca_ib_dev *shca_dev, U32 port_num)
{
	S32 err = 0;

	struct shca_ib_port *shca_port = shca_dev->port;

	struct ib_port_attr attr;

	memset(&attr, 0, sizeof(attr));
	err = shca_ib_query_port(&shca_dev->ib_dev, port_num, &attr);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev), "[mad] updta prefix error, ret: %d\n", err);
		goto out;
	}

	write_lock_irqsave(&shca_port->lock, g_lock_flags);
	shca_port->prefix = attr.subnet_prefix;
	write_unlock_irqrestore(&shca_port->lock, g_lock_flags);

	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev), "[mad] update port prefix, prefix: %llx\n", shca_port->prefix);
out:
	return err;
}

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_get_port_immutable(struct ib_device *ibdev, U32 port_num,
				struct ib_port_immutable *immutable)
#else
S32 shca_ib_get_port_immutable(struct ib_device *ibdev, U8 port_num,
				struct ib_port_immutable *immutable)
#endif
{
	S32 err = -ENOMEM;

	struct shca_ib_dev *dev = to_dev(ibdev);
	struct query_port_info port_info;
	struct query_port_attr port_attr;

	(void)(port_num);

	memset(&port_info, 0, SIZEOF(port_info));
	memset(&port_attr, 0, SIZEOF(port_attr));
	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(dev, &port_info, SIZEOF(port_info), &port_attr,
				SIZEOF(port_attr), SHCA_CMD_MAD_SUB_OP_QUERY_PORT);
	if (err)
		goto out;

	immutable->core_cap_flags = RDMA_CORE_PORT_IBA_IB;
	immutable->max_mad_size   = SHCA_IB_MAD_SIZE;
	immutable->pkey_tbl_len   = port_attr.pkey_cap;
	immutable->gid_tbl_len    = port_attr.guid_cap;

out:
	return err;
}

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
int shca_ib_modify_port(struct ib_device *device, U32 port_num,
			int port_modify_mask,
			struct ib_port_modify *port_modify)
#else
int shca_ib_modify_port(struct ib_device *device, U8 port_num,
			int port_modify_mask,
			struct ib_port_modify *port_modify)
#endif
{
	S32 err = -ENOMEM;
	struct shca_ib_dev *dev;
	struct ib_port_attr attr;
	struct modify_port_info tmp_cap;

	(VOID)(port_modify_mask);

	dev = to_dev(device);

	mutex_lock(&dev->cap_mask_mutex);

	err = shca_ib_query_port(device, port_num, &attr);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev->core_dev), "[mad] modify port error, ret: %d\n", err);
		goto out;
	}

	tmp_cap.port_cap_mask =
	(attr.port_cap_flags | port_modify->set_port_cap_mask) &
	~port_modify->clr_port_cap_mask;

	drv_ib_cmd_mad_ifc(dev, &tmp_cap, SIZEOF(tmp_cap), NULL, 0,
			SHCA_CMD_MAD_SUB_OP_MODIFY_PORT);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev),
		 "[mad] modify port cap, port: %u, cap: %x\n", port_num,
		 tmp_cap.port_cap_mask);
out:
	mutex_unlock(&dev->cap_mask_mutex);
	return err;
}

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_ib_query_port(struct ib_device *ibdev, U32 port,
				struct ib_port_attr *props)
#else
S32 shca_ib_query_port(struct ib_device *ibdev, U8 port,
			struct ib_port_attr *props)
#endif
{
	S32 err = -ENOMEM;

	struct shca_ib_dev *dev = to_dev(ibdev);

	struct query_port_info port_info;
	struct query_port_attr port_attr;

	memset(&port_info, 0, SIZEOF(port_info));
	memset(&port_attr, 0, SIZEOF(port_attr));
	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(dev, &port_info, SIZEOF(port_info), &port_attr,
				SIZEOF(port_attr), SHCA_CMD_MAD_SUB_OP_QUERY_PORT);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev->core_dev), "[mad] query port error, ret: %d\n", err);
		goto out;
	}

	props->subnet_prefix   = port_attr.subnet_prefix;
	props->state           = port_attr.port_state;
	props->max_mtu         = port_attr.mtu_cap;
	props->active_mtu      = port_attr.active_mtu;
#ifdef HAVE_IB_PORT_ATTR_HAS_PHYS_MTU
	props->phys_mtu        = port_attr.active_mtu;
#endif
	props->gid_tbl_len     = port_attr.guid_cap;
	props->port_cap_flags  = port_attr.cap_mask;
	props->max_msg_sz      = 1 << SHCA_CAP_GEN(dev->core_dev, log_max_msg);
	props->bad_pkey_cntr   = port_attr.bad_pkey_cntr;
	props->qkey_viol_cntr  = port_attr.qkey_viol_cntr;
	props->pkey_tbl_len    = port_attr.pkey_cap;
	props->sm_lid          = port_attr.sm_lid;
	props->lid             = port_attr.lid;
	props->lmc             = port_attr.lmc;
	props->max_vl_num      = port_attr.vl_cap;
	props->sm_sl           = port_attr.sm_sl;
	props->subnet_timeout  = port_attr.subnet_timeout;
	props->active_width    = port_attr.active_width;
	props->active_speed    = port_attr.active_speed;
	props->phys_state      = port_attr.phys_state;
#ifdef HAVE_IB_PORT_ATTR_HAS_PORT_CAP_FLAGS2
	props->port_cap_flags2 = port_attr.cap_mask2;
#endif
	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] query port, port: %u\n", port);
out:
	return err;
}

S32 shca_ib_modify_device(struct ib_device *ibdev, int mask,
			  struct ib_device_modify *props)
{
	S32 err = 0;

	struct shca_ib_dev *dev = to_dev(ibdev);
	struct modify_node_desc nd;

	if (mask & ~IB_DEVICE_MODIFY_NODE_DESC) {
		err = -EOPNOTSUPP;
		goto out;
	}

	if (!(mask & IB_DEVICE_MODIFY_NODE_DESC)) {
		err = 0;
		goto out;
	}

	memcpy(nd.node_desc, props->node_desc, SHCA_IB_NODE_DESC_MAX);

	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(dev, &nd, SIZEOF(nd), NULL, 0,
				SHCA_CMD_MAD_SUB_OP_MODIFY_NODE_DESC);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev->core_dev), "[mad] modify node desc error, ret: %d\n", err);
		goto out;
	}

	memcpy(ibdev->node_desc, (void *)(nd.node_desc), SHCA_IB_NODE_DESC_MAX);

	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "[mad] modify node desc\n");
out:
	return err;
}

extern S32 g_shca_ib_fix_dr_slid_to_ffff;

#ifdef HAVE_IB_DEVICE_OPS_U32_PORT_NUM
S32 shca_drv_ib_process_mad(struct ib_device *ibdev, S32 mad_flags,
				U32 port_num, const struct ib_wc *in_wc,
				const struct ib_grh *in_grh,
				const struct ib_mad *in, struct ib_mad *out,
				size_t *out_mad_size, U16 *out_mad_pkey_index)
#else
#ifdef HAVE_DEVICE_OPS_PROCESS_MAD_HAS_IN_MAD_SIZE
S32 shca_drv_ib_process_mad(struct ib_device *ibdev, S32 mad_flags,
				U8 port_num, const struct ib_wc *in_wc,
				const struct ib_grh *in_grh,
				const struct ib_mad_hdr *in_hdr, size_t in_mad_size, struct ib_mad_hdr *out_hdr,
				size_t *out_mad_size, U16 *out_mad_pkey_index)

#else
S32 shca_drv_ib_process_mad(struct ib_device *ibdev, S32 mad_flags,
				U8 port_num, const struct ib_wc *in_wc,
				const struct ib_grh *in_grh,
				const struct ib_mad *in, struct ib_mad *out,
				size_t *out_mad_size, U16 *out_mad_pkey_index)
#endif
#endif
{
	struct shca_ib_dev *dev = to_dev(ibdev);
#ifdef HAVE_DEVICE_OPS_PROCESS_MAD_HAS_IN_MAD_SIZE
	const struct ib_mad *in = (const struct ib_mad *)in_hdr;
	struct ib_mad *out = (struct ib_mad *)out_hdr;
#endif
	U8 mgmt_class           = in->mad_hdr.mgmt_class;
	U8 method               = in->mad_hdr.method;
	U32 slid;
	S32 err;
	S32 ret = IB_MAD_RESULT_SUCCESS;
#ifdef HAVE_DEVICE_OPS_PROCESS_MAD_HAS_IN_MAD_SIZE
	(void)in_mad_size;
#endif

	(VOID) out_mad_size;
	(VOID) out_mad_pkey_index;
	(VOID) mad_flags;
	(VOID) in_grh;

	if (mgmt_class == IB_MGMT_CLASS_SUBN_DIRECTED_ROUTE && in_wc && in_wc->slid != be16_to_cpu(IB_LID_PERMISSIVE)) {
		LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "fix slid 0x%x to 0xffff\n", in_wc->slid);
		((struct ib_wc *)in_wc)->slid = be16_to_cpu(IB_LID_PERMISSIVE);
	}

	slid = in_wc ? in_wc->slid : be16_to_cpu(IB_LID_PERMISSIVE);

	if (in_wc && in_wc->src_qp) {
		LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "fix src_qp: %u to 1\n", in_wc->src_qp);
		((struct ib_wc *)in_wc)->src_qp = 1;
	}

	if (method == IB_MGMT_METHOD_TRAP && !slid) {
		ret = IB_MAD_RESULT_SUCCESS | IB_MAD_RESULT_CONSUMED;
		goto end;
	}

	switch (mgmt_class) {
	case IB_MGMT_CLASS_SUBN_LID_ROUTED:
	case IB_MGMT_CLASS_SUBN_DIRECTED_ROUTE:
	case IB_MGMT_CLASS_PERF_MGMT:
		if (method != IB_MGMT_METHOD_GET && method != IB_MGMT_METHOD_SET &&
		   method != IB_MGMT_METHOD_TRAP_REPRESS) {
			goto end;
		}

		if (in->mad_hdr.attr_id == IB_SMP_ATTR_SM_INFO)
			goto end;
		break;

	case IB_SHCA_VENDOR_CLASS:
		if (method != IB_MGMT_METHOD_GET && method != IB_MGMT_METHOD_SET)
			goto end;
		break;

	default:
		goto end;
	}

	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(dev, in, SIZEOF(*in), out, SIZEOF(*out),
				SHCA_CMD_MAD_SUB_OP_PKT_PROCESS);
	if (err) {
		LOG_DEV_ERROR(
			DEV_BDF(dev->core_dev),
			"mgmt_class:0x%x and method:0x%x at port:%d mad ifc process err:%d\n",
			mgmt_class, method, port_num, err);
	}

	if (mgmt_class == IB_MGMT_CLASS_SUBN_DIRECTED_ROUTE)
		out->mad_hdr.status |= cpu_to_be16(1 << 15);

	if (method == IB_MGMT_METHOD_TRAP_REPRESS) {
		shca_ib_trap_repress_handle(dev, port_num, in);
		ret = IB_MAD_RESULT_SUCCESS | IB_MAD_RESULT_CONSUMED;
	} else
		ret = IB_MAD_RESULT_SUCCESS | IB_MAD_RESULT_REPLY;

end:
	return ret;
}

S32 shca_ib_query_trap(struct shca_ib_dev *shca_dev, U32 port_num, S32 trap_num, U8 *out, U32 len)
{
	S32 err = 0;

	struct query_trap_info trap_info;

	memset(&trap_info, 0, sizeof(trap_info));

	trap_info.trap_num = trap_num;

	drv_ib_cmr_trace_id_gen();
	err = drv_ib_cmd_mad_ifc(shca_dev, &trap_info, SIZEOF(trap_info), out, len,
				SHCA_CMD_MAD_SUB_OP_QUERY_TRAP);
	if (err)
		goto out;

out:
	LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
		 "[mad] query trap, port_num: %u, trap_num: %u, ret: %d\n",
		 port_num, trap_num, err);
	return err;
}

S32 shca_ib_port_mad_attr_init(struct shca_ib_dev *shca_dev, U32 port_num, struct shca_ib_port *port)
{
	S32 ret = 0;

	U16 pkey_cap = 0;

	struct ib_device *ibdev = &shca_dev->ib_dev;

	struct ib_port_attr attr;

	memset(&attr, 0, sizeof(attr));
	ret = shca_ib_query_port(ibdev, port_num, &attr);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"[SHCA_IB] port init, query port attr error, ret:%d\n",
			ret);
		goto attr_err;
	}

	rwlock_init(&port->lock);

	port->port_state = attr.state;
	port->local_lid = 0xffff;
	port->sm_lid    = 0;
	shca_drv_ib_query_mad_ifc_max_pkeys(ibdev, &pkey_cap);
	port->pkey_cap = pkey_cap;
	port->pkey_tbl = kcalloc(pkey_cap, sizeof(U16), GFP_KERNEL);
	ret = shca_ib_update_port_pkey_table(shca_dev, port_num);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"shca drv ib query pkeys table, ret:%d\n", ret);
		goto attr_err;
	}
	port->gid_cap = attr.gid_tbl_len;
	port->gid_tbl = kcalloc(attr.gid_tbl_len, sizeof(U64), GFP_KERNEL);
	ret = shca_ib_update_port_gid_table(shca_dev, port_num);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"shca drv ib query gid table, ret:%d\n", ret);
		goto attr_err;
	}
	port->prefix = attr.subnet_prefix;

	return ret;

attr_err:
	kfree(port->pkey_tbl);
	port->pkey_tbl = NULL;
	kfree(port->gid_tbl);
	port->gid_tbl = NULL;
	ret = -ENOMEM;
	return ret;
}

void shca_ib_port_mad_attr_clean(struct shca_ib_port *port)
{
	kfree(port->pkey_tbl);
	port->pkey_tbl = NULL;
	kfree(port->gid_tbl);
	port->gid_tbl = NULL;
}
