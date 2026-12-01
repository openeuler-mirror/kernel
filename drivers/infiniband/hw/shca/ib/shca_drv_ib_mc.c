// SPDX-License-Identifier: GPL-2.0-only

#include "shca_drv_ib.h"
#include "shca_ifc_fw.h"
#include "shca_driver.h"
#include "shca_drv_core_cmd.h"
#include "shca_drv_log.h"

#define MC_GID_STRLEN (64)

U32 g_shca_ib_mc_enable;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(mc_enable, g_shca_ib_mc_enable, int, 0400);
MODULE_PARM_DESC(mc_enable, "turn on/off mulicast. 0 - turn off mulicast, 1 - turn on mulicast. default 0");
#endif

STATIC VOID drv_ib_gid_to_str(union ib_gid *gid, S8 *str_gid)
{
	(VOID) snprintf(str_gid, MC_GID_STRLEN,
					"%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
					gid->raw[0], gid->raw[1], gid->raw[2], gid->raw[3], gid->raw[4], gid->raw[5], gid->raw[6],
					gid->raw[7], gid->raw[8], gid->raw[9], gid->raw[10], gid->raw[11], gid->raw[12], gid->raw[13],
					gid->raw[14], gid->raw[15]);
}

STATIC BOOL drv_ib_is_bcast(union ib_gid *gid)
{
	BOOL is_bcast = SHCA_FALSE;

	if (gid->raw[0] == 0xff && gid->raw[1] == 0x02 && gid->raw[2] == 0x00 && gid->raw[3] == 0x00 &&
		gid->raw[4] == 0x00 && gid->raw[5] == 0x00 && gid->raw[6] == 0x00 && gid->raw[7] == 0x00 &&
		gid->raw[8] == 0x00 && gid->raw[9] == 0x00 && gid->raw[10] == 0x00 && gid->raw[11] == 0x00 &&
		gid->raw[12] == 0x00 && gid->raw[13] == 0x00 && gid->raw[14] == 0x00 && gid->raw[15] == 0x01) {
		is_bcast = SHCA_TRUE;
	}

	return is_bcast;
}

STATIC BOOL drv_ib_gid_is_support(union ib_gid *gid)
{
	BOOL is_supp = SHCA_FALSE;

	if (unlikely(g_shca_ib_mc_enable)) {
		is_supp = SHCA_TRUE;
	} else {
		if (gid->raw[0] == 0xff && gid->raw[2] == 0x40 && gid->raw[3] == 0x1b && gid->raw[6] == 0x00 &&
			gid->raw[7] == 0x00 && gid->raw[8] == 0x00 && gid->raw[9] == 0x00 && gid->raw[10] == 0x00 &&
			gid->raw[11] == 0x00) {
			is_supp = SHCA_TRUE;
		}
	}

	return is_supp;
}

STATIC S32 drv_ib_cmd_attach_mcg(struct shca_core_dev *core_dev, union ib_gid *gid, struct ib_qp *ibqp)
{
	S32 ret;
	struct shca_ib_dev *dev = to_dev(ibqp->device);
	struct shca_ifc_attach_to_mcg_in in;
	struct shca_ifc_attach_to_mcg_out out;

	memset(&in, 0, sizeof(in));
	memset(&out, 0, sizeof(out));

	if ((ibqp->port == 0) || (ibqp->port > (U32)dev->num_ports)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"invalid port(%d), The port range is from 0 to %d, errno:%d(%pe)\n",
			ibqp->port, dev->num_ports, ret, ERR_PTR(ret));
		goto out;
	}

	in.in_header.opcode		  = SHCA_CMD_OP_ATTACH_TO_MCG;
	in.in_header.op_mod		  = 0;
	in.in_header.uid		  = 0;
	in.attach_to_mcg.port	  = ibqp->port - 1;
	in.attach_to_mcg.qpn	  = ibqp->qp_num;
	in.attach_to_mcg.is_bcast = drv_ib_is_bcast(gid);
	memcpy(in.attach_to_mcg.multicast_gid, gid, sizeof(*gid));

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "is_bcast:%u\n", in.attach_to_mcg.is_bcast);
	ret = shca_drv_core_cmd_exec(core_dev, &in, sizeof(in), &out, sizeof(out));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"fw handle qp attach mcg failed, status:%#x, syndrome:%#x, errno:%d(%pe)\n",
			out.out_header.status, out.out_header.syndrome, ret, ERR_PTR(ret));
		goto out;
	}

out:
	return ret;
}

S32 shca_ib_mcg_attach(struct ib_qp *ibqp, union ib_gid *gid, u16 lid)
{
	S32 ret;
	struct shca_ib_dev *dev	  = to_dev(ibqp->device);
	struct shca_ib_qp *sqp	  = to_qp(ibqp);
	S8 str_gid[MC_GID_STRLEN] = {0};

	drv_ib_cmr_trace_id_gen();

	drv_ib_gid_to_str(gid, str_gid);
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "qpn:%#x will attach to GID(%s), LID:%#x\n", ibqp->qp_num, str_gid,
				  lid);

	if (drv_ib_gid_is_support(gid) == SHCA_FALSE) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"g_shca_ib_mc_enable:%u, the gid not support, errno:%d(%pe)\n",
			g_shca_ib_mc_enable, ret, ERR_PTR(ret));
		goto end;
	}

	if (sqp->flags & IB_QP_CREATE_SOURCE_QPN) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"underlay QP not support attach a multi cast group, flags:%d, errno:%d(%pe)\n",
			sqp->flags, ret, ERR_PTR(ret));
		goto end;
	}

	ret = drv_ib_cmd_attach_mcg(dev->core_dev, gid, ibqp);

end:
	return ret;
}

STATIC S32 drv_ib_cmd_detach_mcg(struct shca_core_dev *core_dev, union ib_gid *gid, struct ib_qp *ibqp)
{
	S32 ret;
	struct shca_ib_dev *dev = to_dev(ibqp->device);
	struct shca_ifc_detach_from_mcg_in in;
	struct shca_ifc_detach_from_mcg_out out;

	memset(&in, 0, sizeof(in));
	memset(&out, 0, sizeof(out));

	if ((ibqp->port == 0) || (ibqp->port > (U32)dev->num_ports)) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"invalid port(%d), The port range is from 0 to %d, errno:%d(%pe)\n",
			ibqp->port, dev->num_ports, ret, ERR_PTR(ret));
		goto out;
	}

	in.in_header.opcode			= SHCA_CMD_OP_DETACH_FROM_MCG;
	in.in_header.op_mod			= 0;
	in.in_header.uid			= 0;
	in.detach_from_mcg.port		= ibqp->port - 1;
	in.detach_from_mcg.qpn		= ibqp->qp_num;
	in.detach_from_mcg.is_bcast = drv_ib_is_bcast(gid);
	memcpy(in.detach_from_mcg.multicast_gid, gid, sizeof(*gid));

	CMR_LOG_DEBUG(DEV_BDF(core_dev), "is_bcast:%u\n", in.detach_from_mcg.is_bcast);
	ret = shca_drv_core_cmd_exec(core_dev, &in, sizeof(in), &out, sizeof(out));
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(core_dev),
			"fw handle qp detach mcg failed, status:%#x, syndrome:%#x, errno:%d(%pe)\n",
			out.out_header.status, out.out_header.syndrome, ret, ERR_PTR(ret));
		goto out;
	}

out:
	return ret;
}

S32 shca_ib_mcg_detach(struct ib_qp *ibqp, union ib_gid *gid, u16 lid)
{
	S32 ret;
	struct shca_ib_dev *dev	  = to_dev(ibqp->device);
	S8 str_gid[MC_GID_STRLEN] = {0};

	drv_ib_cmr_trace_id_gen();

	drv_ib_gid_to_str(gid, str_gid);
	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "qpn:%#x will detach from GID(%s), LID:%#x\n", ibqp->qp_num, str_gid,
				 lid);

	if (drv_ib_gid_is_support(gid) == SHCA_FALSE) {
		ret = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"g_shca_ib_mc_enable:%u, the gid not support, errno:%d(%pe)\n",
			g_shca_ib_mc_enable, ret, ERR_PTR(ret));
		goto end;
	}

	ret = drv_ib_cmd_detach_mcg(dev->core_dev, gid, ibqp);

end:
	return ret;
}
