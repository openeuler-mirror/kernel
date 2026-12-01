// SPDX-License-Identifier: GPL-2.0-only

#include "shca_drv_ib.h"
#include "shca_ifc_fw.h"
#include "shca_drv_log.h"
#include "shca_ib_dump_types.h"
#include <linux/byteorder/generic.h>
STATIC S32 drv_ib_cmd_ibdump_ifc(struct shca_ib_dev *ib_dev,
				 const struct ShcaIbdumpCtl *in_data,
				 struct ShcaIbdumpCtl *out_data, U16 opmod)
{
	S32 err = -ENOMEM;

	struct shca_core_dev *dev = ib_dev->core_dev;

	struct shca_ifc_ibdump_in *cmd_in   = NULL;
	struct shca_ifc_ibdump_out *cmd_out = NULL;

	S32 cmd_in_len  = sizeof(*cmd_in);
	S32 cmd_out_len = sizeof(*cmd_out);

	cmd_in  = kzalloc(cmd_in_len, GFP_KERNEL);
	cmd_out = kzalloc(cmd_out_len, GFP_KERNEL);
	if (!cmd_in || !cmd_out) {
		LOG_DEV_ERROR(DEV_BDF(dev), "mad cmd malloc error!");
		goto out;
	}

	cmd_in->in_header.opcode = SHCA_CMD_OP_IBDUMP;
	cmd_in->in_header.op_mod = opmod;

	if (in_data)
		memcpy((void *)(&cmd_in->ctrl), in_data, sizeof(struct ShcaIbdumpCtl));
	err = shca_drv_core_cmd_exec(dev, cmd_in, cmd_in_len, cmd_out, cmd_out_len);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev), "ibdump ifc opmod:%d err:%d\n", opmod, err);
		goto out;
	}

	if (out_data != NULL)
		memcpy(out_data, (void *)(&cmd_out->ctrl), sizeof(struct ShcaIbdumpCtl));

out:
	kfree(cmd_in);
	kfree(cmd_out);
	return err;
}

S32 shca_drv_ib_ibdump_qp_disable(struct shca_ib_dev *dev, U32 port_num,
				  U32 qp_num)
{
	S32 err = -ENOMEM;

	struct ShcaIbdumpCtl ctrl = {
		.port   = port_num,
		.qpNum  = qp_num,
		.enable = SHCA_FALSE,
		.mode   = IB_DUMP_MODE_CLEAR_ALL,
	};

	err = drv_ib_cmd_ibdump_ifc(dev, &ctrl, NULL, SHCA_CMD_IBDUMP_SUB_OP_DISABLE);

	return err;
}
