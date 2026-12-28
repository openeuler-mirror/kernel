// SPDX-License-Identifier: GPL-2.0-only

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include "shca_types.h"
#include "shca_driver.h"
#include "shca_drv_core_ifc.h"

S32 shca_drv_core_access_reg2(struct shca_core_dev *dev, VOID *data_in, S32 size_in,
			VOID *data_out, S32 size_out, u16 reg_id,
			S32 write, BOOL verbose)
{
	VOID *data;
	struct shca_ifc_access_register_out *out = NULL;
	struct shca_ifc_access_register_in *in = NULL;

	S32 outlen = sizeof(*out) + size_out;
	S32 inlen = sizeof(*in) + size_in;
	S32 err = -ENOMEM;

	in = kvzalloc(inlen, GFP_KERNEL);
	out = kvzalloc(outlen, GFP_KERNEL);
	if (!in || !out)
		goto out;

	data = in->register_data;
	memcpy(data, data_in, size_in);
	in->in_header.opcode = SHCA_CMD_OP_ACCESS_REG;
	in->in_header.op_mod = !write;
	in->register_id = reg_id;

	err = shca_drv_core_cmd_exec_nocheck(dev, in, inlen, out, outlen);
	if (verbose)
		err = shca_drv_core_cmd_result_check(dev, err, in, out);
	if (err)
		goto out;
	data = out->register_data;
	memcpy(data_out, data, size_out);

out:
	kvfree(out);
	kvfree(in);
	return err;
}
EXPORT_SYMBOL_GPL(shca_drv_core_access_reg2);

S32 shca_drv_core_access_reg(struct shca_core_dev *dev, VOID *data_in,
			 S32 size_in, VOID *data_out, S32 size_out,
			 u16 reg_id, S32 write)
{
	return shca_drv_core_access_reg2(dev, data_in, size_in, data_out, size_out,
					reg_id, write, SHCA_TRUE);
}
EXPORT_SYMBOL_GPL(shca_drv_core_access_reg);
