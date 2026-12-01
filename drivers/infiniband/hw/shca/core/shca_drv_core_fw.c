// SPDX-License-Identifier: GPL-2.0-only

#include <linux/string.h>
#include <linux/ktime.h>
#ifdef SHCA_SUPPORT_IOMMU_DTE
#include <asm/processor.h>
#endif
#include "shca_driver.h"
#include "shca_types.h"
#include "shca_ifc_fw.h"
#include "shca_drv_core_ifc.h"
#include "shca_drv_core_tout.h"
#include "shca_drv_core_health.h"
#include "shca_drv_core_fw.h"
#include "shca_drv_core_fw_reset.h"
#include "shca_drv_log.h"
#include "shca_drv_core_traceid.h"
#include "shca_drv_traceid.h"
#include "shca_drv_core_icm.h"
#include "shca_drv_core_register.h"

#define DUMP_BUF_SIZE	512
#define UNABLE_PREFER_PA 0

#define DROP_STOP_SET		1

S32 drv_core_query_board_id(struct shca_core_dev *dev)
{
	struct shca_ifc_query_adapter_in query_adapter_in;
	struct shca_ifc_query_adapter_out query_adapter_out;
	S32 in_size = sizeof(query_adapter_in);
	S32 out_size = sizeof(query_adapter_out);
	S32 ret;

	memset(&query_adapter_in, 0, sizeof(query_adapter_in));
	memset(&query_adapter_out, 0, sizeof(query_adapter_out));

	drv_core_trace_id_build();
	query_adapter_in.in_header.opcode = SHCA_CMD_OP_QUERY_ADAPTER;
	ret = shca_drv_core_cmd_exec(dev, &query_adapter_in, in_size,
								&query_adapter_out, out_size);
	if (ret)
		goto out;

	memcpy(dev->board_id, query_adapter_out.vsd_contd_psid, SHCA_VSD_CONTD_PSID_LEN);
	LOG_DEV_DEBUG(DEV_BDF(dev), "board_id:%s\n", dev->board_id);

out:
	drv_trace_id_clear();
	return ret;
}

STATIC S32 drv_core_get_caps_by_mode(struct shca_core_dev *dev, enum drv_core_cap_type cap_type,
											enum drv_core_cap_mode cap_mode)
{
	struct shca_ifc_query_cap_in query_cap_in;
	struct shca_ifc_query_cap_out *query_cap_out;
	S32 in_size = sizeof(query_cap_in);
	S32 out_size = sizeof(*query_cap_out);
	U16 opmod = cap_type << 8 | cap_mode;
	S32 ret;
	S8 dump_data_str[128] = {0};
	S32 data_size;
	S32 dump_size;
	S32 dump_start;
	S32 dump_end;

	memset(&query_cap_in, 0, sizeof(query_cap_in));

	drv_core_trace_id_build();

	query_cap_in.in_header.opcode = SHCA_CMD_OP_QUERY_HCA_CAP;
	query_cap_in.in_header.op_mod = opmod;
	query_cap_out = kzalloc(out_size, GFP_KERNEL);
	if (query_cap_out == NULL) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc query_cap_out mem failed\n");
		ret = -ENOMEM;
		goto out;
	}

	ret = shca_drv_core_cmd_exec(dev, &query_cap_in, in_size, query_cap_out, out_size);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "cmd exec failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto query_err;
	}

	data_size = SHCA_CAP_LENGTH*4;
	dump_start = 0;
	dump_end = 0;
	dump_size = data_size;
	while (data_size) {
		dump_size = min_t(int, data_size, 1024);
		dump_end = dump_start + dump_size;
		snprintf(dump_data_str, 128, "dump query cap context,from %d to %d type:%d mode:%d",
							dump_start, dump_end, opmod >> 8, opmod & 0xff);

		LOG_DEBUG_DATA_DUMP((S8 *)query_cap_out->cap_context + dump_start, dump_size, dump_data_str);
		data_size -= 1024;
		dump_start += dump_size;
	}
	switch (cap_mode) {
	case SHCA_CAP_OPMOD_GET_CUR:
		memcpy(dev->caps[cap_type]->cur, query_cap_out->cap_context, sizeof(dev->caps[cap_type]->cur));
		break;
	case SHCA_CAP_OPMOD_GET_MAX:
		memcpy(dev->caps[cap_type]->max, query_cap_out->cap_context, sizeof(dev->caps[cap_type]->cur));
		break;
	default:
		ret = -EINVAL;
		break;
	}

query_err:
	kfree(query_cap_out);
out:
	drv_trace_id_clear();
	return ret;
}

STATIC S32 drv_core_get_caps(struct shca_core_dev *dev, enum drv_core_cap_type cap_type)
{
	S32 ret;

	ret = drv_core_get_caps_by_mode(dev, cap_type, SHCA_CAP_OPMOD_GET_CUR);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "get caps(%d) mod(%d) failed, errno:%d(%pe)\n",
													cap_type, SHCA_CAP_OPMOD_GET_CUR, ret, ERR_PTR(ret));
		goto out;
	}

	ret = drv_core_get_caps_by_mode(dev, cap_type, SHCA_CAP_OPMOD_GET_MAX);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "get caps(%d) mod(%d) failed, errno:%d(%pe)\n",
													cap_type, SHCA_CAP_OPMOD_GET_MAX, ret, ERR_PTR(ret));
	}

out:
	return ret;
}

S32 drv_core_query_hca_caps(struct shca_core_dev *dev)
{
	S32 ret;

	ret = drv_core_get_caps(dev, SHCA_CAP_GENERAL);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "get cap general failed\n");
		goto out;
	}
	ret = drv_core_get_caps(dev, SHCA_CAP_ATOMIC);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "get cap atomic failed\n");
		goto out;
	}

out:
	return ret;
}

STATIC S32 drv_core_check_qp_num_invalid(struct shca_core_dev *dev, S32 qpn_num, S32 max_qpn_num)
{
	S32 ret = 0;

	if (qpn_num >= SHCA_QP_NUM_MIN && qpn_num <= max_qpn_num) {
		LOG_DEV_INFO(DEV_BDF(dev), "qp num cfg from user indepentend!!!\n");
	} else if (qpn_num == -1) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "qp num from nvdata!\n");
	} else {
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(dev), "qp num input error.(%d)\n", g_icm_qp_num);
		goto out;
	}
out:
	return ret;
}

STATIC S32 drv_core_set_cap_general(struct shca_core_dev *dev, void *set_ctx)
{
	struct shca_ifc_set_cap_in *set_cap_in;
	struct shca_ifc_set_cap_out set_cap_out;
	S32 in_size = sizeof(*set_cap_in);
	S32 out_size = sizeof(set_cap_out);
	struct shca_cap_general *cap_general = (struct shca_cap_general *)set_ctx;
	S32 ret;

	memset(&set_cap_out, 0, sizeof(set_cap_out));

	ret = drv_core_get_caps(dev, SHCA_CAP_GENERAL);
#ifdef SHCA_SUPPORT_SIM
	SHCA_CAP_GEN_SET(dev, prefered_pa, UNABLE_PREFER_PA);
#endif
#ifdef SHCA_SUPPORT_DEBUG
	if (g_icm_app_mode <= SHCA_ICM_APP_MOD_ALL_FLASH && g_icm_app_mode >= SHCA_ICM_APP_MOD_GENERAL)
		SHCA_CAP_GEN_SET(dev, app_mode, g_icm_app_mode);

	if ((g_icm_qp_specification >= SHCA_QP_MIN_SPECIFICATION) &&
					(g_icm_qp_specification <= SHCA_QP_MAX_SPECIFICATION)) {
		SHCA_CAP_GEN_SET(dev, log_max_qp, g_icm_qp_specification);
	} else if (g_icm_qp_specification == 0xff) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "qp_specification from nvdata!\n");
	} else {
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(dev), "qp_specification input error.(%d)\n", g_icm_qp_specification);
		goto out;
	}

	if ((g_icm_mr_specification >= SHCA_MR_MIN_SPECIFICATION) &&
					(g_icm_mr_specification <= SHCA_MR_MAX_SPECIFICATION)) {
		SHCA_CAP_GEN_SET(dev, log_max_mkey, g_icm_mr_specification);
	} else if (g_icm_mr_specification == 0xff) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "mr_specification from nvdata!\n");
	} else {
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(dev), "mr_specification input error.(%d)\n", g_icm_mr_specification);
		goto out;
	}

	if ((g_icm_cq_specification >= SHCA_CQ_MIN_SPECIFICATION) &&
					(g_icm_cq_specification <= SHCA_CQ_MAX_SPECIFICATION)) {
		SHCA_CAP_GEN_SET(dev, log_max_cq, g_icm_cq_specification);
	} else if (g_icm_cq_specification == 0xff) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "cq_specification from nvdata!\n");
	} else {
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(dev), "cq_specification input error.(%d)\n", g_icm_cq_specification);
		goto out;
	}
#endif

	if ((g_context_region_size >= SHCA_CONTEXT_REGION_SIZE_ONE_EIGHTH) &&
		(g_context_region_size <= SHCA_CONTEXT_REGION_SIZE_ONE_HALF)) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "g_context_region_size :%u\n", g_context_region_size);
		shca_drv_core_ctx_component_specification_set(dev, g_context_region_size);
	} else if (g_context_region_size == SHCA_CONTEXT_REGION_SIZE_DEFAULT) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "g_context_region_size from nvdata!\n");
	} else {
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(dev), "g_context_region_size input error.(%d)\n", g_context_region_size);
		goto out;
	}

	if ((g_pbl_region_size >= SHCA_PBL_REGION_SIZE_ONE_EIGHTH) &&
		(g_pbl_region_size <= SHCA_PBL_REGION_SIZE_ONE_HALF)) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "g_pbl_region_size :%u\n", g_pbl_region_size);
		shca_drv_core_pbl_specification_set(dev, g_pbl_region_size);
	} else if (g_pbl_region_size == SHCA_PBL_REGION_SIZE_DEFAULT) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "g_pbl_region_size from nvdata!\n");
	} else {
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(dev), "g_pbl_region_size input error.(%d)\n", g_pbl_region_size);
		goto out;
	}

	switch (g_context_region_size) {
	case SHCA_CONTEXT_REGION_SIZE_ONE_EIGHTH:
		ret = drv_core_check_qp_num_invalid(dev, g_icm_qp_num, SHCA_QP_NUM_MAX_ONE_EIGHTH);
		break;
	case SHCA_CONTEXT_REGION_SIZE_ONE_FOURTH:
		ret = drv_core_check_qp_num_invalid(dev, g_icm_qp_num, SHCA_QP_NUM_MAX_ONE_FOURTH);
		break;
	case SHCA_CONTEXT_REGION_SIZE_ONE_HALF:
		ret = drv_core_check_qp_num_invalid(dev, g_icm_qp_num, SHCA_QP_NUM_MAX_ONE_HALF);
		break;
	case SHCA_CONTEXT_REGION_SIZE_DEFAULT:
		ret = drv_core_check_qp_num_invalid(dev, g_icm_qp_num, SHCA_QP_NUM_MAX_DEFAULT);
		break;
	default:
		LOG_DEV_ERROR(DEV_BDF(dev), "invalid context region size.(%d)\n", g_context_region_size);
		ret = -EINVAL;
	}
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "qp num invalid.(%d)\n", g_icm_qp_num);
		goto out;
	}

	memcpy(cap_general, dev->caps[SHCA_CAP_GENERAL]->cur, sizeof(*cap_general));

	drv_core_trace_id_build();

	set_cap_in = kzalloc(in_size, GFP_KERNEL);
	if (set_cap_in == NULL) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc set_cap_in mem failed\n");
		ret = -ENOMEM;
		goto out;
	}

	set_cap_in->in_header.opcode = SHCA_CMD_OP_SET_HCA_CAP;
	set_cap_in->in_header.op_mod = SHCA_CAP_GENERAL;
	memcpy(set_cap_in->cap_context, cap_general, sizeof(*cap_general));

	ret = shca_drv_core_cmd_exec(dev, set_cap_in, in_size, &set_cap_out, out_size);
	if (ret)
		LOG_DEV_ERROR(DEV_BDF(dev), "cmd exec failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));

	kfree(set_cap_in);

out:
	drv_trace_id_clear();
	return ret;
}

STATIC S32 drv_core_set_cap_atomic(struct shca_core_dev *dev, void *set_ctx)
{
	struct shca_ifc_set_cap_in *set_cap_in;
	struct shca_ifc_set_cap_out set_cap_out;
	S32 in_size = sizeof(*set_cap_in);
	S32 out_size = sizeof(set_cap_out);
	struct shca_cap_atomic *cap_atomic = (struct shca_cap_atomic *)set_ctx;
	S32 ret;

	memset(&set_cap_out, 0, sizeof(set_cap_out));

	ret = drv_core_get_caps(dev, SHCA_CAP_ATOMIC);
	memcpy(cap_atomic, dev->caps[SHCA_CAP_ATOMIC]->cur, sizeof(*cap_atomic));

	drv_core_trace_id_build();

	set_cap_in = kzalloc(in_size, GFP_KERNEL);
	if (set_cap_in == NULL) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc set_cap_in mem failed\n");
		ret = -ENOMEM;
		goto out;
	}

	set_cap_in->in_header.opcode = SHCA_CMD_OP_SET_HCA_CAP;
	set_cap_in->in_header.op_mod = SHCA_CAP_ATOMIC;
	memcpy(set_cap_in->cap_context, cap_atomic, sizeof(*cap_atomic));

	ret = shca_drv_core_cmd_exec(dev, set_cap_in, in_size, &set_cap_out, out_size);
	if (ret)
		LOG_DEV_ERROR(DEV_BDF(dev), "cmd exec failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));

	kfree(set_cap_in);

out:
	drv_trace_id_clear();
	return ret;
}

S32 drv_core_set_hca_cap(struct shca_core_dev *dev)
{
	void *set_ctx;
	S32 ret;

	set_ctx = kzalloc(sizeof(union shca_cap_union), GFP_KERNEL);
	if (set_ctx == NULL) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc set_ctx mem failed\n");
		ret = -ENOMEM;
		goto out;
	}

	ret = drv_core_set_cap_general(dev, set_ctx);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "set cap general failed\n");
		goto out;
	}

	memset(set_ctx, 0, sizeof(union shca_cap_union));
	ret = drv_core_set_cap_atomic(dev, set_ctx);

	kfree(set_ctx);
out:
	return ret;
}

S32 drv_core_cmd_init_hca(struct shca_core_dev *dev)
{
	struct shca_ifc_init_hca_in init_hca_in;
	struct shca_ifc_init_hca_out init_hca_out;
	S32 in_size = sizeof(init_hca_in);
	S32 out_size = sizeof(init_hca_out);
	S32 ret;

	memset(&init_hca_in, 0, sizeof(init_hca_in));
	memset(&init_hca_out, 0, sizeof(init_hca_out));

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting init hca cmd\n");

	drv_core_trace_id_build();

#ifdef __LITTLE_ENDIAN
	init_hca_in.hca_in_data.endianness = SHCA_LITTLE_ENDIAN_FLAG;
#else
	init_hca_in.hca_in_data.endianness = SHCA_BIG_ENDIAN_FLAG;
#endif

	init_hca_in.hca_in_data.time_stamp_ms = ktime_to_ms(ktime_get_real());
	LOG_DEV_DEBUG(DEV_BDF(dev), "init hca time :%llu, endianness:%u\n",
		init_hca_in.hca_in_data.time_stamp_ms, init_hca_in.hca_in_data.endianness);
	init_hca_in.in_header.opcode = SHCA_CMD_OP_INIT_HCA;

	ret = shca_drv_core_cmd_exec(dev, &init_hca_in, in_size, &init_hca_out, out_size);
	drv_trace_id_clear();

	return ret;
}

S32 drv_core_cmd_teardown_hca(struct shca_core_dev *dev)
{
	struct shca_ifc_teardown_hca_in teardown_hca_in;
	struct shca_ifc_teardown_hca_out teardown_hca_out;
	S32 in_size = sizeof(teardown_hca_in);
	S32 out_size = sizeof(teardown_hca_out);
	S32 ret;

	memset(&teardown_hca_in, 0, sizeof(teardown_hca_in));
	memset(&teardown_hca_out, 0, sizeof(teardown_hca_out));

	drv_core_trace_id_build();

	teardown_hca_in.in_header.opcode = SHCA_CMD_OP_TEARDOWN_HCA;
	ret = shca_drv_core_cmd_exec(dev, &teardown_hca_in, in_size, &teardown_hca_out, out_size);

	drv_trace_id_clear();

	return ret;
}

S32 drv_core_cmd_fast_teardown_hca(struct shca_core_dev *dev)
{
	struct shca_ifc_teardown_hca_in teardown_hca_in;
	struct shca_ifc_teardown_hca_out teardown_hca_out;
	S32 in_size = sizeof(teardown_hca_in);
	S32 out_size = sizeof(teardown_hca_out);
	S32 ret;

	memset(&teardown_hca_in, 0, sizeof(teardown_hca_in));
	memset(&teardown_hca_out, 0, sizeof(teardown_hca_out));

	drv_core_trace_id_build();

	teardown_hca_in.in_header.opcode = SHCA_CMD_OP_TEARDOWN_HCA;
	teardown_hca_in.in_header.op_mod = SHCA_CMD_OP_MODE_FAST_TEARDOWN;
	ret = shca_drv_core_cmd_exec_polling(dev, &teardown_hca_in, in_size, &teardown_hca_out, out_size);

	drv_trace_id_clear();

	LOG_DEV_DEBUG(DEV_BDF(dev), "fast teardown ret = %d, state is %d\n", ret, teardown_hca_out.state);
	return ret;
}

S32 drv_core_disable_dp_rx(struct shca_core_dev *dev)
{
	S32 ret = 0;
	U32 disable_dp_rx_status;
	ULong end;
	ULong delay_ms;

	delay_ms = drv_core_tout_ms(dev, SHCA_TO_DISABLE_DP_RX_MS);

	drv_core_write_general_irq(dev, DISABLE_DP_RX);

	end = jiffies + msecs_to_jiffies(delay_ms);
	do {
		disable_dp_rx_status = drv_core_read_cmd_completion_status(dev);
		if (disable_dp_rx_status & DISABLE_DP_RX_STATUS) {
			LOG_DEV_DEBUG(DEV_BDF(dev), "disable dp rx status success\n");
			break;
		}
		cond_resched();
	} while (!time_after(jiffies, end));

	if ((disable_dp_rx_status & DISABLE_DP_RX_STATUS) == 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "disable dp rx timeout\n");
		ret = -1;
	}

	return ret;
}

S32 drv_core_pre_swreset(struct shca_core_dev *dev)
{
	ULong end;
	S32 ret = 0;
	ULong delay_ms;
	U32 pre_swreset_status = 0;

	delay_ms = drv_core_tout_ms(dev, SHCA_TO_PRE_SWRESET_MS);

	drv_core_write_general_irq(dev, DISABLE_DP_RX | PRE_SWRESET_CMD);

	end = jiffies + msecs_to_jiffies(delay_ms);
	do {
		cond_resched();

		pre_swreset_status = drv_core_read_cmd_completion_status(dev);
		if ((pre_swreset_status & PRE_SWRESET_DONE_STATUS) &&
				(pre_swreset_status & DISABLE_DP_RX_STATUS)) {
			LOG_DEV_DEBUG(DEV_BDF(dev), "pre swreset status success\n");
			goto out;
		}

	} while (!time_after(jiffies, end));

	ret = -EBUSY;
	LOG_DEV_ERROR(DEV_BDF(dev), "pre swreset status 0x%x\n", pre_swreset_status);

out:
	return ret;
}

S32 drv_core_set_and_clear_drop_stop(struct shca_core_dev *dev)
{
	S32 pos;
	S32 ret = 0;
	U8 write_val;

	pos = pci_find_ext_capability(dev->pdev, PCI_EXT_CAP_ID_VNDR);
	if (!pos) {
		ret = -EIO;
		goto out;
	}

	ret = pci_read_config_byte(dev->pdev, pos + PCIESYS_DROP_STOP_CAP_OFFSET, &write_val);
	if (ret)
		goto out;

	write_val |= DROP_STOP_SET;
	ret = pci_write_config_byte(dev->pdev, pos + PCIESYS_DROP_STOP_CAP_OFFSET, write_val);
	if (ret)
		goto out;

	write_val &= 0xfe;
	ret = pci_write_config_byte(dev->pdev, pos + PCIESYS_DROP_STOP_CAP_OFFSET, write_val);

	drv_core_hca_print_pci_bar_reg(dev);

out:
	if (ret)
		LOG_DEV_WARN(DEV_BDF(dev), "set and clear drop stop error, errno:%d(%pe)\n", ret, ERR_PTR(ret));

	return ret;
}

S32 shca_drv_core_query_fw_cfg(struct shca_core_dev *dev, U8 part_id, U8 tlv_id,
			VOID *data_out, S32 size_out)
{
	S32 ret = -ENOMEM;
	struct shca_ifc_fw_cfg_query_in in;
	struct shca_ifc_fw_cfg_query_out *out;
	S32 outlen = sizeof(*out) + size_out;

	memset(&in, 0, sizeof(in));

	out = kvzalloc(outlen, GFP_KERNEL);
	if (!out)
		goto out;

	in.fw_cfg_ids.part_id       = part_id;
	in.fw_cfg_ids.tlv_id        = tlv_id;
	in.in_header.opcode = SHCA_CMD_OP_QUERY_HCA_CFG;

	ret = shca_drv_core_cmd_exec(dev, &in, sizeof(in), out, outlen);
	if (ret)
		goto out_free;

	ret = out->out_header.syndrome;
	if (!ret)
		memcpy(data_out, out->cfg_data, size_out);

out_free:
	kvfree(out);
out:
	return ret;
}

#ifdef SHCA_SUPPORT_IOMMU_DTE

S32 drv_core_query_fw_ido_enable(struct shca_core_dev *dev, BOOL *ido_enable)
{
	S32 ret;
	struct shca_csv_ido_cfg ido_cfg;
	struct cpuinfo_x86 *cpuinfo = (struct cpuinfo_x86 *)&cpu_data(0);
	char *hycpu_vendor_id = "HygonGenuine";

	ret = shca_drv_core_query_fw_cfg(dev, FW_CFG_USER_ID, SHCA_CSV_IDO_CFG_TLVID, &ido_cfg, sizeof(ido_cfg));
	if (ret)
		goto out;
	else
		*ido_enable = ido_cfg.pcieAndRdmaIdoState;

	if (*ido_enable == SHCA_TRUE) {
		if (strncmp(cpuinfo->x86_vendor_id, hycpu_vendor_id, strlen(hycpu_vendor_id))) {
			LOG_DEV_INFO(DEV_BDF(dev), "the server is %s, you should set ido disable\n",
						cpuinfo->x86_vendor_id);
			*ido_enable = SHCA_FALSE;
			goto out;

		}
	}

out:
	return ret;
}
#endif

S32 drv_core_query_fw_ceqe_mode(struct shca_core_dev *dev, BOOL *ceqe_mode)
{
	S32 ret;
	struct shca_mfg_cap_general general_cfg;

	ret = shca_drv_core_query_fw_cfg(dev, FW_CFG_USER_ID, SHCA_MFG_CAP_GENERAL_TLVID, &general_cfg, sizeof(general_cfg));
	if (ret)
		goto out;
	else
		*ceqe_mode = general_cfg.ceqe_mode;

out:
	return ret;
}

S32 drv_core_query_fw_page_region_mode(struct shca_core_dev *dev, BOOL *ctx_region, BOOL *pbl_region)
{
	S32 ret;
	struct shca_csv_cfg_fw general_cfg;

	ret = shca_drv_core_query_fw_cfg(dev, FW_CFG_USER_ID, SHCA_CSV_CFG_FW_TLVID, &general_cfg, sizeof(general_cfg));
	if (ret) {
		goto out;
	} else {
		*ctx_region = general_cfg.ctxRegionMode;
		*pbl_region = general_cfg.pblRegionMode;
	}

out:
	return ret;

}

S32 drv_core_query_fw_mkey_spec(struct shca_core_dev *dev, U8 *mkey_spec)
{
	S32 ret;
	struct shca_mfg_cap_general general_cfg;

	ret = shca_drv_core_query_fw_cfg(dev, FW_CFG_USER_ID, SHCA_MFG_CAP_GENERAL_TLVID, &general_cfg, sizeof(general_cfg));
	if (ret)
		goto out;
	else
		*mkey_spec = general_cfg.log_max_mkey;

out:
	return ret;
}
EXPORT_SYMBOL(drv_core_query_fw_mkey_spec);
