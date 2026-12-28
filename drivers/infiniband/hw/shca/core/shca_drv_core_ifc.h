/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_CORE_IFC_H__
#define __SHCA_DRV_CORE_IFC_H__

#include "shca_driver.h"

#define SHCA_VSD_CONTD_PSID_LEN		16
struct shca_ifc_query_adapter_out {
	struct shca_cmd_out_header out_header;
	S8 vsd_contd_psid[SHCA_VSD_CONTD_PSID_LEN];
};

struct shca_ifc_query_adapter_in {
	struct shca_cmd_in_header in_header;
};

struct shca_ifc_set_cap_out {
	struct shca_cmd_out_header out_header;
};

struct shca_ifc_set_cap_in {
	struct shca_cmd_in_header in_header;
	U32 cap_context[SHCA_CAP_LENGTH];
};

struct shca_ifc_query_cap_out {
	struct shca_cmd_out_header out_header;
	U32 cap_context[SHCA_CAP_LENGTH];
};

struct shca_ifc_query_cap_in {
	struct shca_cmd_in_header in_header;
};

#define SHCA_DRIVER_VERSION_SIZE	64
struct shca_ifc_set_driver_version_out {
	struct shca_cmd_out_header out_header;
};

struct shca_ifc_set_driver_version_in {
	struct shca_cmd_in_header in_header;
	S8 driver_version[SHCA_DRIVER_VERSION_SIZE];
};

struct shca_ifc_disable_hca_out {
	struct shca_cmd_out_header out_header;
};

struct shca_ifc_disable_hca_in {
	struct shca_cmd_in_header in_header;
};

struct shca_ifc_enable_hca_out {
	struct shca_cmd_out_header out_header;
};

struct shca_ifc_enable_hca_in {
	struct shca_cmd_in_header in_header;
};

struct shca_ifc_access_register_out {
	struct shca_cmd_out_header out_header;
	U32         register_data[];
};

struct shca_ifc_access_register_in {
	struct shca_cmd_in_header in_header;
	U16	reserved0[3];
	U16	register_id;
	U32	register_data[];
};

struct shca_ifc_cli_ioctl_in {
	struct shca_cmd_in_header in_header;
	U32 req_load[];
};

struct shca_ifc_cli_ioctl_out {
	struct shca_cmd_out_header out_header;
	U32 resp_load[];
};
#endif
