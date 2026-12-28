/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SHCA_CSV_NVDATA_H__
#define __SHCA_CSV_NVDATA_H__

#include "shca_types.h"

#define SHCA_CSV_NVDATA_VERSION          (0)
enum {
	SHCA_CAP_GENERAL_TLVID = 1,
	SHCA_CAP_ATOMIC_TLVID = 2,
	SHCA_MAD_CAP_NODE_TLVID = 3,
	SHCA_MAD_CAP_PORT_TLVID = 4,
	SHCA_CAP_TIME_TLVID = 5,
	SHCA_CSV_WDT_CONFIG_TLVID = 6,
	SHCA_FW_MCTP_INFO_TLVID = 7,
	SHCA_I2C_MASTER_CFG_TLVID = 8,
	SHCA_I2C_SLAVE_CFG_TLVID = 9,
	SHCA_PWM_CFG_TLVID = 10,
	SHCA_GPIO_CFG_0_TLVID = 11,
	SHCA_GPIO_CFG_1_TLVID = 12,
	SHCA_GPIO_CFG_2_TLVID = 13,
};

enum WdtWorkModeEnum {
	WDT_MODE_DISABLE = 0,
	WDT_MODE_INT = 1,
	WDT_MODE_INT_RESET = 3,
};

#pragma pack(4)
struct shca_cap_general {
	U32         num_eqs:8;
	U32         num_ports:8;
	U32         num_aeqs:8;
	U32         num_ceqs:8;
	U32         driver_version:8;
	U32         log_max_pd:5;
	U32         prefered_pa:1;
	U32         rsv23:1;
	U32         rsvd1:17;
	U32         dump_fill_mkey:1;
	U32         pkv:1;
	U32         qkv:1;
	U32         log_max_mkey:6;
	U32         rsv9:1;
	U32         block_lb_mc:1;
	U32         rts2rts_qp_rmp:1;
	U32         general_notification_event:1;
	U32         rsv10:1;
	U32         log_pg_sz:8;
	U32         log_max_qp:5;
	U32         rsv1:5;
	U32         log_max_qp_sz:8;
	U32         max_wqe_sz_rq:10;
	U32         max_wqe_sz_sq:10;
	U32         rsv2:4;
	U32         log_max_cq:5;
	U32         log_max_cq_sz:8;
	U32         log_max_ra_req_qp:6;
	U32         log_max_ra_res_qp:6;
	U32         rsv21:6;
	U32         rsv3:1;
	U32         rsv22:6;
	U32         log_max_srq:8;
	U32         rsv4:5;
	U32         log_max_srq_sz:8;
	U32         local_ca_ack_delay:5;
	U32         log_max_klm_list_size:6;
	U32         log_max_mcg:8;
	U32         core_dump_size:16;
	U32         rsv5:2;
	U32         max_qp_mcg:22;
	U32         log_max_aeq_sz:5;
	U32         log_max_ceq_sz:5;
	U32 rsv12;
	U32         log_tag_matching_list_sz:5;
	U32         rndv_offload_rc:1;
	U32         cq_moderation:1;
	U32         rsv14:1;
	U32         rsv19:5;
	U32         rsv18:5;
	U32         max_sgl_for_optimized_performance:8;
	U32         rsv32:1;
	U32         port_type:2;
	U32         rsv17:1;
	U32         rsv15:1;
	U32         rsv16:1;
	U32         log_max_msg:5;
	U32         stat_rate_support:16;
	U32         quick_destroy_mpt_flag:1;
	U32         app_mode:2;
	U32         rsv20:8;
};

struct shca_cap_atomic {
	U32         atomic_req_8B_endianness_mod:2;
	U32         atomic_operations:10;
	U32         atomic_size_qp:10;
	U32         rsvd0:10;
};

struct shca_mad_cap_node {
	U32 partition_cap;
	U64 node_guid;
};

struct shca_mad_cap_port {
	U32 cap_mask;
	U16 cap_mask2;
	U8 link_width_sup;
	U8 link_speed_sup;
	U8 link_speed_ext_sup;
	U8 mtu_cap;
	U8 guid_cap;
	U8 ext_cap_mask;
	U8 fdr_fec_mode_sup;
	U8 edr_fec_mode_sup;
	U8 hdr_fec_mode_sup;
	U8 ndr_fec_mode_sup;
	U8 mul_pkey_trap_suppress_enb;
	U8 link_down_def_state;
	U8 vl_arb_high_cap;
	U8 vl_arb_low_cap;
};

struct shca_cap_time {
	U32 health_poll_interval_ms;
	U32 drv_heartbeat_interval_ms;
};

struct shca_csv_wdt_config {
	enum WdtWorkModeEnum wdtWorkMode;
	U32 wdtIntrTimeoutMs;
};

struct shca_fw_mctp_info {
	U8 slaveAddr;
	U8 isEidPersist;
	U8 eid;
	U8 rsv;
};

struct shca_i2c_master_cfg {
	U32 dev_num;
	U16 chanId0;
	U16 supported0;
	U32 slaveaddr0;
	U16 chanId1;
	U16 supported1;
	U32 slaveaddr1;
	U16 chanId2;
	U16 supported2;
	U32 slaveaddr2;
	U16 chanId3;
	U16 supported3;
	U32 slaveaddr3;
	U16 chanId4;
	U16 supported4;
	U32 slaveaddr4;
	U16 chanId5;
	U16 supported5;
	U32 slaveaddr5;
};

struct shca_i2c_slave_cfg {
	U32 dev_num;
	U16 chanId0;
	U16 supported0;
	U32 slaveaddr0;
};

struct shca_pwm_cfg {
	U32 dev_num;
	U16 chanId0;
	U16 supported0;
	U32 value0;
};

struct shca_gpio_cfg_0 {
	U32 dev_num;
	U16 chanId0;
	U16 supported0;
	U8 direction0;
	U8 defaultvalue0;
	U8 mode0;
	U8 rsv0;
	U16 chanId1;
	U16 supported1;
	U8 direction1;
	U8 defaultvalue1;
	U8 mode1;
	U8 rsv1;
	U16 chanId2;
	U16 supported2;
	U8 direction2;
	U8 defaultvalue2;
	U8 mode2;
	U8 rsv2;
	U16 chanId3;
	U16 supported3;
	U8 direction3;
	U8 defaultvalue3;
	U8 mode3;
	U8 rsv3;
	U16 chanId4;
	U16 supported4;
	U8 direction4;
	U8 defaultvalue4;
	U8 mode4;
	U8 rsv4;
	U16 chanId5;
	U16 supported5;
	U8 direction5;
	U8 defaultvalue5;
	U8 mode5;
	U8 rsv5;
	U16 chanId6;
	U16 supported6;
	U8 direction6;
	U8 defaultvalue6;
	U8 mode6;
	U8 rsv6;
	U16 chanId7;
	U16 supported7;
	U8 direction7;
	U8 defaultvalue7;
	U8 mode7;
	U8 rsv7;
	U16 chanId8;
	U16 supported8;
	U8 direction8;
	U8 defaultvalue8;
	U8 mode8;
	U8 rsv8;
	U16 chanId9;
	U16 supported9;
	U8 direction9;
	U8 defaultvalue9;
	U8 mode9;
	U8 rsv9;
	U16 chanId10;
	U16 supported10;
	U8 direction10;
	U8 defaultvalue10;
	U8 mode10;
	U8 rsv10;
	U16 chanId11;
	U16 supported11;
	U8 direction11;
	U8 defaultvalue11;
	U8 mode11;
	U8 rsv11;
	U16 chanId12;
	U16 supported12;
	U8 direction12;
	U8 defaultvalue12;
	U8 mode12;
	U8 rsv12;
	U16 chanId13;
	U16 supported13;
	U8 direction13;
	U8 defaultvalue13;
	U8 mode13;
	U8 rsv13;
	U16 chanId14;
	U16 supported14;
	U8 direction14;
	U8 defaultvalue14;
	U8 mode14;
	U8 rsv14;
};

struct shca_gpio_cfg_1 {
	U32 dev_num;
	U16 chanId15;
	U16 supported15;
	U8 direction15;
	U8 defaultvalue15;
	U8 mode15;
	U8 rsv15;
	U16 chanId16;
	U16 supported16;
	U8 direction16;
	U8 defaultvalue16;
	U8 mode16;
	U8 rsv16;
	U16 chanId17;
	U16 supported17;
	U8 direction17;
	U8 defaultvalue17;
	U8 mode17;
	U8 rsv17;
	U16 chanId18;
	U16 supported18;
	U8 direction18;
	U8 defaultvalue18;
	U8 mode18;
	U8 rsv18;
	U16 chanId19;
	U16 supported19;
	U8 direction19;
	U8 defaultvalue19;
	U8 mode19;
	U8 rsv19;
	U16 chanId20;
	U16 supported20;
	U8 direction20;
	U8 defaultvalue20;
	U8 mode20;
	U8 rsv20;
	U16 chanId21;
	U16 supported21;
	U8 direction21;
	U8 defaultvalue21;
	U8 mode21;
	U8 rsv21;
	U16 chanId22;
	U16 supported22;
	U8 direction22;
	U8 defaultvalue22;
	U8 mode22;
	U8 rsv22;
	U16 chanId23;
	U16 supported23;
	U8 direction23;
	U8 defaultvalue23;
	U8 mode23;
	U8 rsv23;
	U16 chanId24;
	U16 supported24;
	U8 direction24;
	U8 defaultvalue24;
	U8 mode24;
	U8 rsv24;
	U16 chanId25;
	U16 supported25;
	U8 direction25;
	U8 defaultvalue25;
	U8 mode25;
	U8 rsv25;
	U16 chanId26;
	U16 supported26;
	U8 direction26;
	U8 defaultvalue26;
	U8 mode26;
	U8 rsv26;
	U16 chanId27;
	U16 supported27;
	U8 direction27;
	U8 defaultvalue27;
	U8 mode27;
	U8 rsv27;
	U16 chanId28;
	U16 supported28;
	U8 direction28;
	U8 defaultvalue28;
	U8 mode28;
	U8 rsv28;
	U16 chanId29;
	U16 supported29;
	U8 direction29;
	U8 defaultvalue29;
	U8 mode29;
	U8 rsv29;
};

struct shca_gpio_cfg_2 {
	U32 dev_num;
	U16 chanId30;
	U16 supported30;
	U8 direction30;
	U8 defaultvalue30;
	U8 mode30;
	U8 rsv30;
	U16 chanId31;
	U16 supported31;
	U8 direction31;
	U8 defaultvalue31;
	U8 mode31;
	U8 rsv31;
	U16 chanId32;
	U16 supported32;
	U8 direction32;
	U8 defaultvalue32;
	U8 mode32;
	U8 rsv32;
	U16 chanId33;
	U16 supported33;
	U8 direction33;
	U8 defaultvalue33;
	U8 mode33;
	U8 rsv33;
	U16 chanId34;
	U16 supported34;
	U8 direction34;
	U8 defaultvalue34;
	U8 mode34;
	U8 rsv34;
	U16 chanId35;
	U16 supported35;
	U8 direction35;
	U8 defaultvalue35;
	U8 mode35;
	U8 rsv35;
	U16 chanId36;
	U16 supported36;
	U8 direction36;
	U8 defaultvalue36;
	U8 mode36;
	U8 rsv36;
	U16 chanId37;
	U16 supported37;
	U8 direction37;
	U8 defaultvalue37;
	U8 mode37;
	U8 rsv37;
	U16 chanId38;
	U16 supported38;
	U8 direction38;
	U8 defaultvalue38;
	U8 mode38;
	U8 rsv38;
	U16 chanId39;
	U16 supported39;
	U8 direction39;
	U8 defaultvalue39;
	U8 mode39;
	U8 rsv39;
	U16 chanId40;
	U16 supported40;
	U8 direction40;
	U8 defaultvalue40;
	U8 mode40;
	U8 rsv40;
};
#pragma pack()

#endif
