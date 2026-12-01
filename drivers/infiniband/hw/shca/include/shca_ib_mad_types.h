/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SHCA_IB_MAD_TYPES_H__
#define __SHCA_IB_MAD_TYPES_H__

#include <shca_endian.h>

#ifndef __KERNEL__
    #include <stdbool.h>
    #include <stdint.h>
    #include <stdio.h>
    #include <string.h>
#if !defined(SHCA_SUPPORT_RTEMS) && !defined(SHCA_SUPPORT_TEST)
    #include "shca_rdma_core_config.h"
#endif
#else
    #include <linux/types.h>
#endif

#if ((defined(HAVE_IBDIAG_FILE) || defined(SHCA_SUPPORT_RTEMS) || defined(SHCA_SUPPORT_TEST) || defined(__KERNEL__)) \
	&& (!defined(HAVE_IBA_IB_TYPES)))
#define MAD_BLOCK_SIZE     (256)
#define MAD_BASE_HDR_SIZE  (24)
#define MAD_RMPP_HDR_SIZE  (36)
#define MAD_BLOCK_GRH_SIZE (296)
#ifndef IB_LID_PERMISSIVE
#define IB_LID_PERMISSIVE  (0xFFFF)
#endif
#define IB_DEFAULT_PKEY    (0xFFFF)

#define IB_MAD_PKT_LEN 72

#define IB_QP0 (0)
#define IB_QP1 (1)

#define IB_QP1_WELL_KNOWN_Q_KEY (0x80010000)
#define IB_QP_PRIVILEGED_Q_KEY  (0x80000000)

#define IB_SL_NUM 16

#define IB_LID_UCAST_START (0x0001)
#define IB_LID_UCAST_END   (0xBFFF)
#define IB_LID_MCAST_START (0xC000)
#define IB_LID_MCAST_END   (0xFFFE)

#define IB_DEFAULT_SUBNET_PREFIX (0xFE80000000000000ULL)
#define IB_NODE_NUM_PORTS_MAX    0xFE
#define IB_INVALID_PORT_NUM      0xFF
#define IB_SUBNET_PATH_HOPS_MAX  64
#define IB_HOPLIMIT_MAX          255

#define IB_MC_SCOPE_LINK_LOCAL 0x2
#define IB_MC_SCOPE_SITE_LOCAL 0x5
#define IB_MC_SCOPE_ORG_LOCAL  0x8
#define IB_MC_SCOPE_GLOBAL     0xE

#define IB_PKEY_MAX_BLOCKS 2048

#define IB_MCAST_MAX_BLOCK_ID     511
#define IB_MCAST_BLOCK_ID_MASK_HO 0x000001FF
#define IB_MCAST_BLOCK_SIZE       32
#define IB_MCAST_MASK_SIZE        16
#define IB_MCAST_POSITION_MASK_HO 0xF0000000
#define IB_MCAST_POSITION_MAX     0xF
#define IB_MCAST_POSITION_SHIFT   28

#define IB_PKEY_BASE_MASK (0x7FFF)
#define IB_PKEY_TYPE_MASK (0x8000)

#define IB_DEFAULT_PARTIAL_PKEY (0x7FFF)

#define IB_BASE_VERSION  1
#define IB_CLASS_VERSION 1

#define IB_RMPP_VERSION 0

#define IB_MCLASS_SUBN_LID              0x01
#define IB_MCLASS_SUBN_DIR              0x81
#define IB_MCLASS_SUBN_ADM              0x03
#define IB_MCLASS_PERF                  0x04
#define IB_MCLASS_BM                    0x05
#define IB_MCLASS_DEV_MGMT              0x06
#define IB_MCLASS_COMM_MGMT             0x07
#define IB_MCLASS_SNMP                  0x08
#define IB_MCLASS_VENDOR_LOW_RANGE_MIN  0x09
#define IB_MCLASS_VENDOR_LOW_RANGE_MAX  0x0F
#define IB_MCLASS_DEV_ADM               0x10
#define IB_MCLASS_BIS                   0x12
#define IB_MCLASS_CC                    0x21
#define IB_MCLASS_VENDOR_HIGH_RANGE_MIN 0x30
#define IB_MCLASS_VENDOR_HIGH_RANGE_MAX 0x4F

#define IB_MCLASS_MAX 0xFF

#define IB_SHCA_VENDOR_CLASS 0x0b
#define IB_SHCA_ATTR_CONFIG  0x0011
#define IB_SHCA_ATTR_UPGRADE 0x0012
#define VENDOR_SHCA_DATA_LEN 232

#define IB_MAX_METHODS 128

#define IB_MAD_METHOD_RESERVED      0X00
#define IB_MAD_METHOD_RESP_MASK     0x80
#define IB_MAD_METHOD_GET           0x01
#define IB_MAD_METHOD_SET           0x02
#define IB_MAD_METHOD_GET_RESP      0x81
#define IB_MAD_METHOD_DELETE        0x15
#define IB_MAD_METHOD_GETTABLE      0x12
#define IB_MAD_METHOD_GETTABLE_RESP 0x92
#define IB_MAD_METHOD_GETTRACETABLE 0x13
#define IB_MAD_METHOD_GETMULTI      0x14
#define IB_MAD_METHOD_GETMULTI_RESP 0x94
#define IB_MAD_METHOD_SEND          0x03
#define IB_MAD_METHOD_TRAP          0x05
#define IB_MAD_METHOD_REPORT        0x06
#define IB_MAD_METHOD_REPORT_RESP   0x86
#define IB_MAD_METHOD_TRAP_REPRESS  0x07

#define IB_MAD_STATUS_SUCCESS           (0x0000)
#define IB_MAD_STATUS_BUSY              (0x0001)
#define IB_MAD_STATUS_REDIRECT          (0x0002)
#define IB_MAD_STATUS_UNSUP_CLASS_VER   (0x0004)
#define IB_MAD_STATUS_UNSUP_METHOD      (0x0008)
#define IB_MAD_STATUS_UNSUP_METHOD_ATTR (0x000C)
#define IB_MAD_STATUS_INVALID_FIELD     (0x001C)
#define IB_MAD_STATUS_CLASS_MASK        (0xFF00)

#define IB_SA_MAD_STATUS_SUCCESS          (0x0000)
#define IB_SA_MAD_STATUS_NO_RESOURCES     (0x0100)
#define IB_SA_MAD_STATUS_REQ_INVALID      (0x0200)
#define IB_SA_MAD_STATUS_NO_RECORDS       (0x0300)
#define IB_SA_MAD_STATUS_TOO_MANY_RECORDS (0x0400)
#define IB_SA_MAD_STATUS_INVALID_GID      (0x0500)
#define IB_SA_MAD_STATUS_INSUF_COMPS      (0x0600)
#define IB_SA_MAD_STATUS_DENIED           (0x0700)
#define IB_SA_MAD_STATUS_PRIO_SUGGESTED   (0x0800)
#define IB_DM_MAD_STATUS_NO_IOC_RESP      (0x0100)
#define IB_DM_MAD_STATUS_NO_SVC_ENTRIES   (0x0200)
#define IB_DM_MAD_STATUS_IOC_FAILURE      (0x8000)

#define IB_MAD_ATTR_NOTICE                  (0x0002)
#define IB_MAD_ATTR_NODE_DESC               (0x0010)
#define IB_MAD_ATTR_NODE_INFO               (0x0011)
#define IB_MAD_ATTR_SWITCH_INFO             (0x0012)
#define IB_MAD_ATTR_GUID_INFO               (0x0014)
#define IB_MAD_ATTR_PORT_INFO               (0x0015)
#define IB_MAD_ATTR_P_KEY_TABLE             (0x0016)
#define IB_MAD_ATTR_SLVL_TABLE              (0x0017)
#define IB_MAD_ATTR_PORT_OP_RCV_COUNTERS    (0x0017)
#define IB_MAD_ATTR_VL_ARBITRATION          (0x0018)
#define IB_MAD_ATTR_LIN_FWD_TBL             (0x0019)
#define IB_MAD_ATTR_RND_FWD_TBL             (0x001A)
#define IB_MAD_ATTR_MCAST_FWD_TBL           (0x001B)
#define IB_MAD_ATTR_SM_INFO                 (0x0020)
#define IB_MAD_ATTR_PORT_INFO_EXT           (0x0033)
#define IB_MAD_ATTR_CLASS_PORT_INFO         (0x0001)
#define IB_MAD_ATTR_PORT_SMPL_CTRL          (0x0010)
#define IB_MAD_ATTR_PORT_SMPL_RSLT          (0x0011)
#define IB_MAD_ATTR_PORT_CNTRS              (0x0012)
#define IB_MAD_ATTR_PORT_RCV_ERR_DET        (0x0015)
#define IB_MAD_ATTR_PORT_XMIT_DIS_DET       (0x0016)
#define IB_MAD_ATTR_PORT_OP_RCV_COUNT       (0x0017)
#define IB_MAD_ATTR_FLOW_CTRL_COUNTER       (0x0018)
#define IB_MAD_ATTR_PORT_VL_OP_PKTS         (0x0019)
#define IB_MAD_ATTR_PORT_VL_OP_DATA         (0x001A)
#define IB_MAD_ATTR_VL_XMIT_FLOW_CTL_ERR    (0x001B)
#define IB_MAD_ATTR_PORT_VL_XMIT_WAIT       (0x001C)
#define IB_MAD_ATTR_PORT_CNTRS_EXT          (0x001D)
#define IB_MAD_ATTR_EXT_SPEED_CNTRS         (0x001F)
#define IB_MAD_ATTR_FECN_RECV_SL            (0x0032)
#define IB_MAD_ATTR_BECN_RECV_SL            (0x0033)
#define IB_MAD_ATTR_PORT_XMIT_CON_CTRL      (0x0034)
#define IB_MAD_ATTR_PORT_XMIT_DATA_SL       (0x0036)
#define IB_MAD_ATTR_PORT_RCV_DATA_SL        (0x0037)
#define IB_MAD_ATTR_INFORM_INFO             (0x0003)
#define IB_MAD_ATTR_TIME_STAMP              (0x0018)
#define IB_MAD_ATTR_NODE_RECORD             (0x0011)
#define IB_MAD_ATTR_PORTINFO_RECORD         (0x0012)
#define IB_MAD_ATTR_SWITCH_INFO_RECORD      (0x0014)
#define IB_MAD_ATTR_LINK_RECORD             (0x0020)
#define IB_MAD_ATTR_SMINFO_RECORD           (0x0018)
#define IB_MAD_ATTR_GUIDINFO_RECORD         (0x0030)
#define IB_MAD_ATTR_VENDOR_DIAG             (0x0030)
#define IB_MAD_ATTR_PORT_SW_VL_CONG         (0x0030)
#define IB_MAD_ATTR_PORT_RCV_CON_CTRL       (0x0031)
#define IB_MAD_ATTR_LED_INFO                (0x0031)
#define IB_MAD_ATTR_MLNX_EXTENDED_PORT_INFO (0xFF90)
#define IB_MAD_ATTR_SERVICE_RECORD          (0x0031)
#define IB_MAD_ATTR_LFT_RECORD              (0x0015)
#define IB_MAD_ATTR_MFT_RECORD              (0x0017)
#define IB_MAD_ATTR_PKEY_TBL_RECORD         (0x0033)
#define IB_MAD_ATTR_PATH_RECORD             (0x0035)
#define IB_MAD_ATTR_PORT_VL_XMIT_TIME_CONG  (0x0035)
#define IB_MAD_ATTR_VLARB_RECORD            (0x0036)
#define IB_MAD_ATTR_SLVL_RECORD             (0x0013)
#define IB_MAD_ATTR_MCMEMBER_RECORD         (0x0038)
#define IB_MAD_ATTR_TRACE_RECORD            (0x0039)
#define IB_MAD_ATTR_MULTIPATH_RECORD        (0x003A)
#define IB_MAD_ATTR_SVC_ASSOCIATION_RECORD  (0x003B)
#define IB_MAD_ATTR_INFORM_INFO_RECORD      (0x00F3)
#define IB_MAD_ATTR_IO_UNIT_INFO            (0x0010)
#define IB_MAD_ATTR_IO_CONTROLLER_PROFILE   (0x0011)
#define IB_MAD_ATTR_SERVICE_ENTRIES         (0x0012)
#define IB_MAD_ATTR_DIAGNOSTIC_TIMEOUT      (0x0020)
#define IB_MAD_ATTR_PREPARE_TO_TEST         (0x0021)
#define IB_MAD_ATTR_TEST_DEVICE_ONCE        (0x0022)
#define IB_MAD_ATTR_TEST_DEVICE_LOOP        (0x0023)
#define IB_MAD_ATTR_DIAG_CODE               (0x0024)
#define IB_MAD_ATTR_SVC_ASSOCIATION_RECORD  (0x003B)
#define IB_MAD_ATTR_CONG_INFO               (0x0011)
#define IB_MAD_ATTR_CONG_KEY_INFO           (0x0012)
#define IB_MAD_ATTR_CONG_LOG                (0x0013)
#define IB_MAD_ATTR_SW_CONG_SETTING         (0x0014)
#define IB_MAD_ATTR_SW_PORT_CONG_SETTING    (0x0015)
#define IB_MAD_ATTR_CA_CONG_SETTING         (0x0016)
#define IB_MAD_ATTR_CC_TBL                  (0x0017)

#define IB_NODE_TYPE_CA     0x01
#define IB_NODE_TYPE_SWITCH 0x02
#define IB_NODE_TYPE_ROUTER 0x03

#define IB_MTU_LEN_256  1
#define IB_MTU_LEN_512  2
#define IB_MTU_LEN_1024 3
#define IB_MTU_LEN_2048 4
#define IB_MTU_LEN_4096 5

#define IB_VL_CAP_NO_CHANGE 0
#define IB_VL_CAP_0         1
#define IB_VL_CAP_0_1       2
#define IB_VL_CAP_0_3       3
#define IB_VL_CAP_0_7       4
#define IB_VL_CAP_0_14      5

#define IB_PATH_SELECTOR_GREATER_THAN 0
#define IB_PATH_SELECTOR_LESS_THAN    1
#define IB_PATH_SELECTOR_EXACTLY      2
#define IB_PATH_SELECTOR_LARGEST      3

#define IB_SMINFO_STATE_NOTACTIVE   0
#define IB_SMINFO_STATE_DISCOVERING 1
#define IB_SMINFO_STATE_STANDBY     2
#define IB_SMINFO_STATE_MASTER      3

#define IB_PATH_REC_SL_MASK             0x000F
#define IB_MULTIPATH_REC_SL_MASK        0x000F
#define IB_PATH_REC_QOS_CLASS_MASK      0xFFF0
#define IB_MULTIPATH_REC_QOS_CLASS_MASK 0xFFF0
#define IB_PATH_REC_SELECTOR_MASK       0xC0
#define IB_MULTIPATH_REC_SELECTOR_MASK  0xC0
#define IB_PATH_REC_BASE_MASK           0x3F
#define IB_MULTIPATH_REC_BASE_MASK      0x3F

#define IB_LINK_NO_CHANGE 0
#define IB_LINK_DOWN      1
#define IB_LINK_INIT      2
#define IB_LINK_ARMED     3
#define IB_LINK_ACTIVE    4
#define IB_LINK_ACT_DEFER 5

#define IB_JOIN_STATE_FULL           1
#define IB_JOIN_STATE_NON            2
#define IB_JOIN_STATE_SEND_ONLY      4
#define IB_JOIN_STATE_SEND_ONLY_FULL 8

union ib_gid_t {
	uint8_t raw[16];
	struct _ib_gid_unicast {
		__be64 prefix;
		__be64 interface_id;
	} __packed unicast;
	struct _ib_gid_multicast {
		uint8_t header[2];
		uint8_t raw_group_id[14];
	} __packed multicast;
	struct _ib_gid_ip_multicast {
		uint8_t header[2];
		__be16 signature;
		__be16 p_key;
		uint8_t group_id[10];
	} __packed ip_multicast;
} __packed;

union ib_lid_t {
	uint32_t lid;
	struct _ib_lid_detail {
		uint16_t base_lid;
		uint16_t height_lid;
	} __packed detail;
} __packed;

struct ib_dr_lid_t {
	int cnt;
	uint8_t p[IB_SUBNET_PATH_HOPS_MAX];
	union ib_lid_t dr_slid;
	union ib_lid_t dr_dlid;
};

struct ib_path_rec_t {
	__be64 service_id;
	union ib_gid_t dgid;
	union ib_gid_t sgid;
	__be16 dlid;
	__be16 slid;
	__be32 hop_flow_raw;
	uint8_t tclass;
	uint8_t num_path;
	__be16 pkey;
	__be16 qos_class_sl;
	uint8_t mtu;
	uint8_t rate;
	uint8_t pkt_life;
	uint8_t preference;
	uint8_t resv2[6];
} __packed;

#define IB_PR_COMPMASK_SERVICEID_MSB    htobe64(((uint64_t)1) << 0)
#define IB_PR_COMPMASK_SERVICEID_LSB    htobe64(((uint64_t)1) << 1)
#define IB_PR_COMPMASK_DGID             htobe64(((uint64_t)1) << 2)
#define IB_PR_COMPMASK_SGID             htobe64(((uint64_t)1) << 3)
#define IB_PR_COMPMASK_DLID             htobe64(((uint64_t)1) << 4)
#define IB_PR_COMPMASK_SLID             htobe64(((uint64_t)1) << 5)
#define IB_PR_COMPMASK_RAWTRAFFIC       htobe64(((uint64_t)1) << 6)
#define IB_PR_COMPMASK_RESV0            htobe64(((uint64_t)1) << 7)
#define IB_PR_COMPMASK_FLOWLABEL        htobe64(((uint64_t)1) << 8)
#define IB_PR_COMPMASK_HOPLIMIT         htobe64(((uint64_t)1) << 9)
#define IB_PR_COMPMASK_TCLASS           htobe64(((uint64_t)1) << 10)
#define IB_PR_COMPMASK_REVERSIBLE       htobe64(((uint64_t)1) << 11)
#define IB_PR_COMPMASK_NUMBPATH         htobe64(((uint64_t)1) << 12)
#define IB_PR_COMPMASK_PKEY             htobe64(((uint64_t)1) << 13)
#define IB_PR_COMPMASK_QOS_CLASS        htobe64(((uint64_t)1) << 14)
#define IB_PR_COMPMASK_SL               htobe64(((uint64_t)1) << 15)
#define IB_PR_COMPMASK_MTUSELEC         htobe64(((uint64_t)1) << 16)
#define IB_PR_COMPMASK_MTU              htobe64(((uint64_t)1) << 17)
#define IB_PR_COMPMASK_RATESELEC        htobe64(((uint64_t)1) << 18)
#define IB_PR_COMPMASK_RATE             htobe64(((uint64_t)1) << 19)
#define IB_PR_COMPMASK_PKTLIFETIMESELEC htobe64(((uint64_t)1) << 20)
#define IB_PR_COMPMASK_PKTLIFETIME      htobe64(((uint64_t)1) << 21)

#define IB_LR_COMPMASK_FROM_LID  htobe64(((uint64_t)1) << 0)
#define IB_LR_COMPMASK_FROM_PORT htobe64(((uint64_t)1) << 1)
#define IB_LR_COMPMASK_TO_PORT   htobe64(((uint64_t)1) << 2)
#define IB_LR_COMPMASK_TO_LID    htobe64(((uint64_t)1) << 3)

#define IB_VLA_COMPMASK_LID      htobe64(((uint64_t)1) << 0)
#define IB_VLA_COMPMASK_OUT_PORT htobe64(((uint64_t)1) << 1)
#define IB_VLA_COMPMASK_BLOCK    htobe64(((uint64_t)1) << 2)

#define IB_SLVL_COMPMASK_LID      htobe64(((uint64_t)1) << 0)
#define IB_SLVL_COMPMASK_IN_PORT  htobe64(((uint64_t)1) << 1)
#define IB_SLVL_COMPMASK_OUT_PORT htobe64(((uint64_t)1) << 2)

#define IB_PKEY_COMPMASK_LID   htobe64(((uint64_t)1) << 0)
#define IB_PKEY_COMPMASK_BLOCK htobe64(((uint64_t)1) << 1)
#define IB_PKEY_COMPMASK_PORT  htobe64(((uint64_t)1) << 2)

#define IB_SWIR_COMPMASK_LID       htobe64(((uint64_t)1) << 0)
#define IB_SWIR_COMPMASK_RESERVED1 htobe64(((uint64_t)1) << 1)

#define IB_LFTR_COMPMASK_LID   htobe64(((uint64_t)1) << 0)
#define IB_LFTR_COMPMASK_BLOCK htobe64(((uint64_t)1) << 1)

#define IB_MFTR_COMPMASK_LID       htobe64(((uint64_t)1) << 0)
#define IB_MFTR_COMPMASK_POSITION  htobe64(((uint64_t)1) << 1)
#define IB_MFTR_COMPMASK_RESERVED1 htobe64(((uint64_t)1) << 2)
#define IB_MFTR_COMPMASK_BLOCK     htobe64(((uint64_t)1) << 3)
#define IB_MFTR_COMPMASK_RESERVED2 htobe64(((uint64_t)1) << 4)

#define IB_NR_COMPMASK_LID          htobe64(((uint64_t)1) << 0)
#define IB_NR_COMPMASK_RESERVED1    htobe64(((uint64_t)1) << 1)
#define IB_NR_COMPMASK_BASEVERSION  htobe64(((uint64_t)1) << 2)
#define IB_NR_COMPMASK_CLASSVERSION htobe64(((uint64_t)1) << 3)
#define IB_NR_COMPMASK_NODETYPE     htobe64(((uint64_t)1) << 4)
#define IB_NR_COMPMASK_NUMPORTS     htobe64(((uint64_t)1) << 5)
#define IB_NR_COMPMASK_SYSIMAGEGUID htobe64(((uint64_t)1) << 6)
#define IB_NR_COMPMASK_NODEGUID     htobe64(((uint64_t)1) << 7)
#define IB_NR_COMPMASK_PORTGUID     htobe64(((uint64_t)1) << 8)
#define IB_NR_COMPMASK_PARTCAP      htobe64(((uint64_t)1) << 9)
#define IB_NR_COMPMASK_DEVID        htobe64(((uint64_t)1) << 10)
#define IB_NR_COMPMASK_REV          htobe64(((uint64_t)1) << 11)
#define IB_NR_COMPMASK_PORTNUM      htobe64(((uint64_t)1) << 12)
#define IB_NR_COMPMASK_VENDID       htobe64(((uint64_t)1) << 13)
#define IB_NR_COMPMASK_NODEDESC     htobe64(((uint64_t)1) << 14)

#define IB_SR_COMPMASK_SID       htobe64(((uint64_t)1) << 0)
#define IB_SR_COMPMASK_SGID      htobe64(((uint64_t)1) << 1)
#define IB_SR_COMPMASK_SPKEY     htobe64(((uint64_t)1) << 2)
#define IB_SR_COMPMASK_RES1      htobe64(((uint64_t)1) << 3)
#define IB_SR_COMPMASK_SLEASE    htobe64(((uint64_t)1) << 4)
#define IB_SR_COMPMASK_SKEY      htobe64(((uint64_t)1) << 5)
#define IB_SR_COMPMASK_SNAME     htobe64(((uint64_t)1) << 6)
#define IB_SR_COMPMASK_SDATA8_0  htobe64(((uint64_t)1) << 7)
#define IB_SR_COMPMASK_SDATA8_1  htobe64(((uint64_t)1) << 8)
#define IB_SR_COMPMASK_SDATA8_2  htobe64(((uint64_t)1) << 9)
#define IB_SR_COMPMASK_SDATA8_3  htobe64(((uint64_t)1) << 10)
#define IB_SR_COMPMASK_SDATA8_4  htobe64(((uint64_t)1) << 11)
#define IB_SR_COMPMASK_SDATA8_5  htobe64(((uint64_t)1) << 12)
#define IB_SR_COMPMASK_SDATA8_6  htobe64(((uint64_t)1) << 13)
#define IB_SR_COMPMASK_SDATA8_7  htobe64(((uint64_t)1) << 14)
#define IB_SR_COMPMASK_SDATA8_8  htobe64(((uint64_t)1) << 15)
#define IB_SR_COMPMASK_SDATA8_9  htobe64(((uint64_t)1) << 16)
#define IB_SR_COMPMASK_SDATA8_10 htobe64(((uint64_t)1) << 17)
#define IB_SR_COMPMASK_SDATA8_11 htobe64(((uint64_t)1) << 18)
#define IB_SR_COMPMASK_SDATA8_12 htobe64(((uint64_t)1) << 19)
#define IB_SR_COMPMASK_SDATA8_13 htobe64(((uint64_t)1) << 20)
#define IB_SR_COMPMASK_SDATA8_14 htobe64(((uint64_t)1) << 21)
#define IB_SR_COMPMASK_SDATA8_15 htobe64(((uint64_t)1) << 22)
#define IB_SR_COMPMASK_SDATA16_0 htobe64(((uint64_t)1) << 23)
#define IB_SR_COMPMASK_SDATA16_1 htobe64(((uint64_t)1) << 24)
#define IB_SR_COMPMASK_SDATA16_2 htobe64(((uint64_t)1) << 25)
#define IB_SR_COMPMASK_SDATA16_3 htobe64(((uint64_t)1) << 26)
#define IB_SR_COMPMASK_SDATA16_4 htobe64(((uint64_t)1) << 27)
#define IB_SR_COMPMASK_SDATA16_5 htobe64(((uint64_t)1) << 28)
#define IB_SR_COMPMASK_SDATA16_6 htobe64(((uint64_t)1) << 29)
#define IB_SR_COMPMASK_SDATA16_7 htobe64(((uint64_t)1) << 30)
#define IB_SR_COMPMASK_SDATA32_0 htobe64(((uint64_t)1) << 31)
#define IB_SR_COMPMASK_SDATA32_1 htobe64(((uint64_t)1) << 32)
#define IB_SR_COMPMASK_SDATA32_2 htobe64(((uint64_t)1) << 33)
#define IB_SR_COMPMASK_SDATA32_3 htobe64(((uint64_t)1) << 34)
#define IB_SR_COMPMASK_SDATA64_0 htobe64(((uint64_t)1) << 35)
#define IB_SR_COMPMASK_SDATA64_1 htobe64(((uint64_t)1) << 36)

#define IB_PIR_COMPMASK_LID              htobe64(((uint64_t)1) << 0)
#define IB_PIR_COMPMASK_PORTNUM          htobe64(((uint64_t)1) << 1)
#define IB_PIR_COMPMASK_OPTIONS          htobe64(((uint64_t)1) << 2)
#define IB_PIR_COMPMASK_MKEY             htobe64(((uint64_t)1) << 3)
#define IB_PIR_COMPMASK_GIDPRE           htobe64(((uint64_t)1) << 4)
#define IB_PIR_COMPMASK_BASELID          htobe64(((uint64_t)1) << 5)
#define IB_PIR_COMPMASK_SMLID            htobe64(((uint64_t)1) << 6)
#define IB_PIR_COMPMASK_CAPMASK          htobe64(((uint64_t)1) << 7)
#define IB_PIR_COMPMASK_DIAGCODE         htobe64(((uint64_t)1) << 8)
#define IB_PIR_COMPMASK_MKEYLEASEPRD     htobe64(((uint64_t)1) << 9)
#define IB_PIR_COMPMASK_LOCALPORTNUM     htobe64(((uint64_t)1) << 10)
#define IB_PIR_COMPMASK_LINKWIDTHENABLED htobe64(((uint64_t)1) << 11)
#define IB_PIR_COMPMASK_LNKWIDTHSUPPORT  htobe64(((uint64_t)1) << 12)
#define IB_PIR_COMPMASK_LNKWIDTHACTIVE   htobe64(((uint64_t)1) << 13)
#define IB_PIR_COMPMASK_LNKSPEEDSUPPORT  htobe64(((uint64_t)1) << 14)
#define IB_PIR_COMPMASK_PORTSTATE        htobe64(((uint64_t)1) << 15)
#define IB_PIR_COMPMASK_PORTPHYSTATE     htobe64(((uint64_t)1) << 16)
#define IB_PIR_COMPMASK_LINKDWNDFLTSTATE htobe64(((uint64_t)1) << 17)
#define IB_PIR_COMPMASK_MKEYPROTBITS     htobe64(((uint64_t)1) << 18)
#define IB_PIR_COMPMASK_RESV2            htobe64(((uint64_t)1) << 19)
#define IB_PIR_COMPMASK_LMC              htobe64(((uint64_t)1) << 20)
#define IB_PIR_COMPMASK_LINKSPEEDACTIVE  htobe64(((uint64_t)1) << 21)
#define IB_PIR_COMPMASK_LINKSPEEDENABLE  htobe64(((uint64_t)1) << 22)
#define IB_PIR_COMPMASK_NEIGHBORMTU      htobe64(((uint64_t)1) << 23)
#define IB_PIR_COMPMASK_MASTERSMSL       htobe64(((uint64_t)1) << 24)
#define IB_PIR_COMPMASK_VLCAP            htobe64(((uint64_t)1) << 25)
#define IB_PIR_COMPMASK_INITTYPE         htobe64(((uint64_t)1) << 26)
#define IB_PIR_COMPMASK_VLHIGHLIMIT      htobe64(((uint64_t)1) << 27)
#define IB_PIR_COMPMASK_VLARBHIGHCAP     htobe64(((uint64_t)1) << 28)
#define IB_PIR_COMPMASK_VLARBLOWCAP      htobe64(((uint64_t)1) << 29)
#define IB_PIR_COMPMASK_INITTYPEREPLY    htobe64(((uint64_t)1) << 30)
#define IB_PIR_COMPMASK_MTUCAP           htobe64(((uint64_t)1) << 31)
#define IB_PIR_COMPMASK_VLSTALLCNT       htobe64(((uint64_t)1) << 32)
#define IB_PIR_COMPMASK_HOQLIFE          htobe64(((uint64_t)1) << 33)
#define IB_PIR_COMPMASK_OPVLS            htobe64(((uint64_t)1) << 34)
#define IB_PIR_COMPMASK_PARENFIN         htobe64(((uint64_t)1) << 35)
#define IB_PIR_COMPMASK_PARENFOUT        htobe64(((uint64_t)1) << 36)
#define IB_PIR_COMPMASK_FILTERRAWIN      htobe64(((uint64_t)1) << 37)
#define IB_PIR_COMPMASK_FILTERRAWOUT     htobe64(((uint64_t)1) << 38)
#define IB_PIR_COMPMASK_MKEYVIO          htobe64(((uint64_t)1) << 39)
#define IB_PIR_COMPMASK_PKEYVIO          htobe64(((uint64_t)1) << 40)
#define IB_PIR_COMPMASK_QKEYVIO          htobe64(((uint64_t)1) << 41)
#define IB_PIR_COMPMASK_GUIDCAP          htobe64(((uint64_t)1) << 42)
#define IB_PIR_COMPMASK_CLIENTREREG      htobe64(((uint64_t)1) << 43)
#define IB_PIR_COMPMASK_RESV3            htobe64(((uint64_t)1) << 44)
#define IB_PIR_COMPMASK_SUBNTO           htobe64(((uint64_t)1) << 45)
#define IB_PIR_COMPMASK_RESV4            htobe64(((uint64_t)1) << 46)
#define IB_PIR_COMPMASK_RESPTIME         htobe64(((uint64_t)1) << 47)
#define IB_PIR_COMPMASK_LOCALPHYERR      htobe64(((uint64_t)1) << 48)
#define IB_PIR_COMPMASK_OVERRUNERR       htobe64(((uint64_t)1) << 49)
#define IB_PIR_COMPMASK_MAXCREDHINT      htobe64(((uint64_t)1) << 50)
#define IB_PIR_COMPMASK_RESV5            htobe64(((uint64_t)1) << 51)
#define IB_PIR_COMPMASK_LINKRTLAT        htobe64(((uint64_t)1) << 52)
#define IB_PIR_COMPMASK_CAPMASK2         htobe64(((uint64_t)1) << 53)
#define IB_PIR_COMPMASK_LINKSPDEXTACT    htobe64(((uint64_t)1) << 54)
#define IB_PIR_COMPMASK_LINKSPDEXTSUPP   htobe64(((uint64_t)1) << 55)
#define IB_PIR_COMPMASK_RESV7            htobe64(((uint64_t)1) << 56)
#define IB_PIR_COMPMASK_LINKSPDEXTENAB   htobe64(((uint64_t)1) << 57)

#define IB_MCR_COMPMASK_GID        htobe64(((uint64_t)1) << 0)
#define IB_MCR_COMPMASK_MGID       htobe64(((uint64_t)1) << 0)
#define IB_MCR_COMPMASK_PORT_GID   htobe64(((uint64_t)1) << 1)
#define IB_MCR_COMPMASK_QKEY       htobe64(((uint64_t)1) << 2)
#define IB_MCR_COMPMASK_MLID       htobe64(((uint64_t)1) << 3)
#define IB_MCR_COMPMASK_MTU_SEL    htobe64(((uint64_t)1) << 4)
#define IB_MCR_COMPMASK_MTU        htobe64(((uint64_t)1) << 5)
#define IB_MCR_COMPMASK_TCLASS     htobe64(((uint64_t)1) << 6)
#define IB_MCR_COMPMASK_PKEY       htobe64(((uint64_t)1) << 7)
#define IB_MCR_COMPMASK_RATE_SEL   htobe64(((uint64_t)1) << 8)
#define IB_MCR_COMPMASK_RATE       htobe64(((uint64_t)1) << 9)
#define IB_MCR_COMPMASK_LIFE_SEL   htobe64(((uint64_t)1) << 10)
#define IB_MCR_COMPMASK_LIFE       htobe64(((uint64_t)1) << 11)
#define IB_MCR_COMPMASK_SL         htobe64(((uint64_t)1) << 12)
#define IB_MCR_COMPMASK_FLOW       htobe64(((uint64_t)1) << 13)
#define IB_MCR_COMPMASK_HOP        htobe64(((uint64_t)1) << 14)
#define IB_MCR_COMPMASK_SCOPE      htobe64(((uint64_t)1) << 15)
#define IB_MCR_COMPMASK_JOIN_STATE htobe64(((uint64_t)1) << 16)
#define IB_MCR_COMPMASK_PROXY      htobe64(((uint64_t)1) << 17)

#define IB_GIR_COMPMASK_LID      htobe64(((uint64_t)1) << 0)
#define IB_GIR_COMPMASK_BLOCKNUM htobe64(((uint64_t)1) << 1)
#define IB_GIR_COMPMASK_RESV1    htobe64(((uint64_t)1) << 2)
#define IB_GIR_COMPMASK_RESV2    htobe64(((uint64_t)1) << 3)
#define IB_GIR_COMPMASK_GID0     htobe64(((uint64_t)1) << 4)
#define IB_GIR_COMPMASK_GID1     htobe64(((uint64_t)1) << 5)
#define IB_GIR_COMPMASK_GID2     htobe64(((uint64_t)1) << 6)
#define IB_GIR_COMPMASK_GID3     htobe64(((uint64_t)1) << 7)
#define IB_GIR_COMPMASK_GID4     htobe64(((uint64_t)1) << 8)
#define IB_GIR_COMPMASK_GID5     htobe64(((uint64_t)1) << 9)
#define IB_GIR_COMPMASK_GID6     htobe64(((uint64_t)1) << 10)
#define IB_GIR_COMPMASK_GID7     htobe64(((uint64_t)1) << 11)

#define IB_MPR_COMPMASK_RAWTRAFFIC       htobe64(((uint64_t)1) << 0)
#define IB_MPR_COMPMASK_RESV0            htobe64(((uint64_t)1) << 1)
#define IB_MPR_COMPMASK_FLOWLABEL        htobe64(((uint64_t)1) << 2)
#define IB_MPR_COMPMASK_HOPLIMIT         htobe64(((uint64_t)1) << 3)
#define IB_MPR_COMPMASK_TCLASS           htobe64(((uint64_t)1) << 4)
#define IB_MPR_COMPMASK_REVERSIBLE       htobe64(((uint64_t)1) << 5)
#define IB_MPR_COMPMASK_NUMBPATH         htobe64(((uint64_t)1) << 6)
#define IB_MPR_COMPMASK_PKEY             htobe64(((uint64_t)1) << 7)
#define IB_MPR_COMPMASK_QOS_CLASS        htobe64(((uint64_t)1) << 8)
#define IB_MPR_COMPMASK_SL               htobe64(((uint64_t)1) << 9)
#define IB_MPR_COMPMASK_MTUSELEC         htobe64(((uint64_t)1) << 10)
#define IB_MPR_COMPMASK_MTU              htobe64(((uint64_t)1) << 11)
#define IB_MPR_COMPMASK_RATESELEC        htobe64(((uint64_t)1) << 12)
#define IB_MPR_COMPMASK_RATE             htobe64(((uint64_t)1) << 13)
#define IB_MPR_COMPMASK_PKTLIFETIMESELEC htobe64(((uint64_t)1) << 14)
#define IB_MPR_COMPMASK_PKTLIFETIME      htobe64(((uint64_t)1) << 15)
#define IB_MPR_COMPMASK_SERVICEID_MSB    htobe64(((uint64_t)1) << 16)
#define IB_MPR_COMPMASK_INDEPSELEC       htobe64(((uint64_t)1) << 17)
#define IB_MPR_COMPMASK_RESV3            htobe64(((uint64_t)1) << 18)
#define IB_MPR_COMPMASK_SGIDCOUNT        htobe64(((uint64_t)1) << 19)
#define IB_MPR_COMPMASK_DGIDCOUNT        htobe64(((uint64_t)1) << 20)
#define IB_MPR_COMPMASK_SERVICEID_LSB    htobe64(((uint64_t)1) << 21)

#define IB_SMIR_COMPMASK_LID      htobe64(((uint64_t)1) << 0)
#define IB_SMIR_COMPMASK_RESV0    htobe64(((uint64_t)1) << 1)
#define IB_SMIR_COMPMASK_GUID     htobe64(((uint64_t)1) << 2)
#define IB_SMIR_COMPMASK_SMKEY    htobe64(((uint64_t)1) << 3)
#define IB_SMIR_COMPMASK_ACTCOUNT htobe64(((uint64_t)1) << 4)
#define IB_SMIR_COMPMASK_PRIORITY htobe64(((uint64_t)1) << 5)
#define IB_SMIR_COMPMASK_SMSTATE  htobe64(((uint64_t)1) << 6)

#define IB_IIR_COMPMASK_SUBSCRIBERGID htobe64(((uint64_t)1) << 0)
#define IB_IIR_COMPMASK_ENUM          htobe64(((uint64_t)1) << 1)
#define IB_IIR_COMPMASK_RESV0         htobe64(((uint64_t)1) << 2)
#define IB_IIR_COMPMASK_GID           htobe64(((uint64_t)1) << 3)
#define IB_IIR_COMPMASK_LIDRANGEBEGIN htobe64(((uint64_t)1) << 4)
#define IB_IIR_COMPMASK_LIDRANGEEND   htobe64(((uint64_t)1) << 5)
#define IB_IIR_COMPMASK_RESV1         htobe64(((uint64_t)1) << 6)
#define IB_IIR_COMPMASK_ISGENERIC     htobe64(((uint64_t)1) << 7)
#define IB_IIR_COMPMASK_SUBSCRIBE     htobe64(((uint64_t)1) << 8)
#define IB_IIR_COMPMASK_TYPE          htobe64(((uint64_t)1) << 9)
#define IB_IIR_COMPMASK_TRAPNUMB      htobe64(((uint64_t)1) << 10)
#define IB_IIR_COMPMASK_DEVICEID      htobe64(((uint64_t)1) << 10)
#define IB_IIR_COMPMASK_QPN           htobe64(((uint64_t)1) << 11)
#define IB_IIR_COMPMASK_RESV2         htobe64(((uint64_t)1) << 12)
#define IB_IIR_COMPMASK_RESPTIME      htobe64(((uint64_t)1) << 13)
#define IB_IIR_COMPMASK_RESV3         htobe64(((uint64_t)1) << 14)
#define IB_IIR_COMPMASK_PRODTYPE      htobe64(((uint64_t)1) << 15)
#define IB_IIR_COMPMASK_VENDID        htobe64(((uint64_t)1) << 15)

#define IB_CLASS_CAP_TRAP          0x0001
#define IB_CLASS_CAP_GETSET        0x0002
#define IB_CLASS_CAP_CAPMASK2      0x0004
#define IB_CLASS_ENH_PORT0_CC_MASK 0x0100
#define IB_CLASS_RESP_TIME_MASK    0x1F
#define IB_CLASS_CAPMASK2_SHIFT    5

struct ib_sm_info_t {
	__be64 guid;
	__be64 sm_key;
	__be32 act_count;
	uint8_t pri_state;
} __packed;

struct ib_mad_t {
	uint8_t base_ver;
	uint8_t mgmt_class;
	uint8_t class_ver;
	uint8_t method;
	__be16 status;
	__be16 class_spec;
	__be64 trans_id;
	__be16 attr_id;
	__be16 add_status;
	__be32 attr_mod;
} __packed;

struct ib_rmpp_mad_t {
	struct ib_mad_t common_hdr;
	uint8_t rmpp_version;
	uint8_t rmpp_type;
	uint8_t rmpp_flags;
	uint8_t rmpp_status;
	__be32 seg_num;
	__be32 paylen_newwin;
} __packed;

#define IB_RMPP_TYPE_DATA         1
#define IB_RMPP_TYPE_ACK          2
#define IB_RMPP_TYPE_STOP         3
#define IB_RMPP_TYPE_ABORT        4
#define IB_RMPP_NO_RESP_TIME      0x1F
#define IB_RMPP_FLAG_ACTIVE       0x01
#define IB_RMPP_FLAG_FIRST        0x02
#define IB_RMPP_FLAG_LAST         0x04
#define IB_RMPP_STATUS_SUCCESS    0
#define IB_RMPP_STATUS_RESX       1
#define IB_RMPP_STATUS_T2L        118
#define IB_RMPP_STATUS_BAD_LEN    119
#define IB_RMPP_STATUS_BAD_SEG    120
#define IB_RMPP_STATUS_BADT       121
#define IB_RMPP_STATUS_W2S        122
#define IB_RMPP_STATUS_S2B        123
#define IB_RMPP_STATUS_BAD_STATUS 124
#define IB_RMPP_STATUS_UNV        125
#define IB_RMPP_STATUS_TMR        126
#define IB_RMPP_STATUS_UNSPEC     127
#define IB_SMP_DIRECTION_HO       0x8000
#define IB_SMP_DIRECTION          SHCA_HOST_TO_BE_16(IB_SMP_DIRECTION_HO)
#define IB_SMP_STATUS_MASK_HO     0x7FFF
#define IB_SMP_STATUS_MASK        SHCA_HOST_TO_BE_16(IB_SMP_STATUS_MASK_HO)
#define IB_SMP_DATA_SIZE          64
struct ib_smp_t {
	uint8_t base_ver;
	uint8_t mgmt_class;
	uint8_t class_ver;
	uint8_t method;
	__be16 status;
	uint8_t hop_ptr;
	uint8_t hop_count;
	__be64 trans_id;
	__be16 attr_id;
	__be16 resv;
	__be32 attr_mod;
	__be64 m_key;
	__be16 dr_slid;
	__be16 dr_dlid;
	uint32_t resv1[7];
	uint8_t data[IB_SMP_DATA_SIZE];
	uint8_t initial_path[IB_SUBNET_PATH_HOPS_MAX];
	uint8_t return_path[IB_SUBNET_PATH_HOPS_MAX];
} __packed;
struct ib_node_info_t {
	uint8_t base_version;
	uint8_t class_version;
	uint8_t node_type;
	uint8_t num_ports;
	__be64 sys_guid;
	__be64 node_guid;
	__be64 port_guid;
	__be16 partition_cap;
	__be16 device_id;
	__be32 revision;
	__be32 port_num_vendor_id;
} __packed;
#define IB_SA_DATA_SIZE 200
struct ib_sa_mad_t {
	uint8_t base_ver;
	uint8_t mgmt_class;
	uint8_t class_ver;
	uint8_t method;
	__be16 status;
	__be16 resv;
	__be64 trans_id;
	__be16 attr_id;
	__be16 resv1;
	__be32 attr_mod;
	uint8_t rmpp_version;
	uint8_t rmpp_type;
	uint8_t rmpp_flags;
	uint8_t rmpp_status;
	__be32 seg_num;
	__be32 paylen_newwin;
	__be64 sm_key;
	__be16 attr_offset;
	__be16 resv3;
	__be64 comp_mask;
	uint8_t data[IB_SA_DATA_SIZE];
} __packed;
#define IB_NODE_INFO_PORT_NUM_MASK SHCA_HOST_TO_BE_32(0xFF000000)
#define IB_NODE_INFO_VEND_ID_MASK  SHCA_HOST_TO_BE_32(0x00FFFFFF)
#define IB_NODE_DESCRIPTION_SIZE   64
struct ib_node_desc_t {
	uint8_t description[IB_NODE_DESCRIPTION_SIZE];
} __packed;
struct ib_node_record_t {
	__be16 lid;
	__be16 resv;
	struct ib_node_info_t node_info;
	struct ib_node_desc_t node_desc;
	uint8_t pad[4];
} __packed;
struct ib_port_info_t {
	__be64 m_key;
	__be64 subnet_prefix;
	__be16 base_lid;
	__be16 master_sm_base_lid;
	__be32 capability_mask;
	__be16 diag_code;
	__be16 m_key_lease_period;
	uint8_t local_port_num;
	uint8_t link_width_enabled;
	uint8_t link_width_supported;
	uint8_t link_width_active;
	uint8_t state_info1;
	uint8_t state_info2;
	uint8_t mkey_lmc;
	uint8_t link_speed;
	uint8_t mtu_smsl;
	uint8_t vl_cap;
	uint8_t vl_high_limit;
	uint8_t vl_arb_high_cap;
	uint8_t vl_arb_low_cap;
	uint8_t mtu_cap;
	uint8_t vl_stall_life;
	uint8_t vl_enforce;
	__be16 m_key_violations;
	__be16 p_key_violations;
	__be16 q_key_violations;
	uint8_t guid_cap;
	uint8_t subnet_timeout;
	uint8_t resp_time_value;
	uint8_t error_threshold;
	__be16 max_credit_hint;
	__be32 link_rt_latency;
	__be16 capability_mask2;
	uint8_t link_speed_ext;
	uint8_t link_speed_ext_enabled;
#define IB_PORT_STATE_MASK 0x0F
} __packed;

static inline union ib_lid_t ib_port_info_get_base_lid(struct ib_port_info_t *port_info)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid = SHCA_BE_16_TO_HOST(port_info->base_lid);
	uint16_t height_lid =
	(uint16_t)((SHCA_BE_32_TO_HOST(port_info->link_rt_latency)) >> 31);

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_port_info_set_base_lid(struct ib_port_info_t *port_info,
					     union ib_lid_t lid)
{
	uint32_t link_rt_latency = SHCA_BE_32_TO_HOST(port_info->link_rt_latency);

	link_rt_latency &= 0x7fffffff;
	link_rt_latency |= ((uint32_t)(lid.detail.height_lid & 0x1)) << 31;

	port_info->base_lid        = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	port_info->link_rt_latency = SHCA_HOST_TO_BE_32(link_rt_latency);
}

static inline union ib_lid_t ib_port_info_get_master_sm_lid(struct ib_port_info_t *port_info)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid = SHCA_BE_16_TO_HOST(port_info->master_sm_base_lid);
	uint16_t height_lid =
	(uint16_t)(((SHCA_BE_32_TO_HOST(port_info->link_rt_latency)) >> 30) & 0x01);

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_port_info_set_master_sm_lid(struct ib_port_info_t *port_info,
						  union ib_lid_t lid)
{
	uint32_t link_rt_latency = SHCA_BE_32_TO_HOST(port_info->link_rt_latency);

	link_rt_latency &= 0xbfffffff;
	link_rt_latency |= ((uint32_t)(lid.detail.height_lid & 0x1)) << 30;

	port_info->master_sm_base_lid = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	port_info->link_rt_latency    = SHCA_HOST_TO_BE_32(link_rt_latency);
}

#define IB_PORT_LMC_MASK                           0x07
#define IB_PORT_LMC_MAX                            0x07
#define IB_PORT_MPB_MASK                           0xC0
#define IB_PORT_MPB_SHIFT                          6
#define IB_PORT_LINK_SPEED_SHIFT                   4
#define IB_PORT_LINK_SPEED_SUPPORTED_MASK          0xF0
#define IB_PORT_LINK_SPEED_ACTIVE_MASK             0xF0
#define IB_PORT_LINK_SPEED_ENABLED_MASK            0x0F
#define IB_PORT_PHYS_STATE_MASK                    0xF0
#define IB_PORT_PHYS_STATE_SHIFT                   4
#define IB_PORT_PHYS_STATE_NO_CHANGE               0
#define IB_PORT_PHYS_STATE_SLEEP                   1
#define IB_PORT_PHYS_STATE_POLLING                 2
#define IB_PORT_PHYS_STATE_DISABLED                3
#define IB_PORT_PHYS_STATE_PORTCONFTRAIN           4
#define IB_PORT_PHYS_STATE_LINKUP                  5
#define IB_PORT_PHYS_STATE_LINKERRRECOVER          6
#define IB_PORT_PHYS_STATE_PHYTEST                 7
#define IB_PORT_LNKDWNDFTSTATE_NO_CHANGE           0
#define IB_PORT_LNKDWNDFTSTATE_SLEEP               1
#define IB_PORT_LNKDWNDFTSTATE_POLLING             2
#define IB_PORT_LNKDWNDFTSTATE_MASK                0x0F
#define IB_PORT_CAP_RESV0                          SHCA_HOST_TO_BE_32(0x00000001)
#define IB_PORT_CAP_IS_SM                          SHCA_HOST_TO_BE_32(0x00000002)
#define IB_PORT_CAP_HAS_NOTICE                     SHCA_HOST_TO_BE_32(0x00000004)
#define IB_PORT_CAP_HAS_TRAP                       SHCA_HOST_TO_BE_32(0x00000008)
#define IB_PORT_CAP_HAS_IPD                        SHCA_HOST_TO_BE_32(0x00000010)
#define IB_PORT_CAP_HAS_AUTO_MIG                   SHCA_HOST_TO_BE_32(0x00000020)
#define IB_PORT_CAP_HAS_SL_MAP                     SHCA_HOST_TO_BE_32(0x00000040)
#define IB_PORT_CAP_HAS_NV_MKEY                    SHCA_HOST_TO_BE_32(0x00000080)
#define IB_PORT_CAP_HAS_NV_PKEY                    SHCA_HOST_TO_BE_32(0x00000100)
#define IB_PORT_CAP_HAS_LED_INFO                   SHCA_HOST_TO_BE_32(0x00000200)
#define IB_PORT_CAP_SM_DISAB                       SHCA_HOST_TO_BE_32(0x00000400)
#define IB_PORT_CAP_HAS_SYS_IMG_GUID               SHCA_HOST_TO_BE_32(0x00000800)
#define IB_PORT_CAP_HAS_PKEY_SW_EXT_PORT_TRAP      SHCA_HOST_TO_BE_32(0x00001000)
#define IB_PORT_CAP_HAS_CABLE_INFO                 SHCA_HOST_TO_BE_32(0x00002000)
#define IB_PORT_CAP_HAS_EXT_SPEEDS                 SHCA_HOST_TO_BE_32(0x00004000)
#define IB_PORT_CAP_HAS_CAP_MASK2                  SHCA_HOST_TO_BE_32(0x00008000)
#define IB_PORT_CAP_HAS_COM_MGT                    SHCA_HOST_TO_BE_32(0x00010000)
#define IB_PORT_CAP_HAS_SNMP                       SHCA_HOST_TO_BE_32(0x00020000)
#define IB_PORT_CAP_REINIT                         SHCA_HOST_TO_BE_32(0x00040000)
#define IB_PORT_CAP_HAS_DEV_MGT                    SHCA_HOST_TO_BE_32(0x00080000)
#define IB_PORT_CAP_HAS_VEND_CLS                   SHCA_HOST_TO_BE_32(0x00100000)
#define IB_PORT_CAP_HAS_DR_NTC                     SHCA_HOST_TO_BE_32(0x00200000)
#define IB_PORT_CAP_HAS_CAP_NTC                    SHCA_HOST_TO_BE_32(0x00400000)
#define IB_PORT_CAP_HAS_BM                         SHCA_HOST_TO_BE_32(0x00800000)
#define IB_PORT_CAP_HAS_LINK_RT_LATENCY            SHCA_HOST_TO_BE_32(0x01000000)
#define IB_PORT_CAP_HAS_CLIENT_REREG               SHCA_HOST_TO_BE_32(0x02000000)
#define IB_PORT_CAP_HAS_OTHER_LOCAL_CHANGES_NTC    SHCA_HOST_TO_BE_32(0x04000000)
#define IB_PORT_CAP_HAS_LINK_SPEED_WIDTH_PAIRS_TBL SHCA_HOST_TO_BE_32(0x08000000)
#define IB_PORT_CAP_HAS_VEND_MADS                  SHCA_HOST_TO_BE_32(0x10000000)
#define IB_PORT_CAP_HAS_MCAST_PKEY_TRAP_SUPPRESS   SHCA_HOST_TO_BE_32(0x20000000)
#define IB_PORT_CAP_HAS_MCAST_FDB_TOP              SHCA_HOST_TO_BE_32(0x40000000)
#define IB_PORT_CAP_HAS_HIER_INFO                  SHCA_HOST_TO_BE_32(0x80000000)
#define IB_PORT_CAP2_IS_SET_NODE_DESC_SUPPORTED    SHCA_HOST_TO_BE_16(0x0001)
#define IB_PORT_CAP2_IS_PORT_INFO_EXT_SUPPORTED    SHCA_HOST_TO_BE_16(0x0002)
#define IB_PORT_CAP2_IS_VIRT_SUPPORTED             SHCA_HOST_TO_BE_16(0x0004)
#define IB_PORT_CAP2_IS_SWITCH_PORT_STATE_TBL_SUPP SHCA_HOST_TO_BE_16(0x0008)
#define IB_PORT_CAP2_IS_LINK_WIDTH_2X_SUPPORTED    SHCA_HOST_TO_BE_16(0x0010)
#define IB_PORT_CAP2_IS_LINK_SPEED_HDR_SUPPORTED   SHCA_HOST_TO_BE_16(0x0020)
struct ib_port_info_ext_t {
	__be32 cap_mask;
	__be16 fec_mode_active;
	__be16 fdr_fec_mode_sup;
	__be16 fdr_fec_mode_enable;
	__be16 edr_fec_mode_sup;
	__be16 edr_fec_mode_enable;
	__be16 hdr_fec_mode_sup;
	__be16 hdr_fec_mode_enable;
	__be16 ndr_fec_mode_sup;
	__be16 ndr_fec_mode_enable;
	__be16 partition_top;
} __packed;
#define IB_PORT_EXT_NO_FEC_MODE_ACTIVE             0
#define IB_PORT_EXT_FIRE_CODE_FEC_MODE_ACTIVE      SHCA_HOST_TO_BE_16(0x0001)
#define IB_PORT_EXT_RS_FEC_MODE_ACTIVE             SHCA_HOST_TO_BE_16(0x0002)
#define IB_PORT_EXT_LOW_LATENCY_RS_FEC_MODE_ACTIVE SHCA_HOST_TO_BE_16(0x0003)
#define IB_PORT_EXT_CAP_IS_FEC_MODE_SUPPORTED      SHCA_HOST_TO_BE_32(0x00000001)
#define IB_LINK_WIDTH_ACTIVE_1X                    1
#define IB_LINK_WIDTH_ACTIVE_4X                    2
#define IB_LINK_WIDTH_ACTIVE_8X                    4
#define IB_LINK_WIDTH_ACTIVE_12X                   8
#define IB_LINK_WIDTH_ACTIVE_2X                    16
#define IB_LINK_WIDTH_SUPPORTED_1X                 1
#define IB_LINK_WIDTH_SUPPORTED_1X_4X              3
#define IB_LINK_WIDTH_SUPPORTED_1X_4X_8X           7
#define IB_LINK_WIDTH_SUPPORTED_1X_4X_12X          11
#define IB_LINK_WIDTH_SUPPORTED_1X_4X_8X_12X       15
#define IB_LINK_WIDTH_SUPPORTED_1X_2X              17
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X           19
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_8X        23
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_12X       27
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_8X_12X    31
#define IB_LINK_WIDTH_ENABLE_1X                    1
#define IB_LINK_WIDTH_ENABLE_4X                    2
#define IB_LINK_WIDTH_ENABLE_1X_4X                 3
#define IB_LINK_WIDTH_ENABLE_8X                    4
#define IB_LINK_WIDTH_ENABLE_1X_8X                 5
#define IB_LINK_WIDTH_ENABLE_4X_8X                 6
#define IB_LINK_WIDTH_ENABLE_1X_4X_8X              7
#define IB_LINK_WIDTH_ENABLE_2X                    16
#define IB_LINK_WIDTH_ENABLE_1X_2X                 17
#define IB_LINK_WIDTH_ENABLE_2X_4X                 18
#define IB_LINK_WIDTH_ENABLE_1X_2X_4X              19
#define IB_LINK_WIDTH_ENABLE_2X_8X                 20
#define IB_LINK_WIDTH_ENABLE_1X_2X_8X              21
#define IB_LINK_WIDTH_ENABLE_2X_4X_8X              22
#define IB_LINK_WIDTH_ENABLE_1X_2X_4X_8X           23
#define IB_LINK_WIDTH_SET_LWS                      255
#define IB_LINK_SPEED_ACTIVE_EXTENDED              0
#define IB_LINK_SPEED_ACTIVE_2_5                   1
#define IB_LINK_SPEED_ACTIVE_5                     2
#define IB_LINK_SPEED_ACTIVE_10                    4
#define IB_LINK_SPEED_SUPPORTED_2                  1
#define IB_LINK_SPEED_SUPPORTED_2_5                3
#define IB_LINK_SPEED_SUPPORTED_2_10               5
#define IB_LINK_SPEED_SUPPORTED_2_5_10             7
#define IB_LINK_SPEED_ENABLE_2                     1
#define IB_LINK_SPEED_ENABLE_2_5                   3
#define IB_LINK_SPEED_ENABLE_2_10                  5
#define IB_LINK_SPEED_ENABLE_2_5_10                7
#define IB_LINK_SPEED_SET_LSS                      15
#define IB_LINK_SPEED_EXT_ACTIVE_NONE              0
#define IB_LINK_SPEED_EXT_ACTIVE_14                1
#define IB_LINK_SPEED_EXT_ACTIVE_25                2
#define IB_LINK_SPEED_EXT_ACTIVE_50                4
#define IB_LINK_SPEED_EXT_ACTIVE_100	           8
#define IB_LINK_SPEED_EXT_NONE                     0
#define IB_LINK_SPEED_EXT_FDR                      1
#define IB_LINK_SPEED_EXT_EDR                      2
#define IB_LINK_SPEED_EXT_HDR                      4
#define IB_LINK_SPEED_EXT_NDR                      8
#define IB_LINK_SPEED_EXT_DISABLE                  30
#define IB_LINK_SPEED_EXT_SET_LSES                 31
#define IB_PATH_RECORD_RATE_2_5_GBS                2
#define IB_PATH_RECORD_RATE_10_GBS                 3
#define IB_PATH_RECORD_RATE_30_GBS                 4
#define IB_PATH_RECORD_RATE_5_GBS                  5
#define IB_PATH_RECORD_RATE_20_GBS                 6
#define IB_PATH_RECORD_RATE_40_GBS                 7
#define IB_PATH_RECORD_RATE_60_GBS                 8
#define IB_PATH_RECORD_RATE_80_GBS                 9
#define IB_PATH_RECORD_RATE_120_GBS                10
#define IB_PATH_RECORD_RATE_14_GBS                 11
#define IB_PATH_RECORD_RATE_56_GBS                 12
#define IB_PATH_RECORD_RATE_112_GBS                13
#define IB_PATH_RECORD_RATE_168_GBS                14
#define IB_PATH_RECORD_RATE_25_GBS                 15
#define IB_PATH_RECORD_RATE_100_GBS                16
#define IB_PATH_RECORD_RATE_200_GBS                17
#define IB_PATH_RECORD_RATE_300_GBS                18
#define IB_PATH_RECORD_RATE_28_GBS                 19
#define IB_PATH_RECORD_RATE_50_GBS                 20
#define IB_PATH_RECORD_RATE_400_GBS                21
#define IB_PATH_RECORD_RATE_600_GBS                22
#define FDR10                                      0x01
struct ib_mlnx_ext_port_info_t {
	uint8_t resvd1[3];
	uint8_t state_change_enable;
	uint8_t resvd2[3];
	uint8_t link_speed_supported;
	uint8_t resvd3[3];
	uint8_t link_speed_enabled;
	uint8_t resvd4[3];
	uint8_t link_speed_active;
	uint8_t resvd5[48];
} __packed;
struct ib_service_record_t {
	__be64 service_id;
	union ib_gid_t service_gid;
	__be16 service_pkey;
	__be16 resv;
	__be32 service_lease;
	uint8_t service_key[16];
	uint8_t service_name[64];
	uint8_t service_data8[16];
	__be16 service_data16[8];
	__be32 service_data32[4];
	__be64 service_data64[2];
} __packed;
struct ib_portinfo_record_t {
	__be16 lid;
	uint8_t port_num;
	uint8_t options;
	struct ib_port_info_t port_info;
	uint8_t pad[4];
} __packed;
struct ib_portinfoext_record_t {
	__be16 lid;
	uint8_t port_num;
	uint8_t options;
	struct ib_port_info_ext_t port_info_ext;
} __packed;
struct ib_link_record_t {
	__be16 from_lid;
	uint8_t from_port_num;
	uint8_t to_port_num;
	__be16 to_lid;
	uint8_t pad[2];
} __packed;
struct ib_sminfo_record_t {
	__be16 lid;
	uint16_t resv0;
	struct ib_sm_info_t sm_info;
	uint8_t pad[7];
} __packed;
struct ib_lft_record_t {
	__be16 lid;
	__be16 block_num;
	uint32_t resv0;
	uint8_t lft[64];
} __packed;
struct ib_mft_record_t {
	__be16 lid;
	__be16 position_block_num;
	uint32_t resv0;
	__be16 mft[IB_MCAST_BLOCK_SIZE];
} __packed;
struct ib_switch_info_t {
	__be16 lin_cap;
	__be16 rand_cap;
	__be16 mcast_cap;
	__be16 lin_top;
	uint8_t def_port;
	uint8_t def_mcast_pri_port;
	uint8_t def_mcast_not_port;
	uint8_t life_state;
	__be16 lids_per_port;
	__be16 enforce_cap;
	uint8_t flags;
	uint8_t resvd;
	__be16 mcast_top;
} __packed;
struct ib_switch_info_record_t {
	__be16 lid;
	uint16_t resv0;
	struct ib_switch_info_t switch_info;
} __packed;
#define IB_SWITCH_PSC          0x04
#define GUID_TABLE_MAX_ENTRIES 8
struct ib_guid_info_t {
	__be64 guid[GUID_TABLE_MAX_ENTRIES];
} __packed;
struct ib_guidinfo_record_t {
	__be16 lid;
	uint8_t block_num;
	uint8_t resv;
	uint32_t reserved;
	struct ib_guid_info_t guid_info;
} __packed;
#define IB_MULTIPATH_MAX_GIDS 11
struct ib_multipath_rec_t {
	__be32 hop_flow_raw;
	uint8_t tclass;
	uint8_t num_path;
	__be16 pkey;
	__be16 qos_class_sl;
	uint8_t mtu;
	uint8_t rate;
	uint8_t pkt_life;
	uint8_t service_id_8msb;
	uint8_t independence;
	uint8_t sgid_count;
	uint8_t dgid_count;
	uint8_t service_id_56lsb[7];
	union ib_gid_t gids[IB_MULTIPATH_MAX_GIDS];
} __packed;
#define IB_NUM_PKEY_ELEMENTS_IN_BLOCK 32
struct ib_pkey_table_t {
	__be16 pkey_entry[IB_NUM_PKEY_ELEMENTS_IN_BLOCK];
};
struct ib_pkey_table_record_t {
	__be16 lid;
	__be16 block_num;
	uint8_t port_num;
	uint8_t reserved1;
	uint16_t reserved2;
	struct ib_pkey_table_t pkey_tbl;
};
#define IB_DROP_VL     15
#define IB_MAX_NUM_VLS 16
struct ib_slvl_table_t {
	uint8_t raw_vl_by_sl[IB_MAX_NUM_VLS / 2];
} __packed;
struct ib_slvl_table_record_t {
	__be16 lid;
	uint8_t in_port_num;
	uint8_t out_port_num;
	uint32_t resv;
	struct ib_slvl_table_t slvl_tbl;
} __packed;
struct ib_vl_arb_element_t {
	uint8_t vl;
	uint8_t weight;
} __packed;
#define IB_VL_ARB_PART_NUM       32
#define IB_VL_ARB_MOD_LOW_LOWER  0x0001
#define IB_VL_ARB_MOD_LOW_UPPER  0x0002
#define IB_VL_ARB_MOD_HIGH_LOWER 0x0003
#define IB_VL_ARB_MOD_HIGH_UPPER 0x0004
struct ib_vl_arb_table_t {
	struct ib_vl_arb_element_t vl_entry[IB_VL_ARB_PART_NUM];
} __packed;
struct ib_vl_arb_table_record_t {
	__be16 lid;
	uint8_t port_num;
	uint8_t block_num;
	uint32_t reserved;
	struct ib_vl_arb_table_t vl_arb_tbl;
} __packed;
struct ib_grh_t {
	__be32 ver_class_flow;
	__be16 resv1;
	uint8_t resv2;
	uint8_t hop_limit;
	union ib_gid_t src_gid;
	union ib_gid_t dest_gid;
} __packed;
struct ib_member_rec_t {
	union ib_gid_t mgid;
	union ib_gid_t port_gid;
	__be32 qkey;
	__be16 mlid;
	uint8_t mtu;
	uint8_t tclass;
	__be16 pkey;
	uint8_t rate;
	uint8_t pkt_life;
	__be32 sl_flow_hop;
	uint8_t scope_state;
	uint8_t proxy_join : 1;
	uint8_t reserved[2];
	uint8_t pad[4];
} __packed;

#define IB_MC_REC_STATE_FULL_MEMBER           0x01
#define IB_MC_REC_STATE_NON_MEMBER            0x02
#define IB_MC_REC_STATE_SEND_ONLY_NON_MEMBER  0x04
#define IB_MC_REC_STATE_SEND_ONLY_FULL_MEMBER 0x08

#define IB_NOTICE_IS_GENERIC (1)
#define IB_NOTICE_IS_VENDOR  (0)

#define IB_NOTICE_PRODUCER_TYPE_CA        (0x1)
#define IB_NOTICE_PRODUCER_TYPE_SWITCH    (0x2)
#define IB_NOTICE_PRODUCER_TYPE_ROUTER    (0x3)
#define IB_NOTICE_PRODUCER_TYPE_CLASS_MGR (0x4)

#define IB_NOTICE_TYPE_FATAL     (0x00)
#define IB_NOTICE_TYPE_URGENT    (0x01)
#define IB_NOTICE_TYPE_SECURITY  (0x02)
#define IB_NOTICE_TYPE_SUBN_MGMT (0x03)
#define IB_NOTICE_TYPE_INFO      (0x04)
#define IB_NOTICE_TYPE_EMPTY     (0x7F)

#define SM_GID_IN_SERVICE_TRAP           (64)
#define SM_GID_OUT_OF_SERVICE_TRAP       (65)
#define SM_MGID_CREATED_TRAP             (66)
#define SM_MGID_DESTROYED_TRAP           (67)
#define SM_UNPATH_TRAP                   (68)
#define SM_REPATH_TRAP                   (69)
#define SM_LINK_STATE_CHANGED_TRAP       (128)
#define SM_LINK_INTEGRITY_THRESHOLD_TRAP (129)
#define SM_BUFFER_OVERRUN_THRESHOLD_TRAP (130)
#define SM_WATCHDOG_TIMER_EXPIRED_TRAP   (131)
#define SM_LOCAL_CHANGES_TRAP            (144)
#define SM_SYS_IMG_GUID_CHANGED_TRAP     (145)
#define SM_BAD_MKEY_TRAP                 (256)
#define SM_BAD_PKEY_TRAP                 (257)
#define SM_BAD_QKEY_TRAP                 (258)
#define SM_BAD_SWITCH_PKEY_TRAP          (259)

#define TRAP_259_MASK_SL                       (0xF0000000)
#define TRAP_259_MASK_QP                       (0x00FFFFFF)

#define TRAP_144_MASK_CAPABILITY_MASK_CHANGES  (0x00)
#define TRAP_144_MASK_OTHER_LOCAL_CHANGES      (0x01)
#define TRAP_144_MASK_CAPABILITY_MASK2_CHANGE  (0x0020)
#define TRAP_144_MASK_HIERARCHY_INFO_CHANGE    (0x0010)
#define TRAP_144_MASK_SM_PRIORITY_CHANGE       (0x0008)
#define TRAP_144_MASK_LINK_SPEED_ENABLE_CHANGE (0x0004)
#define TRAP_144_MASK_LINK_WIDTH_ENABLE_CHANGE (0x0002)
#define TRAP_144_MASK_NODE_DESCRIPTION_CHANGE  (0x0001)
#define TRAP_144_MASK_PORT_INFO_EXT_CHANGE     (0X80)
#define TRAP_300_LEVEL_WARN                    (0X01)
#define TRAP_300_LEVEL_ERROR                   (0X02)

struct ib_mad_notice_attr_t {
	uint8_t generic_type;
	union _notice_g_or_v {
		struct _notice_generic {
			uint8_t prod_type_msb;
			__be16 prod_type_lsb;
			__be16 trap_num;
		} __packed generic;
		struct _notice_vend {
			uint8_t vend_id_msb;
			__be16 vend_id_lsb;
			__be16 dev_id;
		} __packed vend;
	} g_or_v;
	__be16 issuer_lid;
	__be16 toggle_count;
	union _data_details {
		struct _raw_data {
			uint8_t details[53];
		} __packed raw_data;
		struct _ntc_64_67 {
			uint8_t res[6];
			union ib_gid_t gid;
		} __packed ntc_64_67;
		struct _ntc_128 {
			__be16 sw_lid;
		} __packed ntc_128;
		struct _ntc_129_131 {
			__be16 pad;
			__be16 lid;
			uint8_t port_num;
		} __packed ntc_129_131;
		struct _ntc_144 {
			__be16 pad1;
			__be16 lid;
			uint8_t pad2;
			uint8_t local_changes;
			__be32 new_cap_mask;
			__be16 change_flgs;
			__be16 cap_mask2;
			uint8_t port_info_ext_changes;
		} __packed ntc_144;
		struct _ntc_145 {
			__be16 pad1;
			__be16 lid;
			__be16 pad2;
			__be64 new_sys_guid;
		} __packed ntc_145;
		struct _ntc_256 {
			__be16 pad1;
			__be16 lid;
			__be16 dr_slid;
			uint8_t method;
			uint8_t pad2;
			__be16 attr_id;
			__be32 attr_mod;
			__be64 mkey;
			uint8_t pad3;
			uint8_t dr_trunc_hop;
			uint8_t dr_rtn_path[29];
		} __packed ntc_256;
		struct _ntc_257_258 {
			__be16 pad1;
			__be16 lid1;
			__be16 lid2;
			__be32 key;
			__be32 qp1;
			__be32 qp2;
			union ib_gid_t gid1;
			union ib_gid_t gid2;
		} __packed ntc_257_258;
		struct _ntc_259 {
			__be16 data_valid;
			__be16 lid1;
			__be16 lid2;
			__be16 pkey;
			__be32 sl_qp1;
			__be32 qp2;
			union ib_gid_t gid1;
			union ib_gid_t gid2;
			__be16 sw_lid;
			uint8_t port_no;
		} __packed ntc_259;
		struct _ntc_bkey_259 {
			__be16 lidaddr;
			uint8_t method;
			uint8_t reserved;
			__be16 attribute_id;
			__be32 attribute_modifier;
			__be32 qp;
			__be64 bkey;
			union ib_gid_t gid;
		} __packed ntc_bkey_259;
		struct _ntc_temperature_300 {
			__be32 current_temp;
			__be32 temp_threshold;
			__be32 trap_level;
		} __packed ntc_temperature_300;
		struct _ntc_cckey_0 {
			__be16 slid;
			uint8_t method;
			uint8_t resv0;
			__be16 attribute_id;
			__be16 resv1;
			__be32 attribute_modifier;
			__be32 qp;
			__be64 cc_key;
			union ib_gid_t source_gid;
			uint8_t padding[13];
		} __packed ntc_cckey_0;
	} data_details;
	uint8_t issuer_lid_hbit;
	union ib_gid_t issuer_gid;
} __packed;

struct ib_mad_notice {
	struct ib_mad_t header;
	__be64 m_key;
	uint8_t reserved[32];
	struct ib_mad_notice_attr_t notice_attr;
} __packed;

static inline union ib_lid_t ib_trap_get_issuer_lid(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid   = SHCA_BE_16_TO_HOST(notice->issuer_lid);
	uint16_t height_lid = (uint16_t)(notice->issuer_lid_hbit & 0x1);

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_set_issuer_lid(struct ib_mad_notice_attr_t *notice,
					  union ib_lid_t lid)
{
	notice->issuer_lid      = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	notice->issuer_lid_hbit = (uint8_t)(lid.detail.height_lid & 0x1);
}

static inline union ib_lid_t ib_trap_num_129to131_get_lid(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid   = SHCA_BE_16_TO_HOST(notice->data_details.ntc_129_131.lid);
	uint16_t height_lid = SHCA_BE_16_TO_HOST(notice->data_details.ntc_129_131.pad) & 0x1;

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_num_129to131_set_lid(struct ib_mad_notice_attr_t *notice,
						union ib_lid_t lid)
{
	notice->data_details.ntc_129_131.lid = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	notice->data_details.ntc_129_131.pad = SHCA_HOST_TO_BE_16(lid.detail.height_lid);
}

static inline union ib_lid_t ib_trap_num_144_get_lid(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid   = SHCA_BE_16_TO_HOST(notice->data_details.ntc_144.lid);
	uint16_t height_lid = SHCA_BE_16_TO_HOST(notice->data_details.ntc_144.pad1) & 0x1;

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_num_144_set_lid(struct ib_mad_notice_attr_t *notice,
					   union ib_lid_t lid)
{
	notice->data_details.ntc_144.lid  = SHCA_BE_16_TO_HOST(lid.detail.base_lid);
	notice->data_details.ntc_144.pad1 = SHCA_BE_16_TO_HOST(lid.detail.height_lid);
}

static inline union ib_lid_t ib_trap_num_145_get_lid(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid   = SHCA_BE_16_TO_HOST(notice->data_details.ntc_145.lid);
	uint16_t height_lid = SHCA_BE_16_TO_HOST(notice->data_details.ntc_145.pad1) & 0x1;

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_num_145_set_lid(struct ib_mad_notice_attr_t *notice,
					   union ib_lid_t lid)
{
	notice->data_details.ntc_145.lid  = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	notice->data_details.ntc_145.pad1 = SHCA_HOST_TO_BE_16(lid.detail.height_lid);
}

static inline union ib_lid_t
ib_trap_num_256_get_local_lid(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid   = SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.lid);
	uint16_t height_lid = SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.pad1) & 0x1;

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_num_256_set_local_lid(struct ib_mad_notice_attr_t *notice,
						 union ib_lid_t lid)
{
	uint16_t pad = SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.pad1);

	pad &= 0xfffe;
	pad |= lid.detail.height_lid & 0x1;

	notice->data_details.ntc_256.lid  = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	notice->data_details.ntc_256.pad1 = SHCA_HOST_TO_BE_16(pad);
}

static inline union ib_lid_t ib_trap_num_256_get_dr_lid(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid = SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.dr_slid);
	uint16_t height_lid =
	(SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.pad1) >> 1) & 0x1;

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_num_256_set_dr_lid(struct ib_mad_notice_attr_t *notice,
					      union ib_lid_t lid)
{
	uint16_t pad = SHCA_BE_16_TO_HOST(notice->data_details.ntc_256.pad1);

	pad &= 0xfffd;
	pad |= (lid.detail.height_lid & 0x1) << 1;

	notice->data_details.ntc_256.dr_slid = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	notice->data_details.ntc_256.pad1    = SHCA_HOST_TO_BE_16(pad);
}

static inline union ib_lid_t
ib_trap_num_257to258_get_lid1(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid = SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.lid1);
	uint16_t height_lid =
	(SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1) >> 1) & 0x1;

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_num_257to258_set_lid1(struct ib_mad_notice_attr_t *notice,
						 union ib_lid_t lid)
{
	uint16_t pad = SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1);

	pad &= 0xfffd;
	pad |= (lid.detail.height_lid & 0x1) << 1;

	notice->data_details.ntc_257_258.lid1 = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	notice->data_details.ntc_257_258.pad1 = SHCA_HOST_TO_BE_16(pad);
}

static inline union ib_lid_t ib_trap_num_257to258_get_lid2(struct ib_mad_notice_attr_t *notice)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid   = SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.lid2);
	uint16_t height_lid = SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1) & 0x1;

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_trap_num_257to258_set_lid2(struct ib_mad_notice_attr_t *notice,
						 union ib_lid_t lid)
{
	uint16_t pad = SHCA_BE_16_TO_HOST(notice->data_details.ntc_257_258.pad1);

	pad &= 0xfffe;
	pad |= lid.detail.height_lid & 0x1;

	notice->data_details.ntc_257_258.lid2 = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	notice->data_details.ntc_257_258.pad1 = SHCA_HOST_TO_BE_16(pad);
}

struct ib_inform_info_t {
	union ib_gid_t gid;
	__be16 lid_range_begin;
	__be16 lid_range_end;
	__be16 reserved1;
	uint8_t is_generic;
	uint8_t subscribe;
	__be16 trap_type;
	union _inform_g_or_v {
		struct _inform_generic {
			__be16 trap_num;
			__be32 qpn_resp_time_val;
			uint8_t reserved2;
			uint8_t node_type_msb;
			__be16 node_type_lsb;
		} __packed generic;
		struct _inform_vend {
			__be16 dev_id;
			__be32 qpn_resp_time_val;
			uint8_t reserved2;
			uint8_t vendor_id_msb;
			__be16 vendor_id_lsb;
		} __packed vend;
	} __packed g_or_v;
} __packed;
struct ib_inform_info_record_t {
	union ib_gid_t subscriber_gid;
	__be16 subscriber_enum;
	uint8_t reserved[6];
	struct ib_inform_info_t inform_info;
	uint8_t pad[4];
} __packed;

struct ib_perfmgt_mad_t {
	struct ib_mad_t header;
	uint8_t resv[40];
#define IB_PM_DATA_SIZE 192
	uint8_t data[IB_PM_DATA_SIZE];
} __packed;

#define IB_PM_CLASS_CAP_GENERATES_TRAP              ((uint16_t)(1 << 0))
#define IB_PM_CLASS_CAP_IMPLEMENTS_NOTICE           ((uint16_t)(1 << 1))
#define IB_PM_CLASS_CAP_IMPLEMENTS_CAPMASK2         ((uint16_t)(1 << 2))
#define IB_PM_CLASS_CAP_ALL_PORT_SELECT             ((uint16_t)(1 << 8))
#define IB_PM_CLASS_CAP_EXT_WIDTH_SUPPORTED         ((uint16_t)(1 << 9))
#define IB_PM_CLASS_CAP_EXT_WIDTH_NOIETF_SUP        ((uint16_t)(1 << 10))
#define IB_PM_CLASS_CAP_SAMPLES_ONLY_SUP            ((uint16_t)(1 << 11))
#define IB_PM_CLASS_CAP_PC_XMIT_WAIT_SUP            ((uint16_t)(1 << 12))
#define IB_PM_CLASS_CAP_INH_LMTD_PKEY_MC_CONSTR_ERR ((uint16_t)(1 << 13))
#define IB_PM_CLASS_CAP_RSFEC_COUNTERS_SUP          ((uint16_t)(1 << 14))
#define IB_PM_CLASS_CAP_IS_QP1_DROP_SUP             ((uint16_t)(1 << 15))

#define IB_PM_CLASS_CAP2_IS_PM_KEY_SUPPORTED       ((uint32_t)(1 << 0))
#define IB_PM_CLASS_CAP2_IS_ADDL_PORT_CTRS_EXT_SUP ((uint32_t)(1 << 1))

struct ib_class_port_info_t {
	uint8_t base_ver;
	uint8_t class_ver;
	__be16 cap_mask;
	__be32 cap_mask2_resp_time;
	union ib_gid_t redir_gid;
	__be32 redir_tc_sl_fl;
	__be16 redir_lid;
	__be16 redir_pkey;
	__be32 redir_qp;
	__be32 redir_qkey;
	union ib_gid_t trap_gid;
	__be32 trap_tc_sl_fl;
	__be16 trap_lid;
	__be16 trap_pkey;
	__be32 trap_hop_qp;
	__be32 trap_qkey;
} __packed;

#define IB_PM_COUNTER_EXT_SEL_PORT_XMIT_DATA           ((uint16_t)1 << 0)
#define IB_PM_COUNTER_EXT_SEL_PORT_RCV_DATA            ((uint16_t)1 << 1)
#define IB_PM_COUNTER_EXT_SEL_PORT_XMIT_PACKETS        ((uint16_t)1 << 2)
#define IB_PM_COUNTER_EXT_SEL_PORT_RCV_PACKETS         ((uint16_t)1 << 3)
#define IB_PM_COUNTER_EXT_SEL_PORT_UNICAST_XMIT_PKTS   ((uint16_t)1 << 4)
#define IB_PM_COUNTER_EXT_SEL_PORT_UNICAST_RCV_PKTS    ((uint16_t)1 << 5)
#define IB_PM_COUNTER_EXT_SEL_PORT_MULTICAST_XMIT_PKTS ((uint16_t)1 << 6)
#define IB_PM_COUNTER_EXT_SEL_PORT_MULTICAST_RCV_PKTS  ((uint16_t)1 << 7)

#define IB_PM_COUNTER_EXT_SEL2_SYMBOL_ERROR                ((uint32_t)1 << 0)
#define IB_PM_COUNTER_EXT_SEL2_LINK_ERROR_RECOVERY         ((uint32_t)1 << 1)
#define IB_PM_COUNTER_EXT_SEL2_LINK_DOWNED                 ((uint32_t)1 << 2)
#define IB_PM_COUNTER_EXT_SEL2_PORT_RCV_ERRORS             ((uint32_t)1 << 3)
#define IB_PM_COUNTER_EXT_SEL2_PORT_RCV_REMPHYS_ERRORS     ((uint32_t)1 << 4)
#define IB_PM_COUNTER_EXT_SEL2_SWITCH_RELAY_ERRORS         ((uint32_t)1 << 5)
#define IB_PM_COUNTER_EXT_SEL2_PORT_XMIT_DISCARDS          ((uint32_t)1 << 6)
#define IB_PM_COUNTER_EXT_SEL2_PORT_XMIT_CONSTRAINT_ERRORS ((uint32_t)1 << 7)
#define IB_PM_COUNTER_EXT_SEL2_PORT_RCV_CONSTRAINT_ERRORS  ((uint32_t)1 << 8)
#define IB_PM_COUNTER_EXT_SEL2_LOCAL_LINK_INTEGRITY_ERRORS ((uint32_t)1 << 9)
#define IB_PM_COUNTER_EXT_SEL2_EXCESSIVE_BUFFER_OVERRUNS   ((uint32_t)1 << 10)
#define IB_PM_COUNTER_EXT_SEL2_VL15_DROPPED                ((uint32_t)1 << 11)
#define IB_PM_COUNTER_EXT_SEL2_PORT_XMIT_WAIT              ((uint32_t)1 << 12)
#define IB_PM_COUNTER_EXT_SEL2_QP1_DROPPED                 ((uint32_t)1 << 13)

struct ib_port_counters_ext_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be32 counter_select2;
	__be64 xmit_data;
	__be64 rcv_data;
	__be64 xmit_pkts;
	__be64 rcv_pkts;
	__be64 unicast_xmit_pkts;
	__be64 unicast_rcv_pkts;
	__be64 multicast_xmit_pkts;
	__be64 multicast_rcv_pkts;
	__be64 symbol_err_cnt;
	__be64 link_err_recover;
	__be64 link_downed;
	__be64 rcv_err;
	__be64 rcv_rem_phys_err;
	__be64 rcv_sw_relay_err;
	__be64 xmit_discards;
	__be64 xmit_constraint_err;
	__be64 rcv_constraint_err;
	__be64 link_integrity_err;
	__be64 buffer_overrun;
	__be64 vl15_dropped;
	__be64 xmit_wait;
	__be64 qp1_dropped;
} __packed;

#define IB_PM_COUNTER_SEL_SYMBOL_ERRORS               ((uint16_t)1 << 0)
#define IB_PM_COUNTER_SEL_LINK_ERROR_RECOVERY         ((uint16_t)1 << 1)
#define IB_PM_COUNTER_SEL_LINK_DOWNED                 ((uint16_t)1 << 2)
#define IB_PM_COUNTER_SEL_PORT_RCV_ERRORS             ((uint16_t)1 << 3)
#define IB_PM_COUNTER_SEL_PORT_RCV_REM_PHYS_ERRORS    ((uint16_t)1 << 4)
#define IB_PM_COUNTER_SEL_SW_RELAY_ERRORS             ((uint16_t)1 << 5)
#define IB_PM_COUNTER_SEL_PORT_XMIT_DISCARDS          ((uint16_t)1 << 6)
#define IB_PM_COUNTER_SEL_PORT_XMIT_CONS_ERRORS       ((uint16_t)1 << 7)
#define IB_PM_COUNTER_SEL_PORT_RECV_CONS_ERRORS       ((uint16_t)1 << 8)
#define IB_PM_COUNTER_SEL_LOCAL_LINK_INTEGRITY_ERRORS ((uint16_t)1 << 9)
#define IB_PM_COUNTER_SEL_EXCESSIVE_BUFFER_OVERRUNS   ((uint16_t)1 << 10)
#define IB_PM_COUNTER_SEL_PORT_VL15_DROPPED           ((uint16_t)1 << 11)
#define IB_PM_COUNTER_SEL_PORT_XMIT_DATA              ((uint16_t)1 << 12)
#define IB_PM_COUNTER_SEL_PORT_RCV_DATA               ((uint16_t)1 << 13)
#define IB_PM_COUNTER_SEL_PORT_XMIT_PACKETS           ((uint16_t)1 << 14)
#define IB_PM_COUNTER_SEL_PORT_RCV_PACKETS            ((uint16_t)1 << 15)

#define IB_PM_COUNTER_SEL2_PORT_XMIT_WAIT ((uint8_t)1 << 0)
#define IB_PM_COUNTER_SEL2_QP1_DROPPED    ((uint8_t)1 << 1)

struct ib_port_counters_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be16 symbol_err_cnt;
	uint8_t link_err_recover;
	uint8_t link_downed;
	__be16 rcv_err;
	__be16 rcv_rem_phys_err;
	__be16 rcv_sw_relay_err;
	__be16 xmit_discards;
	uint8_t xmit_constraint_err;
	uint8_t rcv_constraint_err;
	uint8_t counter_select2;
	uint8_t link_int_buffer_overrun;
	__be16 qp1_dropped;
	__be16 vl15_dropped;
	__be32 xmit_data;
	__be32 rcv_data;
	__be32 xmit_pkts;
	__be32 rcv_pkts;
	__be32 xmit_wait;
} __packed;

#define IB_PM_EXT_SPEED_SEL_SYNC_HEADER_ERROR                   ((uint64_t)1 << 0)
#define IB_PM_EXT_SPEED_SEL_UNKNOWN_BLOCK                       ((uint64_t)1 << 1)
#define IB_PM_EXT_SPEED_SEL_ERROR_DETECTION_LANE(N)             ((uint64_t)1 << (2 + N))
#define IB_PM_EXT_SPEED_SEL_FEC_CORRECT_BLOCK_OR_SYMBOL_LANE(N) ((uint64_t)1 << (14 + N))
#define IB_PM_EXT_SPEED_SEL_FEC_UNCORRECT_BLOCK_LANE(N)         ((uint64_t)1 << (26 + N))
#define IB_PM_EXT_SPEED_SEL_PORT_FEC_CORRECT_BLOCK              ((uint64_t)1 << 38)
#define IB_PM_EXT_SPEED_SEL_PORT_FEC_UNCORRECT_BLOCK            ((uint64_t)1 << 39)
#define IB_PM_EXT_SPEED_SEL_PORT_FEC_CORRECT_SYMBOL             ((uint64_t)1 << 40)

struct ib_port_ext_speed_t {
	uint8_t reserved;
	uint8_t port_select;
	uint8_t reserved1[6];
	__be64 counter_select;
	__be16 sync_header_err;
	__be16 unknown_block;
	__be16 err_detec_lane[12];
	__be32 fec_cor_block_lane[12];
	__be32 fec_uncor_block_lane[12];
	__be32 port_fec_cor_block;
	__be32 port_fec_uncor_block;
	__be32 port_fec_cor_symbol;
} __packed;

#define IB_PM_FLOW_CTL_SEL_PORT_XMIT_FLOW_PKTS ((uint16_t)1 << 0)
#define IB_PM_FLOW_CTL_SEL_PORT_RCV_FLOW_PKTS  ((uint16_t)1 << 1)

struct ib_port_flow_ctl_counter_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be32 xmit_flow_pkts;
	__be32 rcv_flow_pkts;
} __packed;

#define IB_PM_OP_RCV_SEL_PORT_OP_RCV_PKTS ((uint16_t)1 << 0)
#define IB_PM_OP_RCV_SEL_PORT_OP_RCV_DATA ((uint16_t)1 << 1)

struct ib_port_op_rcv_counter_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be32 op_rcv_pkts;
	__be32 op_rcv_data;
} __packed;

#define IB_PM_RCV_CON_CTRL_SEL_PKT_FECN ((uint16_t)1 << 0)
#define IB_PM_RCV_CON_CTRL_SEL_PKT_BECN ((uint16_t)1 << 1)

struct ib_port_rcv_con_ctrl_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be32 pkt_rcv_fecn;
	__be32 pkt_rcv_becn;
} __packed;

#define IB_PM_RCV_DATA_SL_SEL_SL(N) ((uint16_t)1 << N)

struct ib_port_rcv_data_sl_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be32 rcv_data_sl[IB_SL_NUM];
} __packed;

#define IB_PM_RCV_ERR_DETAIL_SEL_LOCAL_PHY_ERRORS     ((uint16_t)1 << 0)
#define IB_PM_RCV_ERR_DETAIL_SEL_MALFORMED_PKT_ERRORS ((uint16_t)1 << 1)
#define IB_PM_RCV_ERR_DETAIL_SEL_BUFF_OVERRUN_ERRORS  ((uint16_t)1 << 2)
#define IB_PM_RCV_ERR_DETAIL_SEL_DLID_MAP_ERRORS      ((uint16_t)1 << 3)
#define IB_PM_RCV_ERR_DETAIL_SEL_VL_MAPPING_ERRORS    ((uint16_t)1 << 4)
#define IB_PM_RCV_ERR_DETAIL_SEL_LOOP_ERRORS          ((uint16_t)1 << 5)

struct ib_port_rcv_err_det_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be16 local_phy_err;
	__be16 malf_pkt_err;
	__be16 buf_over_err;
	__be16 dlid_map_err;
	__be16 vl_map_err;
	__be16 loop_err;
} __packed;

#define IB_PM_RCV_SL_BECN_SEL_SL(N) ((uint16_t)1 << N)

struct ib_port_sl_rcv_becn_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be32 sl_rcv_becn[IB_SL_NUM];
} __packed;

#define IB_PM_RCV_SL_FECN_SEL_SL(N) (1 << N)

struct ib_port_sl_rcv_fecn_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be32 sl_rcv_fecn[IB_SL_NUM];
} __packed;

#define IB_PM_SW_VL_CONG_SEL_VL(N) (1 << N)

struct ib_port_sw_vl_cong_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be16 vl_sw_cons[IB_SL_NUM];
} __packed;

#define IB_PM_VL_OP_DATA_SEL_VL(N) ((uint16_t)1 << N)

struct ib_port_vl_op_data_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be32 vl_op_data[IB_SL_NUM];
} __packed;

#define IB_PM_VL_OP_PKTS_SEL_VL(N) ((uint16_t)1 << N)

struct ib_port_vl_op_pkt_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be16 vl_op_pkts[IB_SL_NUM];
} __packed;

#define IB_PM_PORT_XMIT_FLOW_CTL_UPDATE_ERR_SEL_VL(N) ((uint16_t)1 << N)

struct ib_port_flow_ctl_up_err_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be32 vl_flow_ctl_up_err;
} __packed;

#define IB_PM_PORT_XMIT_TIME_CONG_SEL_VL(N) ((uint16_t)1 << N)

struct ib_port_vl_xmit_time_cong_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be32 vl_xmit_time_cong[15];
} __packed;

#define IB_PM_PORT_XMIT_WAIT_SEL_VL(N) ((uint16_t)1 << N)

struct ib_port_vl_xmit_wait_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be16 vl_xmit_wait[16];
} __packed;

#define IB_PM_SEL_PORT_XMIT_TIME_CONG ((uint16_t)1 << 0)

struct ib_port_xmit_cong_ctl_t {
	uint8_t op_code;
	uint8_t port_select;
	__be16 counter_select;
	__be32 xmit_time_cong;
} __packed;

#define IB_PM_XMIT_DATA_SEL_SL(N) ((uint16_t)1 << N)

struct ib_port_xmit_data_sl_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be32 xmit_data_sl[IB_SL_NUM];
} __packed;

#define IB_PM_XMIT_DIS_DET_SEL_INACTIVE              ((uint16_t)1 << 0)
#define IB_PM_XMIT_DIS_DET_SEL_NEIGHBOR_MTU          ((uint16_t)1 << 1)
#define IB_PM_XMIT_DIS_DET_SEL_SW_LIFETIME_LIMIT     ((uint16_t)1 << 2)
#define IB_PM_XMIT_DIS_DET_SEL_SW_HOQ_LIFETIME_LIMIT ((uint16_t)1 << 3)

struct ib_port_xmit_dis_det_t {
	uint8_t reserved;
	uint8_t port_select;
	__be16 counter_select;
	__be16 inactive;
	__be16 neighbor_mtu;
	__be16 sw_lifetime_limit;
	__be16 sw_hoq_lifetime_limit;
} __packed;

static inline union ib_lid_t ib_class_port_info_get_rd_lid(struct ib_class_port_info_t *class_port_info)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid = SHCA_BE_16_TO_HOST(class_port_info->redir_lid);
	uint16_t height_lid =
	(uint16_t)((SHCA_BE_32_TO_HOST(class_port_info->redir_qp)) >> 31);

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_class_port_info_set_rd_lid(struct ib_class_port_info_t *class_port_info,
			      union ib_lid_t lid)
{
	uint32_t redir_qp = SHCA_BE_32_TO_HOST(class_port_info->redir_qp);

	redir_qp &= 0x7fffffff;
	redir_qp |= ((uint32_t)lid.detail.height_lid) << 31;

	class_port_info->redir_lid = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	class_port_info->redir_qp  = SHCA_HOST_TO_BE_32(redir_qp);
}

static inline union ib_lid_t ib_class_port_info_get_trap_lid(struct ib_class_port_info_t *class_port_info)
{
	union ib_lid_t ret = {
		.lid = 0,
	};
	uint16_t base_lid = SHCA_BE_16_TO_HOST(class_port_info->trap_lid);
	uint16_t height_lid =
	(uint16_t)(((SHCA_BE_32_TO_HOST(class_port_info->redir_qp)) >> 30) & 0x01);

	ret.detail.base_lid   = base_lid;
	ret.detail.height_lid = height_lid;
	return ret;
}

static inline void ib_class_port_info_set_trap_lid(struct ib_class_port_info_t *class_port_info,
				union ib_lid_t lid)
{
	uint32_t redir_qp = SHCA_BE_32_TO_HOST(class_port_info->redir_qp);

	redir_qp &= 0xbfffffff;
	redir_qp |= ((uint32_t)(lid.detail.height_lid & 0x1)) << 30;

	class_port_info->trap_lid = SHCA_HOST_TO_BE_16(lid.detail.base_lid);
	class_port_info->redir_qp = SHCA_HOST_TO_BE_32(redir_qp);
}

#define IB_SAMPLES_COUNT_MASK_MANDATORY (((uint8_t)1) << 0)
#define IB_SAMPLES_COUNT_MASK_OPTIONAL  (((uint8_t)1) << 1)
#define IB_SAMPLES_COUNT_MASK_VENDOR    (((uint8_t)1) << 2)

#define IB_SAMPLES_OPT_PORT_XMIT_DATA_VL     (((uint64_t)1) << 2)
#define IB_SAMPLES_OPT_PORT_RCV_DATA_VL      (((uint64_t)1) << 3)
#define IB_SAMPLES_OPT_PORT_XMIT_PKT_VL      (((uint64_t)1) << 4)
#define IB_SAMPLES_OPT_PORT_RCV_PKT_VL       (((uint64_t)1) << 5)
#define IB_SAMPLES_OPT_PORT_LOCAL_PHY_ERR    (((uint64_t)1) << 6)
#define IB_SAMPLES_OPT_PORT_MALF_PKT_ERR     (((uint64_t)1) << 7)
#define IB_SAMPLES_OPT_PORT_BUFF_OVER_ERR    (((uint64_t)1) << 8)
#define IB_SAMPLES_OPT_PORT_DLID_MAP_ERR     (((uint64_t)1) << 9)
#define IB_SAMPLES_OPT_PORT_VL_MAP_ERR       (((uint64_t)1) << 10)
#define IB_SAMPLES_OPT_PORT_LOOP_ERR         (((uint64_t)1) << 11)
#define IB_SAMPLES_OPT_PORT_INACTIVE_DISC    (((uint64_t)1) << 12)
#define IB_SAMPLES_OPT_PORT_MTU_DISC         (((uint64_t)1) << 13)
#define IB_SAMPLES_OPT_PORT_OP_RCV_PKT       (((uint64_t)1) << 16)
#define IB_SAMPLES_OPT_PORT_OP_RCV_DATA      (((uint64_t)1) << 17)
#define IB_SAMPLES_OPT_PORT_XMIT_FLOW_PKT    (((uint64_t)1) << 18)
#define IB_SAMPLES_OPT_PORT_RCV_FLOW_PKT     (((uint64_t)1) << 19)
#define IB_SAMPLES_OPT_PORT_VL_OP_PACKET     (((uint64_t)1) << 20)
#define IB_SAMPLES_OPT_PORT_VL_OP_DATA       (((uint64_t)1) << 21)
#define IB_SAMPLES_OPT_PORT_VL_XMIT_WAIT     (((uint64_t)1) << 23)
#define IB_SAMPLES_OPT_PORT_UNIT_XMIT_PKT    (((uint64_t)1) << 24)
#define IB_SAMPLES_OPT_PORT_UNIT_RCV_PKT     (((uint64_t)1) << 25)
#define IB_SAMPLES_OPT_PORT_MULT_XMIT_PKT    (((uint64_t)1) << 26)
#define IB_SAMPLES_OPT_PORT_MULT_RCV_PKT     (((uint64_t)1) << 27)
#define IB_SAMPLES_OPT_PORT_EXTE_SPEED_COUNT (((uint64_t)1) << 28)
#define IB_SAMPLES_OPT_PORT_XMIT_DATA_SL     (((uint64_t)1) << 55)
#define IB_SAMPLES_OPT_PORT_RCV_DATA_SL      (((uint64_t)1) << 56)
#define IB_SAMPLES_OPT_PORT_XMIT_DATA_SL_EXT (((uint64_t)1) << 57)
#define IB_SAMPLES_OPT_PORT_RCV_DATA_SL_EXT  (((uint64_t)1) << 58)

#define IB_SAMPLES_CS_NOT_USED       ((uint16_t)0x0000)
#define IB_SAMPLES_CS_PORT_XMIT_DATA ((uint16_t)0x0001)
#define IB_SAMPLES_CS_PORT_RCV_DATA  ((uint16_t)0x0002)
#define IB_SAMPLES_CS_PORT_XMIT_PKTS ((uint16_t)0x0003)
#define IB_SAMPLES_CS_PORT_RCV_PKTS  ((uint16_t)0x0004)
#define IB_SAMPLES_CS_PORT_XMIT_WAIT ((uint16_t)0x0005)

#define IB_SAMPLES_STATUS_AVAILABLE_RESULT    ((uint8_t)0x00)
#define IB_SAMPLES_STATUS_START_TIMER_RUNNING ((uint8_t)0x01)
#define IB_SAMPLES_STATUS_SAMPLING_UNDERWAY   ((uint8_t)0x02)

#define IB_SAMPLES_COUNTER_WIDTH_16   ((uint8_t)0x00)
#define IB_SAMPLES_COUNTER_WIDTH_32   ((uint8_t)0x04)

#define IB_SAMPLES_COUNTER_NUM 15

struct ib_port_samples_control_t {
	uint8_t op_code;
	uint8_t port_select;
	uint8_t tick;
	uint8_t counter_width;
	__be32 counter_mask;
	__be16 counter_mask_10to14;
	uint8_t sample_mech;
	uint8_t sample_status;
	__be64 option_mask;
	__be64 vendor_mask;
	__be32 sample_start;
	__be32 sample_interval;
	__be16 tag;
	__be16 counter_select[IB_SAMPLES_COUNTER_NUM];
} __packed;

struct ib_port_samples_result_t {
	__be16 tag;
	__be16 sample_status;
	__be32 counter[IB_SAMPLES_COUNTER_NUM];
} __packed;

struct ib_dm_mad_t {
	struct ib_mad_t header;
	uint8_t resv[40];
#define IB_DM_DATA_SIZE 192
	uint8_t data[IB_DM_DATA_SIZE];
} __packed;
struct ib_iou_info_t {
	__be16 change_id;
	uint8_t max_controllers;
	uint8_t diag_rom;
#define IB_DM_CTRL_LIST_SIZE 128
	uint8_t controller_list[IB_DM_CTRL_LIST_SIZE];
#define IOC_NOT_INSTALLED 0x0
#define IOC_INSTALLED     0x1

#define SLOT_DOES_NOT_EXIST 0xF
} __packed;
struct ib_ioc_profile_t {
	__be64 ioc_guid;
	__be32 vend_id;
	__be32 dev_id;
	__be16 dev_ver;
	__be16 resv2;
	__be32 subsys_vend_id;
	__be32 subsys_id;
	__be16 io_class;
	__be16 io_subclass;
	__be16 protocol;
	__be16 protocol_ver;
	__be32 resv3;
	__be16 send_msg_depth;
	uint8_t resv4;
	uint8_t rdma_read_depth;
	__be32 send_msg_size;
	__be32 rdma_size;
	uint8_t ctrl_ops_cap;
#define CTRL_OPS_CAP_ST 0x01
#define CTRL_OPS_CAP_SF 0x02
#define CTRL_OPS_CAP_RT 0x04
#define CTRL_OPS_CAP_RF 0x08
#define CTRL_OPS_CAP_WT 0x10
#define CTRL_OPS_CAP_WF 0x20
#define CTRL_OPS_CAP_AT 0x40
#define CTRL_OPS_CAP_AF 0x80
	uint8_t resv5;
	uint8_t num_svc_entries;
#define MAX_NUM_SVC_ENTRIES 0xff
	uint8_t resv6[9];
#define CTRL_ID_STRING_LEN 64
	char id_string[CTRL_ID_STRING_LEN];
} __packed;
struct ib_svc_entry_t {
#define MAX_SVC_ENTRY_NAME_LEN 40
	char name[MAX_SVC_ENTRY_NAME_LEN];
	__be64 id;
} __packed;
struct ib_svc_entries_t {
#define SVC_ENTRY_COUNT 4
	struct ib_svc_entry_t service_entry[SVC_ENTRY_COUNT];
} __packed;
struct ib_ioc_info_t {
	__be64 module_guid;
	__be64 iou_guid;
	struct ib_ioc_profile_t ioc_profile;
	__be64 access_key;
	uint16_t initiators_conf;
	uint8_t resv[38];
} __packed;
struct ib_port_cap_t {
	bool cm;
	bool snmp;
	bool dev_mgmt;
	bool vend;
	bool sm;
	bool sm_disable;
	bool qkey_ctr;
	bool pkey_ctr;
	bool notice;
	bool trap;
	bool apm;
	bool slmap;
	bool pkey_nvram;
	bool mkey_nvram;
	bool sysguid;
	bool dr_notice;
	bool boot_mgmt;
	bool capm_notice;
	bool reinit;
	bool ledinfo;
	bool port_active;
};
#define IB_INIT_TYPE_NO_LOAD            0x01
#define IB_INIT_TYPE_PRESERVE_CONTENT   0x02
#define IB_INIT_TYPE_PRESERVE_PRESENCE  0x04
#define IB_INIT_TYPE_DO_NOT_RESUSCITATE 0x08
struct ib_av_attr_t {
	uint8_t port_num;
	uint8_t sl;
	__be16 dlid;
	bool grh_valid;
	struct ib_grh_t grh;
	uint8_t static_rate;
	uint8_t path_bits;
	struct _av_conn {
		uint8_t path_mtu;
		uint8_t local_ack_timeout;
		uint8_t seq_err_retry_cnt;
		uint8_t rnr_retry_cnt;
	} conn;
};
#define IB_AC_RDMA_READ                    0x00000001
#define IB_AC_RDMA_WRITE                   0x00000002
#define IB_AC_ATOMIC                       0x00000004
#define IB_AC_LOCAL_WRITE                  0x00000008
#define IB_AC_MW_BIND                      0x00000010
#define IB_QPS_RESET                       0x00000001
#define IB_QPS_INIT                        0x00000002
#define IB_QPS_RTR                         0x00000004
#define IB_QPS_RTS                         0x00000008
#define IB_QPS_SQD                         0x00000010
#define IB_QPS_SQD_DRAINING                0x00000030
#define IB_QPS_SQD_DRAINED                 0x00000050
#define IB_QPS_SQERR                       0x00000080
#define IB_QPS_ERROR                       0x00000100
#define IB_QPS_TIME_WAIT                   0xDEAD0000
#define IB_MOD_QP_ALTERNATE_AV             0x00000001
#define IB_MOD_QP_PKEY                     0x00000002
#define IB_MOD_QP_APM_STATE                0x00000004
#define IB_MOD_QP_PRIMARY_AV               0x00000008
#define IB_MOD_QP_RNR_NAK_TIMEOUT          0x00000010
#define IB_MOD_QP_RESP_RES                 0x00000020
#define IB_MOD_QP_INIT_DEPTH               0x00000040
#define IB_MOD_QP_PRIMARY_PORT             0x00000080
#define IB_MOD_QP_ACCESS_CTRL              0x00000100
#define IB_MOD_QP_QKEY                     0x00000200
#define IB_MOD_QP_SQ_DEPTH                 0x00000400
#define IB_MOD_QP_RQ_DEPTH                 0x00000800
#define IB_MOD_QP_CURRENT_STATE            0x00001000
#define IB_MOD_QP_RETRY_CNT                0x00002000
#define IB_MOD_QP_LOCAL_ACK_TIMEOUT        0x00004000
#define IB_MOD_QP_RNR_RETRY_CNT            0x00008000
#define IB_MOD_EEC_ALTERNATE_AV            0x00000001
#define IB_MOD_EEC_PKEY                    0x00000002
#define IB_MOD_EEC_APM_STATE               0x00000004
#define IB_MOD_EEC_PRIMARY_AV              0x00000008
#define IB_MOD_EEC_RNR                     0x00000010
#define IB_MOD_EEC_RESP_RES                0x00000020
#define IB_MOD_EEC_OUTSTANDING             0x00000040
#define IB_MOD_EEC_PRIMARY_PORT            0x00000080
#define IB_SEND_OPT_IMMEDIATE              0x00000001
#define IB_SEND_OPT_FENCE                  0x00000002
#define IB_SEND_OPT_SIGNALED               0x00000004
#define IB_SEND_OPT_SOLICITED              0x00000008
#define IB_SEND_OPT_INLINE                 0x00000010
#define IB_SEND_OPT_LOCAL                  0x00000020
#define IB_SEND_OPT_VEND_MASK              0xFFFF0000
#define IB_RECV_OPT_IMMEDIATE              0x00000001
#define IB_RECV_OPT_FORWARD                0x00000002
#define IB_RECV_OPT_GRH_VALID              0x00000004
#define IB_RECV_OPT_VEND_MASK              0xFFFF0000
#define IB_CA_MOD_IS_CM_SUPPORTED          0x00000001
#define IB_CA_MOD_IS_SNMP_SUPPORTED        0x00000002
#define IB_CA_MOD_IS_DEV_MGMT_SUPPORTED    0x00000004
#define IB_CA_MOD_IS_VEND_SUPPORTED        0x00000008
#define IB_CA_MOD_IS_SM                    0x00000010
#define IB_CA_MOD_IS_SM_DISABLED           0x00000020
#define IB_CA_MOD_QKEY_CTR                 0x00000040
#define IB_CA_MOD_PKEY_CTR                 0x00000080
#define IB_CA_MOD_IS_NOTICE_SUPPORTED      0x00000100
#define IB_CA_MOD_IS_TRAP_SUPPORTED        0x00000200
#define IB_CA_MOD_IS_APM_SUPPORTED         0x00000400
#define IB_CA_MOD_IS_SLMAP_SUPPORTED       0x00000800
#define IB_CA_MOD_IS_PKEY_NVRAM_SUPPORTED  0x00001000
#define IB_CA_MOD_IS_MKEY_NVRAM_SUPPORTED  0x00002000
#define IB_CA_MOD_IS_SYSGUID_SUPPORTED     0x00004000
#define IB_CA_MOD_IS_DR_NOTICE_SUPPORTED   0x00008000
#define IB_CA_MOD_IS_BOOT_MGMT_SUPPORTED   0x00010000
#define IB_CA_MOD_IS_CAPM_NOTICE_SUPPORTED 0x00020000
#define IB_CA_MOD_IS_REINIT_SUPORTED       0x00040000
#define IB_CA_MOD_IS_LEDINFO_SUPPORTED     0x00080000
#define IB_CA_MOD_SHUTDOWN_PORT            0x00100000
#define IB_CA_MOD_INIT_TYPE_VALUE          0x00200000
#define IB_CA_MOD_SYSTEM_IMAGE_GUID        0x00400000
#define IB_MR_MOD_ADDR                     0x00000001
#define IB_MR_MOD_PD                       0x00000002
#define IB_MR_MOD_ACCESS                   0x00000004
#define IB_SMINFO_ATTR_MOD_HANDOVER        SHCA_HOST_TO_BE_32(0x000001)
#define IB_SMINFO_ATTR_MOD_ACKNOWLEDGE     SHCA_HOST_TO_BE_32(0x000002)
#define IB_SMINFO_ATTR_MOD_DISABLE         SHCA_HOST_TO_BE_32(0x000003)
#define IB_SMINFO_ATTR_MOD_STANDBY         SHCA_HOST_TO_BE_32(0x000004)
#define IB_SMINFO_ATTR_MOD_DISCOVER        SHCA_HOST_TO_BE_32(0x000005)
#define IB_CC_LOG_DATA_SIZE                32
#define IB_CC_MGT_DATA_SIZE                192
struct ib_cc_mad_t {
	struct ib_mad_t header;
	__be64 cc_key;
	uint8_t log_data[IB_CC_LOG_DATA_SIZE];
	uint8_t mgt_data[IB_CC_MGT_DATA_SIZE];
} __packed;
struct ib_cong_info_t {
	uint8_t cong_info;
	uint8_t resv;
	uint8_t ctrl_table_cap;
} __packed;
struct ib_cong_key_info_t {
	__be64 cc_key;
	__be16 protect_bit;
	__be16 lease_period;
	__be16 violations;
} __packed;
struct ib_cong_log_event_sw_t {
	__be16 slid;
	__be16 dlid;
	__be32 sl;
	__be32 time_stamp;
} __packed;
struct ib_cong_log_event_ca_t {
	__be32 local_qp_resv0;
	__be32 remote_qp_sl_service_type;
	__be16 remote_lid;
	__be16 resv1;
	__be32 time_stamp;
} __packed;
struct ib_cong_log_t {
	uint8_t log_type;
	union _log_details {
		struct _log_sw {
			uint8_t cong_flags;
			__be16 event_counter;
			__be32 time_stamp;
			uint8_t port_map[32];
			struct ib_cong_log_event_sw_t entry_list[15];
		} __packed log_sw;

		struct _log_ca {
			uint8_t cong_flags;
			__be16 event_counter;
			__be16 event_map;
			__be16 resv;
			__be32 time_stamp;
			struct ib_cong_log_event_ca_t log_event[13];
		} __packed log_ca;

	} log_details;
} __packed;
#define IB_CC_PORT_MASK_DATA_SIZE 32
struct ib_sw_cong_setting_t {
	__be32 control_map;
	uint8_t victim_mask[IB_CC_PORT_MASK_DATA_SIZE];
	uint8_t credit_mask[IB_CC_PORT_MASK_DATA_SIZE];
	uint8_t threshold_resv;
	uint8_t packet_size;
	__be16 cs_threshold_resv;
	__be16 cs_return_delay;
	__be16 marking_rate;
} __packed;
struct ib_sw_port_cong_setting_element_t {
	uint8_t valid_ctrl_type_res_threshold;
	uint8_t packet_size;
	__be16 cong_param;
} __packed;
#define IB_CC_SW_PORT_SETTING_ELEMENTS 32
struct ib_sw_port_cong_setting_t {
	struct ib_sw_port_cong_setting_element_t block[IB_CC_SW_PORT_SETTING_ELEMENTS];
} __packed;
struct ib_ca_cong_entry_t {
	__be16 ccti_timer;
	uint8_t ccti_increase;
	uint8_t trigger_threshold;
	uint8_t ccti_min;
	uint8_t resv0;
	__be16 resv1;
} __packed;
#define IB_CA_CONG_ENTRY_DATA_SIZE 16
struct ib_ca_cong_setting_t {
	__be16 port_control;
	__be16 control_map;
	struct ib_ca_cong_entry_t entry_list[IB_CA_CONG_ENTRY_DATA_SIZE];
} __packed;
struct ib_cc_tbl_entry_t {
	__be16 shift_multiplier;
} __packed;
#define IB_CC_TBL_ENTRY_LIST_MAX 64
struct ib_cc_tbl_t {
	__be16 ccti_limit;
	__be16 resv;
	struct ib_cc_tbl_entry_t entry_list[IB_CC_TBL_ENTRY_LIST_MAX];
} __packed;
struct ib_time_stamp_t {
	__be32 value;
} __packed;

#define IB_PM_PC_XMIT_WAIT_SUP                     SHCA_HOST_TO_BE_16(1 << 12)
#define IS_PM_RSFEC_COUNTERS_SUP                   SHCA_HOST_TO_BE_16(1 << 14)
#define IB_PM_IS_QP1_DROP_SUP                      SHCA_HOST_TO_BE_16(1 << 15)
#define IB_PM_IS_ADDL_PORT_CTRS_EXT_SUP            SHCA_HOST_TO_BE_32(1 << 1)
#define IB_PORT_CAP2_IS_PORT_INFO_EXT_SUPPORTED    SHCA_HOST_TO_BE_16(0x0002)
#define IB_PORT_EXT_NO_FEC_MODE_ACTIVE             0
#define IB_PORT_EXT_FIRE_CODE_FEC_MODE_ACTIVE      SHCA_HOST_TO_BE_16(0x0001)
#define IB_PORT_EXT_RS_FEC_MODE_ACTIVE             SHCA_HOST_TO_BE_16(0x0002)
#define IB_PORT_EXT_LOW_LATENCY_RS_FEC_MODE_ACTIVE SHCA_HOST_TO_BE_16(0x0003)
#define IB_PORT_EXT_RS_FEC2_MODE_ACTIVE            SHCA_HOST_TO_BE_16(0x0004)
#define IB_PORT_EXT_CAP_IS_FEC_MODE_SUPPORTED      SHCA_HOST_TO_BE_32(0x00000001)

static inline uint32_t ib_class_cap_mask2(const struct ib_class_port_info_t *p_cpi)
{
	return (SHCA_BE_32_TO_HOST(p_cpi->cap_mask2_resp_time) >> IB_CLASS_CAPMASK2_SHIFT);
}

static inline uint8_t ib_class_resp_time_val(struct ib_class_port_info_t *p_cpi)
{
	return (uint8_t)(SHCA_BE_32_TO_HOST(p_cpi->cap_mask2_resp_time) &
		     IB_CLASS_RESP_TIME_MASK);
}

static inline const char *ib_get_node_type_str(uint8_t node_type)
{
	static const char *const __ib_node_type_str[] = {
		"UNKNOWN",
		"Channel Adapter",
		"Switch",
		"Router",
	};

	if (node_type > IB_NODE_TYPE_ROUTER)
		node_type = 0;
	return __ib_node_type_str[node_type];
}

static inline __be32 ib_inform_info_get_prod_type(const struct ib_inform_info_t *p_inf)
{
	uint32_t nt;

	nt = SHCA_BE_16_TO_HOST(p_inf->g_or_v.generic.node_type_lsb) |
	 (p_inf->g_or_v.generic.node_type_msb << 16);
	return SHCA_HOST_TO_BE_32(nt);
}

static inline void
ib_inform_info_get_qpn_resp_time(const __be32 qpn_resp_time_val, __be32 *p_qpn,
				 uint8_t *p_resp_time_val)
{
	uint32_t tmp = SHCA_BE_32_TO_HOST(qpn_resp_time_val);

	if (p_qpn)
		*p_qpn = SHCA_HOST_TO_BE_32((tmp & 0xffffff00) >> 8);
	if (p_resp_time_val)
		*p_resp_time_val = (uint8_t)(tmp & 0x0000001f);
}

static inline void ib_member_get_scope_state(const uint8_t scope_state,
					     uint8_t *p_scope, uint8_t *p_state)
{
	uint8_t tmp_scope_state;

	if (p_state)
		*p_state = (uint8_t)(scope_state & 0x0f);

	tmp_scope_state = scope_state >> 4;

	if (p_scope)
		*p_scope = (uint8_t)(tmp_scope_state & 0x0f);
}

static inline void ib_member_get_sl_flow_hop(const __be32 sl_flow_hop,
					     uint8_t *p_sl,
					     uint32_t *p_flow_lbl,
					     uint8_t *p_hop)
{
	uint32_t tmp;

	tmp = SHCA_BE_32_TO_HOST(sl_flow_hop);
	if (p_hop)
		*p_hop = (uint8_t)tmp;
	tmp >>= 8;

	if (p_flow_lbl)
		*p_flow_lbl = (uint32_t)(tmp & 0xfffff);
	tmp >>= 20;

	if (p_sl)
		*p_sl = (uint8_t)tmp;
}

static inline __be32 ib_member_set_sl_flow_hop(const uint8_t sl,
					       const uint32_t flow_label,
					       const uint8_t hop_limit)
{
	uint32_t tmp;

	tmp = (sl << 28) | ((flow_label & 0xfffff) << 8) | hop_limit;
	return SHCA_HOST_TO_BE_32(tmp);
}

static inline __be32 ib_node_info_get_vendor_id(const struct ib_node_info_t *p_ni)
{
	return ((__be32)(p_ni->port_num_vendor_id & IB_NODE_INFO_VEND_ID_MASK));
}

static inline uint8_t
ib_node_info_get_local_port_num(const struct ib_node_info_t *p_ni)
{
	return SHCA_BE_32_TO_HOST(p_ni->port_num_vendor_id & IB_NODE_INFO_PORT_NUM_MASK) >> 24;
}

static inline uint16_t ib_path_rec_qos_class(const struct ib_path_rec_t *p_rec)
{
	return (SHCA_BE_16_TO_HOST(p_rec->qos_class_sl) >> 4);
}

static inline void ib_path_rec_set_qos_class(struct ib_path_rec_t *p_rec,
					     const uint16_t qos_class)
{
	p_rec->qos_class_sl = (p_rec->qos_class_sl & SHCA_HOST_TO_BE_16(IB_PATH_REC_SL_MASK)) |
			  SHCA_HOST_TO_BE_16(qos_class << 4);
}

static inline uint8_t ib_path_rec_sl(const struct ib_path_rec_t *p_rec)
{
	return (uint8_t)(SHCA_BE_16_TO_HOST(p_rec->qos_class_sl) & IB_PATH_REC_SL_MASK);
}

static inline uint8_t ib_slvl_table_get(const struct ib_slvl_table_t *p_slvl_tbl,
					uint8_t sl_index)
{
	uint8_t idx = sl_index / 2;

	if (sl_index % 2)
		return (p_slvl_tbl->raw_vl_by_sl[idx] & 0x0F);

	return ((p_slvl_tbl->raw_vl_by_sl[idx] & 0xF0) >> 4);
}

static inline void ib_slvl_table_set(struct ib_slvl_table_t *p_slvl_tbl,
					uint8_t sl_index, uint8_t vl)
{
	uint8_t idx = sl_index / 2;

	if (sl_index % 2)
		p_slvl_tbl->raw_vl_by_sl[idx] = (p_slvl_tbl->raw_vl_by_sl[idx] & 0xF0) | (vl & 0x0F);
	else
		p_slvl_tbl->raw_vl_by_sl[idx] = (p_slvl_tbl->raw_vl_by_sl[idx] & 0x0F) | (vl << 4);
}

static inline uint8_t ib_sminfo_get_priority(const struct ib_sm_info_t *p_smi)
{
	return ((uint8_t)((p_smi->pri_state & 0xF0) >> 4));
}

static inline uint8_t ib_sminfo_get_state(const struct ib_sm_info_t *p_smi)
{
	return ((uint8_t)(p_smi->pri_state & 0x0F));
}

struct ib_mad_lrh_t {
	uint8_t lver : 4;
	uint8_t vl : 4;
	uint8_t lnh : 2;
	uint8_t resv : 2;
	uint8_t sl : 4;
	__be16 dlid;
	__be16 pkt_len;
	__be16 slid;
} __packed;

struct ib_mad_bth_t {
	uint8_t opcode;
	uint8_t tver : 4;
	uint8_t pad_cnt : 2;
	uint8_t mr : 1;
	uint8_t se : 1;
	__be16 pkey;
	__be32 dqpn;
	__be32 psn;
} __packed;

struct ib_mad_deth_t {
	__be32 qkey;
	__be32 sqpn;
} __packed;

struct ib_mad_smp_lid_t {
	struct ib_mad_t head;
	__be64 mkey;
	uint8_t resv[32];
	uint8_t data[IB_SMP_DATA_SIZE];
} __packed;

struct ib_mad_pkt_t {
	struct ib_mad_lrh_t lrh;
	struct ib_mad_bth_t bth;
	struct ib_mad_deth_t deth;
	uint8_t payload[MAD_BLOCK_SIZE];
	__be32 icrc;
} __packed;

#else
#include <iba/ib_types.h>

#define IB_PORT_LNKDWNDFTSTATE_NO_CHANGE           0
#define IB_PORT_LNKDWNDFTSTATE_SLEEP               1
#define IB_PORT_LNKDWNDFTSTATE_POLLING             2
#define IB_LINK_WIDTH_ACTIVE_1X                    1
#define IB_LINK_WIDTH_ACTIVE_4X                    2
#define IB_LINK_WIDTH_ACTIVE_8X                    4
#define IB_LINK_WIDTH_ACTIVE_12X                   8
#define IB_LINK_WIDTH_ACTIVE_2X                    16
#define IB_LINK_WIDTH_SUPPORTED_1X                 1
#define IB_LINK_WIDTH_SUPPORTED_1X_4X              3
#define IB_LINK_WIDTH_SUPPORTED_1X_4X_8X           7
#define IB_LINK_WIDTH_SUPPORTED_1X_4X_12X          11
#define IB_LINK_WIDTH_SUPPORTED_1X_4X_8X_12X       15
#define IB_LINK_WIDTH_SUPPORTED_1X_2X              17
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X           19
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_8X        23
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_12X       27
#define IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_8X_12X    31
#define IB_LINK_WIDTH_ENABLE_1X                    1
#define IB_LINK_WIDTH_ENABLE_4X                    2
#define IB_LINK_WIDTH_ENABLE_1X_4X                 3
#define IB_LINK_WIDTH_ENABLE_8X                    4
#define IB_LINK_WIDTH_ENABLE_1X_8X                 5
#define IB_LINK_WIDTH_ENABLE_4X_8X                 6
#define IB_LINK_WIDTH_ENABLE_1X_4X_8X              7
#define IB_LINK_WIDTH_ENABLE_2X                    16
#define IB_LINK_WIDTH_ENABLE_1X_2X                 17
#define IB_LINK_WIDTH_ENABLE_2X_4X                 18
#define IB_LINK_WIDTH_ENABLE_1X_2X_4X              19
#define IB_LINK_WIDTH_ENABLE_2X_8X                 20
#define IB_LINK_WIDTH_ENABLE_1X_2X_8X              21
#define IB_LINK_WIDTH_ENABLE_2X_4X_8X              22
#define IB_LINK_WIDTH_ENABLE_1X_2X_4X_8X           23
#define IB_LINK_WIDTH_SET_LWS                      255
#define IB_LINK_SPEED_SUPPORTED_2                  1
#define IB_LINK_SPEED_SUPPORTED_2_5                3
#define IB_LINK_SPEED_SUPPORTED_2_10               5
#define IB_LINK_SPEED_SUPPORTED_2_5_10             7
#define IB_LINK_SPEED_ENABLE_2                     1
#define IB_LINK_SPEED_ENABLE_2_5                   3
#define IB_LINK_SPEED_ENABLE_2_10                  5
#define IB_LINK_SPEED_ENABLE_2_5_10                7
#define IB_LINK_SPEED_SET_LSS                      15
#define IB_LINK_SPEED_EXT_ACTIVE_NONE              0
#define IB_LINK_SPEED_EXT_ACTIVE_14                1
#define IB_LINK_SPEED_EXT_ACTIVE_25                2
#define IB_LINK_SPEED_EXT_ACTIVE_50                4
#define IB_LINK_SPEED_EXT_ACTIVE_100	           8
#define IB_LINK_SPEED_EXT_NONE                     0
#define IB_LINK_SPEED_EXT_FDR                      1
#define IB_LINK_SPEED_EXT_EDR                      2
#define IB_LINK_SPEED_EXT_HDR                      4
#define IB_LINK_SPEED_EXT_NDR                      8
#define IB_LINK_SPEED_EXT_DISABLE                  30
#define IB_LINK_SPEED_EXT_SET_LSES                 31

#define IB_VL_CAP_NO_CHANGE 0
#define IB_VL_CAP_0         1
#define IB_VL_CAP_0_1       2
#define IB_VL_CAP_0_3       3
#define IB_VL_CAP_0_7       4
#define IB_VL_CAP_0_14      5

#define IB_MCLASS_MAX 0xFF

#define IB_MAD_STATUS_SUCCESS           (0x0000)
#define IB_MAD_ATTR_PORT_INFO_EXT           (0x0033)
#define IB_MAD_ATTR_PORT_RCV_CON_CTRL       (0x0031)
#define IB_MAD_ATTR_PORT_RCV_ERR_DET        (0x0015)
#define IB_MAD_ATTR_PORT_XMIT_DIS_DET       (0x0016)
#define IB_MAD_ATTR_PORT_OP_RCV_COUNT       (0x0017)
#define IB_MAD_ATTR_FLOW_CTRL_COUNTER       (0x0018)
#define IB_MAD_ATTR_PORT_VL_OP_PKTS         (0x0019)
#define IB_MAD_ATTR_PORT_VL_OP_DATA         (0x001A)
#define IB_MAD_ATTR_VL_XMIT_FLOW_CTL_ERR    (0x001B)
#define IB_MAD_ATTR_PORT_VL_XMIT_WAIT       (0x001C)
#define IB_MAD_ATTR_EXT_SPEED_CNTRS         (0x001F)
#define IB_MAD_ATTR_FECN_RECV_SL            (0x0032)
#define IB_MAD_ATTR_BECN_RECV_SL            (0x0033)
#define IB_MAD_ATTR_PORT_XMIT_CON_CTRL      (0x0034)

#define IB_RMPP_VERSION 0

#define IB_SHCA_VENDOR_CLASS 0x0b
#define IB_SHCA_ATTR_CONFIG  0x0011
#define IB_SHCA_ATTR_UPGRADE 0x0012
#define VENDOR_SHCA_DATA_LEN 232
union ib_lid_t {
	uint32_t lid;
	struct _ib_lid_detail {
		uint16_t base_lid;
		uint16_t height_lid;
	} __packed detail;
} __packed;

struct ib_dr_lid_t {
	int cnt;
	uint8_t p[IB_SUBNET_PATH_HOPS_MAX];
	union ib_lid_t dr_slid;
	union ib_lid_t dr_dlid;
};
#endif

static inline uint8_t ib_portinfo_get_sup_max_lane_num(uint8_t link_width_supped)
{
	uint8_t lane = 0;

	switch (link_width_supped) {
	case IB_LINK_WIDTH_SUPPORTED_1X:
		lane = 1;
		break;
	case IB_LINK_WIDTH_SUPPORTED_1X_4X:
	case IB_LINK_WIDTH_SUPPORTED_1X_2X_4X:
		lane = 4;
		break;
	case IB_LINK_WIDTH_SUPPORTED_1X_4X_8X:
	case IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_8X:
		lane = 8;
		break;
	case IB_LINK_WIDTH_SUPPORTED_1X_4X_12X:
	case IB_LINK_WIDTH_SUPPORTED_1X_4X_8X_12X:
	case IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_12X:
	case IB_LINK_WIDTH_SUPPORTED_1X_2X_4X_8X_12X:
		lane = 12;
		break;
	case IB_LINK_WIDTH_SUPPORTED_1X_2X:
		lane = 2;
		break;
	default:
		lane = 0;
	}

	return lane;
}
#endif
