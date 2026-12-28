/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2023-2024 ARM Ltd.
 *
 * The values and structures in this file are from the Realm Management Monitor
 * specification (DEN0137) version 1.0-rel0:
 * https://developer.arm.com/documentation/den0137/1-0rel0/
 */

#ifndef __ASM_RMI_SMC_H
#define __ASM_RMI_SMC_H

#include <linux/arm-smccc.h>

#define SMC_RMI_CALL(func)				\
	ARM_SMCCC_CALL_VAL(ARM_SMCCC_FAST_CALL,		\
			   ARM_SMCCC_SMC_64,		\
			   ARM_SMCCC_OWNER_STANDARD,	\
			   (func))

#define SMC_RMI_VERSION			SMC_RMI_CALL(0x0150)
#define SMC_RMI_GRANULE_DELEGATE	SMC_RMI_CALL(0x0151)
#define SMC_RMI_GRANULE_UNDELEGATE	SMC_RMI_CALL(0x0152)
#define SMC_RMI_DATA_CREATE		SMC_RMI_CALL(0x0153)
#define SMC_RMI_DATA_CREATE_UNKNOWN	SMC_RMI_CALL(0x0154)
#define SMC_RMI_DATA_DESTROY		SMC_RMI_CALL(0x0155)

#define SMC_RMI_REALM_ACTIVATE		SMC_RMI_CALL(0x0157)
#define SMC_RMI_REALM_CREATE		SMC_RMI_CALL(0x0158)
#define SMC_RMI_REALM_DESTROY		SMC_RMI_CALL(0x0159)
#define SMC_RMI_REC_CREATE		SMC_RMI_CALL(0x015a)
#define SMC_RMI_REC_DESTROY		SMC_RMI_CALL(0x015b)
#define SMC_RMI_REC_ENTER		SMC_RMI_CALL(0x015c)
#define SMC_RMI_RTT_CREATE		SMC_RMI_CALL(0x015d)
#define SMC_RMI_RTT_DESTROY		SMC_RMI_CALL(0x015e)
#define SMC_RMI_RTT_MAP_UNPROTECTED	SMC_RMI_CALL(0x015f)

#define SMC_RMI_RTT_READ_ENTRY		SMC_RMI_CALL(0x0161)
#define SMC_RMI_RTT_UNMAP_UNPROTECTED	SMC_RMI_CALL(0x0162)

#define SMC_RMI_PSCI_COMPLETE		SMC_RMI_CALL(0x0164)
#define SMC_RMI_FEATURES		SMC_RMI_CALL(0x0165)
#define SMC_RMI_RTT_FOLD		SMC_RMI_CALL(0x0166)
#define SMC_RMI_REC_AUX_COUNT		SMC_RMI_CALL(0x0167)
#define SMC_RMI_RTT_INIT_RIPAS		SMC_RMI_CALL(0x0168)
#define SMC_RMI_RTT_SET_RIPAS		SMC_RMI_CALL(0x0169)

#ifdef CONFIG_HISI_CCA
#define SMC_RMI_HISI_EXT		SMC_RMI_CALL(0x018F)

enum hisi_ext_cmd {
#ifdef CONFIG_HISI_CCADA_HOST
	CCADA_SMMU_MAP = 0x20,
	CCADA_SMMU_PAGE_TABLE_CREATE,
	CCADA_SMMU_PAGE_TABLE_DESTROY,
	CCADA_SMMU_STE_WRITE,
	CCADA_SMMU_CONFIG,
	CCADA_SMMU_REG_RW,
	CCADA_SMMU_READ_PTE,
	CCADA_SMMU_SEND_CMDLIST,
	CCADA_SMMU_READ_EVENT,
	CCADA_DEV_INIT,
	CCADA_ROOT_DEV_DELEGATE,
	CCADA_DEV_DELEGATE,
	CCADA_DEV_ATTACH,
	CCADA_DEV_DETACH,
	CCADA_DEV_UNDELEGATE,
	CCADA_DEV_MAP,
	CCADA_DEV_UNMAP,
	CCADA_DEV_MMIO_RW,

	/* vSMMU / PSMMU: realm virtual SMMU and physical SMMU driver commands */
	CCADA_VSMMU_CREATE,
	CCADA_VSMMU_DESTROY,
	CCADA_VSMMU_FEATURES,
	CCADA_PSMMU_ACTIVATE,
	CCADA_PSMMU_DEACTIVATE,
	CCADA_PSMMU_READ_EVENT,
	CCADA_PSMMU_PTE_IOVA_TO_IPA,
	CCADA_PSMMU_MAP,
	CCADA_PSMMU_PAGE_TABLE_CREATE,
	CCADA_PSMMU_PAGE_TABLE_DESTROY,
	CCADA_PSMMU_STE_WRITE,
	CCADA_PSMMU_READ_PTE,
	CCADA_PSMMU_READ_GERROR,
	CCADA_RTT_ARCH_DEV_MAP,
#endif
	CCA_HISI_DELEGATE_RANGE = 0x50,
	CCA_HISI_UNDELEGATE_RANGE,
	CCA_HISI_BLOCK_DATA_CREATE,
	CCA_HISI_BLOCK_DATA_CREATE_UNKNOWN,
	CCA_HISI_DATA_DESTROY,
	CCA_HISI_SET_LOG_LEVEL = 0x60,
	CCA_HISI_SET_LOG_MODE,
	CCA_HISI_READ_LOG,

#ifdef CONFIG_HISI_CCA_UB
	CCADA_VUMMU_CREATE		= 0x70,
	CCADA_VUMMU_DESTROY,
	CCADA_VUMMU_FEATURES,
	CCADA_PUMMU_ACTIVATE,
	CCADA_PUMMU_DEACTIVATE,
	CCADA_PUMMU_READ_GERROR,
	CCADA_PUMMU_DRAIN_EVTQ,
	CCADA_PUMMU_CONFIG_KVTBL,
	CCADA_PUMMU_GET_REALM_CAPS,
	CCADA_VUMMU_PTE_IOVA_TO_IPA,
	CCADA_UB_DEV_DELEGATE,
	CCADA_UB_DEV_UNDELEGATE,
	CCADA_UB_DEV_DEV_ATTACH,
	CCADA_UB_DEV_DEV_DETACH,
#endif
};
#endif

#define RMI_ABI_MAJOR_VERSION	1
#define RMI_ABI_MINOR_VERSION	0

#define RMI_ABI_VERSION_GET_MAJOR(version) ((version) >> 16)
#define RMI_ABI_VERSION_GET_MINOR(version) ((version) & 0xFFFF)
#define RMI_ABI_VERSION(major, minor)      (((major) << 16) | (minor))

#define RMI_UNASSIGNED			0
#define RMI_ASSIGNED			1
#define RMI_TABLE			2
#ifdef CONFIG_HISI_CCADA_HOST
#define RMI_ASSIGNED_DEV		3
#endif

#define RMI_RETURN_STATUS(ret)		((ret) & 0xFF)
#define RMI_RETURN_INDEX(ret)		(((ret) >> 8) & 0xFF)

#define RMI_SUCCESS		0
#define RMI_ERROR_INPUT		1
#define RMI_ERROR_REALM		2
#define RMI_ERROR_REC		3
#define RMI_ERROR_RTT		4

#ifdef CONFIG_HISI_CCADA_HOST
#define RMI_ERROR_DEV_INFO	9
#define RMI_ERROR_DEV_ADDR	10
#define RMI_ERROR_DEV_EXISTS	11
#endif

enum rmi_ripas {
	RMI_EMPTY = 0,
	RMI_RAM = 1,
	RMI_DESTROYED = 2,
#ifdef CONFIG_HISI_CCADA_HOST
	RMI_DEV = 3,
#endif
};

#define RMI_NO_MEASURE_CONTENT	0
#define RMI_MEASURE_CONTENT	1

#define RMI_FEATURE_REGISTER_0_S2SZ		GENMASK(7, 0)
#define RMI_FEATURE_REGISTER_0_LPA2		BIT(8)
#define RMI_FEATURE_REGISTER_0_SVE_EN		BIT(9)
#define RMI_FEATURE_REGISTER_0_SVE_VL		GENMASK(13, 10)
#define RMI_FEATURE_REGISTER_0_NUM_BPS		GENMASK(19, 14)
#define RMI_FEATURE_REGISTER_0_NUM_WPS		GENMASK(25, 20)
#define RMI_FEATURE_REGISTER_0_PMU_EN		BIT(26)
#define RMI_FEATURE_REGISTER_0_PMU_NUM_CTRS	GENMASK(31, 27)
#define RMI_FEATURE_REGISTER_0_HASH_SHA_256	BIT(32)
#define RMI_FEATURE_REGISTER_0_HASH_SHA_512	BIT(33)
#define RMI_FEATURE_REGISTER_0_GICV3_NUM_LRS	GENMASK(37, 34)
#define RMI_FEATURE_REGISTER_0_MAX_RECS_ORDER	GENMASK(41, 38)
#define RMI_FEATURE_REGISTER_0_Reserved		GENMASK(63, 42)

#define RMI_REALM_PARAM_FLAG_LPA2		BIT(0)
#define RMI_REALM_PARAM_FLAG_SVE		BIT(1)
#define RMI_REALM_PARAM_FLAG_PMU		BIT(2)
#ifdef CONFIG_HISI_CCA
#define RMI_REALM_PARAM_FLAG_CCAL		BIT(3)
#endif

/*
 * Note many of these fields are smaller than u64 but all fields have u64
 * alignment, so use u64 to ensure correct alignment.
 */
struct realm_params {
	union { /* 0x0 */
		struct {
			u64 flags;
			u64 s2sz;
			u64 sve_vl;
			u64 num_bps;
			u64 num_wps;
			u64 pmu_num_ctrs;
			u64 hash_algo;
		};
		u8 padding0[0x400];
	};
	union { /* 0x400 */
		u8 rpv[64];
		u8 padding1[0x400];
	};
	union { /* 0x800 */
		struct {
			u64 vmid;
			u64 rtt_base;
			s64 rtt_level_start;
			u64 rtt_num_start;
		};
		u8 padding2[0x800];
	};
};

/*
 * The number of GPRs (starting from X0) that are
 * configured by the host when a REC is created.
 */
#define REC_CREATE_NR_GPRS		8

#define REC_PARAMS_FLAG_RUNNABLE	BIT_ULL(0)

#define REC_PARAMS_AUX_GRANULES		16

struct rec_params {
	union { /* 0x0 */
		u64 flags;
		u8 padding0[0x100];
	};
	union { /* 0x100 */
		u64 mpidr;
		u8 padding1[0x100];
	};
	union { /* 0x200 */
		u64 pc;
		u8 padding2[0x100];
	};
	union { /* 0x300 */
		u64 gprs[REC_CREATE_NR_GPRS];
		u8 padding3[0x500];
	};
	union { /* 0x800 */
		struct {
			u64 num_rec_aux;
			u64 aux[REC_PARAMS_AUX_GRANULES];
		};
		u8 padding4[0x800];
	};
};

#define REC_ENTER_FLAG_EMULATED_MMIO	BIT(0)
#define REC_ENTER_FLAG_INJECT_SEA	BIT(1)
#define REC_ENTER_FLAG_TRAP_WFI		BIT(2)
#define REC_ENTER_FLAG_TRAP_WFE		BIT(3)
#define REC_ENTER_FLAG_RIPAS_RESPONSE	BIT(4)

#define REC_RUN_GPRS			31
#define REC_MAX_GIC_NUM_LRS		16

struct rec_enter {
	union { /* 0x000 */
		u64 flags;
		u8 padding0[0x200];
	};
	union { /* 0x200 */
		u64 gprs[REC_RUN_GPRS];
		u8 padding1[0x100];
	};
	union { /* 0x300 */
		struct {
			u64 gicv3_hcr;
			u64 gicv3_lrs[REC_MAX_GIC_NUM_LRS];
		};
		u8 padding2[0x100];
	};
	union { /* 0x400 */
		u64 clidr_el1;
		u8 padding3[0x100];
	};
	u8 padding4[0x2e0];
	union { /* 0x7e0 */
		struct {
			u64 ub_phys_eid_lo;
			u64 ub_phys_eid_hi;
			u8 ub_is_realm;
		};
		u8 padding5[0x18];
	};
	union { /* 0x7f8 */
		struct {
			u16 dev_bdf;
			u16 vfio_dev;
		};
		u8 padding6[0x8];
	};
};

#define RMI_EXIT_SYNC			0x00
#define RMI_EXIT_IRQ			0x01
#define RMI_EXIT_FIQ			0x02
#define RMI_EXIT_PSCI			0x03
#define RMI_EXIT_RIPAS_CHANGE		0x04
#define RMI_EXIT_HOST_CALL		0x05
#define RMI_EXIT_SERROR			0x06
#ifdef CONFIG_HISI_CCADA_HOST
#define RMI_EXIT_DEV_VALIDATE		0xB
#define RMI_EXIT_DEV_START		0xC
#define RMI_EXIT_UB_DEV_RESOLVE		0xD
#endif

struct rec_exit {
	union { /* 0x000 */
		u8 exit_reason;
		u8 padding0[0x100];
	};
	union { /* 0x100 */
		struct {
			u64 esr;
			u64 far;
			u64 hpfar;
		};
		u8 padding1[0x100];
	};
	union { /* 0x200 */
		u64 gprs[REC_RUN_GPRS];
		u8 padding2[0x100];
	};
	union { /* 0x300 */
		struct {
			u64 gicv3_hcr;
			u64 gicv3_lrs[REC_MAX_GIC_NUM_LRS];
			u64 gicv3_misr;
			u64 gicv3_vmcr;
		};
		u8 padding3[0x100];
	};
	union { /* 0x400 */
		struct {
			u64 cntp_ctl;
			u64 cntp_cval;
			u64 cntv_ctl;
			u64 cntv_cval;
		};
		u8 padding4[0x100];
	};
	union { /* 0x500 */
		struct {
			u64 ripas_base;
			u64 ripas_top;
			u64 ripas_value;
		};
		u8 padding5[0x100];
	};
	union { /* 0x600 */
		u16 imm;
		u8 padding6[0x100];
	};
	union { /* 0x700 */
		struct {
			u8 pmu_ovf_status;
		};
		u8 padding7[0xd8];
	};
	struct { /* 0x7d8 */
			u64 ub_entity_eid_lo;
			u64 ub_entity_eid_hi;
			u64 ub_bi_eid_lo;
			u64 ub_bi_eid_hi;
	};
	union { /* 0x7f8 */
		struct {
			u16 guest_dev_bdf;
		};
		u8 padding8[0x8];
	};
};

struct rec_run {
	struct rec_enter enter;
	struct rec_exit exit;
};

#define RMI_VSMMU_NUM_IDR	7

struct RmiVsmmuFeatures {
	u64 aidr;
	u64 idr[RMI_VSMMU_NUM_IDR];
};

struct VsmmuCreateParams {
	u64 flags;
	u64 reg_base;
	u64 reg_top;
};

#define RMI_PSMMU_EVENT_HITS_MAX 64

struct rmi_psmmu_event_hits {
	u32 count;
	u32 _reserved;
	u64 rd_pa[RMI_PSMMU_EVENT_HITS_MAX];
};

#define RMI_PSMMU_FLAG_MSI BIT(0)
#define RMI_PSMMU_FLAG_ATS BIT(1)
#define RMI_PSMMU_FLAG_PRI BIT(2)

struct rmi_psmmu_params {
	u64 flags;
	u64 grr_addr;
	u64 grr_data;
	u64 eventq_addr;
	u64 eventq_data;
	u64 priq_addr;
	u64 priq_data;
	u64 strtab_dma;
	u64 l2_ste_ptr;
	u64 cdtab_dma;
	u64 l2_cd_ptr;
};

struct rmi_vummu_create_params {
	u64 flags;
	u64 reg_base;
	u64 reg_top;
};

#define RMI_PUMMU_KVTBL_CREATE 0
#define RMI_PUMMU_KVTBL_DELETE 1

#define RMI_PUMMU_FLAG_MSI BIT(0)
/* UB attach returns this status with x1 = required table bytes. */
#define RMI_UB_ATTACH_NEED_TABLE 9
#define RMI_UB_TECT_L2_BYTES SZ_16K

/**
 * struct rmi_ub_dev_attach_params - RMI UB device attach arguments and results
 * @eid: entity EID of the UB device
 * @rd: PA of the RD the device is attached to
 * @pummu: PA of the physical UMMU (pUMMU) backing the device
 * @bi_eid: EID of the UB bus instance the device belongs to
 * @table_pa: PA of the donated TECT L2 table, or 0 to query the size
 * @table_bytes: size of the donated table, or 0 to query the size
 * @required: out, bytes the RMM needs when it returns RMI_UB_ATTACH_NEED_TABLE
 * @accepted: out, bytes the RMM accepted, including on a later failure
 */
struct rmi_ub_dev_attach_params {
	unsigned long eid;
	unsigned long rd;
	unsigned long pummu;
	unsigned long bi_eid;
	phys_addr_t table_pa;
	size_t table_bytes;
	size_t required;
	size_t accepted;
};

struct rmi_pummu_params {
	u64 flags;
	u64 gerr_addr;
	u64 gerr_data;
	u64 eventq_addr;
	u64 eventq_data;
	u64 tect_base;
	u64 tect_base_cfg;
	u64 kv_tbl_base;
	u64 kv_tbl_cfg;
	u64 cam_tbl_base;
	u64 cam_tbl_cfg;
};

#define RMI_PUMMU_REALM_TECT_FMT_LINEAR 0
#define RMI_PUMMU_REALM_TECT_FMT_2LVL   1

struct rmi_pummu_realm_caps {
	u32 features;
	u32 mcmdq_log2size;
	u32 evtq_log2size;
	u32 tect_fmt;
	u32 tect_l1_slots;
};

#endif /* __ASM_RMI_SMC_H */
