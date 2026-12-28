// SPDX-License-Identifier: GPL-2.0-only

#include <linux/proc_fs.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/pci.h>
#include <linux/pci_regs.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/delay.h>
#include <linux/bitmap.h>
#include <linux/atomic.h>
#include <linux/kmod.h>
#include <linux/debugfs.h>
#include <net/devlink.h>
#include <linux/device.h>
#ifdef SHCA_SUPPORT_IOMMU_DTE
#include <linux/iommu.h>
#include <asm/processor.h>
#endif
#include "shca_driver.h"
#include "shca_ifc_hw.h"
#include "shca_ifc_fw.h"
#include "shca_drv_core_dev.h"
#include "shca_drv_core_devlink.h"
#include "shca_drv_core_health.h"
#include "shca_drv_core_irq.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_fw.h"
#include "shca_drv_core_fw_reset.h"
#include "shca_drv_core_inject_cases.h"
#include "shca_drv_core_events.h"
#include "shca_drv_core_pagealloc.h"
#include "shca_drv_core_tout.h"
#include "shca_drv_core_ifc.h"
#include "shca_drv_log.h"
#include "shca_drv_log_modinfo.h"
#include "shca_types.h"
#include "shca_drv_cq.h"
#include "shca_drv_core_cmd.h"
#include "shca_drv_core_register.h"
#include "shca_drv_core_ioctl.h"
#include "shca_drv_core_uar.h"
#include "shca_drv_core_pd.h"
#include "shca_drv_core_icm.h"
#include "shca_drv_traceid.h"
#include "shca_drv_inject.h"
#include "shca_drv_core_traceid.h"
#include "shca_version.h"
#include "shca_drv_core_dump.h"
#include "shca_drv_core_inject_debugfs.h"
#include "shca_drv_core_inject_reg.h"
#include "shca_drv_core_hugepage.h"
#include "shca_drv_core_hw_monitor.h"
#ifdef SHCA_SUPPORT_IOMMU_DTE
#include "shca_drv_core_set_dte.h"
#endif

BOOL g_cmd_checksum_disable = SHCA_TRUE;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(checksum_disable, g_cmd_checksum_disable, int, 0400);
MODULE_PARM_DESC(checksum_disable, "cmd checksum switch.  1 - checksum disable,0 - checksum enable. default 1");
#endif

#ifdef SHCA_SUPPORT_DEBUG
int g_icm_qp_specification = 0xff;
module_param_named(log2_qp_spec, g_icm_qp_specification, int, 0400);
MODULE_PARM_DESC(log2_qp_spec, "maximum number of qp that firmware supports. "
				"Valid range 12 - 18,default: 0xff (depends on firmware configuration)");

int g_icm_mr_specification = 0xff;
module_param_named(log2_mr_spec, g_icm_mr_specification, int, 0400);
MODULE_PARM_DESC(log2_mr_spec, "maximum number of mr that firmware supports. "
				"Valid range 13 - 24,default: 0xff (depends on firmware configuration)");

int g_icm_cq_specification = 0xff;
module_param_named(log2_cq_spec, g_icm_cq_specification, int, 0400);
MODULE_PARM_DESC(log2_cq_spec, "maximum number of cq that firmware supports. "
				"Valid range 4 - 19,default: 0xff (depends on firmware configuration)");

S32 g_icm_app_mode = 0x000000ff;
module_param_named(icm_app_mode, g_icm_app_mode, int, 0400);
MODULE_PARM_DESC(icm_app_mode, "icm_app_mode.  0 - MOD_GENERAL,1 - MOD_HPC, "
				"2 - MOD_ALL_FLASH. default 0xff - depends on firmware info");
#endif

S32 g_context_region_size = 4;
module_param_named(context_region_size, g_context_region_size, int, 0400);
MODULE_PARM_DESC(context_region_size, "Context Region size: 1=1/8, 2=1/4, 3=1/2，4=1default: 4 :full specification");

S32 g_pbl_region_size = 4;
module_param_named(pbl_region_size, g_pbl_region_size, int, 0400);
MODULE_PARM_DESC(pbl_region_size, "PBL Region size: 1=1/8, 2=1/4, 3=1/2，4=1, default: 4 :full specification");
#ifdef SHCA_SUPPORT_DEBUG
int g_recovery_ctrl;
module_param_named(recovery_control, g_recovery_ctrl, int, 0400);
MODULE_PARM_DESC(recovery_control, "recovery_control.\n"
					 "                bit 0 - recovery by swreset when running\n"
					 "                bit 1 - recovery by global reset when running\n"
					 "                default value: 0");
#else
int g_recovery_ctrl = 3;
module_param_named(recovery_control, g_recovery_ctrl, int, 0400);
MODULE_PARM_DESC(recovery_control, "recovery_control.\n"
					 "                bit 0 - recovery by swreset when running\n"
					 "                bit 1 - recovery by global reset when running\n"
					 "                default value: 3");

#endif

#ifdef SHCA_SUPPORT_INJECT
int g_reset_inject;
module_param_named(reset_inject, g_reset_inject, int, 0400);
MODULE_PARM_DESC(reset_inject, "reset_inject.  bit 0 - setup inject,bit 1 - teardown inject. default 0");
#endif

BOOL g_cmd_if_rev_check = SHCA_TRUE;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(cmd_rev_check, g_cmd_if_rev_check, int, 0400);
MODULE_PARM_DESC(cmd_rev_check, "cmd_rev_check. 0 - close cmd interface revision check, "
				"1 - open cmd interface revision check. default 1");
#endif

#ifdef SHCA_SUPPORT_IOMMU_DTE
#ifdef SHCA_SUPPORT_DEBUG
BOOL g_set_iommu_dte = SHCA_FALSE;
module_param_named(set_iommu_dte, g_set_iommu_dte, int, 0400);
MODULE_PARM_DESC(set_iommu_dte, "set_iommu_dte. 0 - do not set iommu dte for dummy pf, "
				"1 - set iommu dte for dummy pf. default 0");
#else
BOOL g_set_iommu_dte = SHCA_TRUE;
#endif
#endif

#ifdef CONFIG_X86
int g_pbl_mem_cache_mode;
module_param_named(pbl_mem_cache_mode, g_pbl_mem_cache_mode, int, 0400);
MODULE_PARM_DESC(pbl_mem_cache_mode, "pbl_mem_cache_mode. 0 - Cacheable, 1 - uc(UnCacheable). default 0");
#endif

int g_icm_qp_num = -1;
module_param_named(qp_num, g_icm_qp_num, int, 0400);
MODULE_PARM_DESC(qp_num, "maximum number of qp that firmware supports. "
				"Valid range 1024 - 262144,default: -1 (depends on firmware configuration)");

MODULE_AUTHOR("SHCA");
MODULE_DESCRIPTION("shca network adapters core driver");
MODULE_LICENSE("Dual BSD/GPL");
MODULE_VERSION(SHCA_VERSION);
MODULE_INFO(basedon, "Korg 6.0-rc4");
MODULE_INFO(commit_id, SHCA_COMMIT_ID);
MODULE_INFO(branch, SHCA_BRANCH);
MODULE_INFO(build_time, SHCA_BUILD_TIME);
MODULE_INFO(make_mode, SHCA_MAKE_MODE);
MODULE_INFO(build_mode, SHCA_BUILD_MODE);
MODULE_INFO(arch, SHCA_ARCH);
MODULE_INFO(os_version, SHCA_OS_VERSION);
MODULE_INFO(docker_id, SHCA_DOCKER_ID);

struct proc_dir_entry *g_drv_core_proc_dir;

#define DRV_CORE_PROC	"driver/shca_core"
#define UNKNOWN_STATE_STR	"unknown state"

const char *const SHCA_CHRDEV_NAME = "shca-ioctl";
struct shca_drv_core_chrdev shca_chrdev;

#define SHCA_DEFAULT_PROF 2
STATIC U32 prof_sel = SHCA_DEFAULT_PROF;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(prof_sel, prof_sel, uint, 0444);
MODULE_PARM_DESC(prof_sel, "profile selector. Valid range 0 - 3");
#endif

#define DRV_CORE_WAIT_TIME_PER_LOOP	1000
extern void shca_drv_log_debugfs_init(void);

STATIC struct shca_profile profile[] = {
	[0] = {
		.mask = 0,
	},
	[1] = {
		.mask = 0,
		.log_max_qp = 12,
	},
	[2] = {
		.mask		= SHCA_PROF_MASK_MR_CACHE,
		.mr_cache[0]	= {
			.limit	= 750
		},
		.mr_cache[1]	= {
			.limit	= 750
		},
		.mr_cache[2]	= {
			.limit	= 250
		},
		.mr_cache[3]	= {
			.limit	= 250
		},
		.mr_cache[4]	= {
			.limit	= 250
		},
		.mr_cache[5]	= {
			.limit	= 250
		},
		.mr_cache[6]	= {
			.limit	= 250
		},
		.mr_cache[7]	= {
			.limit	= 250
		},
		.mr_cache[8]	= {
			.limit	= 250
		},
		.mr_cache[9]	= {
			.limit	= 250
		},
		.mr_cache[10]	= {
			.limit	= 250
		},
		.mr_cache[11]	= {
			.limit	= 250
		},
		.mr_cache[12]	= {
			.limit	= 32
		},
		.mr_cache[13]	= {
			.limit	= 16
		},
		.mr_cache[14]	= {
			.limit	= 8
		},
		.mr_cache[15]	= {
			.limit	= 4
		},
	},
	[3] = {
		.mask		= SHCA_PROF_MASK_MR_CACHE,
		.mr_cache[0]	= {
			.limit	= 750
		},
		.mr_cache[1]	= {
			.limit	= 750
		},
		.mr_cache[2]	= {
			.limit	= 250
		},
		.mr_cache[3]	= {
			.limit	= 250
		},
		.mr_cache[4]	= {
			.limit	= 250
		},
		.mr_cache[5]	= {
			.limit	= 250
		},
		.mr_cache[6]	= {
			.limit	= 250
		},
		.mr_cache[7]	= {
			.limit	= 250
		},
		.mr_cache[8]	= {
			.limit	= 250
		},
		.mr_cache[9]	= {
			.limit	= 250
		},
		.mr_cache[10]	= {
			.limit	= 250
		},
		.mr_cache[11]	= {
			.limit	= 250
		},
		.mr_cache[12]	= {
			.limit	= 32
		},
		.mr_cache[13]	= {
			.limit	= 16
		},
		.mr_cache[14]	= {
			.limit	= 8
		},
		.mr_cache[15]	= {
			.limit	= 4
		},
		.mr_cache[16]	= {
			.limit	= 4
		},
		.mr_cache[17]	= {
			.limit	= 4
		},
		.mr_cache[18]	= {
			.limit	= 4
		},
		.mr_cache[19]	= {
			.limit	= 2
		},
		.mr_cache[20]	= {
			.limit	= 2
		},
	},
};

STATIC S32 drv_core_wait_fw_init(struct shca_core_dev *dev,
	U32 max_wait, U32 warn_time)
{
	ULong warn = jiffies + msecs_to_jiffies(warn_time);
	ULong end = jiffies + msecs_to_jiffies(max_wait);
	U8 fw_initializing;
	S32 ret = 0;

	do {
		fw_initializing = drv_core_read_fw_state(dev);
		if (fw_initializing == SHCA_FW_FSM_WAIT)
			break;

		if (time_after(jiffies, end) ||
				test_and_clear_bit(SHCA_INTERFACE_STATE_BREAK_FW_INIT, &dev->ifc_state)) {
			ret = -EBUSY;
			break;
		}

		if (warn_time && time_after(jiffies, warn)) {
			LOG_DEV_WARN(DEV_BDF(dev), "Waiting for FW initializing, timeout abort in %ds-FW state 0x%x(%s)\n",
				jiffies_to_msecs(end - warn)/1000, fw_initializing,
							drv_core_fw_run_state_to_str(fw_initializing));
			warn = jiffies + msecs_to_jiffies(warn_time);
		}

		msleep(dev->timeouts->timeout[SHCA_TO_FW_PRE_INIT_WAIT_MS]);
	} while (SHCA_TRUE);

	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "Firmware over %u ms in %s state, aborting\n",
									max_wait, drv_core_fw_run_state_to_str(fw_initializing));
	}
	return ret;
}

STATIC void drv_core_set_driver_version(struct shca_core_dev *dev)
{
	struct shca_ifc_set_driver_version_in set_driver_version_in;
	struct shca_ifc_set_driver_version_out set_driver_version_out;
	S32 in_size = sizeof(set_driver_version_in);
	S32 out_size = sizeof(set_driver_version_out);

	memset(&set_driver_version_in, 0, sizeof(set_driver_version_in));
	memset(&set_driver_version_out, 0, sizeof(set_driver_version_out));

	if (!SHCA_CAP_GEN(dev, driver_version))
		return;

	drv_core_trace_id_build();

	memset(&set_driver_version_in, 0, sizeof(set_driver_version_in));
	set_driver_version_in.in_header.opcode = SHCA_CMD_OP_SET_DRIVER_VERSION;
	snprintf(set_driver_version_in.driver_version,
		SHCA_DRIVER_VERSION_SIZE,
		"Linux,%s,%s", KBUILD_MODNAME, SHCA_CORE_DRIVER_VERSION);

	shca_drv_core_cmd_exec(dev, &set_driver_version_in, in_size,
						&set_driver_version_out, out_size);

	drv_trace_id_clear();
}

#ifdef SHCA_SUPPORT_IOMMU_DTE
STATIC INLINE BOOL _ido_iommu_config_enable(struct shca_core_dev *cdev)
{
	BOOL ret = SHCA_FALSE;

	if (!cdev->ido_enable) {
		LOG_DEV_DEBUG(DEV_BDF(cdev), "ido is disabled by firmware\n");
		goto out;
	}
	if (!g_set_iommu_dte) {
		LOG_DEV_WARN(DEV_BDF(cdev), "the parameter set_iommu_dte has not been set\n");
		goto out;
	}
	ret = SHCA_TRUE;
out:
	return ret;
}

STATIC INLINE BOOL _ido_iommu_config_support(struct shca_core_dev *cdev)
{
	BOOL ret = SHCA_FALSE;
	struct iommu_domain *domain;

#ifdef HAVE_DEVICE_IOMMU_MEMBERS
	if (!cdev->dev->iommu) {
		LOG_DEV_ERROR(DEV_BDF(cdev), "No iommu device attached\n");
		goto out;
	}
	if (!cdev->dev->iommu_group) {
		LOG_DEV_ERROR(DEV_BDF(cdev), "iommu group is NULL\n");
		goto out;
	}
	domain = iommu_get_domain_for_dev(cdev->dev);
	if (!domain || domain->type != IOMMU_DOMAIN_IDENTITY) {
		LOG_DEV_ERROR(DEV_BDF(cdev), "iommu is not in PT mode\n");
		goto out;
	}

	ret = SHCA_TRUE;
#else
	struct iommu_group *group = NULL;
	group = iommu_group_get(cdev->dev);
	if (!group) {
		LOG_DEV_ERROR(DEV_BDF(cdev), "iommu group is NULL\n");
		goto out;
	}

	domain = iommu_get_domain_for_dev(cdev->dev);
	if (!domain) {
		LOG_DEV_ERROR(DEV_BDF(cdev), "No iommu device attached\n");
		goto out_put_group;
	}

	if (domain->type != IOMMU_DOMAIN_IDENTITY) {
		LOG_DEV_ERROR(DEV_BDF(cdev), "iommu is not in PT mode\n");
		goto out_put_group;
	}

	ret = SHCA_TRUE;

out_put_group:
	iommu_group_put(group);
#endif

out:
	return ret;
}
STATIC INLINE S32 drv_core_set_iommu_dte(struct shca_core_dev *cdev)
{
	S32 ret = 0;
	if (_ido_iommu_config_enable(cdev) == SHCA_FALSE) {
		goto out;
	}
	if (_ido_iommu_config_support(cdev) == SHCA_FALSE) {
		ret = -EINVAL;
		goto out;
	}
	ret = drv_core_set_dte(cdev->dev);
	if (!ret) {
		cdev->set_iommu_dte = SHCA_TRUE;
		LOG_DEV_DEBUG(DEV_BDF(cdev), "set PF1 iommu dte success\n");
	}
out:
	return ret;
}

STATIC INLINE void drv_core_clear_iommu_dte(struct shca_core_dev *cdev)
{
	if (cdev->set_iommu_dte) {
		drv_core_clear_dte(cdev->dev);
		cdev->set_iommu_dte = SHCA_FALSE;
	}
}
#endif

S32 drv_core_enable_hca(struct shca_core_dev *dev)
{
	struct shca_ifc_enable_hca_in enable_hca_in;
	struct shca_ifc_enable_hca_out enable_hca_out;
	S32 in_size = sizeof(enable_hca_in);
	S32 out_size = sizeof(enable_hca_out);
	S32 ret;

	memset(&enable_hca_in, 0, sizeof(enable_hca_in));
	memset(&enable_hca_out, 0, sizeof(enable_hca_out));

	drv_core_trace_id_build();

	enable_hca_in.in_header.opcode = SHCA_CMD_OP_ENABLE_HCA;
	ret = shca_drv_core_cmd_exec(dev, &enable_hca_in, in_size, &enable_hca_out, out_size);

	drv_trace_id_clear();

	return ret;
}

S32 drv_core_disable_hca(struct shca_core_dev *dev)
{
	struct shca_ifc_disable_hca_in disable_hca_in;
	struct shca_ifc_disable_hca_out disable_hca_out;
	S32 in_size = sizeof(disable_hca_in);
	S32 out_size = sizeof(disable_hca_out);
	S32 ret;

	memset(&disable_hca_in, 0, sizeof(disable_hca_in));
	memset(&disable_hca_out, 0, sizeof(disable_hca_out));

	drv_core_trace_id_build();

	disable_hca_in.in_header.opcode = SHCA_CMD_OP_DISABLE_HCA;
	ret = shca_drv_core_cmd_exec(dev, &disable_hca_in, in_size,
								&disable_hca_out, out_size);

	drv_trace_id_clear();

	return ret;
}

STATIC S32 drv_core_init_once(struct shca_core_dev *dev)
{
	S32 ret = 0;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core init once\n");

	ret = drv_core_eq_table_init(dev);
	if (ret)
		goto out;

	ret = drv_core_events_init(dev);
	if (ret)
		goto err_eq_cleanup;

	drv_core_cq_debugfs_init(dev);
	drv_core_rsc_cnt_debugfs_init(dev);

#ifdef SHCA_SUPPORT_INJECT
	drv_core_inject_create_debugfs_files(dev);
#endif

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core init once end\n");

	goto out;

err_eq_cleanup:
	drv_core_eq_table_cleanup(dev);

out:
	return ret;
}

STATIC void drv_core_cleanup_once(struct shca_core_dev *dev)
{
#ifdef SHCA_SUPPORT_INJECT
	drv_core_inject_clean_debug_files(dev);
#endif
	drv_core_cq_debugfs_cleanup(dev);

	drv_core_events_cleanup(dev);
	drv_core_eq_table_cleanup(dev);
}

VOID drv_core_set_recovery_ctrl(struct shca_core_dev *dev)
{
	dev->recovery_ctrl = g_recovery_ctrl;

	dev->feature_support.val = (SHCA_LE_32_TO_HOST(ioread32(&dev->pci_bar_reg->feature_support.val)));
	if (dev->feature_support.feature_support_swreset == 1)
		dev->recovery_ctrl |= RECOVERY_BY_SWRESET_WHEN_RUNNING;

	if (dev->feature_support.feature_support_global_reset == 1)
		dev->recovery_ctrl |= RECOVERY_BY_GLOBAL_RESET_WHEN_RUNNING;

	LOG_DEV_DEBUG(DEV_BDF(dev), "recovery_ctrl:0x%04x\n", dev->recovery_ctrl);
}

static inline void get_general_cap_print(struct shca_core_dev *core_dev)
{
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "general capbilities:\n"
			"num_eqs:%u. num_ports:%u. num_aeqs:%u. num_ceqs:%u. log_max_qp:%u. log_max_qp_sz:%u."
			"max_wqe_sz_rq:%u. log_max_cq:%u.\n"
			"log_max_srq:%u. core_dump_size:%u. port_type:%u. log_max_msg:%u. app_mode:%u.\n",
			core_dev->caps[0]->cap_cur.cap_general.num_eqs,
			core_dev->caps[0]->cap_cur.cap_general.num_ports,
			core_dev->caps[0]->cap_cur.cap_general.num_aeqs,
			core_dev->caps[0]->cap_cur.cap_general.num_ceqs,
			core_dev->caps[0]->cap_cur.cap_general.log_max_qp,
			core_dev->caps[0]->cap_cur.cap_general.log_max_qp_sz,
			core_dev->caps[0]->cap_cur.cap_general.max_wqe_sz_rq,
			core_dev->caps[0]->cap_cur.cap_general.log_max_cq,
			core_dev->caps[0]->cap_cur.cap_general.log_max_srq,
			core_dev->caps[0]->cap_cur.cap_general.core_dump_size,
			core_dev->caps[0]->cap_cur.cap_general.port_type,
			core_dev->caps[0]->cap_cur.cap_general.log_max_msg,
			core_dev->caps[0]->cap_cur.cap_general.app_mode);
}

static inline void get_atomic_cap_print(struct shca_core_dev *core_dev)
{
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "atomic capbilities:\n"
			"atomic_req_8B_endianness_mod:%u atomic_operations:%u atomic_size_qp:%u\n",
			core_dev->caps[2]->cap_cur.cap_atomic.atomic_req_8B_endianness_mod,
			core_dev->caps[2]->cap_cur.cap_atomic.atomic_operations,
			core_dev->caps[2]->cap_cur.cap_atomic.atomic_size_qp);
}

STATIC S32 drv_core_cleanup_reset(struct shca_core_dev *dev)
{
	S32 ret = SHCA_FW_RESET_OK;
#ifdef SHCA_SUPPORT_SIM
	(void)dev;
#else
	S32 fatal_error = 0;

	mutex_lock(&dev->ifc_state_mutex);
	dev->state = SHCA_DEVICE_STATE_INTERNAL_ERROR;
	fatal_error = drv_core_health_check_fatal_sensors(dev);
	if (fatal_error != -SHCA_SENSOR_PCI_COMM_ERR &&
		fatal_error != -SHCA_SENSOR_PCI_ERR) {
		ret = drv_core_hca_swreset(dev);
		drv_core_set_and_clear_drop_stop(dev);
	}
	mutex_unlock(&dev->ifc_state_mutex);

	drv_core_cmd_flush(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "cmd flush finished\n");
	drv_core_notifier_call_chain(dev->priv.events, SHCA_EVENT_TYPE_SYSTEM_ERROR, (void *)1);

#endif
	return ret;
}

STATIC S32 drv_core_function_setup(struct shca_core_dev *dev, U64 timeout)
{
	U8 fw_initializing;
	S32 ret = 0;
	U64 timeout_fw_init;

	INJECT_START(dev, dev->priv.fw_reset->inject_setup.inject_name, &fw_initializing);
	fw_initializing = drv_core_read_fw_state(dev);
	INJECT_END;
	if (likely(fw_initializing != SHCA_FW_FSM_DISCONNECT)) {
		drv_core_set_recovery_ctrl(dev);
	}
	if (fw_initializing != SHCA_FW_FSM_WAIT && fw_initializing != SHCA_FW_FSM_UNINITIAL) {
		#ifndef SHCA_SUPPORT_SIM
		LOG_DEV_WARN(DEV_BDF(dev), "fw state is %s, do swreset\n", drv_core_fw_run_state_to_str(fw_initializing));
		drv_core_set_error_state(dev);
		drv_core_hca_swreset(dev);
		drv_core_set_and_clear_drop_stop(dev);
		dev->state = SHCA_DEVICE_STATE_UP;
		#else
		LOG_DEV_WARN(DEV_BDF(dev), "fw state is %s\n", drv_core_fw_run_state_to_str(fw_initializing));
		#endif
	}

	ret = drv_core_wait_fw_init(dev, timeout,
				drv_core_tout_ms(dev, SHCA_TO_FW_PRE_INIT_WARN_MESSAGE_INTERVAL_MS));
	if (ret)
		goto out;
	LOG_DEV_INFO(DEV_BDF(dev), "Firmware version:%u.%u.%u.%u\n", drv_core_get_fw_rev_major(dev),
			drv_core_get_fw_rev_minor(dev), drv_core_get_fw_rev_subminor(dev), drv_core_get_fw_rev_build_num(dev));
	drv_core_set_recovery_ctrl(dev);

	LOG_DEV_INFO(DEV_BDF(dev), "cmdq_depth:0x%08x, cmdq_width:0x%08x, cmdq_depth_width addr:%p\n",
			drv_core_read_cmdq_depth(dev), drv_core_read_cmdq_width(dev),
			&dev->pci_bar_reg->cmdq_depth_stride);

	ret = drv_core_cmd_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "Failed initializing command interface, aborting, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	drv_core_tout_query_iseg(dev);

	timeout_fw_init = drv_core_tout_ms(dev, SHCA_TO_FW_INIT_MS);
	ret = drv_core_wait_fw_init(dev, timeout_fw_init, 0);
	if (ret)
		goto err_cmd_cleanup;

	drv_core_cmd_set_state(dev, SHCA_CMDIF_STATE_UP);

	drv_core_start_drv_heartbeat(dev);

	ret = drv_core_enable_hca(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "enable hca failed\n");
		goto stop_heartbeat_health_poll;
	}

	ret = drv_core_tout_query_dtor(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "read timeout cfg failed\n");
		goto err_disable_hca;
	}

	ret = drv_core_set_hca_cap(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "set hca cap failed\n");
		goto err_disable_hca;
	}
	get_general_cap_print(dev);
	get_atomic_cap_print(dev);

	ret = shca_drv_core_query_fw_cacheline_cfg(dev, &dev->priv.cache_line_cfg);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "get cacheline cfg failed\n");
		goto err_disable_hca;
	}

	ret = drv_core_query_fw_page_region_mode(dev, &dev->priv.ctx_region_mode, &dev->priv.pbl_region_mode);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "get ctx region or pbl region cfg failed\n");
		goto err_disable_hca;
	}

	///< drv_core_hugetlb_init(dev);

	ret = drv_core_icm_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init icm failed\n");
		goto err_hugetlb_uninit;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "set driver version\n");
	drv_core_set_driver_version(dev);

	ret = drv_core_cmd_init_hca(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init hca failed\n");
		goto err_icm_exit;
	}

	dev->fw_dump = drv_core_fw_dump_create(dev);
	if (dev->fw_dump == NULL) {
		LOG_DEV_ERROR(DEV_BDF(dev), "create fw dump failed\n");
		ret = -ENOMEM;
		goto err_teardown_hca;
	}

	ret = drv_core_query_hca_caps(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "query hca cap failed\n");
		goto err_fw_dump_cleanup;
	}

	get_general_cap_print(dev);
	get_atomic_cap_print(dev);

	ret = drv_core_query_board_id(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "query board id failed\n");
		goto err_fw_dump_cleanup;
	}

	#ifdef SHCA_SUPPORT_IOMMU_DTE
	ret = drv_core_query_fw_ido_enable(dev, &dev->ido_enable);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "query ido cfg failed\n");
		goto err_fw_dump_cleanup;
	}
	#endif

	ret = drv_core_query_fw_ceqe_mode(dev, &dev->ceqe_mode);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "query ceqe mode failed\n");
		goto err_fw_dump_cleanup;
	}
	LOG_DEV_DEBUG(DEV_BDF(dev), "function setup success\n");

	goto out;

err_fw_dump_cleanup:
	drv_core_fw_dump_destroy(dev);
err_teardown_hca:
	drv_core_cmd_teardown_hca(dev);
err_icm_exit:
	drv_core_icm_exit(dev);
err_hugetlb_uninit:
///< drv_core_hugetlb_uninit(dev);
err_disable_hca:
	drv_core_disable_hca(dev);
stop_heartbeat_health_poll:
	drv_core_stop_drv_heartbeat(dev);
err_cmd_cleanup:
	drv_core_cmd_set_state(dev, SHCA_CMDIF_STATE_DOWN);
	drv_core_cmd_cleanup(dev);

out:
	return ret;
}

STATIC S32 drv_core_function_teardown(struct shca_core_dev *dev)
{
	S32 ret = 0;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core function teardown\n");
	ret = drv_core_cmd_teardown_hca(dev);
	if (ret)
		LOG_DEV_ERROR(DEV_BDF(dev), "teardown hca failed\n");

	drv_core_icm_exit(dev);
	drv_core_hugetlb_uninit(dev);
	drv_core_fw_dump_destroy(dev);
	drv_core_disable_hca(dev);

	drv_core_stop_drv_heartbeat(dev);

	drv_core_cmd_set_state(dev, SHCA_CMDIF_STATE_DOWN);
	drv_core_cmd_cleanup(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core function teardown end\n");
	return ret;
}

STATIC S32 drv_core_load(struct shca_core_dev *dev)
{
	S32 ret;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv_core_load\n");

	ret = shca_drv_core_pd_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc pd failed\n");
		goto out;
	}

	ret = shca_drv_core_uar_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc uar failed\n");
		goto err_uar_init;
	}

	dev->priv.uar = shca_drv_core_uar_page_get(dev);
	if (IS_ERR(dev->priv.uar)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc uar page failed\n");
		ret = PTR_ERR(dev->priv.uar);
		goto err_uar_page_init;
	}

	drv_core_events_start(dev);
	drv_core_pagealloc_start(dev);

	ret = drv_core_irqs_create_init(dev);
	if (ret)
		goto err_irq_create_init;

	ret = drv_core_eq_table_create(dev);
	if (ret)
		goto err_eq_table;

	drv_core_fw_reset_events_start(dev);
	drv_core_hw_monitor_start(dev);

	ret = drv_core_fw_dump_init(dev->fw_dump);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init fw dump failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_fw_dump_init;
	}

	register_pcie_dev_attr_group(dev->pdev);

	#ifdef SHCA_SUPPORT_IOMMU_DTE
	ret = drv_core_set_iommu_dte(dev);
	if (ret)
		goto err_immo_dte;
	#endif
	LOG_DEV_DEBUG(DEV_BDF(dev), "drv_core_load end\n");
	goto out;

#ifdef SHCA_SUPPORT_IOMMU_DTE
err_immo_dte:
	drv_core_fw_dump_cleanup(dev->fw_dump);
#endif
err_fw_dump_init:
	drv_core_hw_monitor_stop(dev);
	drv_core_fw_reset_events_stop(dev);
	drv_core_eq_table_destroy(dev);
err_eq_table:
	drv_core_irqs_init_destory(dev);
err_irq_create_init:
	drv_core_pagealloc_stop(dev);
	drv_core_events_stop(dev);
	shca_drv_core_uar_page_put(dev, dev->priv.uar);
err_uar_page_init:
	shca_drv_core_uar_uninit(dev);
err_uar_init:
	shca_drv_core_pd_uninit(dev);
out:
	return ret;
}

STATIC void drv_core_unload(struct shca_core_dev *dev)
{
	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv_core_unload\n");
	unregister_pcie_dev_attr_group(dev->pdev);
	drv_core_hw_monitor_stop(dev);
	drv_core_fw_reset_events_stop(dev);
	#ifdef SHCA_SUPPORT_IOMMU_DTE
	drv_core_clear_iommu_dte(dev);
	#endif
	drv_core_fw_dump_cleanup(dev->fw_dump);
	drv_core_eq_table_destroy(dev);
	drv_core_irqs_init_destory(dev);
	drv_core_pagealloc_stop(dev);
	drv_core_events_stop(dev);
	shca_drv_core_uar_page_put(dev, dev->priv.uar);
	shca_drv_core_uar_uninit(dev);
	shca_drv_core_pd_uninit(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "drv_core_unload end\n");
}

S32 drv_core_load_one(struct shca_core_dev *dev, BOOL recovery)
{
	S32 ret = 0;
	U64 timeout;

	mutex_lock(&dev->ifc_state_mutex);

	if (pci_channel_offline(dev->pdev)) {
		LOG_DEV_WARN(DEV_BDF(dev), "pci channel offline, NOP\n");
		goto out;
	}

	if (test_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state)) {
		LOG_DEV_WARN(DEV_BDF(dev), "interface is up, NOP\n");
		goto out;
	}

	dev->state = SHCA_DEVICE_STATE_UP;
	if (test_bit(SHCA_INTERFACE_STATE_BREAK_FW_INIT, &dev->ifc_state)) {
		LOG_DEV_WARN(DEV_BDF(dev), "device is being removed, stop load\n");
		ret = ENODEV;
		goto out;
	}

	if (recovery)
		timeout = drv_core_tout_ms(dev, SHCA_TO_FW_PRE_INIT_ON_RECOVERY_TIMEOUT_MS);
	else
		timeout = drv_core_tout_ms(dev, SHCA_TO_FW_PRE_INIT_TIMEOUT_MS);

	ret = drv_core_function_setup(dev, timeout);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "drv_core_function_setup failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_function;
	}

	ret = drv_core_load(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "drv_core_load failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_load;
	}

	set_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state);

	LOG_DEV_DEBUG(DEV_BDF(dev), "attach auxiliary dev at drv core load one\n");
	ret = drv_core_attach_auxiliary_dev(dev);
	if (ret)
		goto err_attach;
	drv_core_start_health_poll(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "%s success\n", __func__);

	goto out;

err_attach:
	clear_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state);
	drv_core_unload(dev);
err_load:
	drv_core_function_teardown(dev);
err_function:
	dev->state = SHCA_DEVICE_STATE_INTERNAL_ERROR;
out:
	mutex_unlock(&dev->ifc_state_mutex);

	return ret;
}

void drv_core_unload_one(struct shca_core_dev *dev)
{
	LOG_DEV_DEBUG(DEV_BDF(dev), "starting unload one, detach auxiliary dev\n");
	mutex_lock(&dev->ifc_state_mutex);
	drv_core_detach_auxiliary_dev(dev);

	if (!test_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state)) {
		LOG_DEV_WARN(DEV_BDF(dev), "interface is down, NOP\n");
		goto out;
	}
	clear_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state);

	drv_core_unload(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "unload one, starting teardown\n");
	drv_core_function_teardown(dev);
	drv_core_stop_health_poll(dev, SHCA_TRUE);

out:
	LOG_DEV_DEBUG(DEV_BDF(dev), "unload one end\n");
	mutex_unlock(&dev->ifc_state_mutex);
}

S32 drv_core_init_one(struct shca_core_dev *dev)
{
	struct devlink *devl = priv_to_devlink(dev);
	S32 ret = 0;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core init one\n");

	mutex_lock(&dev->ifc_state_mutex);
	dev->drv_stage = CORE_DRV_STAGE_PROBING;
	dev->state = SHCA_DEVICE_STATE_UP;

	ret = drv_core_fw_reset_init(dev);
	if (ret)
		goto err_fw_reset_init;

#ifdef SHCA_SUPPORT_INJECT
	drv_core_set_reset_inject(dev);
#endif

	ret = drv_core_function_setup(dev, drv_core_tout_ms(dev, SHCA_TO_FW_PRE_INIT_TIMEOUT_MS));
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "drv_core_function_setup failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_function;
	}

	ret = drv_core_init_once(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "drv_core_init_once failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_function_teardown;
	}

	ret = drv_core_load(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "drv_core_load failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_load;
	}

	set_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state);
	ret = drv_core_devlink_register(devl, dev->dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "devlink register failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_devlink_reg;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "register aux dev at drv core init one\n");
	ret = drv_core_register_auxiliary_dev(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "register auxiliary device failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_register;
	}

	ret = drv_core_dev_list_add(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "core dev add dev list failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_register_aux;
	}
	dev->drv_stage = CORE_DRV_STAGE_RUNNING;
	drv_core_start_health_poll(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core init one end\n");
	goto out;

err_register_aux:
	drv_core_unregister_auxiliary_dev(dev);
err_register:
	drv_core_devlink_unregister(devl);
err_devlink_reg:
	clear_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state);
	drv_core_unload(dev);
err_load:
	drv_core_cleanup_once(dev);
err_function_teardown:
	drv_core_function_teardown(dev);
err_function:
	drv_core_fw_reset_cleanup(dev);
err_fw_reset_init:
	dev->state = SHCA_DEVICE_STATE_INTERNAL_ERROR;
out:
	mutex_unlock(&dev->ifc_state_mutex);

	return ret;
}

void drv_core_uninit_one(struct shca_core_dev *dev)
{
	struct devlink *devl = priv_to_devlink(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting %s\n", __func__);

	mutex_lock(&dev->ifc_state_mutex);

	dev->drv_stage = CORE_DRV_STAGE_REMOVING;
	drv_core_dev_list_del(dev);
	drv_core_unregister_auxiliary_dev(dev);

	drv_core_devlink_unregister(devl);
	if (!test_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state)) {
		LOG_DEV_WARN(DEV_BDF(dev), "interface is down, NOP\n");
		drv_core_cleanup_once(dev);
		goto out;
	}

	clear_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state);
	drv_core_unload(dev);
	drv_core_cleanup_once(dev);

	drv_core_function_teardown(dev);
	drv_core_stop_health_poll(dev, SHCA_TRUE);

	LOG_DEV_DEBUG(DEV_BDF(dev), "%s function teardown end\n", __func__);
out:
	drv_core_fw_reset_cleanup(dev);
	mutex_unlock(&dev->ifc_state_mutex);
}

STATIC const S32 capability_types[] = {
	SHCA_CAP_GENERAL,
	SHCA_CAP_DEBUG,
	SHCA_CAP_ATOMIC,
};

STATIC void drv_core_caps_free(struct shca_core_dev *dev)
{
	S32 type;
	U32 i;

	for (i = 0; i < ARRAY_SIZE(capability_types); i++) {
		type = capability_types[i];
		kfree(dev->caps[type]);
	}
}

STATIC S32 drv_core_caps_alloc(struct shca_core_dev *dev)
{
	struct shca_cap *cap = NULL;
	S32 cap_type;
	U32 i;
	S32 ret = 0;

	for (i = 0; i < ARRAY_SIZE(capability_types); i++) {
		cap = kzalloc(sizeof(*cap), GFP_KERNEL);
		if (!cap) {
			LOG_DEV_ERROR(DEV_BDF(dev), "alloc cap memory failed\n");
			ret = -ENOMEM;
			drv_core_caps_free(dev);
			goto out;
		}
		cap_type = capability_types[i];
		dev->caps[cap_type] = cap;
	}
out:
	return ret;
}

S32 drv_core_dev_init(struct shca_core_dev *dev, S32 profile_idx)
{
	struct shca_core_priv *priv = &dev->priv;
	S32 ret = 0;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core dev init\n");

	memcpy(&dev->profile, &profile[profile_idx], sizeof(dev->profile));
	init_rwsem(&dev->internal_error_sem);
	mutex_init(&dev->ifc_state_mutex);
	mutex_init(&priv->alloc_mutex);
	mutex_init(&priv->pgdir_mutex);
	INIT_LIST_HEAD(&priv->pgdir_list);
	mutex_init(&priv->fwb_regs.reg_head.lock);
	mutex_init(&priv->fwb_regs.wc_head.lock);
	sema_init(&dev->ioctl_sem, SHCA_MAX_IOCTL_CMDS);
	INIT_LIST_HEAD(&priv->fwb_regs.reg_head.list);
	INIT_LIST_HEAD(&priv->fwb_regs.wc_head.list);
	mutex_init(&priv->rsc_cnt_mutex);
	atomic_set(&priv->cq_exception_cnt, 0);
	priv->numa_node = dev_to_node(&dev->pdev->dev);

	priv->dbg_root = shca_debugfs_create_dir(dev_name(dev->dev), shca_debugfs_root);
	if (IS_ERR_OR_NULL(priv->dbg_root))
		CMR_LOG_ERROR(DEV_BDF(dev), "create dbg_root debugfs dir failed\n");

	ret = drv_core_tout_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init timeouts failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_timeout_init;
	}

	ret = drv_core_health_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init health failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_health_init;
	}

	ret = drv_core_pagealloc_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init pagealloc failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_pagealloc_init;
	}

	ret = drv_core_adev_init(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init auxiliary device failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_adev_init;
	}

	ret = drv_core_caps_alloc(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc caps failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_hca_caps_alloc;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core dev init end\n");

	goto out;

err_hca_caps_alloc:
	drv_core_adev_cleanup(dev);
err_adev_init:
	drv_core_pagealloc_cleanup(dev);
err_pagealloc_init:
	drv_core_health_cleanup(dev);
err_health_init:
	drv_core_tout_cleanup(dev);
err_timeout_init:
	debugfs_remove_recursive(dev->priv.dbg_root);
	mutex_destroy(&dev->ifc_state_mutex);
	mutex_destroy(&priv->fwb_regs.wc_head.lock);
	mutex_destroy(&priv->fwb_regs.reg_head.lock);
	mutex_destroy(&priv->alloc_mutex);
	mutex_destroy(&priv->pgdir_mutex);
	mutex_destroy(&priv->rsc_cnt_mutex);
out:
	return ret;
}

void drv_core_dev_uninit(struct shca_core_dev *dev)
{
	struct shca_core_priv *priv = &dev->priv;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core dev uninit\n");

	drv_core_caps_free(dev);
	drv_core_adev_cleanup(dev);
	drv_core_pagealloc_cleanup(dev);
	drv_core_health_cleanup(dev);
	drv_core_tout_cleanup(dev);
	debugfs_remove_recursive(shca_drv_debugfs_get_dev_root(dev));
	mutex_destroy(&priv->pgdir_mutex);
	mutex_destroy(&priv->alloc_mutex);
	mutex_destroy(&priv->fwb_regs.wc_head.lock);
	mutex_destroy(&priv->fwb_regs.reg_head.lock);
	mutex_destroy(&dev->ifc_state_mutex);
	mutex_destroy(&priv->rsc_cnt_mutex);

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core dev uninit end\n");

}

STATIC S32 set_dma_caps(struct pci_dev *pdev)
{
	S32 ret = 0;

	ret = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64));
	if (ret) {
		LOG_DEV_WARN(NULL, "Warning: couldn't set 64-bit PCI DMA mask\n");
		ret = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(32));
		if (ret) {
			LOG_DEV_ERROR(NULL, "Can't set PCI DMA mask, aborting\n");
			return ret;
		}
	}

	dma_set_max_seg_size(&pdev->dev, 2u * 1024 * 1024 * 1024);
	return ret;
}

STATIC S32 request_bar(struct pci_dev *pdev)
{
	S32 ret = 0;

	if (!(pci_resource_flags(pdev, 0) & IORESOURCE_MEM)) {
		LOG_DEV_ERROR(NULL, "Missing registers BAR, aborting\n");
		ret = -ENODEV;
		goto out;
	}

	ret = pci_request_regions(pdev, KBUILD_MODNAME);
	if (ret)
		LOG_DEV_ERROR(NULL, "Couldn't get PCI reources, aborting\n");

out:
	return ret;
}

STATIC void release_bar(struct pci_dev *pdev)
{
	pci_release_regions(pdev);
}

STATIC S32 drv_core_pci_enable_device(struct shca_core_dev *dev)
{
	struct pci_dev *pdev = dev->pdev;
	S32 ret = 0;

	mutex_lock(&dev->pci_status_mutex);
	if (dev->pci_status == SHCA_PCI_STATUS_DISABLED) {
		ret = pci_enable_device(pdev);
		if (!ret)
			dev->pci_status = SHCA_PCI_STATUS_ENABLED;
	}
	mutex_unlock(&dev->pci_status_mutex);

	return ret;
}

void drv_core_pci_disable_device(struct shca_core_dev *dev)
{
	struct pci_dev *pdev = dev->pdev;

	mutex_lock(&dev->pci_status_mutex);
	if (dev->pci_status == SHCA_PCI_STATUS_ENABLED) {
		pci_disable_device(pdev);
		dev->pci_status = SHCA_PCI_STATUS_DISABLED;
	}
	mutex_unlock(&dev->pci_status_mutex);
}

S32 drv_core_do_recover_device(struct shca_core_dev *dev)
{
	S32 ret = 0;

	if (unlikely(!dev->pdev)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "shca_core_dev->pdev is NULL\n");
		ret = -ENOMEM;
		goto out;
	}

	ret = drv_core_pci_enable_device(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "pci enable device failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	pci_set_master(dev->pdev);
	pci_restore_state(dev->pdev);
	pci_save_state(dev->pdev);

	ret = drv_core_load_one(dev, SHCA_TRUE);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "load end, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}
	LOG_DEV_DEBUG(DEV_BDF(dev), "load_one success\n");

out:
	return ret;
}

STATIC void drv_core_pci_close(struct shca_core_dev *dev)
{
	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core pci close\n");

	drv_core_reg_debugfs_uninit(dev);
	drv_core_drain_health_wq(dev);
	iounmap(dev->pci_bar_reg);
	pci_clear_master(dev->pdev);
	release_bar(dev->pdev);
	drv_core_pci_disable_device(dev);
	mutex_destroy(&dev->pci_status_mutex);
	pci_set_drvdata(dev->pdev, NULL);

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core pci close end\n");
}

S32 drv_core_pci_init(struct shca_core_dev *dev, struct pci_dev *pdev,
	const struct pci_device_id *id)
{
	S32 ret;
	(void)id;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core pci init\n");
	mutex_init(&dev->pci_status_mutex);
	pci_set_drvdata(dev->pdev, dev);
	dev->bar_addr = pci_resource_start(pdev, 0);

	ret = drv_core_pci_enable_device(dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "Cannot enable PCI device, aborting\n");
		goto err_destroy_mutex;
	}

	ret = request_bar(pdev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "error requesting BARs, aborting\n");
		goto err_disable;
	}

	pci_set_master(pdev);

	ret = set_dma_caps(pdev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "Failed setting DMA capabilities mask, aborting\n");
		goto err_clr_master;
	}

	if (pci_enable_atomic_ops_to_root(pdev, PCI_EXP_DEVCAP2_ATOMIC_COMP32) &&
		pci_enable_atomic_ops_to_root(pdev, PCI_EXP_DEVCAP2_ATOMIC_COMP64) &&
		pci_enable_atomic_ops_to_root(pdev, PCI_EXP_DEVCAP2_ATOMIC_COMP128)) {
		LOG_DEV_DEBUG(DEV_BDF(dev), "Enabling pci atomics failed\n");
	}

	dev->pci_bar_reg = ioremap(dev->bar_addr, sizeof(*dev->pci_bar_reg));
	if (!dev->pci_bar_reg) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(dev), "Failed mapping initialization segment, aborting\n");
		goto err_clr_master;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "sizeof shca_pci_bar_reg:%ld\n", sizeof(struct shca_pci_bar_reg));
	LOG_DEV_DEBUG(DEV_BDF(dev), "bar0 addr:0x%016llx, logical addr:0x%llx\n", dev->bar_addr,
																	(unsigned long long)dev->pci_bar_reg);

	ret = pci_save_state(pdev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "pci_save_state failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_io_unmap;
	}

	drv_core_reg_debugfs_init(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core pci init end\n");
	goto out;

err_io_unmap:
	iounmap(dev->pci_bar_reg);
err_clr_master:
	pci_clear_master(dev->pdev);
	release_bar(dev->pdev);
err_disable:
	drv_core_pci_disable_device(dev);
err_destroy_mutex:
	mutex_destroy(&dev->pci_status_mutex);
out:
	return ret;
}

STATIC INLINE const S8 *drv_core_pci_error_result2str(enum pci_ers_result result)
{
	static const S8 *pci_ers_res_to_str[] = {
		[PCI_ERS_RESULT_NONE]		= "not supported",
		[PCI_ERS_RESULT_NEED_RESET]	= "need reset",
		[PCI_ERS_RESULT_DISCONNECT]	= "disconnect",
		[PCI_ERS_RESULT_RECOVERED]	= "recovered",
		[PCI_ERS_RESULT_CAN_RECOVER]	= "normal, ignoring",
		[PCI_ERS_RESULT_NO_AER_DRIVER]	= "no aer",
	};

	return (result > PCI_ERS_RESULT_NO_AER_DRIVER || result < PCI_ERS_RESULT_NONE) ?
		UNKNOWN_STATE_STR : pci_ers_res_to_str[result];
}

STATIC INLINE const S8 *drv_core_pci_channel_state2str(pci_channel_state_t state)
{
	static const S8 *pci_channel_state_to_str[] = {
		[pci_channel_io_normal] = "normal",
		[pci_channel_io_frozen] = "frozen",
		[pci_channel_io_perm_failure] = "perm failure"
	};

	return (state > pci_channel_io_perm_failure || state < pci_channel_io_normal) ?
		UNKNOWN_STATE_STR : pci_channel_state_to_str[state];
}

STATIC INLINE const S8 *drv_core_pci_state2str(enum shca_pci_status state)
{
	static const S8 *pci_status_to_str[] = {
		[SHCA_PCI_STATUS_DISABLED] = "disabled",
		[SHCA_PCI_STATUS_ENABLED] = "enabled",
	};

	return (state > SHCA_PCI_STATUS_ENABLED || state < SHCA_PCI_STATUS_DISABLED) ?
		UNKNOWN_STATE_STR : pci_status_to_str[state];
}

STATIC INLINE const S8 *drv_core_state2str(enum shca_device_state state)
{
	static const S8 *device_state_to_str[] = {
		[SHCA_DEVICE_STATE_UNINITIALIZED] = "uninitialized",
		[SHCA_DEVICE_STATE_UP] = "up",
		[SHCA_DEVICE_STATE_INTERNAL_ERROR] = "internal error",
	};

	return (state > SHCA_DEVICE_STATE_INTERNAL_ERROR || state < SHCA_DEVICE_STATE_UNINITIALIZED) ?
		UNKNOWN_STATE_STR : device_state_to_str[state];
}

STATIC pci_ers_result_t drv_core_pci_err_detected(struct pci_dev *pdev, pci_channel_state_t state)
{
	S32 hca_reset_ret = -1;
	struct shca_core_dev *dev = pci_get_drvdata(pdev);
	enum pci_ers_result ret = PCI_ERS_RESULT_CAN_RECOVER;

	LOG_DEV_WARN(DEV_BDF(dev), "PCIe EH: err detected, pci channel state = %s\n",
		drv_core_pci_channel_state2str(state));

	switch (state) {
	case pci_channel_io_normal:
		if ((dev->recovery_ctrl & RECOVERY_BY_SWRESET_WHEN_RUNNING) ||
				(dev->recovery_ctrl & RECOVERY_BY_GLOBAL_RESET_WHEN_RUNNING)) {
			drv_core_stop_health_poll(dev, SHCA_TRUE);
			drv_core_drain_health_wq(dev);
			mutex_lock(&dev->ifc_state_mutex);
			drv_core_set_error_state(dev);
			hca_reset_ret = drv_core_hca_reset(dev);
			mutex_unlock(&dev->ifc_state_mutex);
			if (hca_reset_ret == SHCA_FW_RESET_OK) {
				drv_core_notifier_call_chain(dev->priv.events,
						SHCA_EVENT_TYPE_SYSTEM_ERROR, (void *)1);
				drv_core_cmd_flush(dev);
				drv_core_unload_one(dev);
				drv_core_set_and_clear_drop_stop(dev);
				drv_core_pci_disable_device(dev);
				ret = PCI_ERS_RESULT_RECOVERED;
			} else {
				LOG_DEV_ERROR(DEV_BDF(dev), "PCIe EH: fw reset failed, return disconnect!\n");
				ret = PCI_ERS_RESULT_DISCONNECT;
			}
		} else
			LOG_DEV_WARN(DEV_BDF(dev), "PCIe EH: fw reset not support, return can recover!\n");
		break;
	case pci_channel_io_frozen:
		drv_core_stop_health_poll(dev, SHCA_TRUE);
		drv_core_drain_health_wq(dev);
		mutex_lock(&dev->ifc_state_mutex);
		drv_core_set_error_state(dev);
		mutex_unlock(&dev->ifc_state_mutex);
		ret = PCI_ERS_RESULT_NEED_RESET;
		break;
	case pci_channel_io_perm_failure:
		ret = PCI_ERS_RESULT_DISCONNECT;
		break;
	default:
		ret = PCI_ERS_RESULT_DISCONNECT;
		break;
	}
	LOG_DEV_INFO(DEV_BDF(dev), "PCIe EH: err_detected exit, device state = %s,pci status = %s, result = %s.\n",
		drv_core_state2str(dev->state),
							drv_core_pci_state2str(dev->pci_status),
							drv_core_pci_error_result2str(ret));
	return ret;
}

pci_ers_result_t drv_core_pci_slot_reset(struct pci_dev *pdev)
{
	enum pci_ers_result ret = PCI_ERS_RESULT_RECOVERED;
	struct shca_core_dev *dev = pci_get_drvdata(pdev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "PCIe EH: slot_reset is running. Device state = %s,pci_status = %s\n",
		drv_core_state2str(dev->state), drv_core_pci_state2str(dev->pci_status));

	drv_core_notifier_call_chain(dev->priv.events, SHCA_EVENT_TYPE_SYSTEM_ERROR, (void *)1);
	drv_core_cmd_flush(dev);
	drv_core_unload_one(dev);
	drv_core_pci_disable_device(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "PCIe EH: slot_reset exit, Device state = %s, pci_status = %s, result = %s.\n",
				drv_core_state2str(dev->state),
			drv_core_pci_state2str(dev->pci_status), drv_core_pci_error_result2str(ret));
	return ret;
}

STATIC void drv_core_pci_resume(struct pci_dev *pdev)
{
	struct shca_core_dev *dev = pci_get_drvdata(pdev);
	S32 err;

	LOG_DEV_DEBUG(DEV_BDF(dev), "PCIe EH: pci_resume is running, loading driver..\n");

	err = drv_core_do_recover_device(dev);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev), "PCIe EH: pci_resume exit, device resume failed, errno:%d(%pe)\n",
																					err, ERR_PTR(err));
		goto out;
	}

	LOG_DEV_INFO(DEV_BDF(dev), "PCIe EH: pci resume success, device recovered\n");
out:
	return;
}

STATIC const struct pci_error_handlers shca_err_handler = {
	.error_detected = drv_core_pci_err_detected,
	.slot_reset = drv_core_pci_slot_reset,
	.resume = drv_core_pci_resume
};

STATIC S32 drv_core_probe_one(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct shca_core_dev *core_dev;
	struct devlink *devl;
	S32 ret;

	devl = drv_core_devlink_alloc(&pdev->dev);
	if (!devl) {
		LOG_DEV_ERROR(NULL, "alloc devlink failed\n");
		ret = -ENOMEM;
		goto out;
	}

	core_dev = devlink_priv(devl);

	snprintf(core_dev->bdf, 16, "%02x:%02x.%x",
			pdev->bus->number, PCI_SLOT(pdev->devfn), PCI_FUNC(pdev->devfn));

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "starting probe one, the core_dev addr:0x%llx\n", (unsigned long long)core_dev);

	ret = INJECT_INIT(core_dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "init inject failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto inject_init_err;
	}

	ret = shca_drv_core_inject_reg(core_dev);
	if (ret)
		goto core_inject_reg_err;

	core_dev->dev = &pdev->dev;
	core_dev->pdev = pdev;

	core_dev->priv.adev_idx = drv_core_adev_idx_alloc();
	if (core_dev->priv.adev_idx < 0) {
		ret = core_dev->priv.adev_idx;
		goto adev_init_err;
	}

	ret = drv_core_dev_init(core_dev, prof_sel);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "drv_core_dev_init failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto mdev_init_err;
	}

	ret = drv_core_pci_init(core_dev, pdev, id);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "drv_core_pci_init failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto pci_init_err;
	}

	ret = drv_core_init_one(core_dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "drv_core_init_one failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto init_one_err;
	}

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "probe one success\n");

	pci_save_state(pdev);

#ifdef SHCA_HAVE_DEVLINK_REGISTER_GET_1_PARAMS
	devlink_register(devl);
#else
	devlink_register(devl, core_dev->dev);
#endif

	goto out;

init_one_err:
	drv_core_pci_close(core_dev);
pci_init_err:
	drv_core_dev_uninit(core_dev);
mdev_init_err:
	drv_core_adev_idx_free(core_dev->priv.adev_idx);
adev_init_err:
	shca_drv_core_inject_unreg(core_dev);
core_inject_reg_err:
	INJECT_UNINIT(core_dev);
inject_init_err:
	drv_core_devlink_free(devl);
	core_dev = NULL;
out:
	return ret;
}

STATIC void drv_core_remove_one(struct pci_dev *pdev)
{
	struct shca_core_dev *dev = pci_get_drvdata(pdev);
	struct devlink *devl = priv_to_devlink(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting drv core remove one\n");

	drv_core_drain_fw_reset(dev);

	set_bit(SHCA_INTERFACE_STATE_BREAK_FW_INIT, &dev->ifc_state);
	devlink_unregister(devl);
	drv_core_stop_health_poll(dev, SHCA_TRUE);
	drv_core_drain_health_wq(dev);
	drv_core_cleanup_reset(dev);
	drv_core_uninit_one(dev);
	drv_core_pci_close(dev);
	drv_core_dev_uninit(dev);
	drv_core_adev_idx_free(dev->priv.adev_idx);

	shca_drv_core_inject_unreg(dev);

	INJECT_UNINIT(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv core remove one end\n");
	drv_core_devlink_free(devl);
}

#ifdef CONFIG_PM
STATIC S32 drv_core_pm_suspend(struct device *dev)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct shca_core_dev *core_dev = pci_get_drvdata(pdev);
	S32 ret;

	LOG_DEV_INFO(DEV_BDF(core_dev), "suspend was called\n");
	core_dev->drv_stage = CORE_DRV_STAGE_SUSPEND;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "drain fw reset first\n");
	drv_core_drain_fw_reset(core_dev);

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "stop health\n");
	drv_core_stop_health_poll(core_dev, SHCA_TRUE);
	drv_core_drain_health_wq(core_dev);
	drv_core_cleanup_reset(core_dev);
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "suspend starting unload one\n");
	drv_core_unload_one(core_dev);
	ret = pci_save_state(pdev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pci_save_state failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	ret = pci_enable_wake(pdev, PCI_D3hot, 0);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pci_enable_wake failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	drv_core_pci_disable_device(core_dev);
	ret = pci_set_power_state(pdev, PCI_D3hot);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pci_set_power_state failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	LOG_DEV_INFO(DEV_BDF(core_dev), "suspend success\n");

out:
	return ret;
}

STATIC S32 drv_core_pm_resume(struct device *dev)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct shca_core_dev *core_dev = pci_get_drvdata(pdev);
	S32 ret;

	LOG_DEV_INFO(DEV_BDF(core_dev), "resume was called\n");
	core_dev->drv_stage = CORE_DRV_STAGE_RESUME;
	ret = pci_set_power_state(pdev, PCI_D0);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pci_set_power_state failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	pci_restore_state(pdev);
	ret = pci_save_state(pdev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pci_save_state failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	ret = drv_core_pci_enable_device(core_dev);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "drv_core_pci_enable_device failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}

	pci_set_master(pdev);
	ret = drv_core_load_one(core_dev, SHCA_FALSE);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "drv_core_load_one failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto out;
	}
	drv_core_inflow_fw_reset(core_dev);

	core_dev->drv_stage = CORE_DRV_STAGE_RUNNING;

	LOG_DEV_INFO(DEV_BDF(core_dev), "resume success\n");
out:
	return ret;
}

static const struct dev_pm_ops drv_core_pm_ops = {
	.suspend = drv_core_pm_suspend,
	.resume = drv_core_pm_resume,
};
#else

STATIC S32 drv_core_suspend(struct pci_dev *pdev, pm_message_t state)
{
	struct shca_core_dev *dev = pci_get_drvdata(pdev);
	(void)state;

	drv_core_unload_one(dev);
	return 0;
}

STATIC S32 drv_core_resume(struct pci_dev *pdev)
{
	struct shca_core_dev *dev = pci_get_drvdata(pdev);

	return drv_core_load_one(dev, SHCA_FALSE);
}
#endif
STATIC void drv_core_shutdown(struct pci_dev *pdev)
{
	struct shca_core_dev *dev = pci_get_drvdata(pdev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting shutdown\n");

	dev->drv_stage = CORE_DRV_STAGE_SHUTDOWN;
	set_bit(SHCA_INTERFACE_STATE_BREAK_FW_INIT, &dev->ifc_state);
	drv_core_dev_list_del(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "drain fw reset\n");
	drv_core_drain_fw_reset(dev);

	LOG_DEV_DEBUG(DEV_BDF(dev), "stop health\n");
	drv_core_stop_health_poll(dev, SHCA_TRUE);
	drv_core_drain_health_wq(dev);

	drv_core_cleanup_reset(dev);
	drv_core_unload_one(dev);

	drv_core_pci_disable_device(dev);
	LOG_DEV_DEBUG(DEV_BDF(dev), "shutdown end\n");
}

STATIC const struct pci_device_id drv_core_pci_table[] = {
	{PCI_VENDOR_ID_1FF2, PCI_DEVICE_ID_11A2, PCI_ANY_ID, PCI_ANY_ID},
	{PCI_VENDOR_ID_1FF2, PCI_DEVICE_ID_11A3, PCI_ANY_ID, PCI_ANY_ID},
	{PCI_VENDOR_ID_1FF2, PCI_DEVICE_ID_FFA1, PCI_ANY_ID, PCI_ANY_ID},
	{PCI_VENDOR_ID_1CB8, PCI_DEVICE_ID_11A2, PCI_ANY_ID, PCI_ANY_ID},
	{0, }
};

STATIC struct pci_driver drv_core_driver = {
	.name = KBUILD_MODNAME,
	.id_table = drv_core_pci_table,
#ifdef CONFIG_PM
	.driver = {
		.pm = &drv_core_pm_ops,
	},
#else
	.suspend = drv_core_suspend,
	.resume = drv_core_resume,
#endif
	.probe = drv_core_probe_one,
	.remove = drv_core_remove_one,
	.shutdown = drv_core_shutdown,
	.err_handler = &shca_err_handler,
};
MODULE_DEVICE_TABLE(pci, drv_core_pci_table);

STATIC int shca_mgmt_open(struct inode *pinode, struct file *filep)
{
	(void)pinode;
	(void)filep;
	if (!capable(CAP_SYS_ADMIN)) {
		LOG_DEV_ERROR(NULL, "ioctl is not admin\n");
		return -EACCES;
	}

	return 0;
}

STATIC const struct file_operations shca_mgmt_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = shca_ioctl_fops,
	.open = shca_mgmt_open,
	.release = NULL,
	.llseek = noop_llseek,
	.read = NULL,
	.write = NULL
};

STATIC S32 shca_drv_core_register_chrdev(struct shca_drv_core_chrdev *chrdev)
{
	S32 ret;

	if (!chrdev) {
		ret = -ENODEV;
		LOG_DEV_ERROR(NULL, "chrdev strcut is NULL\n");
		goto end;
	}

	chrdev->name = SHCA_CHRDEV_NAME;
	chrdev->chrdev_fops = shca_mgmt_fops;

	ret = register_chrdev(0, chrdev->name, &chrdev->chrdev_fops);
	if (ret < 0) {
		LOG_DEV_ERROR(NULL, "register chrdev failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto end;
	}
	chrdev->chrdev_major_no = ret;

	#ifdef HAVE_CLASS_CREATE_GET_1_PARAM
	chrdev->chrdev_class = class_create("shca_chrdev_class");
	#else
	chrdev->chrdev_class = class_create(THIS_MODULE, "shca_chrdev_class");
	#endif
	if (IS_ERR(chrdev->chrdev_class)) {
		ret = PTR_ERR(chrdev->chrdev_class);
		LOG_DEV_ERROR(NULL, "create chrdev class failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_class;
	}

	chrdev->chrdev_dev = device_create(chrdev->chrdev_class, NULL, MKDEV(chrdev->chrdev_major_no, 0), NULL, chrdev->name);
	if (IS_ERR(chrdev->chrdev_dev)) {
		ret = PTR_ERR(chrdev->chrdev_dev);
		LOG_DEV_ERROR(NULL, "create chrdev device failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_dev_create;
	}

	goto end;

err_dev_create:
	class_destroy(chrdev->chrdev_class);
err_class:
	unregister_chrdev(chrdev->chrdev_major_no, chrdev->name);
end:
	return ret;
}

STATIC VOID shca_drv_core_destroy_chrdev(struct shca_drv_core_chrdev *chrdev)
{
	if (likely(chrdev->chrdev_dev)) {
		device_destroy(chrdev->chrdev_class, MKDEV(chrdev->chrdev_major_no, 0));
		chrdev->chrdev_dev = NULL;
	}

	if (likely(chrdev->chrdev_class)) {
		class_destroy(chrdev->chrdev_class);
		chrdev->chrdev_class = NULL;
	}

	if (likely(chrdev->name))
		unregister_chrdev(chrdev->chrdev_major_no, chrdev->name);
}

STATIC S32 drv_core_create_proc_dir(void)
{
	int ret = 0;

	if (!g_drv_core_proc_dir) {
		g_drv_core_proc_dir = proc_mkdir(DRV_CORE_PROC, NULL);
		if (!g_drv_core_proc_dir)
			ret = -1;
	}

	return ret;
}

STATIC void drv_core_remove_proc_dir(void)
{
	if (g_drv_core_proc_dir)
		remove_proc_entry(DRV_CORE_PROC, NULL);
}

STATIC S32 __init shca_drv_core_init(void)
{
	S32 ret = 0;

	drv_trace_id_clear();

	shca_debug_init();
	LOG_DEV_DEBUG(NULL, "starting shca_drv_core_init\n");
	drv_core_module_info_log_print();

	drv_core_mgmt_info_init();

	shca_drv_register_debugfs();
	shca_drv_log_debugfs_init();
	ret = drv_core_create_proc_dir();
	if (ret)
		goto err_debug;

	ret = shca_drv_core_register_chrdev(&shca_chrdev);
	if (ret < 0) {
		LOG_DEV_ERROR(NULL, "shca_drv_core_register_chrdev failed errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto err_reg;
	}

	ret = pci_register_driver(&drv_core_driver);
	if (ret)
		goto err_reg_chr;
	LOG_DEV_DEBUG(NULL, "shca_drv_core_init end\n");

	goto out;

err_reg_chr:
	shca_drv_core_destroy_chrdev(&shca_chrdev);
err_reg:
	drv_core_remove_proc_dir();
err_debug:
	shca_drv_unregister_debugfs();
	shca_debug_exit();
out:
	return ret;
}

STATIC void __exit shca_drv_core_cleanup(void)
{
	drv_trace_id_clear();

	LOG_DEV_DEBUG(NULL, "starting shca_core exit\n");
	pci_unregister_driver(&drv_core_driver);
	shca_drv_core_destroy_chrdev(&shca_chrdev);
	drv_core_remove_proc_dir();
	shca_drv_unregister_debugfs();
	LOG_DEV_DEBUG(NULL, "shca_core exit end\n");
	shca_debug_exit();
}

module_init(shca_drv_core_init);
module_exit(shca_drv_core_cleanup);
