// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2023-2026. All rights reserved.
 * Description：OBMM Framework's implementations.
 */

#include <linux/align.h>
#include <linux/miscdevice.h>
#include <linux/err.h>
#include <linux/mman.h>
#include <linux/hugetlb.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/module.h>
#include <linux/scatterlist.h>
#include <linux/dma-mapping.h>
#include <linux/memory_hotplug.h>
#include <linux/rwlock.h>
#include <linux/idr.h>

#include <asm/cputype.h>

#include <ub/ubus/ub-mem-decoder.h>
#include <ub/ubus/ubus.h>

#include "obmm_shm_dev.h"
#include "obmm_cache.h"
#include "obmm_backend.h"
#include "ubmempool_allocator.h"
#include "obmm_import.h"
#include "obmm_switch.h"
#include "obmm_ownership.h"
#include "obmm_lowmem.h"
#include "obmm_preimport.h"
#include "obmm_addr_check.h"
#include "obmm_sysfs.h"
#include "obmm_export.h"
#include "obmm_core.h"

size_t __obmm_memseg_size;

/* dedicated wq: a blocked switch finisher must not starve unrelated work */
struct workqueue_struct *obmm_switch_wq;

#define UB_MEM_FEATURE_MASK (UB_MEM_BORROW_NC | UB_MEM_BORROW_CC | \
			     UB_MEM_SHARE_NC | UB_MEM_SHARE_CC)

DEFINE_STATIC_KEY_FALSE(obmm_enabled);

/*
 * OBMM centers around regions -- "struct obmm_region". Each region represents
 * a chunk of memory. OBMM exposes its interface to user space through the
 * device interface. Users may manipulate the memory region through ioctl to
 * master device /dev/obmm, and access each memory region through standard file
 * operations like open, close and mmap.
 *
 * To support remote memory access via UB, OBMM models two different types of
 * regions, the export region and the import region. As the name suggests, the
 * export region is physically located on this host (local), while the import
 * region is physically attached to another host (remote).
 *
 * All /dev/obmm operations are essentially region creation and deletion.
 * Currently, a linked list is used to keep track of all active regions.
 *
 * All region device (/dev/obmm_shmdev{region_id}) operations access its own
 * region only. To keep our management in accordance with Linux standard device
 * file, each device file's life cycle should be decided only by its reference
 * counts. Therefore, the master device cannot forcefully remove a region in
 * use. This complicates concurrency control and region life cycle management.
 *
 * concurrency control: when region is created, the only accessor to the region
 * is its creator, and there is no concurrency issues to worry about. The
 * concurrent access starts when we "publish" the region on the region list.
 *
 * All new accessors get the pointer to the region from the region list,
 * directly or indirectly. Most accessors merely read some region attributes.
 * Their read-only nature simplifies concurrency control, and all we need to do
 * is to guarantee that the region will not be freed by others during their
 * access. This is done by the "refcnt" reference counter. Using the conditional
 * atomic instructions, "refcnt" is also in charge of guarding against access
 * before initialization is completed, access during destruction and double-free
 * problems.
 */

static struct obmm_ctx_info g_obmm_ctx_info;
static DEFINE_IDA(g_obmm_region_ida);

/* Hardware capabilities, probed once at load time and independent of the
 * deployment mode:
 *
 * CLEAN_NO_FLUSH: a kernel clean by PA does not flush the data back to the
 * remote node, so the provider may keep its linear mapping and publishing is
 * left to the user-space maintenance primitive.
 * WB_NEEDS_DRAIN: write-back maintenance needs an explicit UB write-queue
 * drain. The drain is unconditional; the bit marks the platforms the
 * userspace-coherence protocol is offered on.
 */
#define OBMM_HW_CAP_CLEAN_NO_FLUSH	BIT(0)
#define OBMM_HW_CAP_WB_NEEDS_DRAIN	BIT(1)

static unsigned long obmm_hw_caps __read_mostly;

bool obmm_hw_clean_no_flush(void)
{
	return obmm_hw_caps & OBMM_HW_CAP_CLEAN_NO_FLUSH;
}

bool obmm_hw_wb_needs_drain(void)
{
	return obmm_hw_caps & OBMM_HW_CAP_WB_NEEDS_DRAIN;
}

static void __init obmm_hw_capability_init(void)
{
	static const struct midr_range clean_no_flush_cpus[] = {
		MIDR_ALL_VERSIONS(MIDR_HISI_HIP13),
		{ }
	};
	static const struct midr_range wb_needs_drain_cpus[] = {
		MIDR_ALL_VERSIONS(MIDR_HISI_HIP13),
		{ }
	};

	if (is_midr_in_range_list(clean_no_flush_cpus))
		obmm_hw_caps |= OBMM_HW_CAP_CLEAN_NO_FLUSH;
	if (is_midr_in_range_list(wb_needs_drain_cpus))
		obmm_hw_caps |= OBMM_HW_CAP_WB_NEEDS_DRAIN;
}

/* Effective userspace-coherence mode: derived once at load time from the
 * hardware capability probed above and never from a user-supplied value. The
 * parameter is only a read-only mirror of that decision for libobmm; a value
 * passed at load time is overwritten before any gate can read it.
 */
static bool userspace_coherence_mode;
module_param(userspace_coherence_mode, bool, 0444);
MODULE_PARM_DESC(userspace_coherence_mode,
		 "effective user-space cache-coherence mode (read-only, derived from the hardware capability)");

bool obmm_usp_cc_available(void)
{
	return userspace_coherence_mode;
}

/* Return the pointer to region only if the region is active: not in initialization or
 * destruction process.
 */
struct obmm_region *try_get_obmm_region(struct obmm_region *region)
{
	if (region && refcount_inc_not_zero(&region->refcnt))
		return region;
	return NULL;
}
void put_obmm_region(struct obmm_region *region)
{
	if (region)
		refcount_dec(&region->refcnt);
}
void activate_obmm_region(struct obmm_region *region)
{
	refcount_set(&region->refcnt, 1);
}
/* Return whether the disable is success. disable succeed only when the region is active and idle */
static inline bool disable_obmm_region_get(struct obmm_region *region)
{
	return refcount_dec_if_one(&region->refcnt);
}

static struct obmm_region *_search_obmm_region(int regionid)
{
	struct obmm_region *region_now;

	list_for_each_entry(region_now, &g_obmm_ctx_info.regions, node) {
		if (region_now->regionid == regionid)
			return region_now;
	}
	return NULL;
}

struct obmm_region *search_get_obmm_region(int regionid)
{
	struct obmm_region *region;
	unsigned long flags;
	spinlock_t *lock;

	lock = &g_obmm_ctx_info.lock;
	spin_lock_irqsave(lock, flags);
	region = _search_obmm_region(regionid);
	region = try_get_obmm_region(region);
	spin_unlock_irqrestore(lock, flags);

	return region;
}

struct obmm_region *search_deactivate_obmm_region(int regionid)
{
	struct obmm_region *region;
	unsigned long flags;
	spinlock_t *lock;
	bool success;

	lock = &g_obmm_ctx_info.lock;
	spin_lock_irqsave(lock, flags);
	region = _search_obmm_region(regionid);
	success = region && disable_obmm_region_get(region);
	spin_unlock_irqrestore(lock, flags);

	if (!region) {
		pr_err("failed to deactivate: region with mem_id=%d not found.\n", regionid);
		return ERR_PTR(-ENOENT);
	}

	if (!success) {
		pr_err("failed to deactivate: region %d is being used or in creation/destruction process.\n",
		       regionid);
		return ERR_PTR(-EBUSY);
	}

	return region;
}

int obmm_query_by_offset(struct obmm_region *reg, unsigned long offset,
			 struct obmm_ext_addr *ext_addr)
{
	struct obmm_backend *be;
	int ret;

	mutex_lock(&reg->state_mutex);
	if (READ_ONCE(reg->switch_state) == OBMM_SWITCH_STRANDED) {
		mutex_unlock(&reg->state_mutex);
		return -ENOTRECOVERABLE;
	}
	if (region_switch_in_flight(reg)) {
		mutex_unlock(&reg->state_mutex);
		return -EAGAIN;
	}
	be = rcu_dereference_protected(reg->backend,
			       lockdep_is_held(&reg->state_mutex));
	if (!be || !be->ops->query) {
		mutex_unlock(&reg->state_mutex);
		return -EINVAL;
	}
	ext_addr->offset = offset;
	ret = be->ops->query(be, ext_addr);
	mutex_unlock(&reg->state_mutex);

	return ret;
}

/*
 * Lockless by-PA walk: the RCU read section keeps a concurrently detached
 * backend alive through covers_pa (its destroy waits out a grace period
 * before releasing resources), and the ctx spinlock keeps the region list
 * stable. A transitional shell is recorded as -EAGAIN and a later match
 * still wins. Only the current backend is consulted, so after a committed
 * switch the old PA no longer resolves.
 */
int obmm_query_by_pa(unsigned long pa, struct obmm_ext_addr *ext_addr)
{
	struct obmm_region *region;
	struct obmm_backend *be;
	unsigned long flags;
	int ret = -ENOENT;

	rcu_read_lock();
	spin_lock_irqsave(&g_obmm_ctx_info.lock, flags);
	list_for_each_entry(region, &g_obmm_ctx_info.regions, node) {
		if (region_switch_in_flight(region)) {
			ret = -EAGAIN;
			continue;
		}
		be = rcu_dereference(region->backend);
		if (READ_ONCE(region->switch_state) == OBMM_SWITCH_STRANDED) {
			if (be && be->ops->covers_pa &&
			    be->ops->covers_pa(be, pa, 1, ext_addr)) {
				ret = -ENOTRECOVERABLE;
				break;
			}
			continue;
		}
		if (be && be->ops->covers_pa &&
		    be->ops->covers_pa(be, pa, 1, ext_addr)) {
			ret = 0;
			break;
		}
	}
	spin_unlock_irqrestore(&g_obmm_ctx_info.lock, flags);
	rcu_read_unlock();

	return ret;
}

static int nid_to_package_id(int nid)
{
	const struct cpumask *cpumask;
	int cpu;

	/* the check guard against the dynamic online / offline of local node */
	if (!is_online_local_node(nid))
		return -1;

	/* currently we cannot handle CPU-less local memory node */
	cpumask = cpumask_of_node(nid);
	if (cpumask_empty(cpumask))
		return -1;

	cpu = (int)cpumask_first(cpumask);
	return topology_physical_package_id(cpu);
}

/* return -1 when any of the node is not online or is in different packages (sockets) */
static int get_nodes_package(const nodemask_t *nodes)
{
	int nid, package_id, this_package_id;

	package_id = -1;
	for_each_node_mask(nid, *nodes) {
		this_package_id = nid_to_package_id(nid);
		if (this_package_id == -1)
			return -1;
		if (package_id == -1)
			package_id = this_package_id;
		else if (package_id != this_package_id)
			return -1;
	}
	return package_id;
}

bool nodes_on_same_package(const nodemask_t *nodes)
{
	return get_nodes_package(nodes) != -1;
}

bool validate_scna(u32 scna)
{
	int ret = ub_mem_get_numa_id(scna);

	if (ret < 0) {
		pr_err("%#x is not a known scna, lookup ret=%pe\n", scna, ERR_PTR(ret));
		return false;
	}
	return true;
}

bool validate_obmm_mem_id(__u64 mem_id)
{
	bool valid;

	valid = mem_id >= OBMM_MIN_VALID_REGIONID && mem_id <= OBMM_MAX_VALID_REGIONID;
	if (!valid)
		pr_err("mem_id=%llu is out of valid mem_id range.\n", mem_id);
	return valid;
}

static int insert_obmm_region(struct obmm_region *reg)
{
	struct obmm_region *region_now;
	unsigned long flags;
	spinlock_t *lock;

	lock = &g_obmm_ctx_info.lock;
	spin_lock_irqsave(lock, flags);

	region_now = _search_obmm_region(reg->regionid);
	if (region_now != NULL) {
		spin_unlock_irqrestore(lock, flags);
		pr_err("obmm region already exist, mem_id = %d\n", reg->regionid);
		return -EEXIST;
	}

	list_add(&reg->node, &g_obmm_ctx_info.regions);
	spin_unlock_irqrestore(lock, flags);
	return 0;
}

static void remove_obmm_region(struct obmm_region *reg)
{
	unsigned long flags;
	spinlock_t *lock;

	lock = &g_obmm_ctx_info.lock;

	spin_lock_irqsave(lock, flags);

	list_del(&reg->node);

	spin_unlock_irqrestore(lock, flags);
}

void uninit_obmm_region(struct obmm_region *region)
{
	cancel_work_sync(&region->switch_work);
	/* live mappings keep the file -- hence the region -- referenced */
	if (region->i_inode) {
		iput(region->i_inode);
		region->i_inode = NULL;
		region->i_mapping = NULL;
	}
	if (region->ownership_info)
		release_ownership_info(region);
	ida_free(&g_obmm_region_ida, region->regionid);
	mutex_destroy(&region->state_mutex);
}

int init_obmm_region(struct obmm_region *region)
{
	int retval;

	/*
	 * Shells come from kzalloc; only the fields zeroing cannot set --
	 * refcount, locks, work, list heads and switch state -- are set here.
	 */
	refcount_set(&region->refcnt, 0);
	mutex_init(&region->state_mutex);
	INIT_LIST_HEAD(&region->node);

	init_rwsem(&region->switch_lock);
	init_waitqueue_head(&region->switch_wqh);
	INIT_WORK(&region->switch_work, obmm_switch_finish_fn);
	WRITE_ONCE(region->switch_state, OBMM_SWITCH_IDLE);
	seqcount_init(&region->priv_seq);

	retval = ida_alloc_range(&g_obmm_region_ida, OBMM_MIN_VALID_REGIONID,
				 OBMM_MAX_VALID_REGIONID, GFP_KERNEL);
	if (retval < 0) {
		pr_err("Failed to allocate mem_id, ret=%pe\n", ERR_PTR(retval));
		return retval;
	}
	region->regionid = retval;

	return 0;
}

/*
 * Publish the region device and insert the region on the global list;
 * on failure the caller unwinds, finishing with obmm_shm_dev_put().
 */
int register_obmm_region(struct obmm_region *region)
{
	int retval;

	retval = obmm_shm_dev_publish(region);
	if (retval) {
		pr_err("Failed to create device %d. ret=%pe\n", region->regionid, ERR_PTR(retval));
		return retval;
	}

	/* insert OBMM_region */
	retval = insert_obmm_region(region);
	if (retval < 0) {
		pr_err("Failed to insert obmm region %d on creation. ret=%pe\n", region->regionid,
		       ERR_PTR(retval));
		obmm_shm_dev_unpublish(region);
		return retval;
	}

	return 0;
}

/* Remove the region from the global list and unpublish its device. */
void deregister_obmm_region(struct obmm_region *region)
{
	remove_obmm_region(region);
	obmm_shm_dev_unpublish(region);
}

/*
 * Teardown identity: created_as never changes across a switch, but the
 * live backend may be of the other kind; either identity accepts the
 * teardown (a STRANDED region has no backend and falls back to its
 * creation identity). The caller has deactivated the region, so no
 * switch can be in flight: the gap reference would have kept the
 * deactivate itself failing -EBUSY.
 */
bool obmm_region_teardown_matches(struct obmm_region *region,
				  enum obmm_region_type kind)
{
	struct obmm_backend *be;
	bool live;

	mutex_lock(&region->state_mutex);
	be = rcu_dereference_protected(region->backend,
				       lockdep_is_held(&region->state_mutex));
	mutex_unlock(&region->state_mutex);

	live = be && ((be->type == OBMM_BACKEND_IMPORT) ==
		      (kind == OBMM_IMPORT_REGION));
	return live || region->created_as == kind;
}

/*
 * Shared shell teardown for unimport/unexport: drain the switch, release
 * any attached backend under the abort policy in
 * obmm_region_release_backend, then deregister and uninit. A detach failure
 * or a successful first import rollback (-EAGAIN) keeps the backend attached
 * and re-activates the region for a user retry. Later destroy failures leak the
 * detached backend without a second rollback. Returns the first release errno.
 */
int obmm_region_teardown(struct obmm_region *region)
{
	int ret = 0;

	/* a switch gap blocks deactivate itself (-EBUSY via the gap
	 * reference); once it succeeds only a pending finisher remains. A
	 * STRANDED region may still own a live backend after a failed detach or
	 * rollback flush; release it normally when present.
	 */
	obmm_switch_force_strand(region);

	if (rcu_access_pointer(region->backend)) {
		ret = obmm_region_release_backend(region);
		if (ret && rcu_access_pointer(region->backend)) {
			/* Detach failed, or import returned -EAGAIN after the first
			 * rollback. The backend is attached again, so only deactivate
			 * needs undoing. A deactivated region cannot hold a switch gap.
			 */
			activate_obmm_region(region);
			pr_err("mem_id=%d: teardown aborted, region restored, ret=%pe.\n",
			       region->regionid, ERR_PTR(ret));
			return ret;
		}
	}

	deregister_obmm_region(region);
	uninit_obmm_region(region);
	/* the region is freed by the device release callback */
	obmm_shm_dev_put(region);
	return ret;
}

/* creation-time only; runtime priv is committed via
 * commit_switch_priv() (priv_seq)
 */
int set_obmm_region_priv(struct obmm_region *region, unsigned int priv_len, const void __user *priv)
{
	region->priv_len = 0;
	if (priv_len > OBMM_MAX_PRIV_LEN) {
		pr_err("priv_len=%u too large (limit=%u).\n", priv_len, OBMM_MAX_PRIV_LEN);
		return -EINVAL;
	}

	if (copy_from_user(region->priv, priv, priv_len)) {
		pr_err("failed to save private data.\n");
		return -EFAULT;
	}
	region->priv_len = priv_len;
	return 0;
}

static int obmm_addr_query(struct obmm_cmd_addr_query *cmd_addr_query)
{
	int ret;
	struct obmm_ext_addr ext_addr;
	struct obmm_region *region;

	if (cmd_addr_query->key_type == OBMM_QUERY_BY_PA) {
		pr_debug("obmm_query_by_pa: pa=%#llx\n", cmd_addr_query->pa);
		ret = obmm_query_by_pa(cmd_addr_query->pa, &ext_addr);
		if (ret == 0) {
			cmd_addr_query->mem_id = ext_addr.regionid;
			cmd_addr_query->offset = ext_addr.offset;
		}
		return ret;
	} else if (cmd_addr_query->key_type == OBMM_QUERY_BY_ID_OFFSET) {
		pr_debug("obmm_query_by_id_offset: mem_id=%llu offset=%#llx\n",
			 cmd_addr_query->mem_id, cmd_addr_query->offset);
		if (!validate_obmm_mem_id(cmd_addr_query->mem_id))
			return -ENOENT;
		region = search_get_obmm_region(cmd_addr_query->mem_id);
		if (region == NULL) {
			pr_err("region %llu not found.\n", cmd_addr_query->mem_id);
			return -ENOENT;
		}
		ret = obmm_query_by_offset(region, cmd_addr_query->offset, &ext_addr);
		if (ret == 0)
			cmd_addr_query->pa = ext_addr.pa;
		put_obmm_region(region);
		return ret;
	}
	pr_err("invalid query key type: %u.\n", cmd_addr_query->key_type);
	return -EINVAL;
}

static int obmm_dev_open(struct inode *inode __always_unused, struct file *file __always_unused)
{
	return 0;
}

static int obmm_dev_flush(struct file *file __always_unused, fl_owner_t owner __always_unused)
{
	return 0;
}

static long obmm_dev_ioctl(struct file *file __always_unused, unsigned int cmd, unsigned long arg)
{
	int ret;
	union {
		struct obmm_cmd_export create;
		struct obmm_cmd_import import;
		struct obmm_cmd_unexport unexport;
		struct obmm_cmd_unimport unimport;
		struct obmm_cmd_addr_query query;
		struct obmm_cmd_export_pid export_pid;
		struct obmm_cmd_preimport preimport;
		struct obmm_cmd_switch_begin switch_begin;
		struct obmm_cmd_switch_end switch_end;
	} cmd_param;

	if (!static_branch_likely(&obmm_enabled)) {
		pr_err("obmm feature not enabled\n");
		return -EOPNOTSUPP;
	}

	switch (cmd) {
	case OBMM_CMD_EXPORT: {
		ret = (int)copy_from_user(&cmd_param.create, (void __user *)arg,
					  sizeof(struct obmm_cmd_export));
		if (ret) {
			pr_err("failed to load export argument\n");
			return -EFAULT;
		}

		ret = obmm_export_from_pool(&cmd_param.create);
		if (ret)
			return ret;

		ret = (int)copy_to_user((void __user *)arg, &cmd_param.create,
					sizeof(cmd_param.create));
		if (ret) {
			pr_err("failed to write export result; object stays published\n");
			return -EFAULT;
		}
	} break;
	case OBMM_CMD_IMPORT: {
		ret = (int)copy_from_user(&cmd_param.import, (void __user *)arg,
					  sizeof(struct obmm_cmd_import));
		if (ret) {
			pr_err("failed to load import argument\n");
			return -EFAULT;
		}

		ret = obmm_import(&cmd_param.import);
		if (ret)
			return ret;

		ret = (int)copy_to_user((void __user *)arg, &cmd_param.import,
					sizeof(cmd_param.import));
		if (ret) {
			pr_err("failed to write import result; object stays published\n");
			return -EFAULT;
		}
	} break;
	case OBMM_CMD_UNEXPORT: {
		ret = (int)copy_from_user(&cmd_param.unexport, (void __user *)arg,
					  sizeof(struct obmm_cmd_unexport));
		if (ret) {
			pr_err("failed to load unexport argument\n");
			return -EFAULT;
		}

		ret = obmm_unexport(&cmd_param.unexport);
	} break;
	case OBMM_CMD_UNIMPORT: {
		ret = (int)copy_from_user(&cmd_param.unimport, (void __user *)arg,
					  sizeof(struct obmm_cmd_unimport));
		if (ret) {
			pr_err("failed to load unimport argument\n");
			return -EFAULT;
		}

		ret = obmm_unimport(&cmd_param.unimport);
	} break;
	case OBMM_CMD_ADDR_QUERY: {
		ret = (int)copy_from_user(&cmd_param.query, (void __user *)arg,
					  sizeof(struct obmm_cmd_addr_query));
		if (ret) {
			pr_err("failed to load addr_query argument\n");
			return -EFAULT;
		}

		ret = obmm_addr_query(&cmd_param.query);
		if (ret)
			return ret;

		ret = (int)copy_to_user((void __user *)arg, &cmd_param.query,
					sizeof(struct obmm_cmd_addr_query));
		if (ret) {
			pr_err("failed to write obmm_query result\n");
			return -EFAULT;
		}
	} break;
	case OBMM_CMD_EXPORT_PID: {
		ret = (int)copy_from_user(&cmd_param.export_pid, (void __user *)arg,
					  sizeof(struct obmm_cmd_export_pid));
		if (ret) {
			pr_err("Failed to load export_pid param.\n");
			return -EFAULT;
		}

		ret = obmm_export_pid(&cmd_param.export_pid);
		if (ret)
			return ret;

		ret = (int)copy_to_user((void __user *)arg, &cmd_param.export_pid,
					sizeof(cmd_param.export_pid));
		if (ret) {
			pr_err("failed to write export_pid result; object stays published\n");
			return -EFAULT;
		}
	} break;
	case OBMM_CMD_DECLARE_PREIMPORT: {
		ret = (int)copy_from_user(&cmd_param.preimport, (void __user *)arg,
					  sizeof(struct obmm_cmd_preimport));
		if (ret) {
			pr_err("failed to load preimport argument\n");
			return -EFAULT;
		}

		ret = obmm_preimport(&cmd_param.preimport);
		if (ret)
			return ret;

		if (copy_to_user((void __user *)arg, &cmd_param.preimport,
				 sizeof(cmd_param.preimport))) {
			/* The range is already published; the handle is lost. There is
			 * no safe undo that cannot fail itself, so warn and leave it to
			 * the accepted-leak class.
			 */
			pr_warn("failed to write preimport result; the declared range has no handle\n");
			return -EFAULT;
		}
		return 0;
	}
	case OBMM_CMD_UNDECLARE_PREIMPORT: {
		ret = (int)copy_from_user(&cmd_param.preimport, (void __user *)arg,
					  sizeof(struct obmm_cmd_preimport));
		if (ret) {
			pr_err("failed to load preimport argument\n");
			return -EFAULT;
		}

		ret = obmm_unpreimport(&cmd_param.preimport);
	} break;
	case OBMM_CMD_SWITCH_BEGIN: {
		/* pre-check CAP_SYS_ADMIN so non-root never reaches copy_from_user */
		if (!capable(CAP_SYS_ADMIN)) {
			pr_err_ratelimited("switch_begin: no CAP_SYS_ADMIN\n");
			return -EPERM;
		}
		ret = (int)copy_from_user(&cmd_param.switch_begin, (void __user *)arg,
					  sizeof(struct obmm_cmd_switch_begin));
		if (ret) {
			pr_err("failed to load switch_begin argument\n");
			return -EFAULT;
		}

		/* obmm_switch_begin copies outputs after releasing the locks, so a
		 * faulting user destination cannot wedge the gap.
		 */
		ret = obmm_switch_begin(&cmd_param.switch_begin,
					(void __user *)arg);
	} break;
	case OBMM_CMD_SWITCH_END: {
		if (!capable(CAP_SYS_ADMIN)) {
			pr_err_ratelimited("switch_end: no CAP_SYS_ADMIN\n");
			return -EPERM;
		}
		ret = (int)copy_from_user(&cmd_param.switch_end, (void __user *)arg,
					  sizeof(struct obmm_cmd_switch_end));
		if (ret) {
			pr_err("failed to load switch_end argument\n");
			return -EFAULT;
		}

		ret = obmm_switch_end(&cmd_param.switch_end);
	} break;
	default:
		ret = -ENOTTY;
	}

	return ret;
}

const struct file_operations obmm_dev_fops = { .owner = THIS_MODULE,
					       .unlocked_ioctl = obmm_dev_ioctl,
					       .open = obmm_dev_open,
					       .flush = obmm_dev_flush };

static struct miscdevice obmm_dev_handle = { .minor = MISC_DYNAMIC_MINOR,
					     .name = OBMM_DEV_NAME,
					     .fops = &obmm_dev_fops };

static void ubmem_feature_probe(void)
{
	unsigned long long features = ub_feature_get();

	if (features & UB_MEM_FEATURE_MASK)
		static_branch_enable(&obmm_enabled);

	pr_info("ub_feature: %#llx, obmm_enabled: %ld\n", features,
		static_branch_likely(&obmm_enabled));
}

static int __init obmm_init(void)
{
	int ret;

	pr_info("obmm_module: init started\n");

	ubmem_feature_probe();
	/* must precede allocator init: the memseg gates read the hardware
	 * capability (and the mode derived from it).
	 */
	obmm_hw_capability_init();
	userspace_coherence_mode = obmm_hw_clean_no_flush() && obmm_hw_wb_needs_drain();
	ret = ubmempool_allocator_init();
	if (ret) {
		pr_err("Failed to init allocator. ret=%pe\n", ERR_PTR(ret));
		return ret;
	}

	spin_lock_init(&g_obmm_ctx_info.lock);
	INIT_LIST_HEAD(&g_obmm_ctx_info.regions);

	ret = obmm_shm_dev_init();
	if (ret) {
		pr_err("failed to initialize obmm_shm_dev. ret=%pe\n", ERR_PTR(ret));
		goto out_allocator_exit;
	}

	module_addr_check_init();

	ret = module_preimport_init();
	if (ret) {
		pr_err("failed to initialize preimport range manager. ret=%pe.\n", ERR_PTR(ret));
		goto out_addr_check_exit;
	}

	ret = lowmem_notify_init();
	if (ret) {
		pr_err("failed to initialize lowmem handler. ret=%pe\n", ERR_PTR(ret));
		goto out_module_import_exit;
	}

	obmm_switch_wq = alloc_workqueue("obmm_switch", 0, 0);
	if (!obmm_switch_wq) {
		pr_err("failed to allocate obmm_switch workqueue\n");
		ret = -ENOMEM;
		goto out_lowmem_exit;
	}

	/* Register last: no ioctl may arrive before init is complete. */
	ret = misc_register(&obmm_dev_handle);
	if (ret) {
		pr_err("Failed to register root device. ret=%pe\n", ERR_PTR(ret));
		goto out_switch_wq_exit;
	}
	pr_info("obmm_module: init completed\n");
	return ret;

out_switch_wq_exit:
	destroy_workqueue(obmm_switch_wq);
out_lowmem_exit:
	lowmem_notify_exit();
out_module_import_exit:
	module_preimport_exit();
out_addr_check_exit:
	module_addr_check_exit();
	obmm_shm_dev_exit();
out_allocator_exit:
	ubmempool_allocator_exit();
	return ret;
}

static void __exit obmm_exit(void)
{
	pr_info("obmm_module: exit started\n");

	misc_deregister(&obmm_dev_handle);
	/* no new switch can begin after misc_deregister: drain pending finishers */
	destroy_workqueue(obmm_switch_wq);
	lowmem_notify_exit();
	module_preimport_exit();
	module_addr_check_exit();
	obmm_shm_dev_exit();
	ubmempool_allocator_exit();

	pr_info("obmm_module: exit completed\n");
}

module_init(obmm_init);
module_exit(obmm_exit);

MODULE_DESCRIPTION("OBMM Framework's implementations.");
MODULE_AUTHOR("Huawei Tech. Co., Ltd.");
MODULE_LICENSE("GPL");
