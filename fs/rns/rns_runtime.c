// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/bitmap.h>
#include <linux/anon_inodes.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include "rns_budget.h"
#include "rns_control.h"
#include "rns_capture.h"
#include "rns_cr.h"
#include "rns_log.h"
#include "rns_tcc.h"
#include "rns_bpf.h"
#include "rns_runtime_hooks.h"

/**
 * struct rns_required_hook - exact mandatory M3 program attachment
 * @name: original program name, compared using the kernel name width
 * @target: verifier-confirmed native target name
 * @type: exact native attachment type
 * @sleepable: required program execution context
 */
struct rns_required_hook {
	const char *name, *target;
	u32 type;
	bool sleepable;
};

#define RNS_HOOK(name, target, type, sleep) { name, target, type, sleep },
static const struct rns_required_hook rns_required[] = {
	RNS_REQUIRED_HOOKS(RNS_HOOK)
};

#undef RNS_HOOK

/**
 * struct rns_runtime_area - original area retained across an explicit stop retry
 * @node: membership protected by runtime status serialization
 * @area: owned original parent, never resolved again by numeric identity
 * @catalog: action-local cursor; always closed before returning to userspace
 * @info: sizes from the same acquiring catalog
 * @error: original area-specific error
 * @committed: complete STOPPED directory confirmed by M5
 * @released: saved memory ownership returned after all areas committed
 */
struct rns_runtime_area {
	struct list_head node;
	struct rns_area *area;
	struct rns_catalog *catalog;
	struct rns_catalog_info info;
	int error;
	bool committed, released;
};

static DEFINE_MUTEX(rns_runtime_lock);
static DEFINE_MUTEX(rns_runtime_execute);
static struct bpf_link *rns_links[ARRAY_SIZE(rns_required)];
static struct file *rns_link_files[ARRAY_SIZE(rns_required)];
static struct file *rns_cleanup_trigger;
/* Serialize link acquisition with runtime link retirement. */
static DEFINE_SPINLOCK(rns_pwrite_vfs_link_lock);
static struct bpf_link *rns_pwrite_vfs_link;

struct bpf_link *rns_pwrite_runtime_link_get(void);
struct bpf_link *rns_pwrite_runtime_link_get(void)
{
	struct bpf_link *link;
	unsigned long flags;

	spin_lock_irqsave(&rns_pwrite_vfs_link_lock, flags);
	link = rns_pwrite_vfs_link ?
		       bpf_link_inc_not_zero(rns_pwrite_vfs_link) :
		       NULL;
	if (IS_ERR(link))
		link = NULL;
	spin_unlock_irqrestore(&rns_pwrite_vfs_link_lock, flags);
	return link;
}

static u32 rns_link_ids[ARRAY_SIZE(rns_required)];
static u32 rns_program_ids[ARRAY_SIZE(rns_required)];
static struct bpf_map *rns_runtime_map;
static struct rns_policy *rns_runtime_policy;
static u64 rns_runtime_generation;
static u32 rns_runtime_state, rns_runtime_cursor = 1, rns_runtime_count;
static int rns_runtime_error;
static bool rns_runtime_enumerated;
static bool rns_runtime_finalizers;
static bool rns_runtime_finalizers_started;
static DEFINE_SPINLOCK(rns_finalizers_lock);
static LIST_HEAD(rns_runtime_areas);

#define RNS_STOP_WAIT_MS 5000
#define RNS_STOP_PREWRITE_WAIT_MS 30000

/**
 * rns_runtime_prog_sleepable - read the target kernel's native program context
 * @prog: validated program with a non-NULL auxiliary descriptor
 * Return: The native program's sleepable execution context.
 */
static bool rns_runtime_prog_sleepable(const struct bpf_prog *prog)
{
	return !!prog->sleepable;
}

static int rns_runtime_link_check(struct bpf_link *link, u32 *slot)
{
	struct bpf_link_info info = {};
	const struct bpf_prog *prog = link->prog;
	u32 i;
	int ret;

	if (link->type != BPF_LINK_TYPE_TRACING || !prog || !prog->aux ||
	    !link->ops || !link->ops->fill_link_info || link->ops->detach ||
	    link->ops->update_prog || !prog->aux->attach_func_name)
		return -EINVAL;
	ret = link->ops->fill_link_info(link, &info);
	if (ret)
		return ret;
	if (info.tracing.target_btf_id != prog->aux->attach_btf_id)
		return -ESTALE;
	for (i = 0; i < ARRAY_SIZE(rns_required); i++) {
		const struct rns_required_hook *required = &rns_required[i];
		bool own = !strcmp(required->target, "rns_capture_tag_query");

		if (info.tracing.attach_type != required->type ||
		    strcmp(prog->aux->attach_func_name, required->target) ||
		    strncmp(prog->aux->name, required->name, BPF_OBJ_NAME_LEN - 1) ||
		    rns_runtime_prog_sleepable(prog) != required->sleepable)
			continue;
		/* dst_trampoline is consumed and cleared by native link attach. */
		if (prog->aux->mod != (own ? THIS_MODULE : NULL))
			return -ESTALE;
		if (prog->type != (required->type == BPF_LSM_MAC ?
				  BPF_PROG_TYPE_LSM : BPF_PROG_TYPE_TRACING))
			return -EINVAL;
		*slot = i;
		return 0;
	}
	return -EINVAL;
}

static void rns_runtime_links_put(struct bpf_link **links)
{
	u32 i;
	unsigned long flags;

	if (links == rns_links) {
		spin_lock_irqsave(&rns_pwrite_vfs_link_lock, flags);
		rns_pwrite_vfs_link = NULL;
		spin_unlock_irqrestore(&rns_pwrite_vfs_link_lock, flags);
	}
	for (i = 0; i < ARRAY_SIZE(rns_required); i++) {
		if (links[i])
			bpf_link_put(links[i]);
		links[i] = NULL;
	}
}

/* Unknown hooks remain attached until the final wrapped file has closed. */
static bool rns_runtime_detach_after_save(u32 i)
{
	static const char *const release[] = {
		"rns_rename_path_exit",
		"rns_rename_enter", "rns_whiteout_candidate",
		"rns_whiteout_ready", "rns_rename_exit",
		"rns_truncate_path_enter", "rns_truncate_path_exit",
		"rns_setattr_enter", "rns_setattr_exit",
		"rns_unlink_enter", "rns_unlink_exit",
		"rns_mkdir_path_enter", "rns_mkdir_path_exit",
		"rns_mknod_path_enter", "rns_mknod_path_exit",
		"rns_rmdir_path_enter", "rns_rmdir_path_exit",
		"rns_open_lookup_enter", "rns_open_lookup_exit",
		"rns_create_parent_unlock", "rns_regular_enter",
		"rns_regular_exit", "rns_object_enter",
		"rns_object_exit", "rns_mkdir_enter",
		"rns_mkdir_exit", "rns_mknod_enter",
		"rns_mknod_exit",
	};
	u32 j;

	for (j = 0; j < ARRAY_SIZE(release); j++)
		if (!strcmp(rns_required[i].name, release[j]))
			return true;
	return false;
}

/* Detach these guards on the closing task before queuing the remaining work. */
static bool rns_runtime_close_detach(u32 i)
{
	static const char *const immediate[] = {
		"rns_file_permission", "rns_rename_path_enter", "rns_inode_rename",
		"rns_inode_setattr", "rns_inode_unlink", "rns_inode_rmdir",
		"rns_inode_mkdir",
	};
	u32 j;

	for (j = 0; j < ARRAY_SIZE(immediate); j++)
		if (!strcmp(rns_required[i].name, immediate[j]))
			return true;
	return false;
}

static void rns_runtime_files_put(struct file **files)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(rns_required); i++) {
		if (files[i])
			fput(files[i]);
		files[i] = NULL;
	}
}

/**
 * rns_runtime_finalizers_release - release retained hooks after their last file
 * @work: preallocated cleanup, queued with its own module reference
 *
 * Context: Sleepable. Native BPF teardown waits for executing programs; the
 * module exit flushes this work past its final module_put and callback return.
 */
static void rns_runtime_finalizers_release(struct work_struct *work)
{
	struct file *files[ARRAY_SIZE(rns_required)] = {};
	struct bpf_link *links[ARRAY_SIZE(rns_required)] = {};
	unsigned long flags;
	u32 i;

	mutex_lock(&rns_runtime_lock);
	spin_lock_irqsave(&rns_finalizers_lock, flags);
	if (rns_runtime_finalizers && !rns_capture_files_busy()) {
		WRITE_ONCE(rns_runtime_finalizers, false);
		rns_runtime_finalizers_started = false;
		spin_lock(&rns_pwrite_vfs_link_lock);
		rns_pwrite_vfs_link = NULL;
		spin_unlock(&rns_pwrite_vfs_link_lock);
		memcpy(files, rns_link_files, sizeof(files));
		memset(rns_link_files, 0, sizeof(rns_link_files));
		memcpy(links, rns_links, sizeof(links));
		memset(rns_links, 0, sizeof(rns_links));
	}
	spin_unlock_irqrestore(&rns_finalizers_lock, flags);
	mutex_unlock(&rns_runtime_lock);
	/* Keep the direct link reference until its file's __fput completes:
	 * these two tracing links observe __fput itself.
	 */
	for (i = 0; i < ARRAY_SIZE(rns_required); i++)
		if (files[i])
			__fput_sync(files[i]);
	rns_runtime_links_put(links);
	module_put(THIS_MODULE);
}

static DECLARE_WORK(rns_finalizers_work, rns_runtime_finalizers_release);

static int rns_cleanup_trigger_release(struct inode *inode, struct file *file)
{
	if (file->private_data == file && READ_ONCE(rns_runtime_finalizers_started)) {
		__module_get(THIS_MODULE);
		if (!schedule_work(&rns_finalizers_work))
			module_put(THIS_MODULE);
	}
	return 0;
}

static const struct file_operations rns_cleanup_trigger_fops = {
	.owner = THIS_MODULE,
	.release = rns_cleanup_trigger_release,
};

void rns_runtime_file_closed(void)
{
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&rns_finalizers_lock, flags);
	if (rns_runtime_finalizers && !rns_runtime_finalizers_started &&
	    !rns_capture_files_busy()) {
		rns_runtime_finalizers_started = true;
		/* fput task work is LIFO: queue cleanup before the link files. */
		fput(rns_cleanup_trigger);
		rns_cleanup_trigger = NULL;
		/* __fput hooks must survive the current invocation. Other link
		 * files use native task work after this callback has returned.
		 */
		for (i = 0; i < ARRAY_SIZE(rns_required); i++) {
			if (rns_runtime_close_detach(i) && rns_link_files[i]) {
				fput(rns_link_files[i]);
				rns_link_files[i] = NULL;
			}
		}
	}
	spin_unlock_irqrestore(&rns_finalizers_lock, flags);
}

/**
 * rns_runtime_capture_release - drop capture ownership after saved history
 *
 * Context: Sleepable, runtime status lock held. Keep attribution and capture
 * with finalization while a wrapped file remains: a managed caller must still
 * be rejected after save, while an unrelated caller of the same file stays
 * native. Its last close queues release without another STOP or polling loop.
 */
static void rns_runtime_capture_release(void)
{
	bool busy = rns_capture_files_busy();
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&rns_finalizers_lock, flags);
	WRITE_ONCE(rns_runtime_finalizers, busy);
	rns_runtime_finalizers_started = false;
	if (!busy) {
		fput(rns_cleanup_trigger);
		rns_cleanup_trigger = NULL;
		rns_runtime_files_put(rns_link_files);
		rns_runtime_links_put(rns_links);
	} else {
		/* Stop-time guards remain until the final wrapped file closes. */
		for (i = 0; i < ARRAY_SIZE(rns_required); i++) {
			if (rns_runtime_detach_after_save(i) && rns_link_files[i]) {
				fput(rns_link_files[i]);
				rns_link_files[i] = NULL;
			}
			if ((rns_runtime_detach_after_save(i) ||
			     rns_runtime_close_detach(i)) && rns_links[i]) {
				bpf_link_put(rns_links[i]);
				rns_links[i] = NULL;
			}
		}
	}
	spin_unlock_irqrestore(&rns_finalizers_lock, flags);
	/* Close may have raced the first observation before publishing the flag. */
	if (busy && !rns_capture_files_busy())
		rns_runtime_file_closed();
}

static int rns_runtime_validate(struct bpf_link **links, struct bpf_map *map)
{
	struct bpf_map *tags = NULL;
	bool seed_seen = false;
	u32 i, j, slot;
	int ret;

	for (i = 0; i < ARRAY_SIZE(rns_required); i++) {
		struct bpf_prog_aux *aux;

		if (!links[i])
			return -ENODATA;
		ret = rns_runtime_link_check(links[i], &slot);
		if (ret || slot != i)
			return ret ?: -ESTALE;
		aux = links[i]->prog->aux;
		mutex_lock(&aux->used_maps_mutex);
		ret = 0;
		for (j = 0; j < aux->used_map_cnt; j++) {
			struct bpf_map *used = aux->used_maps[j];

			if (!strcmp(used->name, "rns_seed_map")) {
				if (used != map) {
					ret = -ESTALE;
					break;
				}
				seed_seen = true;
			} else if (!strcmp(used->name, "rns_tags")) {
				if (used->map_type != BPF_MAP_TYPE_TASK_STORAGE ||
				    used->key_size != sizeof(u32) ||
				    used->value_size != 24 + sizeof(struct rns_seed_value) ||
				    (tags && tags != used)) {
					ret = -ESTALE;
					break;
				}
				tags = used;
			}
		}
		mutex_unlock(&aux->used_maps_mutex);
		if (ret)
			return ret;
	}
	return seed_seen && tags ? 0 : -ENODATA;
}

int rns_runtime_ready(struct rns_policy *policy, const s32 *fds, u32 count,
		      u64 generation)
{
	struct bpf_link *links[ARRAY_SIZE(rns_required)] = {};
	struct file *files[ARRAY_SIZE(rns_required)] = {};
	struct file *trigger;
	struct bpf_link *link;
	struct file *file;
	struct bpf_map *map;
	u32 i, slot;
	int ret = 0;

	if (!policy || policy->generation != generation || !generation ||
	    count != ARRAY_SIZE(rns_required) || !fds)
		return -EINVAL;
	map = rns_seed_map_hold(generation);
	if (IS_ERR(map))
		return PTR_ERR(map);
	for (i = 0; i < count; i++) {
		link = bpf_link_get_from_fd(fds[i]);
		if (IS_ERR(link)) {
			ret = PTR_ERR(link);
			goto out;
		}
		ret = rns_runtime_link_check(link, &slot);
		if (ret || links[slot]) {
			bpf_link_put(link);
			ret = ret ?: -EEXIST;
			goto out;
		}
		file = fget(fds[i]);
		if (!file || file->private_data != link) {
			if (file)
				fput(file);
			bpf_link_put(link);
			ret = -ESTALE;
			goto out;
		}
		links[slot] = link;
		files[slot] = file;
	}
	ret = rns_runtime_validate(links, map);
	if (ret)
		goto out;
	trigger = anon_inode_getfile("rns-cleanup-trigger", &rns_cleanup_trigger_fops,
				     NULL, O_RDONLY);
	if (IS_ERR(trigger)) {
		ret = PTR_ERR(trigger);
		goto out;
	}
	mutex_lock(&rns_runtime_lock);
	if (rns_runtime_generation) {
		ret = -EBUSY;
	} else {
		for (i = 0; i < count; i++) {
			rns_link_ids[i] = links[i]->id;
			rns_program_ids[i] = links[i]->prog->aux->id;
		}
		memcpy(rns_links, links, sizeof(links));
		{
			unsigned long flags;

			spin_lock_irqsave(&rns_pwrite_vfs_link_lock, flags);
			for (i = 0; i < ARRAY_SIZE(rns_required); i++)
				if (rns_required[i].type == BPF_TRACE_FENTRY &&
				    !strcmp(rns_required[i].target,
					    "vfs_write") &&
				    !strcmp(rns_required[i].name,
					    "rns_pwrite_vfs_entry"))
					rns_pwrite_vfs_link = rns_links[i];
			spin_unlock_irqrestore(&rns_pwrite_vfs_link_lock,
					       flags);
		}
		memset(links, 0, sizeof(links));
		memcpy(rns_link_files, files, sizeof(files));
		memset(files, 0, sizeof(files));
		trigger->private_data = trigger;
		rns_cleanup_trigger = trigger;
		trigger = NULL;
		rns_runtime_map = map;
		map = NULL;
		refcount_inc(&policy->refs);
		rns_runtime_policy = policy;
		rns_runtime_generation = generation;
		rns_runtime_state = RNS_STOP_NOT_STARTED;
	}
	mutex_unlock(&rns_runtime_lock);
	if (trigger)
		fput(trigger);
out:
	rns_runtime_files_put(files);
	rns_runtime_links_put(links);
	if (map)
		bpf_map_put(map);
	return ret;
}

int rns_runtime_capture_check(void)
{
	int ret;

	mutex_lock(&rns_runtime_lock);
	ret = !rns_runtime_generation ? -EAGAIN :
		rns_runtime_state != RNS_STOP_NOT_STARTED ? -ESHUTDOWN :
		rns_runtime_validate(rns_links, rns_runtime_map);
	mutex_unlock(&rns_runtime_lock);
	return ret;
}

int rns_runtime_adopt(struct rns_policy *policy, int map_fd, const s32 *fds,
		      u32 count, u64 generation, struct rns_adopt_result *result)
{
	DECLARE_BITMAP(seen, ARRAY_SIZE(rns_required));
	struct bpf_map *map = NULL;
	struct bpf_link *link;
	u32 i, slot;
	int ret;

	*result = (struct rns_adopt_result) {};
	if (!fds || count != ARRAY_SIZE(rns_required) || map_fd < -1)
		return -EINVAL;
	for (i = 0; i < count; i++)
		if (fds[i] < -1)
			return -EINVAL;
	mutex_lock(&rns_runtime_lock);
	if (generation == rns_runtime_generation && policy == rns_runtime_policy &&
	    rns_runtime_state == RNS_STOP_SAVED) {
		/* Saved-only cleanup may already have removed some original pins.
		 * Remaining pinned IDs cannot be recycled while their fd is held.
		 * This path never opens capture admission or replaces resources.
		 */
		ret = 0;
		for (i = 0; !ret && i < count; i++) {
			if (fds[i] == -1)
				continue;
			link = bpf_link_get_from_fd(fds[i]);
			if (IS_ERR(link)) {
				ret = PTR_ERR(link);
				break;
			}
			ret = rns_runtime_link_check(link, &slot);
			if (!ret && (slot != i || link->id != rns_link_ids[i] ||
				     link->prog->aux->id != rns_program_ids[i]))
				ret = -ESTALE;
			bpf_link_put(link);
		}
		if (!ret && map_fd >= 0) {
			struct bpf_map *original = rns_seed_map_hold(generation);

			map = bpf_map_get(map_fd);
			if (IS_ERR(original) || IS_ERR(map))
				ret = IS_ERR(original) ? PTR_ERR(original) : PTR_ERR(map);
			else if (map != original)
				ret = -ESTALE;
			if (!IS_ERR(map))
				bpf_map_put(map);
			if (!IS_ERR(original))
				bpf_map_put(original);
		}
		result->valid = !ret;
		mutex_unlock(&rns_runtime_lock);
		return ret;
	}
	mutex_unlock(&rns_runtime_lock);
	if (map_fd >= 0) {
		map = bpf_map_get(map_fd);
		if (IS_ERR(map))
			return PTR_ERR(map);
	}
	bitmap_zero(seen, ARRAY_SIZE(rns_required));
	mutex_lock(&rns_runtime_lock);
	ret = generation != rns_runtime_generation || policy != rns_runtime_policy ||
		(map && map != rns_runtime_map) ? -ESTALE : 0;
	for (i = 0; !ret && i < count; i++) {
		/* A missing userspace pin is not a missing kernel reference. */
		if (fds[i] == -1)
			continue;
		link = bpf_link_get_from_fd(fds[i]);
		if (IS_ERR(link)) {
			ret = PTR_ERR(link);
			break;
		}
		ret = rns_runtime_link_check(link, &slot);
		if (!ret && slot != i)
			ret = -ESTALE;
		if (!ret && (rns_links[slot] != link || test_and_set_bit(slot, seen)))
			ret = -ESTALE;
		bpf_link_put(link);
	}
	if (!ret)
		ret = rns_runtime_validate(rns_links, rns_runtime_map);
	if (!ret) {
		result->valid = true;
		result->ready = rns_runtime_state == RNS_STOP_NOT_STARTED;
	}
	mutex_unlock(&rns_runtime_lock);
	if (map)
		bpf_map_put(map);
	return ret;
}

static void rns_runtime_report(struct rns_stop_area *areas, u32 capacity,
			       struct rns_stop_result *result)
{
	struct rns_runtime_area *entry;
	u32 filled = 0;

	mutex_lock(&rns_runtime_lock);
	*result = (struct rns_stop_result) {
		.areas_count = rns_runtime_count, .state = rns_runtime_state,
		.error = rns_runtime_error, .valid = true,
	};
	list_for_each_entry(entry, &rns_runtime_areas, node) {
		if (filled == capacity)
			break;
		areas[filled++] = (struct rns_stop_area) {
			.area_id = rns_area_id(entry->area), .error = entry->error,
			.state = entry->error ? RNS_STOP_AREA_FAILED : entry->committed ?
				RNS_STOP_AREA_COMMITTED : RNS_STOP_AREA_PENDING,
		};
	}
	mutex_unlock(&rns_runtime_lock);
}

static void rns_runtime_catalogs_close(void)
{
	struct rns_runtime_area *entry;

	list_for_each_entry(entry, &rns_runtime_areas, node) {
		if (entry->catalog)
			rns_cr_catalog_close(entry->catalog);
		entry->catalog = NULL;
	}
}

static int rns_runtime_collect_areas(void)
{
	struct rns_runtime_area *entry;
	struct rns_area *area;
	u32 cursor;

	while (!rns_runtime_enumerated) {
		cursor = rns_runtime_cursor;
		area = rns_tcc_next_area(&cursor);
		if (!area) {
			rns_runtime_enumerated = true;
			break;
		}
		entry = rns_budget_kzalloc(sizeof(*entry), GFP_KERNEL);
		if (!entry || rns_runtime_count == U32_MAX) {
			rns_budget_kfree(entry);
			rns_area_put(area);
			return entry ? -EOVERFLOW : -ENOMEM;
		}
		entry->area = area;
		rns_area_prewrite_stop_freeze(area);
		mutex_lock(&rns_runtime_lock);
		list_add_tail(&entry->node, &rns_runtime_areas);
		rns_runtime_count++;
		rns_runtime_cursor = cursor;
		mutex_unlock(&rns_runtime_lock);
	}
	return 0;
}

/* DEL completed after an earlier stop retained this area. */
static void rns_runtime_area_retired(struct rns_runtime_area *entry)
{
	mutex_lock(&rns_runtime_lock);
	list_del(&entry->node);
	rns_runtime_count--;
	mutex_unlock(&rns_runtime_lock);
	rns_area_put(entry->area);
	rns_budget_kfree(entry);
}

static int rns_runtime_save(void)
{
	struct rns_runtime_area *entry, *next;
	ktime_t deadline;
	u64 pending;
	bool paused = false;
	int ret;

	ret = rns_runtime_collect_areas();
	if (ret)
		goto out;
	list_for_each_entry_safe(entry, next, &rns_runtime_areas, node) {
		/* Admission is closed and the area frozen before this snapshot. */
		ret = rns_tcc_prewrite_count(entry->area, &pending);
		if (ret)
			goto failed;
		deadline = ktime_add_ms(ktime_get(), pending ?
					RNS_STOP_PREWRITE_WAIT_MS : RNS_STOP_WAIT_MS);
		ret = rns_tcc_prewrite_stop_wait(entry->area, deadline);
		if (ret == -ESRCH) {
			rns_runtime_area_retired(entry);
			continue;
		}
		if (ret)
			goto failed;
	}
	/* Never stop reclaim while a foreground writer still needs its progress. */
	rns_cr_reclaim_pause();
	paused = true;
	list_for_each_entry(entry, &rns_runtime_areas, node) {
		ret = rns_cr_stop_seal(entry->area);
		if (ret)
			goto failed;
	}
	mutex_lock(&rns_runtime_lock);
	rns_runtime_state = RNS_STOP_SAVING;
	mutex_unlock(&rns_runtime_lock);
	list_for_each_entry(entry, &rns_runtime_areas, node) {
		if (entry->released)
			continue;
		entry->catalog = rns_cr_catalog_open(entry->area, &entry->info);
		if (IS_ERR(entry->catalog)) {
			ret = PTR_ERR(entry->catalog);
			entry->catalog = NULL;
			goto failed;
		}
		ret = entry->committed ? 0 :
			rns_log_flush(entry->area, entry->catalog, &entry->info);
		if (ret)
			goto failed;
		mutex_lock(&rns_runtime_lock);
		entry->committed = true;
		entry->error = 0;
		mutex_unlock(&rns_runtime_lock);
		rns_cr_catalog_close(entry->catalog);
		entry->catalog = NULL;
	}
	/* No material is returned before every original area has committed. */
	list_for_each_entry(entry, &rns_runtime_areas, node) {
		if (entry->released)
			continue;
		entry->catalog = rns_cr_catalog_open(entry->area, &entry->info);
		if (IS_ERR(entry->catalog)) {
			ret = PTR_ERR(entry->catalog);
			entry->catalog = NULL;
			goto failed;
		}
		ret = rns_cr_catalog_release_saved(&entry->catalog);
		if (ret)
			goto failed;
		entry->released = true;
	}
	ret = rns_cr_drain();
	if (ret)
		goto out;
	ret = rns_tcc_gc_drain();
	if (ret)
		goto out;
	ret = rns_capture_stop();
	if (ret)
		goto out;
	mutex_lock(&rns_runtime_lock);
	rns_runtime_state = RNS_STOP_SAVED;
	list_for_each_entry(entry, &rns_runtime_areas, node)
		rns_area_prewrite_stop_saved(entry->area);
	rns_runtime_capture_release();
	if (rns_runtime_map)
		bpf_map_put(rns_runtime_map);
	rns_runtime_map = NULL;
	mutex_unlock(&rns_runtime_lock);
	ret = 0;
	goto out;
failed:
	mutex_lock(&rns_runtime_lock);
	entry->error = ret;
	mutex_unlock(&rns_runtime_lock);
	rns_runtime_catalogs_close();
out:
	if (paused)
		rns_cr_reclaim_resume();
	return ret;
}

static void rns_runtime_areas_put(void)
{
	struct rns_runtime_area *entry, *next;

	list_for_each_entry_safe(entry, next, &rns_runtime_areas, node) {
		list_del(&entry->node);
		rns_area_put(entry->area);
		rns_budget_kfree(entry);
	}
	rns_runtime_count = 0;
	rns_runtime_cursor = 1;
	rns_runtime_enumerated = false;
}

static int rns_runtime_cancel(void)
{
	struct rns_runtime_area *entry, *next;
	struct rns_chain_count count;
	struct rns_chain **chains;
	size_t i;
	int ret;

	list_for_each_entry(entry, &rns_runtime_areas, node)
		if (entry->released)
			return -EBUSY;
	/* Resolve every uncertain STOP header before thawing any area. */
	list_for_each_entry(entry, &rns_runtime_areas, node) {
		ret = rns_log_stop_resolve(entry->area);
		if (ret)
			return ret;
	}
	/* Hold old promotions until all history restore and thaw steps finish. */
	list_for_each_entry(entry, &rns_runtime_areas, node) {
		ret = rns_tcc_prewrite_cancel_begin(entry->area);
		if (ret && ret != -ESRCH)
			goto cancel_abort;
	}
	list_for_each_entry_safe(entry, next, &rns_runtime_areas, node) {
		ret = rns_tcc_area_fill_chains(entry->area, NULL, 0, &count);
		if (ret == -ESRCH) {
			rns_runtime_area_retired(entry);
			continue;
		}
		if (ret)
			goto cancel_abort;
		chains = rns_budget_kvzalloc(array_size(count.total, sizeof(*chains)),
					     GFP_KERNEL);
		if (count.total && !chains) {
			ret = -ENOMEM;
			goto cancel_abort;
		}
		ret = rns_tcc_area_fill_chains(entry->area, chains, count.total, &count);
		for (i = 0; !ret && i < count.active; i++)
			ret = rns_cr_stop_resume(chains[i], rns_area_policy(entry->area));
		rns_tcc_snapshot_put(chains, count.filled);
		rns_budget_kvfree(chains);
		if (!ret)
			ret = rns_log_mark_active(entry->area);
		if (ret)
			goto cancel_abort;
	}
	list_for_each_entry(entry, &rns_runtime_areas, node)
		rns_cr_area_thaw_loaded(entry->area);
	list_for_each_entry(entry, &rns_runtime_areas, node)
		rns_tcc_prewrite_cancel_end(entry->area, true);
	mutex_lock(&rns_runtime_lock);
	rns_runtime_areas_put();
	mutex_unlock(&rns_runtime_lock);
	return 0;
cancel_abort:
	list_for_each_entry(entry, &rns_runtime_areas, node)
		rns_tcc_prewrite_cancel_end(entry->area, false);
	return ret;
}

int rns_runtime_stop(const struct rns_save_and_stop *request,
		     struct rns_stop_area *areas, u32 capacity,
		     struct rns_stop_result *result)
{
	u32 state;
	int ret = 0;

	*result = (struct rns_stop_result) {};
	mutex_lock(&rns_runtime_lock);
	state = rns_runtime_state;
	if (!rns_runtime_generation || request->generation != rns_runtime_generation)
		ret = -ESTALE;
	mutex_unlock(&rns_runtime_lock);
	if (ret)
		return ret;
	if (request->action == RNS_STOP_QUERY) {
		rns_runtime_report(areas, capacity, result);
		return 0;
	}
	if (!mutex_trylock(&rns_runtime_execute))
		return -EBUSY;
	mutex_lock(&rns_runtime_lock);
	state = rns_runtime_state;
	mutex_unlock(&rns_runtime_lock);
	if (state == RNS_STOP_SAVED) {
		ret = request->action == RNS_STOP_CANCEL ? -EALREADY : 0;
		goto report;
	}
	if (request->action == RNS_STOP_CANCEL) {
		ret = rns_runtime_cancel();
	} else {
		mutex_lock(&rns_runtime_lock);
		rns_runtime_state = RNS_STOP_DRAINING;
		mutex_unlock(&rns_runtime_lock);
		ret = rns_runtime_save();
	}
	mutex_lock(&rns_runtime_lock);
	rns_runtime_error = ret;
	rns_runtime_state = ret ? RNS_STOP_FAILED :
		request->action == RNS_STOP_CANCEL ? RNS_STOP_NOT_STARTED : RNS_STOP_SAVED;
	mutex_unlock(&rns_runtime_lock);
report:
	rns_runtime_report(areas, capacity, result);
	mutex_unlock(&rns_runtime_execute);
	return ret;
}

void rns_runtime_fini(void)
{
	flush_work(&rns_finalizers_work);
	rns_runtime_areas_put();
	rns_runtime_files_put(rns_link_files);
	rns_runtime_links_put(rns_links);
	if (rns_runtime_map)
		bpf_map_put(rns_runtime_map);
	rns_runtime_map = NULL;
	rns_policy_put(rns_runtime_policy);
	rns_runtime_policy = NULL;
	rns_runtime_generation = 0;
}
