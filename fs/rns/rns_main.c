// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "rns: " fmt

#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/ptrace.h>
#include <linux/ratelimit.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/vmalloc.h>

#include "rns.h"
#include "rns_budget.h"
#include "rns_capture.h"
#include "rns_control.h"
#include "rns_cr.h"
#include "rns_log.h"
#include "rns_persist.h"
#include "rns_tcc.h"

/**
 * DOC: Final main request copy
 *
 * Each member uses the corresponding UAPI layout and contract in rns.h.
 */
union rns_request {
	struct rns_create create;
	struct rns_attach attach;
	struct rns_detach detach;
	struct rns_cur_event cur_event;
	struct rns_ckpt ckpt;
	struct rns_list list;
	struct rns_restore restore;
	struct rns_exit exit;
	struct rns_del del;
	struct rns_setup setup;
	struct rns_save_and_stop stop;
};

/**
 * rns_buffer_check - check a counted buffer without reading its contents
 * @address: encoded user pointer; ignored when count is zero
 * @count: number of elements
 * @width: size of each element
 *
 * Return: Zero, -EINVAL for a missing address, or -EOVERFLOW for bad size.
 */
static int rns_buffer_check(u64 address, u32 count, size_t width)
{
	size_t bytes;

	if (count && !address)
		return -EINVAL;
	if (check_mul_overflow((size_t)count, width, &bytes))
		return -EOVERFLOW;
	return 0;
}

static int rns_report_capacity_check(u32 count)
{
	return count > RNS_REPORT_MAX ? -E2BIG : 0;
}

/**
 * rns_request_check - validate fields before permission and readiness gates
 * @command: recognized command
 * @request: immutable main request; nested contents are not accessed here
 *
 * Return: Zero or a negative input error. No state changes occur.
 */
static int rns_request_check(unsigned int command,
			     const union rns_request *request)
{
	switch (command) {
	case RNS_CREATE:
		if (request->create.flags & ~RNS_CREATE_BIND_AREA ||
		    request->create.reserved || request->create.main_pid < 0)
			return -EINVAL;
		return rns_buffer_check(request->create.mounts_ptr,
					request->create.mounts_count,
					sizeof(struct rns_mount));
	case RNS_ATTACH:
		return request->attach.flags & ~RNS_ATTACH_SEED_SIBLINGS ||
			request->attach.target_tid < 0 ? -EINVAL : 0;
	case RNS_DETACH:
		return request->detach.flags & ~RNS_DETACH_SIBLINGS ||
			request->detach.target_tid < 0 ? -EINVAL : 0;
	case RNS_CKPT:
		if (request->ckpt.reserved)
			return -EINVAL;
		return rns_buffer_check(request->ckpt.label_ptr,
					request->ckpt.label_len, 1);
	case RNS_LIST:
		if (request->list.scope > RNS_LIST_SESSION ||
		    request->list.response_valid ||
		    (!request->list.version && request->list.offset))
			return -EINVAL;
		return rns_buffer_check(request->list.entries_ptr,
					request->list.max, sizeof(struct rns_turn));
	case RNS_RESTORE: {
		const struct rns_restore *restore = &request->restore;

		if (restore->flags & ~RNS_RESTORE_SESSION_ONLY || restore->reserved ||
		    restore->valid_fields ||
		    !(restore->request_id[0] | restore->request_id[1]) ||
		    restore->action < RNS_RESTORE_START || restore->action > RNS_RESTORE_CONTINUE)
			return -EINVAL;
		if (restore->action == RNS_RESTORE_START &&
		    (restore->target_kind == RNS_RESTORE_TURNS ?
		     !restore->turns_back || restore->target_event_id :
		     restore->target_kind != RNS_RESTORE_EVENT || restore->turns_back))
			return -EINVAL;
		if (restore->action != RNS_RESTORE_START &&
		    (restore->target_kind || restore->turns_back ||
		     restore->target_event_id))
			return -EINVAL;
		if (rns_report_capacity_check(restore->killed_buf_cap))
			return -E2BIG;
		return rns_buffer_check(restore->killed_buf_ptr,
					restore->killed_buf_cap, sizeof(struct rns_task_entry));
		}
	case RNS_EXIT:
		return request->exit.flags || request->exit.reserved ? -EINVAL : 0;
	case RNS_DEL:
		return request->del.flags & ~RNS_DEL_CORRUPT ||
			request->del.reserved ? -EINVAL : 0;
	case RNS_SETUP:
		if (request->setup.flags || request->setup.reserved ||
		    request->setup.runtime_flags || request->setup.response_valid ||
		    request->setup.action < RNS_SETUP_CONFIG ||
		    request->setup.action > RNS_SETUP_ADOPT ||
		    (request->setup.config_bytes && !request->setup.config_ptr) ||
		    (request->setup.links_count && !request->setup.links_ptr))
			return -EINVAL;
		if (request->setup.action == RNS_SETUP_ADOPT) {
			if (!request->setup.expected_generation)
				return -EINVAL;
			return rns_buffer_check(request->setup.links_ptr,
						request->setup.links_count, sizeof(s32));
		}
		if (request->setup.expected_generation &&
		    request->setup.action != RNS_SETUP_QUERY)
			return -EINVAL;
		if (request->setup.action == RNS_SETUP_CONFIG) {
			if (request->setup.config_bytes < sizeof(struct rns_config) ||
			    request->setup.config_bytes > RNS_CONFIG_MAX_BYTES ||
			    !request->setup.memory_limit_mb)
				return -EINVAL;
			if (request->setup.memory_limit_mb > U64_MAX / SZ_1M)
				return -EOVERFLOW;
		}
		return 0;
	case RNS_SAVE_AND_STOP:
		if (request->stop.flags || request->stop.reserved ||
		    request->stop.response_valid || request->stop.response_reserved ||
		    !request->stop.generation ||
		    request->stop.action < RNS_STOP_REQUEST ||
		    request->stop.action > RNS_STOP_CANCEL)
			return -EINVAL;
		if (rns_report_capacity_check(request->stop.areas_cap))
			return -E2BIG;
		return rns_buffer_check(request->stop.areas_ptr,
					request->stop.areas_cap,
					sizeof(struct rns_stop_area));
	default:
		return 0;
	}
}

/**
 * rns_chain_request - authorize a retained chain for query or explicit EXIT
 * @request: final kernel copy; the UAPI members share their two identity fields
 * @exit: end activity without dropping meaningful history
 *
 * Return: Status; missing EXIT succeeds, missing query -ENOENT, denied -EPERM.
 */
static int rns_chain_request(union rns_request *request, bool exit)
{
	struct rns_area *area = rns_area_resolve(request->cur_event.area_id,
					     current_euid());
	struct rns_chain *chain;
	int ret = exit ? 0 : -ENOENT;

	if (IS_ERR(area))
		return PTR_ERR(area);
	if (!area)
		return ret;
	if (!uid_eq(rns_area_owner(area), current_euid()) && !capable(CAP_SYS_ADMIN)) {
		ret = -EPERM;
		goto out;
	}
	if (exit) {
		chain = rns_tcc_chain_in_area(area, request->cur_event.chain_id);
	} else {
		ret = rns_cr_history_chain_get(area, request->cur_event.chain_id, &chain);
		if (ret)
			goto out;
	}
	if (IS_ERR(chain)) {
		ret = PTR_ERR(chain);
		goto out;
	}
	if (chain) {
		ret = exit ? rns_chain_exit(chain, RNS_CHAIN_EXIT) : 0;
		if (!exit) {
			request->cur_event.event_id_out = rns_chain_event_id(chain, true);
			ret = rns_chain_retired(chain) ? -ENOENT : 0;
		}
		rns_chain_put(chain);
	}
out:
	rns_area_put(area);
	return ret;
}

/**
 * rns_ioctl - recognize, copy and validate one request before backend dispatch
 * @file: module-owned control file
 * @command: encoded RNS command
 * @argument: user request address
 *
 * Context: Sleepable; CONFIG may publish preparation state.
 * Return: Zero/errno; output faults retain effects, business remains unavailable.
 */
static long rns_ioctl(struct file *file, unsigned int command,
		      unsigned long argument)
{
	static const unsigned int commands[] = {
		RNS_CREATE, RNS_ATTACH, RNS_DETACH, RNS_CUREVENT, RNS_CKPT, RNS_LIST,
		RNS_RESTORE, RNS_EXIT, RNS_DEL, RNS_SETUP, RNS_SAVE_AND_STOP,
	};
	union rns_request request;
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(commands); i++)
		if (command == commands[i])
			break;
	if (i == ARRAY_SIZE(commands))
		return -ENOTTY;
	if (copy_from_user(&request, (void __user *)argument, _IOC_SIZE(command)))
		return -EFAULT;
	ret = rns_request_check(command, &request);
	if (ret)
		return ret;
	switch (command) {
	case RNS_CREATE:
		return rns_control_create(&request.create);
	case RNS_CKPT:
		return rns_control_ckpt(&request.ckpt, (void __user *)argument);
	case RNS_LIST:
		return rns_control_list(&request.list, (void __user *)argument);
	case RNS_RESTORE:
		return rns_control_restore(&request.restore,
					   (void __user *)argument);
	case RNS_EXIT:
		return rns_chain_request(&request, true);
	case RNS_ATTACH:
		return rns_control_attach(&request.attach);
	case RNS_DETACH:
		return rns_control_detach(&request.detach);
	case RNS_CUREVENT:
		ret = rns_chain_request(&request, false);
		break;
	case RNS_SETUP:
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		ret = rns_manager_setup(file, &request.setup);
		break;
	case RNS_DEL:
		return rns_control_del(&request.del);
	case RNS_SAVE_AND_STOP:
		return rns_control_stop(file, &request.stop, (void __user *)argument);
	default:
		return -EAGAIN;
	}
	return (command == RNS_SETUP || !ret) &&
		copy_to_user((void __user *)argument, &request, _IOC_SIZE(command)) ?
		-EFAULT : ret;
}

static const struct file_operations rns_operations = {
	.owner = THIS_MODULE,
	.release = rns_manager_release,
	.unlocked_ioctl = rns_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = compat_ptr_ioctl,
#endif
	.llseek = no_llseek,
};

static struct miscdevice rns_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "rns",
	.fops = &rns_operations,
	.mode = 0600,
};

static bool rns_history_initialized, rns_tcc_initialized;
static bool rns_task_hooks_initialized;

/**
 * rns_init - initialize facilities and the control device
 *
 * Context: Module initialization. No managed file work is accepted yet.
 * A not-yet-implemented dependency returns -EOPNOTSUPP and stays deferred.
 * The control device remains available; actual runtime readiness is separate.
 * Return: Zero or a negative initialization error.
 */
static int __init rns_init(void)
{
	int ret;

	ret = rns_cr_init();
	if (ret && ret != -EOPNOTSUPP)
		return ret;
	rns_history_initialized = !ret;
	ret = rns_persist_init();
	if (ret)
		goto fail_tcc;
	ret = rns_tcc_init();
	if (ret && ret != -EOPNOTSUPP)
		goto fail_tcc;
	rns_tcc_initialized = !ret;
	ret = rns_lifecycle_init();
	if (ret && ret != -EOPNOTSUPP)
		goto fail_tcc;
	rns_task_hooks_initialized = !ret;
	ret = misc_register(&rns_device);
	if (ret)
		goto fail_lifecycle;
	return 0;

fail_lifecycle:
	if (rns_task_hooks_initialized) {
		rns_lifecycle_fini();
		rns_task_hooks_initialized = false;
	}
fail_tcc:
	rns_cr_reclaim_stop();
	if (rns_history_initialized)
		rns_cr_drain();
	rns_persist_quiesce();
	if (rns_tcc_initialized) {
		rns_tcc_fini();
		rns_tcc_initialized = false;
	}
	rns_persist_fini();
	if (rns_history_initialized) {
		rns_cr_fini();
		rns_history_initialized = false;
	}
	return ret;
}

/**
 * rns_exit - withdraw the control device
 *
 * Context: Module removal, after open control files release their owner refs.
 */
static void __exit rns_exit(void)
{
	misc_deregister(&rns_device);
	rns_cr_reclaim_stop();
	if (rns_task_hooks_initialized) {
		rns_lifecycle_fini();
		rns_task_hooks_initialized = false;
	}
	if (rns_history_initialized)
		rns_cr_drain();
	rns_runtime_fini();
	rns_manager_fini();
	rns_persist_quiesce();
	if (rns_tcc_initialized) {
		rns_tcc_fini();
		rns_tcc_initialized = false;
	}
	rns_persist_fini();
	if (rns_history_initialized) {
		rns_cr_fini();
		rns_history_initialized = false;
	}
}

/**
 * rns_task_access - authorize a referenced target through native mm access
 * @task: target task held by the caller
 *
 * Context: Process context, outside RCU and without controller locks held.
 * Return: Zero/-ESRCH no mm/-EPERM denied/native interruption; mm refs returned.
 */
static int rns_task_access(struct task_struct *task)
{
	struct mm_struct *mm;

	if (task == current)
		return 0;
	mm = mm_access(task, PTRACE_MODE_ATTACH_REALCREDS);
	if (IS_ERR(mm))
		return PTR_ERR(mm) == -EACCES ? -EPERM : PTR_ERR(mm);
	if (!mm)
		return -ESRCH;
	mmput(mm);
	return 0;
}

static void *rns_user_copy(const void __user *source, size_t bytes, bool terminate)
{
	size_t capacity;
	void *copy;

	if (check_add_overflow(bytes, (size_t)terminate, &capacity))
		return ERR_PTR(-EOVERFLOW);
	copy = rns_budget_kvzalloc(capacity, GFP_KERNEL);
	if (!copy)
		return ERR_PTR(-ENOMEM);
	if (copy_from_user(copy, source, bytes)) {
		rns_budget_kvfree(copy);
		return ERR_PTR(-EFAULT);
	}
	return copy;
}

/**
 * rns_task_set_alloc - allocate one overflow-checked snapshot buffer
 * @capacity: maximum number of held task references
 *
 * Keep size validation and the allocation together, independently of native
 * thread enumeration. The caller initializes count before publishing the set.
 * Return: Private buffer or -EOVERFLOW/-ENOMEM error pointer.
 */
static struct rns_task_set *rns_task_set_alloc(size_t capacity)
{
	struct rns_task_set *set;

	if (capacity > (SIZE_MAX - sizeof(*set)) / sizeof(*set->tasks))
		return ERR_PTR(-EOVERFLOW);
	set = rns_budget_kvzalloc(struct_size(set, tasks, capacity), GFP_KERNEL);
	return set ?: ERR_PTR(-ENOMEM);
}

/**
 * rns_task_snapshot - capture and authorize a stable set of held references
 * @task: target task held by the caller
 * @siblings: include its other existing thread-group members
 *
 * Context: Sleepable outside controller locks; only collection holds RCU.
 * Return: Owned set/errno (-EAGAIN growth); no attribution or escaped references.
 */
static struct rns_task_set *rns_task_snapshot(struct task_struct *task,
					      bool siblings)
{
	struct task_struct *member;
	struct rns_task_set *set;
	size_t capacity = 1, i;
	int ret = 0;

	rcu_read_lock();
	if (siblings)
		for_each_thread(task, member)
			if (member != task)
				capacity++;
	rcu_read_unlock();
	set = rns_task_set_alloc(capacity);
	if (IS_ERR(set))
		return set;
	get_task_struct(task);
	set->tasks[0] = task;
	set->count = 1;
	if (!siblings)
		return set;
	rcu_read_lock();
	for_each_thread(task, member) {
		if (member == task)
			continue;
		if (set->count == capacity) {
			ret = -EAGAIN;
			break;
		}
		get_task_struct(member);
		set->tasks[set->count++] = member;
	}
	rcu_read_unlock();
	for (i = 1; !ret && i < set->count; i++)
		ret = rns_task_access(set->tasks[i]);
	if (ret) {
		rns_put_tasks(set);
		return ERR_PTR(ret);
	}
	return set;
}

struct rns_task_set *rns_get_tasks(pid_t tid, bool siblings)
{
	struct task_struct *task;
	struct rns_task_set *set;
	int ret;

	if (tid < 0)
		return ERR_PTR(-EINVAL);
	if (tid) {
		task = find_get_task_by_vpid(tid);
		if (!task)
			return ERR_PTR(-ESRCH);
	} else {
		task = current;
		get_task_struct(task);
	}
	ret = rns_task_access(task);
	set = ret ? ERR_PTR(ret) : rns_task_snapshot(task, siblings);
	put_task_struct(task);
	return set;
}

void rns_put_tasks(struct rns_task_set *set)
{
	size_t i;

	if (!set)
		return;
	for (i = 0; i < set->count; i++)
		put_task_struct(set->tasks[i]);
	rns_budget_kvfree(set);
}

void rns_create_input_put(struct rns_create_input *input)
{
	u32 i;

	for (i = 0; i < input->count; i++)
		rns_budget_kvfree(input->mounts[i].path);
	rns_budget_kvfree(input->mounts);
	if (input->workspace)
		fput(input->workspace);
	rns_policy_put(input->policy);
	*input = (struct rns_create_input) {};
}

/**
 * rns_create_mounts - prepare every descriptor and path before registration
 * @request: final main request
 * @input: initially empty mount fields; caller releases on failure
 *
 * Return: Zero or the first validation, allocation or user-copy error.
 */
static int rns_create_mounts(const struct rns_create *request,
			     struct rns_create_input *input)
{
	struct rns_mount *mounts;
	size_t bytes;
	u32 i;
	int ret = 0;

	if (!request->mounts_count)
		return 0;
	if (!request->mounts_ptr)
		return -EINVAL;
	if (check_mul_overflow((size_t)request->mounts_count,
			       sizeof(*mounts), &bytes))
		return -EOVERFLOW;
	/* Reject sizes unsupported by the backing allocator. */
	if (bytes > INT_MAX)
		return -ENOMEM;

	mounts = rns_user_copy(u64_to_user_ptr(request->mounts_ptr), bytes, false);
	if (IS_ERR(mounts))
		return PTR_ERR(mounts);
	input->mounts = rns_budget_kvzalloc(array_size(request->mounts_count,
						       sizeof(*input->mounts)), GFP_KERNEL);
	if (!input->mounts) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < request->mounts_count; i++) {
		const struct rns_mount *mount = &mounts[i];
		char *path;
		u32 len = mount->path_len;

		if (mount->reserved || !mount->path_ptr || !len ||
		    len > RNS_MOUNT_PATH_MAX) {
			ret = -EINVAL;
			break;
		}
		path = rns_user_copy(u64_to_user_ptr(mount->path_ptr), len, true);
		if (IS_ERR(path)) {
			ret = PTR_ERR(path);
			break;
		}
		if (path[0] != '/' || memchr(path, '\0', len)) {
			rns_budget_kvfree(path);
			ret = -EINVAL;
			break;
		}
		while (len > 1 && path[len - 1] == '/')
			path[--len] = '\0';
		input->mounts[i].dev = mount->dev;
		input->mounts[i].mount_id = mount->mount_id;
		input->mounts[i].path = path;
		input->count++;
	}
out:
	rns_budget_kvfree(mounts);
	return ret;
}

/**
 * rns_create_policy - prepare first-install exclusions and pin the workspace
 * @request: final main request
 * @base: held startup policy
 * @input: request-owned result, released by the caller on error
 *
 * Return: Zero or the native descriptor, copy, policy or directory error.
 */
static int rns_create_policy(const struct rns_create *request,
			     struct rns_policy *base,
			     struct rns_create_input *input)
{
	struct rns_policy *policy;
	char *list = NULL;

	if (request->excl_count > RNS_EXCL_MAX ||
	    request->excl_bytes > RNS_EXCL_BYTES_MAX ||
	    (!request->excl_count != !request->excl_bytes) ||
	    (request->excl_bytes && !request->excl_ptr))
		return -EINVAL;
	if (request->excl_bytes) {
		list = rns_user_copy(u64_to_user_ptr(request->excl_ptr),
				     request->excl_bytes, false);
		if (IS_ERR(list))
			return PTR_ERR(list);
	}
	policy = rns_policy_merge(base, list, request->excl_bytes,
				  request->excl_count);
	rns_budget_kvfree(list);
	if (IS_ERR(policy))
		return PTR_ERR(policy);
	input->policy = policy;
	if (request->workspace_fd < 0)
		return 0;
	input->workspace = fget(request->workspace_fd);
	if (!input->workspace)
		return -EBADF;
	if (!S_ISDIR(file_inode(input->workspace)->i_mode))
		return -ENOTDIR;
	return 0;
}

int rns_create_input_get(const struct rns_create *request,
			 struct rns_policy *base, struct rns_create_input *input)
{
	struct rns_create_input prepared = {};
	int ret;

	ret = rns_create_mounts(request, &prepared);
	if (!ret && base)
		ret = rns_create_policy(request, base, &prepared);
	if (ret) {
		rns_create_input_put(&prepared);
		return ret;
	}
	*input = prepared;
	return 0;
}

/* All published fields below are protected by rns_manager_lock. */
static DEFINE_MUTEX(rns_manager_lock);
static struct file *rns_manager_owner;
static struct rns_policy *rns_manager_policy;
static u64 rns_manager_generation, rns_manager_users;
static bool rns_manager_admitting, rns_manager_runtime;
static bool rns_manager_preparing, rns_manager_stopping, rns_manager_map;

/* Order: manager mutex (when held) -> admission lock -> TCC -> CR lock. */
static DEFINE_SPINLOCK(rns_manager_admission_lock);
static u64 rns_manager_admission_generation;

/* Called with manager mutex held; publish generation and READY together. */
static void rns_manager_publish_admission(bool ready)
{
	unsigned long flags;

	spin_lock_irqsave(&rns_manager_admission_lock, flags);
	rns_manager_admission_generation = ready ? rns_manager_generation : 0;
	WRITE_ONCE(rns_manager_admitting, ready);
	spin_unlock_irqrestore(&rns_manager_admission_lock, flags);
	rns_budget_set_admission(ready);
}

int rns_manager_prewrite_admit(u64 generation, int (*publish)(void *),
			       void *arg)
{
	unsigned long flags;
	int ret;

	if (!generation || !publish)
		return -EINVAL;
	spin_lock_irqsave(&rns_manager_admission_lock, flags);
	if (!rns_manager_admitting ||
	    generation != rns_manager_admission_generation)
		ret = -EAGAIN;
	else
		ret = publish(arg);
	spin_unlock_irqrestore(&rns_manager_admission_lock, flags);
	return ret;
}

/**
 * rns_manager_discard_locked - detach unused preparation ownership
 *
 * Context: Manager mutex held; no runtime or lease may lose its resources.
 * Return: Former manager policy to release outside the mutex, or NULL.
 */
static struct rns_policy *rns_manager_discard_locked(void)
{
	struct rns_policy *policy;

	if (rns_manager_owner || rns_manager_runtime || rns_manager_users)
		return NULL;
	policy = rns_manager_policy;
	rns_manager_policy = NULL;
	if (rns_manager_map) {
		rns_seed_map_detach();
		rns_manager_map = false;
	}
	return policy;
}

bool rns_manager_can_modify(void)
{
	return READ_ONCE(rns_manager_admitting);
}

int rns_manager_enter(u64 generation)
{
	int ret = -EAGAIN;

	mutex_lock(&rns_manager_lock);
	if (rns_manager_owner && rns_manager_admitting &&
	    (!generation || generation == rns_manager_generation)) {
		if (rns_manager_users == U64_MAX) {
			ret = -EOVERFLOW;
		} else {
			rns_manager_users++;
			ret = 0;
		}
	}
	mutex_unlock(&rns_manager_lock);
	return ret;
}

/**
 * rns_manager_cleanup_enter - retain runtime for explicit history deletion
 *
 * Unlike new business mutations, DEL remains available after a failed stop.
 * Context: Sleepable; no stop or adoption may overlap this lease.
 * Return: Zero with a lease, or an errno without changing admission.
 */
static int rns_manager_cleanup_enter(void)
{
	int ret = 0;

	mutex_lock(&rns_manager_lock);
	if (!rns_manager_runtime || !rns_manager_policy)
		ret = -EAGAIN;
	else if (rns_manager_preparing || rns_manager_stopping)
		ret = -EBUSY;
	else if (rns_manager_users == U64_MAX)
		ret = -EOVERFLOW;
	else
		rns_manager_users++;
	mutex_unlock(&rns_manager_lock);
	return ret;
}

void rns_manager_leave(void)
{
	struct rns_policy *policy;

	mutex_lock(&rns_manager_lock);
	if (rns_manager_users)
		rns_manager_users--;
	policy = rns_manager_discard_locked();
	mutex_unlock(&rns_manager_lock);
	rns_policy_put(policy);
}

int rns_manager_submit(const struct rns_task_set *tasks, struct rns_chain *chain,
		       u64 event_id, size_t *submitted)
{
	u64 generation;
	int ret;

	*submitted = 0;
	ret = rns_manager_enter(0);
	if (ret)
		return ret;
	mutex_lock(&rns_manager_lock);
	generation = rns_manager_generation;
	mutex_unlock(&rns_manager_lock);
	ret = rns_seed_submit(tasks, chain, event_id, generation, submitted);
	rns_manager_leave();
	return ret;
}

int rns_manager_fini(void)
{
	struct rns_policy *policy = NULL;
	int ret = 0;

	mutex_lock(&rns_manager_lock);
	if (rns_manager_owner || rns_manager_users || rns_manager_preparing) {
		ret = -EBUSY;
	} else {
		rns_manager_publish_admission(false);
		rns_manager_runtime = false;
		policy = rns_manager_discard_locked();
	}
	mutex_unlock(&rns_manager_lock);
	rns_policy_put(policy);
	return ret;
}

struct rns_policy *rns_manager_policy_get(void)
{
	struct rns_policy *policy;

	mutex_lock(&rns_manager_lock);
	policy = rns_manager_policy;
	if (policy)
		refcount_inc(&policy->refs);
	mutex_unlock(&rns_manager_lock);
	return policy;
}

void rns_policy_put(struct rns_policy *policy)
{
	u64 accounted;

	if (!policy || !refcount_dec_and_test(&policy->refs))
		return;
	accounted = policy->accounted;
	fput(policy->storage);
	if (accounted) {
		rns_budget_kfree(policy->config);
		rns_budget_kfree(policy);
	} else {
		kfree(policy->config);
		kfree(policy);
	}
}

/**
 * rns_config_string - consume one exact, terminated configuration string
 * @cursor: next string, advanced on success
 * @remaining: bytes remaining, reduced on success
 * @bytes: complete string size including NUL
 * @absolute: whether an absolute path is required
 *
 * Return: Zero or -EINVAL. Failure does not advance the input view.
 */
static int rns_config_string(char **cursor, size_t *remaining, u32 bytes,
			     bool absolute)
{
	if (!bytes || bytes > *remaining ||
	    strnlen(*cursor, bytes) != bytes - 1 ||
	    (absolute && **cursor != '/'))
		return -EINVAL;
	*cursor += bytes;
	*remaining -= bytes;
	return 0;
}

/**
 * rns_config_check - validate the final configuration copy
 * @config: owned complete buffer, at least as large as its fixed header
 * @request: validated SETUP transport values
 * @merge: compact a private union; SETUP keeps its complete original bytes
 *
 * Return: Zero or -EINVAL; never publishes state.
 */
static int rns_config_check(struct rns_config *config,
			    const struct rns_setup *request, bool merge)
{
	size_t remaining = request->config_bytes - sizeof(*config);
	char *cursor = (char *)config->data, *start, *previous, *item;
	u32 i, kept = 0, used = 0;

	if (config->version != RNS_ABI_VERSION || config->reserved ||
	    config->bytes != request->config_bytes ||
	    config->memory_limit_mb != request->memory_limit_mb ||
	    config->log_level > RNS_LOG_DEBUG ||
	    config->excl_count > (RNS_EXCL_MAX << merge) ||
	    config->excl_bytes > (RNS_EXCL_BYTES_MAX << merge) ||
	    rns_config_string(&cursor, &remaining, config->storage_bytes, true) ||
	    rns_config_string(&cursor, &remaining, config->group_bytes, false) ||
	    config->excl_bytes != remaining || config->excl_count > remaining / 2)
		return -EINVAL;
	start = cursor;
	for (i = 0; i < config->excl_count; i++) {
		size_t bytes = strnlen(cursor, remaining);

		item = cursor;
		if (bytes == remaining ||
		    rns_config_string(&cursor, &remaining, bytes + 1, true))
			return -EINVAL;
		if (!merge)
			continue;
		for (previous = start; previous < start + used;
		     previous += strlen(previous) + 1)
			if (!strcmp(previous, item))
				break;
		if (previous == start + used) {
			if (kept == RNS_EXCL_MAX || used + bytes + 1 > RNS_EXCL_BYTES_MAX ||
			    start - (char *)config + used + bytes + 1 > RNS_CONFIG_MAX_BYTES)
				return -EINVAL;
			memmove(start + used, item, bytes + 1);
			used += bytes + 1;
			kept++;
		}
	}
	if (remaining)
		return -EINVAL;
	if (merge) {
		config->bytes = start - (char *)config + used;
		config->excl_count = kept;
		config->excl_bytes = used;
	}
	return 0;
}

struct rns_policy *rns_policy_from_history(const struct rns_config *config, u32 bytes,
					   struct file *storage, u64 identity)
{
	struct rns_config *copy;
	struct rns_policy *policy;
	struct rns_setup request;
	u64 accounted;
	int ret;

	if (!config || bytes < sizeof(*config) || bytes > RNS_CONFIG_MAX_BYTES ||
	    IS_ERR_OR_NULL(storage) || !S_ISDIR(file_inode(storage)->i_mode) || !identity)
		return ERR_PTR(-EINVAL);
	copy = rns_budget_kmalloc(bytes, GFP_KERNEL);
	if (!copy)
		return ERR_PTR(-ENOMEM);
	memcpy(copy, config, bytes);
	ret = -EPROTONOSUPPORT;
	if (copy->version != RNS_ABI_VERSION)
		goto free;
	ret = -EINVAL;
	if (!copy->memory_limit_mb || copy->memory_limit_mb > U64_MAX / SZ_1M)
		goto free;
	request = (struct rns_setup) {
		.config_bytes = bytes, .memory_limit_mb = copy->memory_limit_mb,
	};
	ret = rns_config_check(copy, &request, false);
	if (ret)
		goto free;
	policy = rns_budget_kzalloc(sizeof(*policy), GFP_KERNEL);
	if (!policy) {
		ret = -ENOMEM;
		goto free;
	}
	accounted = ksize(policy) + ksize(copy);
	refcount_set(&policy->refs, 1);
	policy->config = copy;
	policy->storage = get_file(storage);
	policy->generation = identity;
	policy->accounted = accounted;
	return policy;
free:
	rns_budget_kfree(copy);
	return ERR_PTR(ret);
}

/**
 * rns_config_directory - hold the configured directory without reopening later
 * @fd: caller's directory file descriptor
 * @name: validated absolute path from the immutable configuration
 *
 * Context: Sleepable path/inode access; preparation alone does not prove READY.
 * Return: Owned directory file/errno.
 */
static struct file *rns_config_directory(int fd, const char *name)
{
	struct file *file = fget(fd);
	struct inode *inode;
	struct path path;
	int ret;

	if (!file)
		return ERR_PTR(-EBADF);
	inode = file_inode(file);
	inode_lock_shared(inode);
	if (!S_ISDIR(inode->i_mode))
		ret = -ENOTDIR;
	else if (!uid_eq(inode->i_uid, GLOBAL_ROOT_UID) ||
		 !gid_eq(inode->i_gid, GLOBAL_ROOT_GID) ||
		 (inode->i_mode & 07777) != 0700)
		ret = -EACCES;
	else
		ret = 0;
	inode_unlock_shared(inode);
	if (!ret) {
		ret = kern_path(name, LOOKUP_DIRECTORY, &path);
		if (!ret) {
			if (!path_equal(&path, &file->f_path))
				ret = -EINVAL;
			path_put(&path);
		}
	}
	if (!ret)
		ret = rns_persist_check_root(file);
	if (ret) {
		fput(file);
		return ERR_PTR(ret);
	}
	return file;
}

struct rns_policy *rns_policy_merge(struct rns_policy *base, const char *list,
				    u32 bytes, u32 count)
{
	struct rns_config *config;
	struct rns_policy *policy;
	struct rns_setup request;
	int ret;

	if (!base || !base->config || !base->storage ||
	    count > RNS_EXCL_MAX || bytes > RNS_EXCL_BYTES_MAX ||
	    (!count != !bytes) || (bytes && !list))
		return ERR_PTR(-EINVAL);
	if (!bytes) {
		refcount_inc(&base->refs);
		return base;
	}
	config = rns_budget_kmalloc(base->config->bytes + bytes, GFP_KERNEL);
	if (!config)
		return ERR_PTR(-ENOMEM);
	memcpy(config, base->config, base->config->bytes);
	memcpy((char *)config + base->config->bytes, list, bytes);
	config->bytes += bytes;
	config->excl_count += count;
	config->excl_bytes += bytes;
	request = (struct rns_setup) {
		.config_bytes = config->bytes, .memory_limit_mb = config->memory_limit_mb,
	};
	ret = rns_config_check(config, &request, true);
	if (ret)
		goto fail;
	policy = rns_budget_kmalloc(sizeof(*policy), GFP_KERNEL);
	if (!policy) {
		ret = -ENOMEM;
		goto fail;
	}
	refcount_set(&policy->refs, 1);
	policy->config = config;
	policy->storage = get_file(base->storage);
	policy->generation = base->generation;
	policy->accounted = ksize(policy) + ksize(config);
	return policy;
fail:
	rns_budget_kfree(config);
	return ERR_PTR(ret);
}

/**
 * rns_manager_ready - prepare runtime without blocking final file release
 * @file: requesting controller identity
 * @request: final READY transport copy
 *
 * Return: Zero only for a complete runtime still owned by this controller.
 */
static int rns_manager_ready(struct file *file, const struct rns_setup *request)
{
	struct rns_policy *policy = NULL;
	s32 *links = NULL;
	u64 generation = 0;
	size_t bytes;
	int ret;

	mutex_lock(&rns_manager_lock);
	if (!rns_manager_owner) {
		ret = -EAGAIN;
	} else if (rns_manager_owner != file) {
		ret = -EBUSY;
	} else if (rns_manager_runtime) {
		ret = rns_manager_admitting ? -EALREADY : -EBUSY;
	} else if (!rns_manager_map) {
		ret = -EAGAIN;
	} else if (rns_manager_preparing || rns_manager_stopping) {
		ret = -EBUSY;
	} else if (rns_manager_users == U64_MAX) {
		ret = -EOVERFLOW;
	} else {
		rns_manager_preparing = true;
		rns_manager_users++;
		policy = rns_manager_policy;
		refcount_inc(&policy->refs);
		generation = rns_manager_generation;
		ret = 0;
	}
	mutex_unlock(&rns_manager_lock);
	if (ret)
		return ret;
	if (request->links_count && !request->links_ptr) {
		ret = -EINVAL;
		goto finish;
	}
	if (check_mul_overflow((size_t)request->links_count,
			       sizeof(*links), &bytes)) {
		ret = -EOVERFLOW;
		goto finish;
	}
	if (bytes) {
		links = rns_user_copy(u64_to_user_ptr(request->links_ptr), bytes, false);
		if (IS_ERR(links)) {
			ret = PTR_ERR(links);
			links = NULL;
			goto finish;
		}
	}
	ret = rns_runtime_ready(policy, links, request->links_count, generation);
finish:
	mutex_lock(&rns_manager_lock);
	if (!ret) {
		rns_manager_runtime = true;
		if (rns_manager_owner == file &&
		    rns_manager_generation == generation)
			rns_manager_publish_admission(true);
		else
			ret = -EAGAIN;
	}
	rns_manager_preparing = false;
	mutex_unlock(&rns_manager_lock);
	rns_budget_kvfree(links);
	rns_manager_leave();
	rns_policy_put(policy);
	return ret;
}

/**
 * rns_manager_adopt - reclaim an orphan only after complete resource validation
 * @file: live requesting management file, held by the ioctl caller
 * @request: validated final ADOPT transport copy
 *
 * Context: Sleepable. Preparation pins resources without holding the mutex
 * across user copying or backend verification. Publication precedes the outer
 * result copy; a later EFAULT does not revoke successfully acquired management.
 * Return: Zero after ownership publication, or an error with no new owner.
 */
static int rns_manager_adopt(struct file *file, const struct rns_setup *request)
{
	struct rns_adopt_result result = {};
	struct rns_policy *policy = NULL;
	s32 *links = NULL;
	size_t bytes;
	int ret;

	mutex_lock(&rns_manager_lock);
	if (!request->expected_generation) {
		ret = -EINVAL;
	} else if (rns_manager_owner || rns_manager_preparing ||
		   rns_manager_stopping || rns_manager_users) {
		ret = -EBUSY;
	} else if (request->expected_generation != rns_manager_generation ||
		   !rns_manager_policy || !rns_manager_runtime || !rns_manager_map) {
		ret = -EAGAIN;
	} else {
		rns_manager_preparing = true;
		rns_manager_users++;
		policy = rns_manager_policy;
		refcount_inc(&policy->refs);
		ret = 0;
	}
	mutex_unlock(&rns_manager_lock);
	if (ret)
		return ret;
	if (request->links_count && !request->links_ptr) {
		ret = -EINVAL;
		goto finish;
	}
	if (check_mul_overflow((size_t)request->links_count,
			       sizeof(*links), &bytes)) {
		ret = -EOVERFLOW;
		goto finish;
	}
	if (bytes) {
		links = rns_user_copy(u64_to_user_ptr(request->links_ptr), bytes, false);
		if (IS_ERR(links)) {
			ret = PTR_ERR(links);
			links = NULL;
			goto finish;
		}
	}
	ret = rns_runtime_adopt(policy, request->seed_map_fd, links,
				request->links_count, request->expected_generation,
				&result);
finish:
	mutex_lock(&rns_manager_lock);
	if (!ret && !result.valid)
		ret = -EIO;
	if (!ret) {
		rns_manager_owner = file;
		rns_manager_publish_admission(result.ready);
	}
	rns_manager_preparing = false;
	mutex_unlock(&rns_manager_lock);
	rns_budget_kvfree(links);
	rns_manager_leave();
	rns_policy_put(policy);
	return ret;
}

int rns_manager_stop(struct file *file,
		     const struct rns_save_and_stop *request,
		     struct rns_stop_area *areas, u32 capacity,
		     struct rns_stop_result *result)
{
	bool query = request->action == RNS_STOP_QUERY;
	int ret;

	mutex_lock(&rns_manager_lock);
	if (request->action < RNS_STOP_REQUEST ||
	    request->action > RNS_STOP_CANCEL || !request->generation) {
		ret = -EINVAL;
	} else if (request->generation != rns_manager_generation ||
		   !rns_manager_policy) {
		ret = -EAGAIN;
	} else if (!query && rns_manager_owner != file) {
		ret = rns_manager_owner ? -EBUSY : -EAGAIN;
	} else if (rns_manager_preparing || (!query && rns_manager_stopping)) {
		ret = -EBUSY;
	} else if (request->action == RNS_STOP_CANCEL && !rns_manager_runtime) {
		ret = -EAGAIN;
	} else if (!query && rns_manager_users) {
		ret = -EBUSY;
	} else if (request->action == RNS_STOP_REQUEST && rns_cr_restore_pending()) {
		/* Failed restores must retain access to QUERY and CONTINUE. */
		ret = -EBUSY;
	} else if (request->action == RNS_STOP_REQUEST && rns_tcc_has_active_sessions()) {
		pr_info_ratelimited("active sessions remain; call EXIT before stop\n");
		ret = -EBUSY;
	} else if (rns_manager_users == U64_MAX) {
		ret = -EOVERFLOW;
	} else {
		rns_manager_users++;
		if (!query) {
			rns_manager_stopping = true;
			rns_manager_publish_admission(false);
		}
		ret = 0;
	}
	mutex_unlock(&rns_manager_lock);
	if (ret)
		return ret;
	ret = rns_runtime_stop(request, areas, capacity, result);
	mutex_lock(&rns_manager_lock);
	if (!query) {
		rns_manager_stopping = false;
		if (!ret && (!result->valid || result->error))
			ret = -EIO;
		if (!ret && request->action == RNS_STOP_CANCEL) {
			if (rns_manager_owner == file && rns_manager_runtime &&
			    rns_manager_map &&
			    rns_manager_generation == request->generation)
				rns_manager_publish_admission(true);
			else
				ret = -EAGAIN;
		}
	}
	mutex_unlock(&rns_manager_lock);
	rns_manager_leave();
	return ret;
}

/* Preserve the existing total-byte ABI; reserve bounded reclaim scratch in M. */
static int rns_manager_budget_configure(const struct rns_policy *policy,
					u64 generation)
{
	u64 total = policy->config->memory_limit_mb * SZ_1M;
	u64 meta = max_t(u64, total / 4,
			 rns_persist_workspace_bytes() + SZ_128K);
	u64 data, ordinary;
	int ret;

	if (meta >= total)
		return -ENOMEM;
	data = total - meta;
	ordinary = meta - rns_persist_workspace_bytes();
	ret = rns_budget_configure(data, meta, rns_persist_workspace_bytes(),
				   generation);
	if (ret)
		return ret;
	return rns_budget_set_watermarks(data - data / 10, data - data / 4,
					 ordinary - ordinary / 10,
					 ordinary - ordinary / 4);
}

int rns_manager_setup(struct file *file, struct rns_setup *request)
{
	struct rns_policy *candidate = NULL;
	struct rns_policy *queried = NULL;
	struct rns_config *config = NULL;
	struct file *storage = NULL;
	u32 query_capacity = request->config_bytes;
	int ret = 0;

	if (request->action == RNS_SETUP_READY) {
		ret = rns_manager_ready(file, request);
		goto status;
	}
	if (request->action == RNS_SETUP_ADOPT) {
		ret = rns_manager_adopt(file, request);
		goto status;
	}
	if (request->action == RNS_SETUP_CONFIG) {
		config = rns_budget_kmalloc(request->config_bytes, GFP_KERNEL);
		if (!config) {
			ret = -ENOMEM;
			goto status;
		}
		if (copy_from_user(config, u64_to_user_ptr(request->config_ptr),
				   request->config_bytes)) {
			ret = -EFAULT;
			goto status;
		}
		ret = rns_config_check(config, request, false);
		if (ret)
			goto status;
		storage = rns_config_directory(request->storage_root_fd,
					       (char *)config->data);
		if (IS_ERR(storage)) {
			ret = PTR_ERR(storage);
			storage = NULL;
			goto status;
		}
		candidate = rns_budget_kmalloc(sizeof(*candidate), GFP_KERNEL);
		if (!candidate) {
			ret = -ENOMEM;
			goto status;
		}
		refcount_set(&candidate->refs, 1);
		candidate->config = config;
		candidate->storage = storage;
		candidate->accounted = ksize(candidate) + ksize(config);
		config = NULL;
		storage = NULL;
	}
status:
	mutex_lock(&rns_manager_lock);
	if (!ret && request->action != RNS_SETUP_READY &&
	    request->action != RNS_SETUP_ADOPT) {
		switch (request->action) {
		case RNS_SETUP_CONFIG:
			if (rns_manager_owner || rns_manager_policy ||
			    rns_manager_users) {
				ret = rns_manager_owner == file ? -EALREADY : -EBUSY;
				break;
			}
			if (rns_manager_generation == U64_MAX) {
				ret = -EOVERFLOW;
				break;
			}
			ret = rns_manager_budget_configure(candidate,
							   rns_manager_generation + 1);
			if (ret)
				break;
			candidate->generation = ++rns_manager_generation;
			rns_manager_policy = candidate;
			candidate = NULL;
			rns_manager_owner = file;
			break;
		case RNS_SETUP_QUERY:
			if (request->expected_generation &&
			    request->expected_generation != rns_manager_generation) {
				ret = -EAGAIN;
				break;
			}
			queried = rns_manager_policy;
			if (queried)
				refcount_inc(&queried->refs);
			break;
		case RNS_SETUP_MAP:
			if (!rns_manager_owner) {
				ret = -EAGAIN;
			} else if (rns_manager_owner != file) {
				ret = -EBUSY;
			} else if (rns_manager_runtime || rns_manager_preparing ||
				   rns_manager_stopping) {
				ret = -EBUSY;
			} else {
				ret = rns_seed_map_attach(request->seed_map_fd,
							  rns_manager_generation);
				if (!ret)
					rns_manager_map = true;
			}
			break;
		default:
			ret = -EOPNOTSUPP;
			break;
		}
	}
	request->generation_out = rns_manager_generation;
	request->state_out = rns_manager_admitting ? RNS_STATE_READY :
		rns_manager_policy ? RNS_STATE_CONFIGURED : RNS_STATE_EMPTY;
	request->runtime_flags = (rns_manager_owner ? RNS_RUNTIME_OWNER : 0) |
		(rns_manager_runtime ? RNS_RUNTIME_STARTED : 0);
	mutex_unlock(&rns_manager_lock);
	if (!ret && request->action == RNS_SETUP_QUERY) {
		request->config_bytes = queried ? queried->config->bytes : 0;
		request->memory_limit_mb = queried ? queried->config->memory_limit_mb : 0;
		if (queried && request->config_ptr) {
			if (query_capacity < queried->config->bytes)
				ret = -ENOSPC;
			else if (copy_to_user(u64_to_user_ptr(request->config_ptr),
					      queried->config, queried->config->bytes))
				ret = -EFAULT;
		}
	}
	request->response_valid = !ret;
	rns_policy_put(queried);
	if (storage)
		fput(storage);
	rns_budget_kfree(config);
	rns_policy_put(candidate);
	return ret;
}

int rns_manager_release(struct inode *inode, struct file *file)
{
	struct rns_policy *policy = NULL;

	mutex_lock(&rns_manager_lock);
	if (rns_manager_owner == file) {
		rns_manager_publish_admission(false);
		rns_manager_owner = NULL;
		policy = rns_manager_discard_locked();
	}
	mutex_unlock(&rns_manager_lock);
	rns_policy_put(policy);
	return 0;
}

int rns_control_attach(const struct rns_attach *request)
{
	struct rns_task_set *tasks;
	struct rns_area *area;
	struct rns_chain *chain;
	struct rns_event *event = NULL;
	u64 resolved_event_id = 0;
	size_t submitted;
	int ret = -ENOENT;

	if (!rns_manager_can_modify())
		return -EAGAIN;
	area = rns_area_resolve(request->area_id, current_euid());
	if (IS_ERR(area))
		return PTR_ERR(area);
	if (!area)
		return ret;
	if (!uid_eq(rns_area_owner(area), current_euid()) && !capable(CAP_SYS_ADMIN)) {
		ret = -EPERM;
		goto out_area;
	}
	ret = rns_cr_history_chain_get(area, request->chain_id, &chain);
	if (ret)
		goto out_area;
	ret = rns_cr_history_event_get(chain, request->event_id,
				       &resolved_event_id, &event);
	if (ret)
		goto out_chain;
	tasks = rns_get_tasks(request->target_tid,
			      request->flags & RNS_ATTACH_SEED_SIBLINGS);
	if (IS_ERR(tasks)) {
		ret = PTR_ERR(tasks);
		goto out_chain;
	}
	/* Preserve zero as a live selector; nonzero binds the requested event. */
	ret = rns_manager_submit(tasks, chain, request->event_id, &submitted);
	rns_put_tasks(tasks);
out_chain:
	rns_cr_capture_unpin(event);
	rns_chain_put(chain);
out_area:
	rns_area_put(area);
	return ret;
}

int rns_control_detach(const struct rns_detach *request)
{
	struct rns_task_set *tasks;
	size_t submitted;
	int ret;

	if (!rns_manager_can_modify())
		return -EAGAIN;
	tasks = rns_get_tasks(request->target_tid,
			      request->flags & RNS_DETACH_SIBLINGS);
	if (IS_ERR(tasks))
		return PTR_ERR(tasks);
	ret = rns_manager_submit(tasks, NULL, 0, &submitted);
	rns_put_tasks(tasks);
	return ret;
}

static DEFINE_MUTEX(rns_create_lock);

/**
 * rns_create_authorize - authorize the exact retained existing area
 * @area: held area or NULL when absent
 *
 * Return: Zero or -EPERM. No state is changed.
 */
static int rns_create_authorize(struct rns_area *area)
{
	return area && !uid_eq(rns_area_owner(area), current_euid()) &&
		!capable(CAP_SYS_ADMIN) ? -EPERM : 0;
}

/**
 * rns_create_workspace_check - exercise the workspace identity round trip
 * @workspace: held workspace directory that the area will save and resolve
 * Return: Zero for the original object, or the identity operation's error.
 */
static int rns_create_workspace_check(const struct path *workspace)
{
	struct rns_file_identity original, decoded;
	struct rns_saved_identity saved;
	int ret;

	ret = rns_path_identity_get(workspace, &original);
	if (ret)
		return ret;
	ret = rns_path_identity_encode(&original, &saved);
	if (!ret) {
		ret = rns_path_identity_decode(workspace->mnt, &saved, &decoded);
		if (!ret) {
			ret = path_equal(workspace, &decoded.path) ? 0 : -ESTALE;
			rns_path_file_put(&decoded);
		}
	}
	rns_path_file_put(&original);
	return ret;
}

int rns_control_create(const struct rns_create *request)
{
	struct rns_create_input input = {};
	struct rns_area_remap *remap = NULL;
	struct rns_task_set *tasks;
	struct rns_policy *base;
	struct rns_area *area, *winner;
	struct rns_chain *chain, *prepared = NULL;
	struct file *workspace;
	struct path root;
	u64 id, resolved;
	u32 i;
	bool opened = false, managed = false;
	int cleanup, ret;

	if (!rns_manager_can_modify())
		return -EAGAIN;
	tasks = rns_get_tasks(request->main_pid, false);
	if (IS_ERR(tasks))
		return PTR_ERR(tasks);
	base = rns_manager_policy_get();
	if (!base) {
		ret = -EAGAIN;
		goto out_tasks;
	}
	ret = rns_area_resolve_id(request->area_id, current_euid(), &id);
	if (ret)
		goto out_policy;
	area = rns_area_lookup(id);
	if (IS_ERR(area)) {
		ret = PTR_ERR(area);
		goto out_policy;
	}
	ret = rns_create_authorize(area);
	if (ret)
		goto out_area;
	get_fs_root(current->fs, &root);
	ret = rns_create_input_get(request, area ? NULL : base, &input);
	if (ret)
		goto out_root;
	ret = rns_manager_enter(base->generation);
	if (ret)
		goto out_input;
	mutex_lock(&rns_create_lock);
	ret = rns_area_resolve_id(request->area_id, current_euid(), &resolved);
	if (ret)
		goto out_manager;
	if (resolved != id) {
		ret = -EAGAIN;
		goto out_manager;
	}
	if (!area) {
		winner = rns_area_lookup(id);
		if (IS_ERR(winner)) {
			ret = PTR_ERR(winner);
			goto out_manager;
		}
		if (winner) {
			area = winner;
			ret = rns_create_authorize(area);
			if (ret)
				goto out_manager;
		}
	}
	if (area) {
		managed = rns_area_manage_begin(area);
		if (!managed) {
			ret = -EBUSY;
			goto out_manager;
		}
	}
	/* The process root is a path view; it must not gate CREATE on its codec. */
	workspace = area ? rns_area_workspace(area) : input.workspace;
	if (workspace) {
		ret = rns_create_workspace_check(&workspace->f_path);
		if (ret)
			goto out_manager;
	}
	if (request->flags & RNS_CREATE_BIND_AREA) {
		remap = rns_area_remap_prepare(request->remap_from, id,
					       current_euid());
		if (IS_ERR(remap)) {
			ret = PTR_ERR(remap);
			remap = NULL;
			goto out_manager;
		}
	}
	for (i = 0; i < input.count; i++) {
		/* Reentry supplies a fresh snapshot, including later native mounts. */
		ret = rns_mount_register(&input.mounts[i], &root);
		if (ret)
			goto out_manager;
	}
	if (!area) {
		area = rns_area_alloc(id, current_euid());
		if (IS_ERR(area)) {
			ret = PTR_ERR(area);
			area = NULL;
			goto out_manager;
		}
		ret = rns_area_install_inputs(area, input.policy, input.workspace);
		if (!ret)
			ret = rns_area_install_root(area, &root);
		if (!ret)
			ret = rns_area_set_excl(area, &root);
		if (ret)
			goto out_manager;
		ret = rns_area_prepare_storage(area);
		if (!ret)
			ret = rns_log_open(area);
		if (ret)
			goto out_manager;
		opened = true;
		rns_cr_area_thaw_loaded(area);
	}
	if (rns_persist_history_admitted(area)) {
		ret = rns_cr_history_chain_get(area, request->chain_id, &prepared);
		if (ret && ret != -ENOENT)
			goto out_manager;
	}
	chain = rns_chain_create_named(area, request->chain_id, tasks->tasks[0],
				       rns_area_policy(area), remap);
	if (IS_ERR(chain)) {
		ret = PTR_ERR(chain);
		goto out_manager;
	}
	remap = NULL;
	rns_chain_put(chain);
	ret = 0;
out_manager:
	rns_chain_put(prepared);
	if (ret && opened) {
		cleanup = rns_log_abort_create(area);
		if (cleanup)
			ret = cleanup;
	}
	if (managed)
		rns_area_manage_end(area);
	rns_area_remap_discard(remap);
	mutex_unlock(&rns_create_lock);
	rns_manager_leave();
out_input:
	rns_create_input_put(&input);
out_root:
	path_put(&root);
out_area:
	rns_area_put(area);
out_policy:
	rns_policy_put(base);
out_tasks:
	rns_put_tasks(tasks);
	return ret;
}

int rns_control_ckpt(struct rns_ckpt *request, void __user *argument)
{
	struct rns_ckpt_result result = {};
	struct rns_area *area;
	struct rns_chain *chain;
	char label[RNS_TURN_LABEL_MAX];
	u32 label_len = min_t(u32, request->label_len, sizeof(label) - 1);
	bool managed = false;
	int ret = -ESRCH;

	request->event_id_out = 0;
	if (!rns_manager_can_modify())
		return -EAGAIN;
	area = rns_area_resolve(request->area_id, current_euid());
	if (IS_ERR(area))
		return PTR_ERR(area);
	if (!area)
		return ret;
	if (!uid_eq(rns_area_owner(area), current_euid()) && !capable(CAP_SYS_ADMIN)) {
		ret = -EPERM;
		goto out_area;
	}
	managed = rns_area_manage_begin(area);
	if (!managed) {
		ret = -EBUSY;
		goto out_area;
	}
	chain = rns_tcc_chain_in_area(area, request->chain_id);
	if (IS_ERR(chain)) {
		ret = PTR_ERR(chain);
		goto out_area;
	}
	if (!chain)
		goto out_area;
	if (label_len &&
	    copy_from_user(label, u64_to_user_ptr(request->label_ptr), label_len)) {
		ret = -EFAULT;
		goto out_chain;
	}
	ret = rns_manager_enter(0);
	if (ret)
		goto out_chain;
	ret = rns_cr_ckpt_rollover(chain, label_len ? label : NULL,
				   label_len, &result);
	rns_manager_leave();
	if (!result.switched) {
		if (!ret)
			ret = -EIO;
		goto out_chain;
	}
	request->event_id_out = result.sealed_id;
	if (request->stats_ptr &&
	    copy_to_user(u64_to_user_ptr(request->stats_ptr), &result.stats,
			 sizeof(result.stats))) {
		ret = -EFAULT;
		goto out_chain;
	}
	if (copy_to_user(argument, request, sizeof(*request)))
		ret = -EFAULT;
out_chain:
	rns_chain_put(chain);
out_area:
	if (managed)
		rns_area_manage_end(area);
	rns_area_put(area);
	return ret;
}

int rns_control_list(struct rns_list *request, void __user *argument)
{
	struct rns_turn *entries = NULL;
	struct rns_area *area;
	u32 capacity = min(request->max, RNS_LIST_MAX);
	bool managed = false, entered = false;
	int ret;

	area = rns_area_resolve(request->area_id, current_euid());
	if (IS_ERR(area))
		return PTR_ERR(area);
	if (!area)
		return -ESRCH;
	if (!uid_eq(rns_area_owner(area), current_euid()) && !capable(CAP_SYS_ADMIN)) {
		ret = -EPERM;
		goto out_area;
	}
	managed = rns_area_manage_begin(area);
	if (!managed) {
		ret = -EBUSY;
		goto out_area;
	}
	ret = rns_manager_enter(0);
	if (ret)
		goto out_area;
	entered = true;
	if (capacity) {
		entries = rns_budget_kvzalloc(array_size(capacity, sizeof(*entries)),
					      GFP_KERNEL);
		if (!entries) {
			ret = -ENOMEM;
			goto out_area;
		}
	}
	request->max = capacity;
	ret = rns_cr_list_page(area, request, entries);
	if (ret)
		goto out_entries;
	if (request->written > capacity || request->written > request->count) {
		ret = -EIO;
		goto out_entries;
	}
	ret = -EFAULT;
	if (request->written &&
	    copy_to_user(u64_to_user_ptr(request->entries_ptr), entries,
			 (size_t)request->written * sizeof(*entries)))
		goto out_entries;
	request->response_valid = 1;
	if (copy_to_user(argument, request, sizeof(*request)))
		goto out_entries;
	ret = 0;
out_entries:
	rns_budget_kvfree(entries);
out_area:
	if (entered)
		rns_manager_leave();
	if (managed)
		rns_area_manage_end(area);
	rns_area_put(area);
	return ret;
}

/**
 * rns_control_restore - authorize and report one identified restore action
 * @request: validated final kernel copy
 * @output: main user result address
 *
 * Return: Operation errno or the first output-copy fault.
 */
int rns_control_restore(const struct rns_restore *request, void __user *output)
{
	struct rns_restore_result result = {};
	struct rns_restore reply = *request;
	struct rns_task_entry *killed = NULL;
	struct rns_chain *chain;
	struct rns_area *area;
	size_t bytes = 0;
	u32 count, i;
	bool managed = false, entered = false;
	int ret;

	ret = rns_report_capacity_check(request->killed_buf_cap);
	if (ret)
		return ret;
	if (request->action != RNS_RESTORE_QUERY && !rns_manager_can_modify())
		return -EAGAIN;
	if (request->killed_buf_cap && !request->killed_buf_ptr)
		return -EINVAL;
	if (check_mul_overflow((size_t)request->killed_buf_cap, sizeof(*killed),
			       &bytes))
		return -EOVERFLOW;
	/* Reject an impossible user range before allocating its report buffer. */
	if (bytes && !access_ok(u64_to_user_ptr(request->killed_buf_ptr), bytes))
		return -EFAULT;
	area = rns_area_resolve(request->area_id, current_euid());
	if (IS_ERR(area))
		return PTR_ERR(area);
	if (!area)
		return -ESRCH;
	ret = -EPERM;
	if (!uid_eq(rns_area_owner(area), current_euid()) && !capable(CAP_SYS_ADMIN))
		goto out_area;
	managed = rns_area_manage_begin(area);
	if (!managed) {
		ret = -EBUSY;
		goto out_area;
	}
	ret = rns_manager_enter(0);
	if (ret)
		goto out_area;
	entered = true;
	ret = rns_cr_history_chain_get(area, request->chain_id, &chain);
	if (ret)
		goto out_area;
	if (bytes) {
		killed = rns_budget_kvzalloc(bytes, GFP_KERNEL);
		ret = -ENOMEM;
		if (!killed)
			goto out_chain;
	}
	ret = rns_cr_restore_point(chain, request, killed,
				   request->killed_buf_cap, &result);
	if (!result.valid) {
		if (!ret)
			ret = -EIO;
		goto out_buffer;
	}
	if (!ret && request->action != RNS_RESTORE_QUERY &&
	    (result.error || result.unrestored_count))
		ret = -EIO;
	reply.event_id_out = result.event_id;
	reply.killed_count = killed ? result.killed_count : 0;
	reply.overlap_count = result.overlap_count;
	reply.unrestored_count = result.unrestored_count;
	reply.phase = result.phase;
	reply.error = result.error;
	reply.valid_fields = BIT_ULL(1) | BIT_ULL(2);
	if (result.phase == RNS_RESTORE_DONE)
		reply.valid_fields |= BIT_ULL(0);
	if (result.phase == RNS_RESTORE_REPLAY ||
	    result.phase == RNS_RESTORE_COMMIT || result.phase == RNS_RESTORE_DONE)
		reply.valid_fields |= BIT_ULL(3);
	count = min(reply.killed_count, request->killed_buf_cap);
	for (i = 0; i < count; i++)
		killed[i].reserved = 0;
	if (count && copy_to_user(u64_to_user_ptr(request->killed_buf_ptr),
				  killed, count * sizeof(*killed))) {
		ret = -EFAULT;
		goto out_buffer;
	}
	if (killed)
		reply.valid_fields |= BIT_ULL(4);
	if (copy_to_user(output, &reply, sizeof(reply)))
		ret = -EFAULT;
out_buffer:
	rns_budget_kvfree(killed);
out_chain:
	rns_chain_put(chain);
out_area:
	if (entered)
		rns_manager_leave();
	if (managed)
		rns_area_manage_end(area);
	rns_area_put(area);
	return ret;
}

static int rns_control_del_loaded(u64 area_id)
{
	struct rns_area *area;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	area = rns_area_resolve(area_id, current_euid());
	if (IS_ERR(area))
		return PTR_ERR(area);
	if (!area)
		return -ESRCH;
	if (!rns_area_manage_begin(area)) {
		rns_area_put(area);
		return -EBUSY;
	}
	ret = rns_manager_cleanup_enter();
	if (!ret) {
		ret = rns_area_reclaim(area);
		rns_manager_leave();
	}
	rns_area_manage_end(area);
	rns_area_put(area);
	return ret;
}

static int rns_control_del_corrupt(u64 area_id)
{
	struct rns_policy *policy;
	struct rns_area *area;
	struct path root;
	u64 id;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	ret = rns_manager_cleanup_enter();
	if (ret)
		return ret;
	mutex_lock(&rns_create_lock);
	ret = rns_area_resolve_id(area_id, current_euid(), &id);
	if (ret)
		goto unlock;
	area = rns_area_lookup(id);
	if (IS_ERR(area)) {
		ret = PTR_ERR(area);
		goto unlock;
	}
	if (area) {
		rns_area_put(area);
		ret = -EBUSY;
		goto unlock;
	}
	policy = rns_manager_policy_get();
	if (!policy) {
		ret = -EAGAIN;
		goto unlock;
	}
	area = rns_area_alloc(id, current_euid());
	if (IS_ERR(area)) {
		ret = PTR_ERR(area);
		goto put_policy;
	}
	get_fs_root(current->fs, &root);
	ret = rns_area_install_inputs(area, policy, NULL);
	if (!ret)
		ret = rns_area_install_root(area, &root);
	if (!ret)
		ret = rns_area_prepare_storage(area);
	if (!ret)
		ret = rns_log_discard_corrupt(area);
	path_put(&root);
	rns_area_put(area);
put_policy:
	rns_policy_put(policy);
unlock:
	mutex_unlock(&rns_create_lock);
	rns_manager_leave();
	return ret;
}

/**
 * rns_control_del - authorize one explicit permanent area deletion
 * @request: final kernel copy of the area request
 *
 * Return: Zero or the first error, retaining any confirmed backend effects.
 */
int rns_control_del(const struct rns_del *request)
{
	if (request->flags & ~RNS_DEL_CORRUPT || request->reserved)
		return -EINVAL;
	if (request->flags)
		return rns_control_del_corrupt(request->area_id);
	return rns_control_del_loaded(request->area_id);
}

/**
 * rns_control_stop - authorize and report one management action
 * @file: borrowed requesting control file
 * @request: final kernel request
 * @output: main user result address
 *
 * Return: Operation errno or the first output-copy fault.
 */
int rns_control_stop(struct file *file,
		     const struct rns_save_and_stop *request, void __user *output)
{
	struct rns_save_and_stop reply = *request;
	struct rns_stop_result result = {};
	struct rns_stop_area *areas = NULL;
	size_t bytes;
	u32 count;
	int ret;

	ret = rns_report_capacity_check(request->areas_cap);
	if (ret)
		return ret;
	if (request->flags || request->reserved || !request->generation ||
	    request->response_valid || request->response_reserved ||
	    request->action < RNS_STOP_REQUEST || request->action > RNS_STOP_CANCEL ||
	    (request->areas_cap && !request->areas_ptr))
		return -EINVAL;
	if (check_mul_overflow((size_t)request->areas_cap, sizeof(*areas), &bytes))
		return -EOVERFLOW;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (bytes) {
		areas = rns_budget_kvzalloc(bytes, GFP_KERNEL);
		if (!areas)
			return -ENOMEM;
	}
	ret = rns_manager_stop(file, request, areas, request->areas_cap, &result);
	if (!result.valid) {
		if (!ret)
			ret = -EIO;
		goto out;
	}
	if (!ret && result.error && request->action != RNS_STOP_QUERY)
		ret = -EIO;
	reply.areas_count = result.areas_count;
	reply.state_out = result.state;
	reply.error_out = result.error;
	reply.response_valid = 1;
	count = min(result.areas_count, request->areas_cap);
	if (count && copy_to_user(u64_to_user_ptr(request->areas_ptr), areas,
				  count * sizeof(*areas))) {
		ret = -EFAULT;
		goto out;
	}
	if (copy_to_user(output, &reply, sizeof(reply)))
		ret = -EFAULT;
out:
	rns_budget_kvfree(areas);
	return ret;
}

module_init(rns_init);
module_exit(rns_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("RNS filesystem history and managed capture runtime");
#ifdef RNS_BUILD_ID
MODULE_VERSION(RNS_BUILD_ID);
#endif
