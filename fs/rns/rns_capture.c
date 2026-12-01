// SPDX-License-Identifier: GPL-2.0
#include <linux/btf.h>
#include <linux/bpf.h>
#include <linux/bitmap.h>
#include <linux/threads.h>
#include <linux/vmalloc.h>
#include <linux/compat.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <asm/syscall.h>
#include <uapi/asm/unistd.h>
#include <linux/btf_ids.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/falloc.h>
#include <linux/ftrace.h>
#include <linux/filter.h>
#include <linux/hashtable.h>
#include <linux/highmem.h>
#include <linux/interrupt.h>
#include <linux/magic.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/pid.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/semaphore.h>
#include <linux/security.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/wait.h>
#include <linux/xarray.h>
#include <linux/workqueue.h>
#include <net/sock.h>

#include "rns_capture.h"
#include "rns_control.h"
#include "rns_bpf.h"
#include "rns_kfuncs.h"
#include "rns_tcc.h"
#include "rns_cr.h"
#include "rns_budget.h"

/* Use the target header's native kfunc set layout, including its flag tag. */
#ifdef BTF_KFUNCS_START
#define RNS_KFUNCS_START(name) BTF_KFUNCS_START(name)
#define RNS_KFUNCS_END(name) BTF_KFUNCS_END(name)
#else
#define RNS_KFUNCS_START(name) BTF_SET8_START(name)
#define RNS_KFUNCS_END(name) BTF_SET8_END(name)
#endif

static bool rns_files_stopped;

/*
 * The frozen x86_64 perfclean kernel does not export the error-injection
 * return helper. A normal empty notrace function provides the same
 * pre-prologue return path and uses the configured compiler return thunk.
 */
#ifdef CONFIG_X86_64
static void notrace rns_ftrace_return(void)
{
	barrier();
}

static void rns_ftrace_override_return(struct ftrace_regs *regs)
{
	ftrace_regs_set_instruction_pointer(regs,
					    (unsigned long)rns_ftrace_return);
}
#else
static void rns_ftrace_override_return(struct ftrace_regs *regs)
{
	ftrace_override_function_with_return(regs);
}
#endif

/**
 * struct rns_signal_guard - one synchronous, explicitly selected group signal
 * @node: indexed by the sender during the native call
 * @info: native signal payload, which the kernel may copy before the hook
 * @sender: task executing the synchronous call
 * @target: exact held member selected for this native signal
 * @leader: held original leader identifying the selected native group
 * @members: sorted held task pointers from the caller's frozen snapshot
 * @count: initialized members
 * @checked: native signal-lock callback was actually entered
 */
struct rns_signal_guard {
	struct hlist_node node;
	struct kernel_siginfo info;
	struct task_struct *sender, *target, *leader;
	struct task_struct **members;
	size_t count;
	bool checked;
};

static DEFINE_HASHTABLE(rns_signal_guards, 6);
static DEFINE_SPINLOCK(rns_signal_lock);
static bool rns_signal_ready;

/**
 * rns_signal_member_cmp - order held task addresses without pointer subtraction
 * @left: first array element
 * @right: second array element
 * Return: Negative, zero or positive address ordering.
 */
static int rns_signal_member_cmp(const void *left, const void *right)
{
	unsigned long a = (unsigned long)*(struct task_struct *const *)left;
	unsigned long b = (unsigned long)*(struct task_struct *const *)right;

	return (a > b) - (a < b);
}

/**
 * rns_signal_member - find an exact held task in the prepared group snapshot
 * @guard: synchronous signal owner
 * @task: native member protected by the signal lock and RCU
 * Return: True for an exact pointer match.
 */
static bool rns_signal_member(const struct rns_signal_guard *guard,
			      struct task_struct *task)
{
	size_t low = 0, high = guard->count, middle;
	unsigned long address = (unsigned long)task, candidate;

	while (low < high) {
		middle = low + (high - low) / 2;
		candidate = (unsigned long)guard->members[middle];
		if (candidate == address)
			return true;
		if (candidate < address)
			low = middle + 1;
		else
			high = middle;
	}
	return false;
}

/**
 * rns_signal_check - validate members inside the native signal commit lock
 * @ip: exact native entry address
 * @parent: native caller address
 * @ops: registered permanent hook
 * @regs: native arguments and return state
 *
 * Only this synchronous sender's exact selected target is considered. The
 * native path may copy siginfo, so its address is not a signal identity.
 * copy_process() holds the same siglock across its fatal-signal check and
 * thread publication. A new member is therefore either seen here or prevented
 * by the native fatal-signal check after this SIGKILL commits.
 */
static void notrace rns_signal_check(unsigned long ip, unsigned long parent,
				     struct ftrace_ops *ops,
				     struct ftrace_regs *regs)
{
	struct task_struct *target = (void *)ftrace_regs_get_argument(regs, 2);
	struct rns_signal_guard *entry, *guard = NULL;
	struct task_struct *task;
	unsigned long flags;
	int ret = 0;

	if (ftrace_regs_get_argument(regs, 0) != SIGKILL || !in_task())
		return;
	spin_lock_irqsave(&rns_signal_lock, flags);
	hash_for_each_possible(rns_signal_guards, entry, node,
			       (unsigned long)current) {
		if (entry->sender == current && entry->target == target) {
			guard = entry;
			break;
		}
	}
	spin_unlock_irqrestore(&rns_signal_lock, flags);
	if (!guard)
		return;
	/* The synchronous sender cannot retire its guard before this returns. */
	guard->checked = true;
	rcu_read_lock();
	if (target->group_leader != guard->leader ||
	    (READ_ONCE(target->flags) & PF_EXITING)) {
		ret = -ESRCH;
		goto out;
	}
	if (sigismember(&target->blocked, SIGKILL)) {
		ret = -EAGAIN;
		goto out;
	}
	for_each_thread(target, task) {
		if (!(READ_ONCE(task->flags) & PF_EXITING) &&
		    !rns_signal_member(guard, task)) {
			ret = -EBUSY;
			break;
		}
	}
out:
	rcu_read_unlock();
	if (ret) {
		ftrace_regs_set_return_value(regs, ret);
		rns_ftrace_override_return(regs);
	}
}

static struct ftrace_ops rns_signal_ops;

/**
 * rns_signal_register - require an always-active native signal commit hook
 * Return: Zero or the actual filter/registration error.
 */
static int rns_signal_register(void)
{
	char name[] = "__send_signal_locked";
	int ret;

	/* ftrace_free_filter() frees hashes without clearing the old pointers. */
	rns_signal_ops = (struct ftrace_ops) {
		.func = rns_signal_check,
		.flags = FTRACE_OPS_FL_SAVE_ARGS | FTRACE_OPS_FL_IPMODIFY |
			 FTRACE_OPS_FL_PERMANENT,
	};
	ret = ftrace_set_filter(&rns_signal_ops, name, strlen(name), 1);
	if (!ret)
		ret = register_ftrace_function(&rns_signal_ops);
	if (ret)
		ftrace_free_filter(&rns_signal_ops);
	else
		rns_signal_ready = true;
	return ret;
}

/**
 * rns_signal_unregister - withdraw the hook after synchronous callers drained
 */
static void rns_signal_unregister(void)
{
	rns_signal_ready = false;
	unregister_ftrace_function(&rns_signal_ops);
	ftrace_free_filter(&rns_signal_ops);
}

int rns_tracing_kill_group(struct task_struct *leader,
			   const struct rns_registered_task *items, size_t count,
			   struct task_struct **members, size_t capacity)
{
	struct rns_signal_guard guard = {
		.sender = current, .leader = leader, .members = members,
	};
	struct task_struct *target = NULL;
	unsigned long flags;
	size_t i;
	int ret = -ESRCH;

	if (!leader || !items || !count || !members || capacity < count)
		return -EINVAL;
	if (!READ_ONCE(rns_signal_ready))
		return -EOPNOTSUPP;
	for (i = 0; i < count; i++) {
		if (items[i].leader != leader)
			continue;
		if (!items[i].task ||
		    items[i].task_start != READ_ONCE(items[i].task->start_time) ||
		    items[i].leader_start != READ_ONCE(leader->start_time)) {
			ret = -ESTALE;
			goto out;
		}
		guard.members[guard.count++] = items[i].task;
		if (!(READ_ONCE(items[i].task->flags) & PF_EXITING) &&
		    (!target || items[i].task == leader ||
		     (READ_ONCE(target->flags) & PF_IO_WORKER)))
			target = items[i].task;
	}
	if (!target)
		goto out;
	sort(guard.members, guard.count, sizeof(*guard.members),
	     rns_signal_member_cmp, NULL);
	clear_siginfo(&guard.info);
	guard.info.si_signo = SIGKILL;
	guard.info.si_code = SI_KERNEL;
	guard.target = target;
	spin_lock_irqsave(&rns_signal_lock, flags);
	hash_add(rns_signal_guards, &guard.node, (unsigned long)guard.sender);
	spin_unlock_irqrestore(&rns_signal_lock, flags);
	ret = send_sig_info(SIGKILL, &guard.info, target);
	spin_lock_irqsave(&rns_signal_lock, flags);
	hash_del(&guard.node);
	spin_unlock_irqrestore(&rns_signal_lock, flags);
	if (!ret && !guard.checked)
		ret = -EOPNOTSUPP;
out:
	return ret;
}

noinline int rns_capture_tag_query(struct task_struct *task,
				 struct rns_tag_query *query)
{
	/* The synchronous fentry responder writes this stack-owned result. */
	barrier();
	/* Retained files still need the responder to distinguish their callers. */
	if (READ_ONCE(rns_files_stopped) && !READ_ONCE(query->answered)) {
		query->value = (struct rns_seed_value) {};
		query->answered = true;
		query->error = 0;
	}
	return READ_ONCE(query->error);
}

int rns_capture_task_tag(struct task_struct *task, struct rns_seed_value *value)
{
	struct rns_tag_query query = { .error = -EOPNOTSUPP, .owner = task };
	int ret;

	if (!value)
		return -EINVAL;
	*value = (struct rns_seed_value) {};
	if (!task)
		return -EINVAL;
	ret = rns_capture_tag_query(task, &query);
	barrier();
	if (!ret)
		*value = query.value;
	return ret;
}

int rns_capture_write_tag(struct kiocb *iocb, struct rns_seed_value *value)
{
	if (!value)
		return -EINVAL;
	*value = (struct rns_seed_value) {};
	if (!iocb || !iocb->ki_filp)
		return -EINVAL;
	return rns_capture_task_tag(current, value);
}

int rns_capture_scope_enter(const struct rns_seed_value *tag,
			    struct rns_capture_scope *scope)
{
	struct rns_chain *chain;
	struct rns_event *event;
	u64 event_id = 0;
	int ret;

	if (!scope)
		return -EINVAL;
	*scope = (struct rns_capture_scope) {};
	chain = rns_tcc_resolve(tag);
	if (IS_ERR_OR_NULL(chain))
		return PTR_ERR_OR_ZERO(chain);
	ret = -EAGAIN;
	if (!rns_manager_can_modify())
		goto put;
	ret = rns_gate_enter(chain);
	if (ret) {
		if (ret == -ESRCH && rns_tcc_tag_revoked(tag))
			ret = 0;
		goto put;
	}
	if (!rns_manager_can_modify()) {
		ret = -EAGAIN;
		goto exit;
	}
	event = rns_cr_capture_pin(chain, tag->event_id, &event_id);
	if (IS_ERR(event)) {
		ret = PTR_ERR(event);
		goto exit;
	}
	if (!event || !event_id || (tag->event_id && tag->event_id != event_id)) {
		ret = -EIO;
		rns_cr_capture_unpin(event);
		goto exit;
	}
	scope->chain = chain;
	scope->event = event;
	scope->event_id = event_id;
	return 0;
exit:
	if (ret == -ENOMEM)
		rns_cr_capture_alloc_failed(chain);
	rns_gate_exit(chain);
put:
	rns_chain_put(chain);
	return ret;
}

/* Candidate paired frame API. The frame owns the gate; only the event is
 * released here. A zero selector is resolved at this actual capture point.
 */
int rns_capture_prewrite_enter(struct rns_prewrite *prewrite, struct file *file,
			       struct rns_capture_scope *scope)
{
	struct rns_chain *chain;
	struct rns_event *event;
	u64 selector, event_id = 0;
	int ret;

	if (!scope || scope->chain || scope->event)
		return -EINVAL;
	ret = rns_tcc_prewrite_selector(prewrite, &selector);
	if (ret)
		return ret;
	ret = rns_tcc_prewrite_promote(prewrite, file);
	if (ret)
		return ret;
	chain = rns_tcc_prewrite_chain(prewrite);
	event = rns_cr_capture_pin(chain, selector, &event_id);
	if (IS_ERR(event)) {
		ret = PTR_ERR(event);
		if (ret == -ENOMEM)
			rns_cr_capture_alloc_failed(chain);
		return ret;
	}
	if (!event || !event_id || (selector && selector != event_id)) {
		rns_cr_capture_unpin(event);
		return -EIO;
	}
	*scope = (struct rns_capture_scope){
		.chain = chain,
		.event = event,
		.event_id = event_id,
	};
	return 0;
}

void rns_capture_prewrite_leave(struct rns_capture_scope *scope)
{
	if (!scope || !scope->chain)
		return;
	rns_cr_capture_unpin(scope->event);
	*scope = (struct rns_capture_scope){};
}

void rns_capture_scope_leave(struct rns_capture_scope *scope)
{
	if (!scope || !scope->chain)
		return;
	rns_cr_capture_unpin(scope->event);
	rns_gate_exit(scope->chain);
	rns_chain_put(scope->chain);
	*scope = (struct rns_capture_scope) {};
}

/**
 * rns_capture_path_enter - keep excluded objects usable while capture is frozen
 * @tag: validated operation attribution
 * @path: held native target, or source of a rename
 * @second: held rename destination, otherwise NULL
 * @gfp: caller's original allocation restrictions
 * @scope: admitted output, empty when the operation is excluded
 * Return: Zero for admission/bypass, otherwise the original preparation error.
 */
static int rns_capture_path_enter(const struct rns_seed_value *tag,
				  const struct path *path,
				  const struct path *second, gfp_t gfp,
				  struct rns_capture_scope *scope)
{
	struct rns_chain *chain;
	bool excluded = false;
	int ret, admission;

	admission = rns_capture_scope_enter(tag, scope);
	if (admission != -EAGAIN && admission != -ENOENT &&
	    admission != -EBUSY && admission != -EIO)
		return admission;
	/* No capture admission is needed for an operation with no history inverse.
	 * Read the selected event's immutable rules without admitting a producer.
	 * Normal admission still pins/validates its event after entering the gate.
	 */
	chain = rns_tcc_resolve(tag);
	if (IS_ERR_OR_NULL(chain))
		return admission;
	ret = rns_cr_capture_excluded(chain, tag->event_id, path, gfp, &excluded);
	if (!ret && !excluded && second)
		ret = rns_cr_capture_excluded(chain, tag->event_id, second, gfp, &excluded);
	rns_chain_put(chain);
	return ret ? ret : excluded ? 0 : admission;
}

static struct tracepoint *rns_exit_tracepoint;
static struct tracepoint *rns_exec_tracepoint;
static bool rns_kfuncs_registered;
static struct workqueue_struct *rns_completion_wq;

/**
 * struct rns_inode_serial - one active backing inode's capture serialization
 * @index: inode identity index under rns_serial_lock
 * @inode: owned identity, excluding address reuse while callers or waiters exist
 * @semaphore: held through native execution and record handoff
 * @users: holder and waiters, protected by rns_serial_lock
 */
struct rns_inode_serial {
	struct hlist_node index;
	struct inode *inode;
	struct semaphore semaphore;
	unsigned int users;
};

static DEFINE_HASHTABLE(rns_serial_inodes, 8);
static DEFINE_SPINLOCK(rns_serial_lock);

/**
 * rns_serial_put - drop a holder or an interrupted waiter's index reference
 * @serial: owned index reference; semaphore already released when held
 */
static void rns_serial_put(struct rns_inode_serial *serial)
{
	unsigned long flags;
	bool last;

	spin_lock_irqsave(&rns_serial_lock, flags);
	last = !--serial->users;
	if (last)
		hash_del(&serial->index);
	spin_unlock_irqrestore(&rns_serial_lock, flags);
	if (last) {
		iput(serial->inode);
		rns_budget_kfree(serial);
	}
}

/**
 * rns_serial_get - serialize an admitted operation with an explicit wait policy
 * @inode: held backing inode
 * @try_only: do not wait while the caller already holds a native inode lock
 * @gfp: allocation policy, GFP_NOWAIT for nonblocking writes
 * Return: Owned locked entry, or error pointer before filesystem modification.
 */
static struct rns_inode_serial *rns_serial_get(struct inode *inode, bool try_only,
					       gfp_t gfp)
{
	struct rns_inode_serial *serial, *candidate;
	unsigned long flags;
	int ret;

	candidate = rns_budget_kzalloc(sizeof(*candidate), gfp);
	if (!candidate)
		return ERR_PTR(-ENOMEM);
	candidate->inode = igrab(inode);
	if (!candidate->inode) {
		rns_budget_kfree(candidate);
		return ERR_PTR(-ESTALE);
	}
	sema_init(&candidate->semaphore, 1);
	candidate->users = 1;
	spin_lock_irqsave(&rns_serial_lock, flags);
	hash_for_each_possible(rns_serial_inodes, serial, index,
			       (unsigned long)inode) {
		if (serial->inode != inode)
			continue;
		serial->users++;
		spin_unlock_irqrestore(&rns_serial_lock, flags);
		iput(candidate->inode);
		rns_budget_kfree(candidate);
		goto acquire;
	}
	serial = candidate;
	hash_add(rns_serial_inodes, &serial->index, (unsigned long)inode);
	spin_unlock_irqrestore(&rns_serial_lock, flags);
acquire:
	ret = try_only ? (down_trylock(&serial->semaphore) ? -EAGAIN : 0) :
		down_interruptible(&serial->semaphore);
	if (ret) {
		rns_serial_put(serial);
		return ERR_PTR(ret);
	}
	return serial;
}

static DEFINE_HASHTABLE(rns_native_writes, 8);
static DEFINE_SPINLOCK(rns_native_lock);

void rns_capture_internal_enter(struct rns_native_write *native)
{
	unsigned long flags;

	native->task = current;
	spin_lock_irqsave(&rns_native_lock, flags);
	hash_add(rns_native_writes, &native->index, (unsigned long)current);
	spin_unlock_irqrestore(&rns_native_lock, flags);
}

void rns_capture_internal_leave(struct rns_native_write *native)
{
	unsigned long flags;

	spin_lock_irqsave(&rns_native_lock, flags);
	hash_del(&native->index);
	spin_unlock_irqrestore(&rns_native_lock, flags);
}

/**
 * rns_write_nested - recognize only native writes delegated by this module
 * Return: True inside the current task's outer original write method.
 */
static bool rns_write_nested(void)
{
	struct rns_native_write *native;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&rns_native_lock, flags);
	hash_for_each_possible(rns_native_writes, native, index,
			       (unsigned long)current) {
		if (native->task == current) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&rns_native_lock, flags);
	return found;
}

/* Native IO observation window, owned until task syscall exit.
 * Only pwrite's pending member is a formal prewrite lease. Truncate/open
 * windows hold module lifetime without admitting a producer during DATA wait.
 */
struct rns_pwrite_window {
	struct hlist_node node;
	struct rns_prewrite *pending;
	struct rns_capture_scope scope;
	struct file *file;
	struct task_struct *task;
	unsigned long fd, buffer, count;
	loff_t offset;
	struct rns_seed_value tag;
	struct bpf_link *miss_link;
	struct cpumask possible_mask;
	unsigned int miss_capacity;
	u64 *misses;
	struct rns_budget_ticket truncate_data;
	struct rns_inode_serial *truncate_serial;
	struct inode *truncate_inode;
	int early_error, tag_error;
	atomic_t vfs_entries;
	atomic_t ambiguous;
	bool confirmed, matched, tag_changed, tag_rebound, sys_armed,
		permission_seen, consumed, truncate_syscall, truncate_native;
};

static DEFINE_HASHTABLE(rns_pwrite_windows, 8);
static DEFINE_SPINLOCK(rns_pwrite_window_lock);
static unsigned long *rns_pwrite_active_bits, *rns_pwrite_failure_bits;
static struct tracepoint *rns_pwrite_sys_enter_tp, *rns_pwrite_sys_exit_tp;
static bool rns_pwrite_sys_trace_registered;

/* The current task owns its frame until its syscall/exit callback. */
static struct rns_pwrite_window *rns_io_window_current(void)
{
	struct rns_pwrite_window *w;
	unsigned long flags;

	spin_lock_irqsave(&rns_pwrite_window_lock, flags);
	hash_for_each_possible(rns_pwrite_windows, w, node,
			       (unsigned long)current)
		if (w->task == current) {
			spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
			return w;
		}
	spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
	return NULL;
}

static struct rns_pwrite_window *rns_pwrite_window_current(void)
{
	struct rns_pwrite_window *window = rns_io_window_current();

	return window && !window->truncate_syscall ? window : NULL;
}

static bool rns_pwrite_window_failed(void)
{
	pid_t pid = task_pid_nr(current);

	return pid > 0 && pid < PID_MAX_LIMIT &&
	       test_bit(pid, rns_pwrite_failure_bits);
}

struct bpf_link *rns_pwrite_runtime_link_get(void);

static u64 rns_pwrite_read_misses(const struct bpf_prog *prog, int cpu)
{
	const struct bpf_prog_stats *stats = per_cpu_ptr(prog->stats, cpu);
	unsigned int start;
	u64 misses;

	do {
		start = u64_stats_fetch_begin(&stats->syncp);
		misses = u64_stats_read(&stats->misses);
	} while (u64_stats_fetch_retry(&stats->syncp, start));
	return misses;
}

static bool rns_pwrite_snapshot_misses(struct rns_pwrite_window *w)
{
	struct bpf_link *link = rns_pwrite_runtime_link_get();
	int cpu;

	if (!link)
		return false;
	w->miss_link = link;
	if (!link->prog || !link->prog->stats)
		return false;
	w->miss_capacity = READ_ONCE(nr_cpu_ids);
	if (!w->miss_capacity)
		return false;
	w->misses = rns_budget_kzalloc(array_size(w->miss_capacity,
						  sizeof(*w->misses)), GFP_ATOMIC);
	if (!w->misses) {
		w->early_error = -ENOMEM;
		return false;
	}
	cpumask_copy(&w->possible_mask, cpu_possible_mask);
	for_each_cpu(cpu, &w->possible_mask) {
		if (cpu >= w->miss_capacity)
			return false;
		w->misses[cpu] = rns_pwrite_read_misses(link->prog, cpu);
	}
	if (w->miss_capacity != READ_ONCE(nr_cpu_ids) ||
	    !cpumask_equal(&w->possible_mask, cpu_possible_mask))
		return false;
	return true;
}

static bool rns_pwrite_misses_unchanged(const struct rns_pwrite_window *w)
{
	int cpu;

	if (!w->miss_link || !w->miss_link->prog ||
	    !w->miss_link->prog->stats || !w->misses)
		return false;
	if (w->miss_capacity != READ_ONCE(nr_cpu_ids) ||
	    !cpumask_equal(&w->possible_mask, cpu_possible_mask))
		return false;
	for_each_cpu(cpu, &w->possible_mask) {
		if (cpu >= w->miss_capacity ||
		    w->misses[cpu] !=
			    rns_pwrite_read_misses(w->miss_link->prog, cpu)) {
			return false;
		}
	}
	if (w->miss_capacity != READ_ONCE(nr_cpu_ids) ||
	    !cpumask_equal(&w->possible_mask, cpu_possible_mask))
		return false;
	return true;
}

static void rns_pwrite_window_disarm(struct rns_pwrite_window *w, bool final)
{
	if (!w || (w->consumed && !final))
		return;
	rns_capture_prewrite_leave(&w->scope);
	if (w->pending)
		rns_tcc_prewrite_finish(w->pending);
	w->pending = NULL;
	w->sys_armed = false;
	rns_budget_kfree(w->misses);
	w->misses = NULL;
	/* Native last-put schedules deferred release. */
	if (w->miss_link)
		bpf_link_put(w->miss_link);
	w->miss_link = NULL;
}

/* Sleepable wrapper only; returns DEL disposition while atomically removing lease. */
static int rns_pwrite_window_abandon(struct rns_pwrite_window *w)
{
	int ret;

	if (!w || !w->pending || w->consumed)
		return 0;
	ret = rns_tcc_prewrite_abandon(w->pending);
	if (ret < 0)
		return ret;
	w->pending = NULL;
	rns_pwrite_window_disarm(w, false);
	return ret;
}

static bool rns_pwrite_tag_equal(const struct rns_seed_value *a,
				 const struct rns_seed_value *b)
{
	return a->manager_generation == b->manager_generation &&
	       a->request_generation == b->request_generation &&
	       a->task_start_time == b->task_start_time &&
	       a->chain_generation == b->chain_generation &&
	       a->event_id == b->event_id && a->handle == b->handle &&
	       a->tgid == b->tgid;
}

static int rns_pwrite_arm(struct file *file, const void *request, u32 bytes)
{
	struct rns_pwrite_window *w = rns_pwrite_window_current();
	struct rns_seed_value value;

	if (w && w->consumed)
		return 0;
	if (rns_pwrite_window_failed())
		return 0;
	if (!w || w->early_error)
		return 0;
	if (!w->sys_armed)
		return 0;
	if (w->file != file || bytes != sizeof(value) || !request ||
	    w->permission_seen) {
		atomic_set_release(&w->ambiguous, 1);
		return 0;
	}
	memcpy(&value, request, sizeof(value));
	if (!rns_pwrite_tag_equal(&value, &w->tag)) {
		atomic_set_release(&w->ambiguous, 1);
		return 0;
	}
	w->permission_seen = true;
	return 0;
}

__bpf_kfunc void rns_kf_pwrite_vfs_entry(struct file *file, u64 buffer,
					 u64 count, s64 position,
					 int position_valid)
{
	struct rns_pwrite_window *w = rns_pwrite_window_current();

	if (!w || !w->pending)
		return;
	if (atomic_cmpxchg(&w->vfs_entries, 0, 1) != 0)
		atomic_set_release(&w->ambiguous, 1);
	if (w->file != file || w->buffer != buffer || w->count != count ||
	    !position_valid || w->offset != position)
		atomic_set_release(&w->ambiguous, 1);
}

__bpf_kfunc void rns_kf_pwrite_permission_return(struct file *file, int mask,
						 int ret)
{
	struct rns_pwrite_window *w = rns_pwrite_window_current();

	if (!w || file != w->file || !(mask & MAY_WRITE) || !w->pending)
		return;
	if (ret || w->confirmed || !w->permission_seen)
		atomic_set_release(&w->ambiguous, 1);
	else
		w->confirmed = true;
}

/* 0 unrelated; 1 borrowed; 2 DEL revoked; negative means reject. */
static int rns_pwrite_take(struct file *file)
{
	struct rns_pwrite_window *w = rns_pwrite_window_current();
	int ret;

	if (w && w->consumed)
		return 0; /* Never borrow or disarm an outer scope; use normal capture. */
	if (!w || !w->pending)
		return 0;
	if (rns_pwrite_window_failed() || w->tag_changed || w->file != file ||
	    !w->confirmed || atomic_read_acquire(&w->ambiguous) ||
	    !w->matched || atomic_read(&w->vfs_entries) != 1 ||
	    !rns_pwrite_misses_unchanged(w) ||
	    atomic_read_acquire(&w->ambiguous)) {
		bool exact = !rns_pwrite_window_failed() && w->file == file &&
			     w->confirmed &&
			     !atomic_read_acquire(&w->ambiguous) &&
			     w->matched && atomic_read(&w->vfs_entries) == 1 &&
			     rns_pwrite_misses_unchanged(w) &&
			     !atomic_read_acquire(&w->ambiguous);
		ret = rns_pwrite_window_abandon(w);
		if (ret < 0)
			return ret;
		if (!exact && ret == 1)
			return -EAGAIN;
		if (w->tag_error)
			return w->tag_error;
		if (ret == 1 && !w->tag_rebound)
			return 2;
		return 0;
	}
	w->consumed = true;
	ret = rns_capture_prewrite_enter(w->pending, file, &w->scope);
	if (ret) {
		/* No borrowed scope was handed out on an unsuccessful promotion. */
		int abandoned;

		w->consumed = false;
		abandoned = rns_pwrite_window_abandon(w);
		if (abandoned < 0)
			return abandoned;
		return ret == 1 || abandoned == 1 ? 2 : 0;
	}
	return 1;
}

static void rns_pwrite_find_tracepoint(struct tracepoint *tp, void *unused)
{
	if (!strcmp(tp->name, "sys_enter"))
		rns_pwrite_sys_enter_tp = tp;
	else if (!strcmp(tp->name, "sys_exit"))
		rns_pwrite_sys_exit_tp = tp;
}

static bool rns_is_truncate_syscall(long nr)
{
	switch (nr) {
#ifdef __NR_truncate
	case __NR_truncate:
#endif
#ifdef __NR_ftruncate
	case __NR_ftruncate:
#endif
#ifdef __NR_open
	case __NR_open:
#endif
#ifdef __NR_creat
	case __NR_creat:
#endif
	case __NR_openat:
	case __NR_openat2:
		return true;
	default:
		return false;
	}
}

static void rns_pwrite_sys_enter(void *unused, struct pt_regs *regs, long nr)
{
	struct rns_pwrite_window *w;
	struct rns_prewrite *pending;
	struct rns_seed_value confirmed;
	unsigned long args[6] = {}, flags;
	struct file *file = NULL;
	pid_t pid = task_pid_nr(current);
	bool truncate = rns_is_truncate_syscall(nr);

	if ((nr != __NR_pwrite64 && !truncate) || in_compat_syscall() || pid <= 0 ||
	    pid >= PID_MAX_LIMIT || READ_ONCE(current->flags) & PF_EXITING)
		return;
	if (rns_tcc_prewrite_current_tag(&confirmed) != 1) {
		if (!truncate || rns_capture_task_tag(current, &confirmed) ||
		    !confirmed.handle)
			return;
	}
	syscall_get_arguments(current, regs, args);
	if (!truncate) {
		file = fget_raw((unsigned int)args[0]);
		if (!file)
			return;
		if (!S_ISREG(file_inode(file)->i_mode) ||
		    rns_control_fs(file_inode(file)->i_sb)) {
			fput(file);
			return;
		}
	}
	w = rns_budget_kzalloc(sizeof(*w), GFP_ATOMIC);
	spin_lock_irqsave(&rns_pwrite_window_lock, flags);
	if (test_bit(pid, rns_pwrite_active_bits)) {
		set_bit(pid, rns_pwrite_failure_bits);
		spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
		rns_budget_kfree(w);
		if (file)
			fput(file);
		return;
	}
	if (!try_module_get(THIS_MODULE)) {
		spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
		rns_budget_kfree(w);
		if (file)
			fput(file);
		return;
	}
	set_bit(pid, rns_pwrite_active_bits);
	if (!w) {
		set_bit(pid, rns_pwrite_failure_bits);
		spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
		if (file)
			fput(file);
		return;
	}
	w->task = get_task_struct(current);
	w->file = file;
	w->truncate_syscall = truncate;
	w->tag = confirmed;
	w->fd = args[0];
	w->buffer = args[1];
	w->count = args[2];
	w->offset = (loff_t)args[3];
	hash_add(rns_pwrite_windows, &w->node, (unsigned long)current);
	spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
	if (truncate)
		return;
	pending = rns_tcc_prewrite_current_file(file, &w->tag);
	if (IS_ERR(pending)) {
		w->early_error = PTR_ERR(pending);
	} else if (pending) {
		w->sys_armed = true;
		w->pending = pending;
		if (!rns_pwrite_snapshot_misses(w))
			atomic_set_release(&w->ambiguous, 1);
	}
}

static void rns_pwrite_window_end(struct task_struct *task)
{
	struct rns_pwrite_window *w = NULL, *candidate;
	unsigned long flags;
	pid_t pid = task_pid_nr(task);
	bool owned;

	if (pid <= 0 || pid >= PID_MAX_LIMIT)
		return;
	spin_lock_irqsave(&rns_pwrite_window_lock, flags);
	hash_for_each_possible(rns_pwrite_windows, candidate, node,
			       (unsigned long)task)
		if (candidate->task == task) {
			w = candidate;
			hash_del(&w->node);
			break;
		}
	owned = test_bit(pid, rns_pwrite_active_bits);
	spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
	if (w) {
		rns_pwrite_window_disarm(w, true);
		rns_budget_ticket_cancel(&w->truncate_data);
		if (w->truncate_serial) {
			up(&w->truncate_serial->semaphore);
			rns_serial_put(w->truncate_serial);
		}
		if (w->file)
			fput(w->file);
		put_task_struct(w->task);
		rns_budget_kfree(w);
	}
	if (owned) {
		spin_lock_irqsave(&rns_pwrite_window_lock, flags);
		clear_bit(pid, rns_pwrite_failure_bits);
		clear_bit(pid, rns_pwrite_active_bits);
		spin_unlock_irqrestore(&rns_pwrite_window_lock, flags);
		rns_runtime_file_closed();
		module_put(THIS_MODULE);
	}
}

static void rns_pwrite_sys_exit(void *unused, struct pt_regs *regs, long ret)
{
	rns_pwrite_window_end(current);
}

static int rns_pwrite_trace_init(void)
{
	size_t bytes = array_size(BITS_TO_LONGS(PID_MAX_LIMIT), sizeof(long));
	int ret;

	rns_pwrite_active_bits = rns_budget_kvzalloc(bytes, GFP_KERNEL);
	rns_pwrite_failure_bits = rns_budget_kvzalloc(bytes, GFP_KERNEL);
	if (!rns_pwrite_active_bits || !rns_pwrite_failure_bits) {
		ret = -ENOMEM;
		goto free_bits;
	}
	for_each_kernel_tracepoint(rns_pwrite_find_tracepoint, NULL);
	if (!rns_pwrite_sys_enter_tp || !rns_pwrite_sys_exit_tp) {
		ret = -EOPNOTSUPP;
		goto free_bits;
	}
	ret = tracepoint_probe_register(rns_pwrite_sys_exit_tp,
					rns_pwrite_sys_exit, NULL);
	if (ret)
		goto free_bits;
	ret = tracepoint_probe_register(rns_pwrite_sys_enter_tp,
					rns_pwrite_sys_enter, NULL);
	if (ret) {
		tracepoint_probe_unregister(rns_pwrite_sys_exit_tp,
					    rns_pwrite_sys_exit, NULL);
		tracepoint_synchronize_unregister();
		goto free_bits;
	}
	rns_pwrite_sys_trace_registered = true;
	return 0;
free_bits:
	rns_budget_kvfree(rns_pwrite_failure_bits);
	rns_budget_kvfree(rns_pwrite_active_bits);
	rns_pwrite_active_bits = NULL;
	rns_pwrite_failure_bits = NULL;
	return ret;
}

static void rns_pwrite_trace_fini(void)
{
	if (!rns_pwrite_sys_trace_registered)
		return;
	tracepoint_probe_unregister(rns_pwrite_sys_enter_tp,
				    rns_pwrite_sys_enter, NULL);
	tracepoint_probe_unregister(rns_pwrite_sys_exit_tp, rns_pwrite_sys_exit,
				    NULL);
	tracepoint_synchronize_unregister();
	WRITE_ONCE(rns_pwrite_sys_trace_registered, false);
}

/* Only after the independent task-exit callback has also been synchronized. */
static void rns_pwrite_bits_fini(void)
{
	rns_budget_kvfree(rns_pwrite_failure_bits);
	rns_budget_kvfree(rns_pwrite_active_bits);
	rns_pwrite_active_bits = NULL;
	rns_pwrite_failure_bits = NULL;
}

/**
 * struct rns_write_state - resources prepared before calling the native method
 * @scope: owned synchronous admission
 * @record: owned prepared M4 record until final consumption
 * @serial: locked backing inode entry, released after record consumption
 * @held: effective scope owned by this state or its synchronous frame
 * @range: record uses the original range-operation contract
 * @executed: set only immediately before invoking the original method
 */
struct rns_write_state {
	struct rns_capture_scope scope;
	const struct rns_capture_scope *held;
	struct rns_write_record *record;
	struct rns_inode_serial *serial;
	bool range;
	bool executed;
};

/**
 * rns_write_finish - consume one prepared record before ending its protection
 * @data: exclusively owned write state
 * @iocb: original native request, still valid
 * @result: final native result or pre-execution error
 */
static void rns_write_finish(void *data, struct kiocb *iocb, long result)
{
	struct rns_write_state *state = data;
	struct rns_write_record *record = state->record;

	if (!state->executed && result == -ENOMEM)
		rns_cr_capture_alloc_failed(state->held->chain);
	if (record) {
		if (state->range)
			rns_cr_range_finish(record, state->executed, result, iocb->ki_pos,
					    record->source ? i_size_read(record->source) : 0);
		else
			rns_cr_write_finish(record, state->executed, result, iocb->ki_pos,
					    i_size_read(file_inode(iocb->ki_filp)));
	}
	if (state->serial) {
		up(&state->serial->semaphore);
		rns_serial_put(state->serial);
	}
	rns_capture_scope_leave(&state->scope);
	rns_budget_kfree(state);
}

/**
 * rns_write_invoke - execute the original method with an explicit nesting scope
 * @state: prepared synchronous write state
 * @iocb: unchanged synchronous request
 * @iter: unchanged native iterator
 * Return: Actual native result after the synchronous method has finished.
 */
static ssize_t rns_write_invoke(struct rns_write_state *state,
				struct kiocb *iocb, struct iov_iter *iter)
{
	struct rns_native_write native = { .task = current };
	unsigned long flags;
	ssize_t result;

	state->executed = true;
	spin_lock_irqsave(&rns_native_lock, flags);
	hash_add(rns_native_writes, &native.index, (unsigned long)current);
	spin_unlock_irqrestore(&rns_native_lock, flags);
	result = rns_capture_original(iocb->ki_filp)->write_iter(iocb, iter);
	spin_lock_irqsave(&rns_native_lock, flags);
	hash_del(&native.index);
	spin_unlock_irqrestore(&rns_native_lock, flags);
	return result;
}

static int rns_preimage_bytes(u64 length, u64 *bytes)
{
	u64 blocks, rounded;
	u64 payload = PAGE_SIZE - sizeof(struct rns_preimage_block);

	if (check_add_overflow(length, payload - 1, &rounded))
		return -EOVERFLOW;
	blocks = div64_u64(rounded, payload);
	return check_mul_overflow(blocks, (u64)PAGE_SIZE, bytes) ? -EOVERFLOW : 0;
}

static int rns_preimage_capture(struct inode *source, struct file *file,
				loff_t position, u64 length,
				struct rns_preimage *image, bool nowait,
				struct rns_budget_ticket *reserved, u64 *required);

/**
 * rns_write_prepare_once - prepare an admitted write with owned DATA reservation
 * @iocb: native request, or synchronous stack description for legacy write
 * @position: original method's starting position
 * @length: original method's requested byte count
 * @tag: previously validated write attribution
 * @range: original range arguments, or NULL for a byte-write method
 * @ticket: complete DATA reservation, consumed only by physical image blocks
 * @required: actual image bytes, for a pre-execution retry when EOF has changed
 * Return: Owned state, NULL for bypass/exclusion, or a pre-execution error.
 */
static struct rns_write_state *
rns_write_prepare_once(struct kiocb *iocb, loff_t position, size_t length,
		       const struct rns_seed_value *tag,
		       const struct rns_range_request *range,
		       struct rns_budget_ticket *ticket, u64 *required)
{
	struct rns_capture_scope scope = {};
	const struct rns_capture_scope *borrowed = NULL, *held;
	struct rns_write_state *state;
	struct rns_write_record *record;
	struct inode *inode;
	loff_t capture;
	bool nowait = iocb->ki_flags & IOCB_NOWAIT;
	gfp_t gfp = nowait ? GFP_NOWAIT : GFP_NOFS;
	ssize_t ret;

	if (!range && is_sync_kiocb(iocb)) {
		struct rns_pwrite_window *window = rns_pwrite_window_current();
		int pwrite_ret;

		/* A DEL interlock can sleep; NOWAIT must keep the lease for exit. */
		if (nowait && window && window->pending && !window->consumed)
			return ERR_PTR(-EAGAIN);
		pwrite_ret = rns_pwrite_take(iocb->ki_filp);
		if (pwrite_ret == 2)
			return NULL;
		if (pwrite_ret < 0)
			return ERR_PTR(pwrite_ret);
		if (pwrite_ret == 1)
			borrowed = &rns_pwrite_window_current()->scope;
	}
	if (borrowed && (!borrowed->chain ||
			 !borrowed->event || !borrowed->event_id))
		return ERR_PTR(-EINVAL);
	if (!borrowed) {
		if (!tag->handle)
			return NULL;
		ret = rns_capture_path_enter(tag, &iocb->ki_filp->f_path,
					     NULL, gfp, &scope);
		if (ret)
			return ERR_PTR(ret);
		if (!scope.chain)
			return NULL;
	}
	ret = -ENOMEM;
	state = rns_budget_kzalloc(sizeof(*state), gfp);
	if (!state)
		goto leave;
	state->scope = scope;
	state->range = !!range;
	held = borrowed ? borrowed : &state->scope;
	state->held = held;
	if (range)
		record = rns_cr_range_prepare(held->chain, held->event, range, gfp);
	else
		record = rns_cr_write_prepare(held->chain, held->event, iocb->ki_filp,
					      gfp);
	if (IS_ERR_OR_NULL(record)) {
		ret = PTR_ERR_OR_ZERO(record);
		rns_write_finish(state, iocb, ret);
		return ret ? ERR_PTR(ret) : NULL;
	}
	state->record = record;
	inode = record->source;
	ret = -EIO;
	if (!inode || !S_ISREG(inode->i_mode))
		goto cancel;
	state->serial = rns_serial_get(inode, nowait, gfp);
	if (IS_ERR(state->serial)) {
		ret = PTR_ERR(state->serial);
		state->serial = NULL;
		goto cancel;
	}
	record->position = iocb->ki_flags & IOCB_APPEND ?
		i_size_read(inode) : position;
	record->requested = length;
	record->atime = inode->i_atime;
	record->mtime = inode->i_mtime;
	capture = length;
	if (range && range->method == RNS_RANGE_CLONE && !length &&
	    record->position >= 0)
		capture = max_t(loff_t, 0, i_size_read(inode) - record->position);
	ret = rns_preimage_capture(inode, nowait ? NULL : iocb->ki_filp,
				   record->position, capture, &record->before,
				   nowait, ticket, required);
	if (ret)
		goto cancel;
	return state;
cancel:
	rns_write_finish(state, iocb, ret);
	return ERR_PTR(ret);
leave:
	if (ret == -ENOMEM)
		rns_cr_capture_alloc_failed(borrowed ? borrowed->chain : scope.chain);
	rns_capture_scope_leave(&scope);
	return ERR_PTR(ret);
}

/* No scope, serial semaphore or promoted prewrite may span a DATA wait. */
static int rns_write_data_park(bool *resume)
{
	struct rns_pwrite_window *window = rns_pwrite_window_current();
	int ret;

	if (!window || !window->pending)
		return 0;
	*resume = true;
	if (window->consumed) {
		rns_pwrite_window_disarm(window, true);
		window->consumed = false;
		return 0;
	}
	ret = rns_pwrite_window_abandon(window);
	return ret;
}

static int rns_write_data_resume(struct file *file,
				 const struct rns_seed_value *tag, bool resume,
				 bool revalidate)
{
	struct rns_pwrite_window *window;
	struct rns_prewrite *pending;
	int ret;

	if (!resume && !revalidate)
		return 0;
	ret = rns_tcc_prewrite_validate_current(file, tag);
	if (ret || !resume)
		return ret;
	window = rns_pwrite_window_current();
	if (!window || window->file != file || window->pending)
		return -EAGAIN;
	pending = rns_tcc_prewrite_begin(tag, file);
	if (IS_ERR(pending))
		return PTR_ERR(pending);
	if (!pending)
		return -EAGAIN;
	window->pending = pending;
	window->tag = *tag;
	window->sys_armed = true;
	window->consumed = false;
	if (!rns_pwrite_snapshot_misses(window))
		atomic_set_release(&window->ambiguous, 1);
	return window->early_error == -ENOMEM ? -ENOMEM : 0;
}

static struct rns_write_state *
rns_write_prepare(struct kiocb *iocb, loff_t position, size_t length,
		  const struct rns_seed_value *tagged,
		  const struct rns_range_request *range)
{
	struct rns_budget_ticket ticket = {}, meta = {};
	struct rns_write_state *state;
	struct rns_seed_value tag;
	struct rns_chain *chain;
	struct inode *inode = file_inode(iocb->ki_filp);
	loff_t start, size;
	u64 required, actual, clipped, epoch, metadata;
	bool excluded, resume = false, revalidate = false, may_wait;
	int ret;

	if (tagged) {
		tag = *tagged;
		ret = 0;
	} else {
		ret = rns_capture_write_tag(iocb, &tag);
	}
	if (ret || !tag.handle)
		return ret ? ERR_PTR(ret) : NULL;
	if (rns_pwrite_window_failed() ||
	    (rns_pwrite_window_current() &&
	     rns_pwrite_window_current()->early_error == -ENOMEM))
		return ERR_PTR(-ENOMEM);
	chain = rns_tcc_resolve(&tag);
	if (IS_ERR_OR_NULL(chain))
		return IS_ERR(chain) ? ERR_CAST(chain) : NULL;
	ret = rns_cr_capture_excluded_snapshot(chain, tag.event_id,
					       &iocb->ki_filp->f_path,
					       iocb->ki_flags & IOCB_NOWAIT ?
					       GFP_NOWAIT : GFP_NOFS, &excluded);
	rns_chain_put(chain);
	if (ret || excluded)
		return ret ? ERR_PTR(ret) : NULL;
	may_wait = !range && is_sync_kiocb(iocb) &&
		   !(iocb->ki_flags & (IOCB_NOWAIT | IOCB_DIRECT));
	for (;;) {
		size = i_size_read(inode);
		start = iocb->ki_flags & IOCB_APPEND ? size : position;
		if (start < 0 || size < 0)
			return ERR_PTR(-EINVAL);
		clipped = start < size ? min_t(u64, length, size - start) : 0;
		if (range && range->method == RNS_RANGE_CLONE && !length)
			clipped = start < size ? size - start : 0;
		ret = rns_preimage_bytes(clipped, &required);
		if (ret)
			return ERR_PTR(ret);
		metadata = rns_cr_capture_record_bytes();
		if (check_add_overflow(metadata,
				       rns_budget_kvcharge(sizeof(*state)), &metadata) ||
		    check_add_overflow(metadata,
				       rns_budget_kvcharge(sizeof(struct rns_inode_serial)),
				       &metadata))
			return ERR_PTR(-EOVERFLOW);
		ret = rns_budget_meta_try_reserve(metadata, &meta);
		if (ret)
			return ERR_PTR(ret);
		epoch = rns_budget_epoch();
		ret = rns_budget_data_try_reserve(required, &ticket);
		rns_budget_ticket_cancel(&meta);
		if (ret == -EAGAIN && may_wait) {
			ret = rns_write_data_park(&resume);
			if (ret)
				return ret == 1 ? NULL : ERR_PTR(ret);
			ret = rns_tcc_prewrite_validate_current(iocb->ki_filp, &tag);
			if (!ret)
				ret = rns_budget_data_wait(required, epoch);
			if (ret)
				return ERR_PTR(ret);
			revalidate = true;
			continue;
		}
		if (ret)
			return ERR_PTR(ret);
		ret = rns_write_data_resume(iocb->ki_filp, &tag, resume, revalidate);
		if (ret) {
			rns_budget_ticket_cancel(&ticket);
			return ERR_PTR(ret);
		}
		resume = false;
		revalidate = false;
		actual = 0;
		state = rns_write_prepare_once(iocb, position, length, &tag, range,
					       &ticket, &actual);
		rns_budget_ticket_cancel(&ticket);
		/* Only this private pre-execution shortage authorizes a retry. */
		if (!IS_ERR(state) || PTR_ERR(state) != -EAGAIN || actual <= required)
			return state;
		if (!may_wait)
			return state;
		ret = rns_write_data_park(&resume);
		if (ret)
			return ret == 1 ? NULL : ERR_PTR(ret);
		revalidate = true;
	}
}

/**
 * rns_legacy_invoke - forward unchanged legacy arguments within native scope
 * @file: held wrapped file
 * @buffer: original user pointer, consumed only by the native method
 * @count: original byte count
 * @position: original mutable offset pointer
 * Return: Actual synchronous legacy result, including short writes and errors.
 */
static ssize_t rns_legacy_invoke(struct file *file, const char __user *buffer,
				 size_t count, loff_t *position)
{
	struct rns_native_write native = { .task = current };
	unsigned long flags;
	ssize_t result;

	spin_lock_irqsave(&rns_native_lock, flags);
	hash_add(rns_native_writes, &native.index, (unsigned long)current);
	spin_unlock_irqrestore(&rns_native_lock, flags);
	result = rns_capture_original(file)->write(file, buffer, count, position);
	spin_lock_irqsave(&rns_native_lock, flags);
	hash_del(&native.index);
	spin_unlock_irqrestore(&rns_native_lock, flags);
	return result;
}

ssize_t rns_capture_write(struct file *file, const char __user *buffer,
			  size_t count, loff_t *position)
{
	const struct file_operations *original = rns_capture_original(file);
	struct rns_write_state *state;
	struct kiocb sync, *iocb = &sync;
	ssize_t result;

	if (!original || !original->write)
		return -EOPNOTSUPP;
	if (current->flags & PF_IO_WORKER || rns_write_nested() || rns_task_is_replayer())
		return original->write(file, buffer, count, position);
	init_sync_kiocb(&sync, file);
	sync.ki_pos = position ? *position : 0;
	state = rns_write_prepare(iocb, sync.ki_pos, count, NULL, NULL);
	if (IS_ERR(state))
		return PTR_ERR(state);
	if (!state)
		return original->write(file, buffer, count, position);
	if (!position) {
		rns_write_finish(state, iocb, -EOPNOTSUPP);
		return -EOPNOTSUPP;
	}
	state->executed = true;
	result = rns_legacy_invoke(file, buffer, count, position);
	sync.ki_pos = *position;
	rns_write_finish(state, iocb, result);
	return result;
}

ssize_t rns_capture_write_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	const struct file_operations *original;
	struct rns_write_state *state;
	ssize_t result;

	original = rns_capture_original(iocb->ki_filp);
	if (!original || !original->write_iter)
		return -EOPNOTSUPP;
	/* Asynchronous writes keep their native callbacks and are not recorded. */
	if (!is_sync_kiocb(iocb) || current->flags & PF_IO_WORKER ||
	    rns_write_nested() || rns_task_is_replayer())
		return original->write_iter(iocb, iter);
	{
		struct rns_pwrite_window *w = rns_pwrite_window_current();

		if (w && w->pending && !w->consumed &&
		    w->file == iocb->ki_filp) {
			struct rns_seed_value current_tag;
			struct pt_regs *regs = task_pt_regs(current);
			unsigned long current_args[6] = {};
			char symbol[KSYM_SYMBOL_LEN];
			unsigned long addr =
				(unsigned long)__builtin_return_address(0);
			size_t expected = min_t(size_t, w->count, MAX_RW_COUNT);

			sprint_symbol_no_offset(symbol, addr);
			syscall_get_arguments(current, regs, current_args);
			if (in_compat_syscall() ||
			    syscall_get_nr(current, regs) != __NR_pwrite64 ||
			    current_args[0] != w->fd ||
			    current_args[1] != w->buffer ||
			    current_args[2] != w->count ||
			    (loff_t)current_args[3] != w->offset ||
			    !is_sync_kiocb(iocb) || !iter_is_ubuf(iter) ||
			    strcmp(symbol, "new_sync_write") ||
			    iov_iter_count(iter) != expected ||
			    (unsigned long)iter->ubuf + iter->iov_offset !=
				    w->buffer ||
			    iocb->ki_pos != w->offset) {
				atomic_set_release(&w->ambiguous, 1);
			} else {
				bool changed;

				w->matched = true;
				w->tag_error = rns_capture_write_tag(iocb, &current_tag);
				changed = w->tag_error ||
					!rns_pwrite_tag_equal(&current_tag, &w->tag);
				w->tag_changed = changed;
				w->tag_rebound = !w->tag_error && current_tag.handle &&
						 changed;
			}
		}
	}
	state = rns_write_prepare(iocb, iocb->ki_pos, iov_iter_count(iter),
				  NULL, NULL);
	if (IS_ERR(state))
		return PTR_ERR(state);
	if (!state)
		return original->write_iter(iocb, iter);
	result = rns_write_invoke(state, iocb, iter);
	rns_write_finish(state, iocb, result);
	return result;
}

ssize_t rns_capture_splice_write(struct pipe_inode_info *pipe, struct file *file,
				 loff_t *position, size_t length, unsigned int flags)
{
	const struct file_operations *original = rns_capture_original(file);
	struct rns_native_write native = { .task = current };
	struct rns_write_state *state;
	struct rns_seed_value tag;
	struct kiocb iocb;
	unsigned long irqflags;
	ssize_t result;

	if (!original || !original->splice_write)
		return -EOPNOTSUPP;
	if (current->flags & PF_IO_WORKER || rns_write_nested() || rns_task_is_replayer())
		return original->splice_write(pipe, file, position, length, flags);
	result = rns_capture_task_tag(current, &tag);
	if (result)
		return result;
	if (!tag.handle)
		return original->splice_write(pipe, file, position, length, flags);
	if (!position)
		return -EOPNOTSUPP;
	init_sync_kiocb(&iocb, file);
	iocb.ki_pos = *position;
	state = rns_write_prepare(&iocb, iocb.ki_pos, length, &tag, NULL);
	if (IS_ERR(state))
		return PTR_ERR(state);
	if (!state)
		return original->splice_write(pipe, file, position, length, flags);
	spin_lock_irqsave(&rns_native_lock, irqflags);
	hash_add(rns_native_writes, &native.index, (unsigned long)current);
	spin_unlock_irqrestore(&rns_native_lock, irqflags);
	state->executed = true;
	result = original->splice_write(pipe, file, position, length, flags);
	spin_lock_irqsave(&rns_native_lock, irqflags);
	hash_del(&native.index);
	spin_unlock_irqrestore(&rns_native_lock, irqflags);
	iocb.ki_pos = *position;
	rns_write_finish(state, &iocb, result);
	return result;
}

long rns_capture_fallocate(struct file *file, int mode, loff_t offset,
			   loff_t length)
{
	const struct file_operations *original = rns_capture_original(file);
	struct rns_native_write native = { .task = current };
	struct rns_inode_serial *serial = NULL;
	struct rns_capture_scope scope = {};
	struct rns_write_record *record;
	struct rns_seed_value tag;
	unsigned long flags;
	loff_t capture_length, end;
	bool executed = false;
	long result;

	if (!original || !original->fallocate)
		return -EOPNOTSUPP;
	if (current->flags & PF_IO_WORKER || rns_write_nested() || rns_task_is_replayer())
		return original->fallocate(file, mode, offset, length);
	result = rns_capture_task_tag(current, &tag);
	if (result)
		return result;
	if (!tag.handle)
		return original->fallocate(file, mode, offset, length);
	if (offset < 0 || length <= 0)
		return -EINVAL;
	if (check_add_overflow(offset, length, &end))
		return -EFBIG;
	result = rns_capture_path_enter(&tag, &file->f_path, NULL, GFP_NOFS, &scope);
	if (result)
		return result;
	if (!scope.chain)
		return original->fallocate(file, mode, offset, length);
	record = rns_cr_fallocate_prepare(scope.chain, scope.event, file, mode,
					  offset, length, GFP_NOFS);
	if (IS_ERR_OR_NULL(record)) {
		result = PTR_ERR_OR_ZERO(record);
		if (result == -ENOMEM)
			rns_cr_capture_alloc_failed(scope.chain);
		rns_capture_scope_leave(&scope);
		return result ? result : original->fallocate(file, mode, offset, length);
	}
	result = -EIO;
	if (!record->source || !S_ISREG(record->source->i_mode))
		goto finish;
	serial = rns_serial_get(record->source, false, GFP_NOFS);
	if (IS_ERR(serial)) {
		result = PTR_ERR(serial);
		serial = NULL;
		goto finish;
	}
	record->position = offset;
	record->requested = length;
	record->atime = inode_get_atime(record->source);
	record->mtime = inode_get_mtime(record->source);
	capture_length = length;
	if (mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE))
		capture_length = max_t(loff_t, 0, i_size_read(record->source) - offset);
	result = rns_capture_preimage_file(record->source, file, offset,
					   capture_length, &record->before);
	if (result)
		goto finish;
	spin_lock_irqsave(&rns_native_lock, flags);
	hash_add(rns_native_writes, &native.index, (unsigned long)current);
	spin_unlock_irqrestore(&rns_native_lock, flags);
	executed = true;
	result = original->fallocate(file, mode, offset, length);
	spin_lock_irqsave(&rns_native_lock, flags);
	hash_del(&native.index);
	spin_unlock_irqrestore(&rns_native_lock, flags);
finish:
	if (!executed && result == -ENOMEM)
		rns_cr_capture_alloc_failed(scope.chain);
	rns_cr_fallocate_finish(record, executed, result,
				record->source ? i_size_read(record->source) : 0);
	if (serial) {
		up(&serial->semaphore);
		rns_serial_put(serial);
	}
	rns_capture_scope_leave(&scope);
	return result;
}

/**
 * rns_range_invoke - delegate unchanged arguments while suppressing recursion
 * @method: original VFS entry
 * @input: original held source file
 * @from: original source offset
 * @output: original held target file
 * @to: original target offset
 * @length: original requested length, including clone-to-EOF zero
 * @flags: original native flags
 * Return: The unchanged original VFS result.
 */
static loff_t rns_range_invoke(enum rns_range_method method,
			       struct file *input, loff_t from,
			       struct file *output, loff_t to,
			       loff_t length, unsigned int flags)
{
	struct rns_native_write native = { .task = current };
	unsigned long irqflags;
	loff_t result;

	spin_lock_irqsave(&rns_native_lock, irqflags);
	hash_add(rns_native_writes, &native.index, (unsigned long)current);
	spin_unlock_irqrestore(&rns_native_lock, irqflags);
	if (method == RNS_RANGE_COPY)
		result = vfs_copy_file_range(input, from, output, to, length, flags);
	else if (method == RNS_RANGE_CLONE)
		result = vfs_clone_file_range(input, from, output, to, length, flags);
	else
		result = vfs_dedupe_file_range_one(input, from, output, to, length, flags);
	spin_lock_irqsave(&rns_native_lock, irqflags);
	hash_del(&native.index);
	spin_unlock_irqrestore(&rns_native_lock, irqflags);
	return result;
}

/**
 * rns_capture_range - retain the target's logical bytes across a native range op
 * @method: native operation, without replacing filesystem method pointers
 * @input: original source, held by the VFS caller
 * @from: original source offset
 * @output: wrapped target, whose native file reference pins this module
 * @to: original target offset
 * @length: original byte count
 * @flags: original flags
 * Return: Native result, or a preparation error before any modification.
 */
static loff_t rns_capture_range(enum rns_range_method method,
				struct file *input, loff_t from,
				struct file *output, loff_t to,
				loff_t length, unsigned int flags)
{
	const struct rns_range_request request = {
		.method = method, .input = input, .output = output,
		.from = from, .to = to, .length = length, .flags = flags,
	};
	struct rns_write_state *state;
	struct rns_seed_value tag;
	struct kiocb iocb;
	loff_t result;

	result = rns_capture_task_tag(current, &tag);
	if (result)
		return result;
	if (!tag.handle)
		return rns_range_invoke(method, input, from, output, to, length, flags);
	init_sync_kiocb(&iocb, output);
	iocb.ki_pos = to;
	if (length < 0 || (u64)length > SIZE_MAX)
		return -EOVERFLOW;
	state = rns_write_prepare(&iocb, to, length, &tag, &request);
	if (IS_ERR(state))
		return PTR_ERR(state);
	if (!state)
		return rns_range_invoke(method, input, from, output, to, length, flags);
	state->executed = true;
	result = rns_range_invoke(method, input, from, output, to, length, flags);
	if (result > 0)
		iocb.ki_pos += result;
	rns_write_finish(state, &iocb, result);
	return result;
}

/**
 * rns_range_copy - preserve the native copy_file_range calling convention
 * @input: held source
 * @from: source offset
 * @output: held target with module-owned fops
 * @to: target offset
 * @length: native byte count
 * @flags: native flags
 * Return: Native copy result or pre-execution capture error.
 */
static ssize_t rns_range_copy(struct file *input, loff_t from,
			      struct file *output, loff_t to,
			      size_t length, unsigned int flags)
{
	return rns_capture_range(RNS_RANGE_COPY, input, from, output, to, length, flags);
}

/**
 * rns_range_clone - preserve the native clone calling convention
 * @input: held source
 * @from: source offset
 * @output: held target with module-owned fops
 * @to: target offset
 * @length: native byte count, zero for source EOF
 * @flags: native flags
 * Return: Native clone result or pre-execution capture error.
 */
static loff_t rns_range_clone(struct file *input, loff_t from,
			      struct file *output, loff_t to,
			      loff_t length, unsigned int flags)
{
	return rns_capture_range(RNS_RANGE_CLONE, input, from, output, to, length, flags);
}

/**
 * rns_range_dedupe - preserve the native per-target dedupe calling convention
 * @input: held source
 * @from: source offset
 * @output: held target with module-owned fops
 * @to: target offset
 * @length: native byte count
 * @flags: native flags
 * Return: Native dedupe result or pre-execution capture error.
 */
static loff_t rns_range_dedupe(struct file *input, loff_t from,
			       struct file *output, loff_t to,
			       loff_t length, unsigned int flags)
{
	return rns_capture_range(RNS_RANGE_DEDUPE, input, from, output, to, length, flags);
}

/**
 * struct rns_range_hook - one exact native entry and its replacement
 * @ops: kernel-owned registration state while active
 * @name: exact exported VFS symbol, never a filesystem callback pointer
 * @replacement: matching native calling convention
 */
struct rns_range_hook {
	struct ftrace_ops ops;
	const char *name;
	unsigned long replacement;
};

static DEFINE_PER_CPU(bool, rns_range_redirecting);

static struct rns_range_hook rns_range_hooks[] = {
	{
		.name = "vfs_copy_file_range",
		.replacement = (unsigned long)rns_range_copy,
	}, {
		.name = "vfs_clone_file_range",
		.replacement = (unsigned long)rns_range_clone,
	}, {
		.name = "vfs_dedupe_file_range_one",
		.replacement = (unsigned long)rns_range_dedupe,
	},
};

/**
 * rns_range_redirect - pin the target file's methods before entering module code
 * @ip: original native entry
 * @parent: unchanged caller address
 * @ops: exact registered range hook
 * @regs: native argument and return state
 *
 * Context: Non-sleepable ftrace callback. BPF attribution performs only atomic
 * work. The target file's ordinary fops reference spans the replacement return;
 * no per-call module_put can free the replacement's own return instructions.
 * With no BPF responder attached business is not ready; no tag is fabricated.
 */
static void notrace rns_range_redirect(unsigned long ip, unsigned long parent,
				       struct ftrace_ops *ops,
				       struct ftrace_regs *regs)
{
	struct rns_tag_query query = { .error = -EOPNOTSUPP, .owner = current };
	struct rns_range_hook *hook = container_of(ops, struct rns_range_hook, ops);
	struct file *output = (void *)ftrace_regs_get_argument(regs, 2);
	int ret;

	preempt_disable_notrace();
	if (this_cpu_read(rns_range_redirecting))
		goto enable;
	this_cpu_write(rns_range_redirecting, true);
	if (current->flags & PF_IO_WORKER || rns_write_nested() || rns_task_is_replayer() ||
	    !try_module_get(THIS_MODULE))
		goto clear;
	if (!S_ISREG(file_inode(output)->i_mode) ||
	    rns_control_fs(file_inode(output)->i_sb))
		goto put;
	ret = rns_capture_tag_query(query.owner, &query);
	if (!query.answered || (!ret && !query.value.handle))
		goto put;
	if (!ret)
		ret = rns_kf_arm_write_or_deny(output, NULL, 0);
	if (ret) {
		ftrace_regs_set_return_value(regs, ret);
		rns_ftrace_override_return(regs);
	} else {
		ftrace_regs_set_instruction_pointer(regs, hook->replacement);
	}
put:
	module_put(THIS_MODULE);
clear:
	this_cpu_write(rns_range_redirecting, false);
enable:
	preempt_enable_notrace();
}

/**
 * rns_range_unregister - withdraw exact hooks after file-owned users drained
 * @count: successfully registered prefix
 */
static void rns_range_unregister(unsigned int count)
{
	while (count--) {
		unregister_ftrace_function(&rns_range_hooks[count].ops);
		ftrace_free_filter(&rns_range_hooks[count].ops);
	}
}

/**
 * rns_range_register - prepare all native range hooks or unwind the prefix
 * Return: Zero or the actual filter/registration error.
 */
static int rns_range_register(void)
{
	struct rns_range_hook *hook;
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(rns_range_hooks); i++) {
		hook = &rns_range_hooks[i];
		hook->ops = (struct ftrace_ops) {
			.func = rns_range_redirect,
			/* Keep the nested BPF attribution responder callable. */
			.flags = FTRACE_OPS_FL_SAVE_ARGS | FTRACE_OPS_FL_IPMODIFY,
		};
		ret = ftrace_set_filter(&hook->ops, (char *)hook->name,
					strlen(hook->name), 1);
		if (!ret)
			ret = register_ftrace_function(&hook->ops);
		if (ret) {
			ftrace_free_filter(&hook->ops);
			rns_range_unregister(i);
			return ret;
		}
	}
	return 0;
}

/* Native BTF ID macros leave section alignment at one on this kernel. */
asm(".pushsection .BTF_ids,\"a\"; .balign 4; .popsection;");

/**
 * struct rns_file_wrapper - file methods retained through native finalization
 * @ops: trailing replacement table, immutable after publication
 * @original: transferred native file reference to the original methods
 * @closing: entry in the current finalizer's stack, newest first
 * @executor: native task executing __fput, borrowed during that invocation
 * @depth: this invocation plus unwrapped nested invocations above it
 */
struct rns_file_wrapper {
	const struct file_operations *ops;
	const struct file_operations *original;
	struct hlist_node closing;
	struct task_struct *executor;
	unsigned long depth;
};

static DEFINE_XARRAY(rns_wrapped_files);
static DEFINE_HASHTABLE(rns_closing_files, 7);
static DEFINE_SPINLOCK(rns_files_lock);
static int rns_metadata_stop_barrier(void);

int rns_capture_stop(void)
{
	unsigned long flags;
	int ret;

	ret = rns_metadata_stop_barrier();
	if (ret)
		return ret;

	spin_lock_irqsave(&rns_files_lock, flags);
	WRITE_ONCE(rns_files_stopped, true);
	spin_unlock_irqrestore(&rns_files_lock, flags);
	return 0;
}

bool rns_capture_files_busy(void)
{
	unsigned long flags;
	bool busy;

	spin_lock_irqsave(&rns_files_lock, flags);
	busy = !xa_empty(&rns_wrapped_files) || !hash_empty(rns_closing_files);
	spin_unlock_irqrestore(&rns_files_lock, flags);
	return busy;
}

/**
 * rns_preimage_empty - initialize an object that owns no payload
 * @image: fresh or fully released output
 */
static void rns_preimage_empty(struct rns_preimage *image)
{
	memset(image, 0, sizeof(*image));
	INIT_LIST_HEAD(&image->blocks);
}

/**
 * rns_preimage_allocate - consume a complete DATA ticket before reading
 * @image: initialized private image with its final byte length
 * @nowait: allocate without reclaim or I/O
 * @ticket: complete byte reservation retained through partial-copy cleanup
 * Return: Zero or allocation/accounting error; caller frees partial blocks.
 */
static int rns_preimage_allocate(struct rns_preimage *image, bool nowait,
				 struct rns_budget_ticket *ticket)
{
	struct rns_preimage_block *block;
	u64 remaining = image->length, allocated;
	/* Required payload may reclaim cache, but must still be allowed to fail. */
	gfp_t gfp = nowait ? GFP_NOWAIT : GFP_KERNEL | __GFP_RETRY_MAYFAIL;
	int ret;

	while (remaining) {
		if (check_add_overflow(image->allocated, (u64)PAGE_SIZE, &allocated))
			return -EOVERFLOW;
		block = kmalloc(PAGE_SIZE, gfp | __GFP_NOWARN);
		if (!block) {
			rns_budget_allocator_failed(RNS_BUDGET_DATA);
			return -ENOMEM;
		}
		ret = rns_budget_ticket_consume(ticket, PAGE_SIZE);
		if (ret) {
			kfree(block);
			return ret;
		}
		block->length = min_t(u64, remaining, PAGE_SIZE - sizeof(*block));
		list_add_tail(&block->node, &image->blocks);
		image->allocated = allocated;
		remaining -= block->length;
		cond_resched();
	}
	return 0;
}

/**
 * rns_preimage_folio - get readable source data without assuming read_folio
 * @mapping: held source mapping with its invalidate lock held shared
 * @index: requested native page index
 * @file: borrowed native file when the filesystem requires a read context
 * @opened: optional owned readable 9p file, retained by the caller
 * Return: Referenced folio or original read errno; missing data is not zeroed.
 */
static struct folio *
rns_preimage_folio(struct address_space *mapping, pgoff_t index,
		   struct file *file, struct file **opened)
{
	gfp_t gfp = GFP_KERNEL | __GFP_NORETRY | __GFP_NOWARN;
	struct rns_native_write native;
	const struct cred *old_cred;
	struct folio *folio;
	struct page *page;

	if (shmem_mapping(mapping)) {
		page = shmem_read_mapping_page_gfp(mapping, index, gfp);
		return IS_ERR(page) ? ERR_CAST(page) : page_folio(page);
	}
	if (mapping->a_ops && mapping->a_ops->read_folio &&
	    mapping->host->i_sb->s_magic == V9FS_MAGIC) {
		if (!file || file->f_mapping != mapping)
			return ERR_PTR(-EOPNOTSUPP);
		folio = read_mapping_folio(mapping, index, *opened ?: file);
		if (!IS_ERR(folio) || PTR_ERR(folio) != -EBADF || *opened ||
		    (file->f_mode & FMODE_READ))
			return folio;
		rns_capture_internal_enter(&native);
		old_cred = override_creds(file->f_cred);
		*opened = dentry_open(&file->f_path, O_RDONLY | O_LARGEFILE,
				      file->f_cred);
		revert_creds(old_cred);
		rns_capture_internal_leave(&native);
		if (IS_ERR(*opened)) {
			folio = ERR_CAST(*opened);
			*opened = NULL;
			return folio;
		}
		if ((*opened)->f_mapping != mapping)
			return ERR_PTR(-EOPNOTSUPP);
		return read_mapping_folio(mapping, index, *opened);
	}
	if (mapping->a_ops && mapping->a_ops->read_folio)
		return mapping_read_folio_gfp(mapping, index, gfp);
	folio = filemap_get_folio(mapping, index);
	if (IS_ERR(folio) && PTR_ERR(folio) == -ENOENT)
		return ERR_PTR(-EOPNOTSUPP);
	return folio;
}

/**
 * rns_preimage_read - fill preallocated blocks using bounded local mappings
 * @mapping: held source mapping with shared invalidate protection
 * @file: borrowed native file when available
 * @image: private image with all payload storage already allocated
 * @nowait: use only cached, immediately lockable and uptodate folios
 * Return: Zero or the original read/lock error, without exposing partial data.
 */
static int rns_preimage_read(struct address_space *mapping, struct file *file,
			     struct rns_preimage *image, bool nowait)
{
	struct rns_preimage_block *block;
	struct file *opened = NULL;
	loff_t position = image->position;
	struct folio *folio;
	size_t filled, offset, bytes;
	void *address;
	int ret = 0;

	list_for_each_entry(block, &image->blocks, node) {
		filled = 0;
		while (filled < block->length) {
			if (nowait)
				folio = filemap_get_folio(mapping, position >> PAGE_SHIFT);
			else
				folio = rns_preimage_folio(mapping, position >> PAGE_SHIFT,
							   file, &opened);
			if (nowait && IS_ERR(folio) && PTR_ERR(folio) == -ENOENT) {
				ret = -EAGAIN;
				goto out;
			}
			if (IS_ERR(folio)) {
				ret = PTR_ERR(folio);
				goto out;
			}
			ret = nowait ? (folio_trylock(folio) ? 0 : -EAGAIN) :
				folio_lock_killable(folio);
			if (ret)
				goto put;
			ret = -EAGAIN;
			if (folio_mapping(folio) != mapping ||
			    !folio_contains(folio, position >> PAGE_SHIFT))
				goto unlock;
			ret = nowait ? -EAGAIN : -EIO;
			if (!folio_test_uptodate(folio))
				goto unlock;
			offset = position - folio_pos(folio);
			bytes = min(block->length - filled,
				    PAGE_SIZE - (offset & (PAGE_SIZE - 1)));
			address = kmap_local_folio(folio, offset);
			memcpy(block->data + filled, address, bytes);
			kunmap_local(address);
			filled += bytes;
			position += bytes;
			ret = 0;
unlock:
			folio_unlock(folio);
put:
			folio_put(folio);
			if (ret)
				goto out;
			cond_resched();
		}
	}
out:
	if (opened)
		fput(opened);
	return ret;
}

/**
 * rns_preimage_capture - capture with one explicit blocking policy
 * @source: held, caller-serialized backing inode
 * @file: borrowed native file when available
 * @position: native requested offset
 * @length: requested length before EOF clipping
 * @image: initialized owned output, empty on failure
 * @nowait: do not wait for locks, cache population or memory reclaim
 * @reserved: optional outer DATA ticket; never wait when taking a local ticket
 * @required: optional actual DATA bytes for an outer pre-execution retry
 * Return: Zero for a complete copy, otherwise the original error or EAGAIN.
 */
static int rns_preimage_capture(struct inode *source, struct file *file,
				loff_t position, u64 length,
				struct rns_preimage *image, bool nowait,
				struct rns_budget_ticket *reserved, u64 *required)
{
	struct rns_budget_ticket local = {};
	struct rns_budget_ticket *ticket = reserved ? reserved : &local;
	struct address_space *mapping;
	unsigned int nofs;
	u64 end, bytes;
	int ret;

	if (!image)
		return -EINVAL;
	rns_preimage_empty(image);
	if (!source || !S_ISREG(source->i_mode) || position < 0)
		return -EINVAL;
	if (check_add_overflow((u64)position, length, &end) || end > S64_MAX)
		return -EOVERFLOW;
	mapping = source->i_mapping;
	nofs = memalloc_nofs_save();
	if (nowait) {
		if (!filemap_invalidate_trylock_shared(mapping)) {
			ret = -EAGAIN;
			goto restore;
		}
	} else {
		filemap_invalidate_lock_shared(mapping);
	}
	image->position = position;
	image->old_size = i_size_read(source);
	ret = -EIO;
	if (image->old_size < 0)
		goto out;
	if (position < image->old_size)
		image->length = min_t(u64, length, image->old_size - position);
	ret = rns_preimage_bytes(image->length, &bytes);
	if (ret)
		goto out;
	if (required)
		*required = bytes;
	if (!reserved) {
		ret = rns_budget_data_try_reserve(bytes, ticket);
		if (ret)
			goto out;
	} else if (ticket->remaining < bytes) {
		/* No allocation and no native IO happened; retry outside every lock. */
		ret = -EAGAIN;
		goto out;
	}
	ret = rns_preimage_allocate(image, nowait, ticket);
	if (!ret)
		ret = rns_preimage_read(mapping, file, image, nowait);
out:
	filemap_invalidate_unlock_shared(mapping);
restore:
	memalloc_nofs_restore(nofs);
	if (!reserved)
		rns_budget_ticket_cancel(ticket);
	if (ret)
		rns_capture_preimage_release(image);
	return ret;
}

int rns_capture_preimage(struct inode *source, loff_t position, u64 length,
			 struct rns_preimage *image)
{
	return rns_preimage_capture(source, NULL, position, length, image, false,
				    NULL, NULL);
}

/**
 * rns_capture_preimage_file - capture using the caller's borrowed file context
 * @source: held backing inode, serialized through the subsequent operation
 * @file: held native file for filesystems requiring it to read a folio
 * @position: requested native offset
 * @length: requested length before EOF clipping
 * @image: initialized output, empty on failure
 * Return: Zero for a complete preimage, otherwise negative errno.
 */
int rns_capture_preimage_file(struct inode *source, struct file *file,
			      loff_t position, u64 length,
			      struct rns_preimage *image)
{
	return rns_preimage_capture(source, file, position, length, image, false,
				    NULL, NULL);
}

int rns_capture_preimage_nowait(struct inode *source, loff_t position, u64 length,
				struct rns_preimage *image)
{
	return rns_preimage_capture(source, NULL, position, length, image, true,
				    NULL, NULL);
}

/**
 * rns_wrapper_init - initialize private methods before publishing the table
 * @wrapper: private allocation with trailing space for one native fops table
 * @original: original native file methods
 * @methods: replacement write callbacks belonging to this module
 */
static void rns_wrapper_init(struct rns_file_wrapper *wrapper,
			     const struct file_operations *original,
			     const struct file_operations *methods)
{
	struct file_operations * const ops = (void *)(wrapper + 1);

	*ops = *original;
	ops->owner = THIS_MODULE;
	if (original->write)
		ops->write = methods->write;
	if (original->write_iter)
		ops->write_iter = methods->write_iter;
	if (original->fallocate && methods->fallocate)
		ops->fallocate = methods->fallocate;
	if (original->splice_write && methods->splice_write)
		ops->splice_write = methods->splice_write;
	wrapper->original = original;
	wrapper->ops = ops;
}

/**
 * rns_wrapper_reuse - check repeated installation under the file index lock
 * @wrapper: existing indexed wrapper, or NULL
 * @file: held opened file
 * @methods: required replacements
 * Return: One when absent, zero for identical reuse, or a conflict error.
 */
static int rns_wrapper_reuse(struct rns_file_wrapper *wrapper, struct file *file,
			     const struct file_operations *methods)
{
	if (!wrapper)
		return 1;
	if (READ_ONCE(file->f_op) != wrapper->ops)
		return -ESTALE;
	if ((wrapper->original->write && wrapper->ops->write != methods->write) ||
	    (wrapper->original->write_iter &&
	     wrapper->ops->write_iter != methods->write_iter))
		return -EBUSY;
	if (methods->fallocate && wrapper->original->fallocate &&
	    wrapper->ops->fallocate != methods->fallocate)
		return -EBUSY;
	if (methods->splice_write && wrapper->original->splice_write &&
	    wrapper->ops->splice_write != methods->splice_write)
		return -EBUSY;
	return 0;
}

int rns_capture_wrap_file(struct file *file,
			  const struct file_operations *methods)
{
	struct rns_file_wrapper *wrapper;
	const struct file_operations *original;
	unsigned long flags;
	int ret;

	if (!file || !methods || !(file->f_mode & FMODE_OPENED) ||
	    !S_ISREG(file_inode(file)->i_mode))
		return -EINVAL;
	/* Native release may own and free the installed file operations table. */
	if (rns_control_fs(file_inode(file)->i_sb))
		return -EOPNOTSUPP;
	spin_lock_irqsave(&rns_files_lock, flags);
	ret = rns_wrapper_reuse(xa_load(&rns_wrapped_files, (unsigned long)file),
				file, methods);
	spin_unlock_irqrestore(&rns_files_lock, flags);
	if (ret != 1)
		return ret;
	BUILD_BUG_ON(__alignof__(*wrapper) < __alignof__(*wrapper->ops));
	wrapper = rns_budget_kzalloc(sizeof(*wrapper) + sizeof(*wrapper->ops), GFP_ATOMIC);
	if (!wrapper)
		return -ENOMEM;
	spin_lock_irqsave(&rns_files_lock, flags);
	ret = rns_wrapper_reuse(xa_load(&rns_wrapped_files, (unsigned long)file),
				file, methods);
	if (ret != 1)
		goto unlock;
	if (rns_files_stopped) {
		ret = -ESHUTDOWN;
		goto unlock;
	}
	original = READ_ONCE(file->f_op);
	ret = -EOPNOTSUPP;
	if (!original || (!original->write && !original->write_iter &&
			  !(original->splice_write && methods->splice_write) &&
			  !(original->fallocate && methods->fallocate) &&
			  !original->copy_file_range && !original->remap_file_range) ||
	    (original->write && !methods->write) ||
	    (original->write_iter && !methods->write_iter))
		goto unlock;
	rns_wrapper_init(wrapper, original, methods);
	ret = xa_insert(&rns_wrapped_files, (unsigned long)file, wrapper,
			GFP_ATOMIC);
	if (ret)
		goto unlock;
	/* Native fops_put and the paired exit hook release these independently. */
	__module_get(THIS_MODULE);
	__module_get(THIS_MODULE);
	/* Publish the fully initialized table before any replacement can run. */
	smp_store_release(&file->f_op, wrapper->ops);
	wrapper = NULL;
unlock:
	spin_unlock_irqrestore(&rns_files_lock, flags);
	rns_budget_kfree(wrapper);
	return ret;
}

const struct file_operations *rns_capture_original(struct file *file)
{
	struct rns_file_wrapper *wrapper;

	/* The native table immediately follows its lifetime descriptor. */
	wrapper = (struct rns_file_wrapper *)READ_ONCE(file->f_op) - 1;
	return wrapper->original;
}

/**
 * rns_closing_current - find the innermost wrapped finalizer under index lock
 * Return: Current task's top frame, or NULL when no wrapped finalizer is active.
 */
static struct rns_file_wrapper *rns_closing_current(void)
{
	struct rns_file_wrapper *wrapper;

	hash_for_each_possible(rns_closing_files, wrapper, closing,
			       (unsigned long)current)
		if (wrapper->executor == current)
			return wrapper;
	return NULL;
}

/**
 * struct rns_metadata_context - one admitted native metadata operation and nested calls
 * @node: current-task index, present until the matching outer VFS exit
 * @task: borrowed native executing task
 * @dentry: owned original target, retained even if native lookup drops it
 * @file: borrowed open instance, NULL for direct VFS creation
 * @parent_lock: exact native parent inode lock, borrowed during creation
 * @cleanup: preallocated sleepable final dentry release
 * @super: owned active superblock reference until deferred dput completes
 * @scope: owned chain, event and gate admission
 * @record: owned M4 reservation, consumed at completion
 * @truncate: owned size-change record, NULL for other operations
 * @rename: owned rename reservation, NULL for other operations
 * @rename_data: borrowed native rename arguments through the matching exit
 * @truncate_path: borrowed vfs_truncate path through its exact native exit
 * @parent_view: owned native directory view, obtained before the inode hook
 * @view_child: separately held original native path-hook target
 * @removal_view: this view belongs to native removal rather than creation
 * @unlink_prepared: path-hook admission succeeded, including explicit exclusion
 * @unlink_started: matching original vfs_unlink entry has been observed
 * @unlink_wrapper: frame must survive the sleepable wrapper's return
 * @unlink_tag: coherent attribution supplied by the existing BPF tag responder
 * @rename_target_view: owned original destination parent mount/view
 * @rename_target_child: owned original destination child
 * @rename_view: both native paths were observed before vfs_rename
 * @rename_flags: exact flags from the original native path hook
 * @whiteout_candidate: ext4 initialization identity, compared without dereference
 * @whiteout: held initialized whiteout, released by deferred cleanup
 * @whiteout_ino: original initialization inode number
 * @whiteout_generation: original initialization generation
 * @whiteout_ambiguous: multiple live candidates must not identify one as final
 * @serial: owned serialization entry; unlock precedes deferred reference release
 * @unlink: owned non-directory removal reservation, NULL for other operations
 * @rmdir: owned directory removal reservation, NULL for other operations
 * @victim: owned original removal inode until deferred cleanup
 * @type: original native creation type
 * @create_framed: creation has a matching native completion hook
 * @depth: nested observed VFS creations, including failures before their LSM
 */
struct rns_metadata_context {
	struct hlist_node node;
	struct task_struct *task;
	struct dentry *dentry;
	struct file *file;
	struct rw_semaphore *parent_lock;
	struct work_struct cleanup;
	struct super_block *super;
	struct rns_capture_scope scope;
	struct rns_create_record *record;
	struct rns_rmdir_record *rmdir;
	struct rns_unlink_record *unlink;
	struct rns_truncate_record *truncate;
	struct rns_rename_record *rename;
	struct renamedata *rename_data;
	const struct path *truncate_path;
	struct path parent_view;
	struct dentry *view_child;
	bool removal_view;
	bool unlink_prepared, unlink_started;
	bool unlink_wrapper;
	struct rns_seed_value unlink_tag;
	struct path rename_target_view;
	struct dentry *rename_target_child;
	bool rename_view;
	unsigned int rename_flags;
	struct inode *whiteout_candidate;
	struct inode *whiteout;
	unsigned long whiteout_ino;
	u32 whiteout_generation;
	bool whiteout_ambiguous;
	struct rns_inode_serial *serial;
	struct inode *victim;
	umode_t type;
	bool create_framed;
	unsigned int depth;
};

static DEFINE_HASHTABLE(rns_metadata, 7);
static DEFINE_SPINLOCK(rns_metadata_lock);
static DECLARE_WAIT_QUEUE_HEAD(rns_metadata_wait);
static bool rns_metadata_stopped;

static bool rns_metadata_empty(void)
{
	unsigned long flags;
	bool empty;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	empty = hash_empty(rns_metadata);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return empty;
}

static int rns_metadata_stop_barrier(void)
{
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	rns_metadata_stopped = true;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return wait_event_timeout(rns_metadata_wait, rns_metadata_empty(), 5 * HZ) ?
		0 : -EAGAIN;
}

static bool rns_metadata_publish(struct rns_metadata_context *context)
{
	unsigned long flags;
	bool published = false;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	if (!rns_metadata_stopped) {
		hash_add(rns_metadata, &context->node, (unsigned long)current);
		published = true;
	}
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return published;
}

/**
 * rns_metadata_current - find the outer operation under the metadata index lock
 * Return: Borrowed current-task context or NULL.
 */
static struct rns_metadata_context *rns_metadata_current(void)
{
	struct rns_metadata_context *context;

	hash_for_each_possible(rns_metadata, context, node, (unsigned long)current)
		if (context->task == current)
			return context;
	return NULL;
}

/* Consume nested completion without handing off the outer frame. */
static struct rns_metadata_context *rns_metadata_finish_outer_locked(void)
{
	struct rns_metadata_context *context = rns_metadata_current();

	if (context && context->depth) {
		context->depth--;
		return NULL;
	}
	return context;
}

/**
 * rns_metadata_nested - recognize work delegated by an admitted metadata operation
 * Return: True while current is preparing or executing a captured metadata operation.
 */
static bool rns_metadata_nested(void)
{
	struct rns_metadata_context *context;
	unsigned long flags;
	bool nested;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	nested = context && (context->depth || context->dentry);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return nested;
}

/**
 * rns_metadata_cleanup - release an owned target outside atomic BPF execution
 * @work: preallocated context cleanup
 */
static void rns_metadata_cleanup(struct work_struct *work)
{
	struct rns_metadata_context *context;

	context = container_of(work, struct rns_metadata_context, cleanup);
	if (context->serial)
		rns_serial_put(context->serial);
	dput(context->dentry);
	dput(context->view_child);
	dput(context->rename_target_child);
	iput(context->victim);
	iput(context->whiteout);
	if (context->super)
		deactivate_super(context->super);
	if (context->parent_view.mnt)
		path_put(&context->parent_view);
	if (context->rename_target_view.mnt)
		path_put(&context->rename_target_view);
	rns_budget_kfree(context);
	wake_up_all(&rns_metadata_wait);
	/* Exit drains this queue past the callback return after the last put. */
	module_put(THIS_MODULE);
}

/**
 * rns_create_frame - install a regular-create observation frame before its LSM
 * @file: borrowed open instance, NULL for vfs_create/vfs_mkobj
 *
 * Only a managed caller requests this frame. An allocation failure cannot
 * change an fentry result; the later denying LSM rejects a missing frame.
 * Return: Zero or -ENOMEM, without authorizing a filesystem modification.
 */
static int rns_create_frame(struct file *file)
{
	struct rns_metadata_context *context;

	context = rns_budget_kzalloc(sizeof(*context), GFP_ATOMIC);
	if (!context)
		return -ENOMEM;
	context->task = current;
	context->file = file;
	context->type = S_IFREG;
	context->create_framed = true;
	INIT_WORK(&context->cleanup, rns_metadata_cleanup);
	__module_get(THIS_MODULE);
	if (!rns_metadata_publish(context)) {
		queue_work(rns_completion_wq, &context->cleanup);
		return -EAGAIN;
	}
	return 0;
}

/**
 * rns_create_prepare - retain admission and reserve the record before mutation
 * @dentry: native target, held by the caller through final VFS completion
 * @mode: native type and permissions
 * @value: complete effective attribution
 * Return: Zero to proceed, or an error before any native modification.
 */
static int rns_create_prepare(struct dentry *dentry, umode_t mode,
			      const struct rns_seed_value *value)
{
	struct rns_metadata_context *context;
	struct path target;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (!context || !context->create_framed || !context->parent_view.mnt ||
	    context->view_child != dentry || context->removal_view ||
	    context->dentry || context->type != (mode & S_IFMT) ||
	    READ_ONCE(dentry->d_parent) != context->parent_view.dentry)
		return -EAGAIN;
	target = (struct path) {
		.mnt = context->parent_view.mnt,
		.dentry = dentry,
	};
	ret = rns_capture_path_enter(value, &target, NULL, GFP_ATOMIC, &context->scope);
	if (ret)
		goto free_context;
	if (!context->scope.chain)
		return 0;
	context->record = rns_cr_create_prepare(context->scope.chain,
						context->scope.event, &target,
						mode, GFP_ATOMIC);
	if (IS_ERR_OR_NULL(context->record)) {
		ret = PTR_ERR_OR_ZERO(context->record);
		rns_capture_scope_leave(&context->scope);
		goto free_context;
	}
	context->task = current;
	/* The native caller holds an active path; keep it active across dput. */
	context->super = dentry->d_sb;
	atomic_inc(&context->super->s_active);
	context->dentry = dget(dentry);
	context->parent_lock = &d_inode(dentry->d_parent)->i_rwsem;
	context->type = mode & S_IFMT;
	return 0;
free_context:
	context->record = NULL;
	return ret;
}

/**
 * rns_create_finish - consume only the matching outer VFS creation
 * @dentry: actual VFS argument, still alive under the parent lock
 * @type: VFS creation family
 * @result: final native status, including later LSM rejection
 */
static void rns_create_finish(struct dentry *dentry, umode_t type, int result)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_finish_outer_locked();
	if (!context)
		goto unlock;
	if ((context->dentry && context->dentry != dentry) || context->type != type)
		goto unlock;
	hash_del(&context->node);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (context->record) {
		enum rns_create_state state = RNS_CREATE_ABSENT;

		if (!result)
			state = d_inode(dentry) ? RNS_CREATE_PRESENT : RNS_CREATE_UNKNOWN;
		else if (d_inode(dentry))
			state = RNS_CREATE_UNKNOWN;
		rns_cr_create_finish(context->record, dentry, result, state, true);
		rns_capture_scope_leave(&context->scope);
	}
	queue_work(rns_completion_wq, &context->cleanup);
	return;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

#ifdef __bpf_kfunc_start_defs
__bpf_kfunc_start_defs();
#else
/* Match the native wrappers' prototype policy for global BTF kfuncs only. */
__diag_push();
__diag_ignore_all("-Wmissing-declarations", "Global kfunc definitions are in BTF");
__diag_ignore_all("-Wmissing-prototypes", "Global kfunc definitions are in BTF");
#endif

__bpf_kfunc struct task_struct *rns_kf_metadata_task(int *error)
{
	*error = 0;
	if (current->flags & PF_IO_WORKER || rns_task_is_replayer() ||
	    rns_write_nested() || rns_metadata_nested())
		return NULL;
	return current;
}

__bpf_kfunc int rns_kf_metadata_confirm(const void *request, u32 request__sz)
{
	struct task_struct *task;
	int error;

	task = rns_kf_metadata_task(&error);
	if (!task)
		return error ?: -ESRCH;
	return rns_kf_confirm_task(task, request, request__sz);
}

__bpf_kfunc int rns_kf_create_enter(void)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (context)
		context->depth++;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return !!context;
}

__bpf_kfunc int rns_kf_metadata_enter(struct dentry *dentry)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (context) {
		if (context->parent_view.mnt && !context->removal_view &&
		    context->view_child == dentry && !context->dentry &&
		    !context->depth)
			context->create_framed = true;
		else
			context->depth++;
	}
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return !!context;
}

/**
 * rns_metadata_view - retain an exact native directory view before mutation
 * @parent: native directory path, held by its caller through the inode hook
 * @child: exact native lookup target under the parent lock
 * @mode: native creation type, or directory type for removal
 * @removal: this is directory removal instead of creation
 * Return: Zero or error; a missing matching view rejects the later inode hook.
 */
static int rns_metadata_view(const struct path *parent, struct dentry *child,
			     umode_t mode, bool removal)
{
	struct rns_metadata_context *context;
	struct inode *dir;
	unsigned long flags;
	bool existing;

	if (!parent || !parent->mnt || !parent->dentry || !child ||
	    READ_ONCE(child->d_parent) != parent->dentry)
		return -EINVAL;
	dir = d_inode(parent->dentry);
	if (!dir || !S_ISDIR(dir->i_mode) || dir->i_sb != parent->mnt->mnt_sb)
		return -EINVAL;
	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	existing = !!context;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (existing) {
		if (context->depth || context->dentry || removal || !S_ISREG(mode) ||
		    context->type != S_IFREG)
			return -EAGAIN;
		if (context->parent_view.mnt)
			return context->view_child == child &&
				path_equal(&context->parent_view, parent) ? 0 : -ESTALE;
	} else {
		context = rns_budget_kzalloc(sizeof(*context), GFP_ATOMIC);
		if (!context)
			return -ENOMEM;
		context->task = current;
		context->type = mode & S_IFMT;
		context->removal_view = removal;
		INIT_WORK(&context->cleanup, rns_metadata_cleanup);
		__module_get(THIS_MODULE);
	}
	context->parent_view = *parent;
	path_get(&context->parent_view);
	context->view_child = dget(child);
	context->parent_lock = &dir->i_rwsem;
	if (!existing) {
		if (!rns_metadata_publish(context)) {
			queue_work(rns_completion_wq, &context->cleanup);
			return -EAGAIN;
		}
	}
	return 0;
}

__bpf_kfunc int rns_kf_create_path(const struct path *parent,
				   struct dentry *child, umode_t mode)
{
	if (!(mode & S_IFMT))
		mode |= S_IFREG;
	return rns_metadata_view(parent, child, mode, false);
}

__bpf_kfunc int rns_kf_mkdir_path(const struct path *parent, struct dentry *child)
{
	return rns_metadata_view(parent, child, S_IFDIR, false);
}

__bpf_kfunc int rns_kf_rmdir_path(const struct path *parent, struct dentry *child)
{
	return rns_metadata_view(parent, child, S_IFDIR, true);
}

__bpf_kfunc void rns_kf_path_rejected(struct dentry *child, int result)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	if (!result)
		return;
	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (!context || context->file || context->depth ||
	    context->view_child != child ||
	    (context->dentry && !context->unlink_prepared))
		goto unlock;
	hash_del(&context->node);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (context->unlink_prepared) {
		rns_cr_unlink_finish(context->unlink, context->victim, result);
		rns_capture_scope_leave(&context->scope);
	}
	queue_work(rns_completion_wq, &context->cleanup);
	return;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

__bpf_kfunc int rns_kf_open_frame(struct file *file)
{
	return rns_create_frame(file);
}

__bpf_kfunc int rns_kf_regular_frame(void)
{
	return rns_create_frame(NULL);
}

__bpf_kfunc int rns_kf_regular_prepare(struct dentry *dentry, umode_t mode,
				       const void *value, u32 value__sz)
{
	struct rns_seed_value tag;

	if (value__sz != sizeof(tag))
		return -EINVAL;
	memcpy(&tag, value, sizeof(tag));
	return rns_create_prepare(dentry, (mode & ~S_IFMT) | S_IFREG, &tag);
}

__bpf_kfunc void rns_kf_regular_finish(struct dentry *dentry, int result)
{
	rns_create_finish(dentry, S_IFREG, result);
}

__bpf_kfunc void rns_kf_open_unlock(struct rw_semaphore *lock)
{
	struct rns_metadata_context *context;
	struct rns_create_record *record;
	enum rns_create_state state = RNS_CREATE_ABSENT;
	struct dentry *dentry;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (context && !context->depth && context->unlink_prepared &&
	    context->parent_lock == lock) {
		hash_del(&context->node);
		spin_unlock_irqrestore(&rns_metadata_lock, flags);
		rns_cr_unlink_finish(context->unlink, context->victim, -ECANCELED);
		rns_capture_scope_leave(&context->scope);
		queue_work(rns_completion_wq, &context->cleanup);
		return;
	}
	if (context && !context->depth && context->parent_view.mnt &&
	    !context->file && !context->record && !context->rmdir &&
	    context->parent_lock == lock) {
		hash_del(&context->node);
		spin_unlock_irqrestore(&rns_metadata_lock, flags);
		queue_work(rns_completion_wq, &context->cleanup);
		return;
	}
	if (context && !context->depth && context->rmdir &&
	    context->parent_lock == lock) {
		hash_del(&context->node);
		spin_unlock_irqrestore(&rns_metadata_lock, flags);
		rns_cr_rmdir_finish(context->rmdir, context->victim,
				    IS_DEADDIR(context->victim));
		rns_capture_scope_leave(&context->scope);
		queue_work(rns_completion_wq, &context->cleanup);
		return;
	}
	if (!context || context->depth || !context->file || !context->record ||
	    context->parent_lock != lock) {
		spin_unlock_irqrestore(&rns_metadata_lock, flags);
		return;
	}
	record = context->record;
	context->record = NULL;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	dentry = context->dentry;
	if (context->file->f_mode & FMODE_CREATED) {
		if (context->file->f_mode & FMODE_OPENED)
			dentry = context->file->f_path.dentry;
		state = d_inode(dentry) ? RNS_CREATE_PRESENT : RNS_CREATE_UNKNOWN;
	}
	rns_cr_create_finish(record, dentry, 0, state, false);
	rns_capture_scope_leave(&context->scope);
}

__bpf_kfunc void rns_kf_open_finish(long result)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_finish_outer_locked();
	if (!context)
		goto unlock;
	if (!context->file)
		goto unlock;
	hash_del(&context->node);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (context->record) {
		/* A missing required unlock observation cannot publish a CREATE. */
		rns_cr_create_finish(context->record, context->dentry,
				     IS_ERR_VALUE(result) ? result : 0,
				     RNS_CREATE_UNKNOWN, true);
		rns_capture_scope_leave(&context->scope);
	}
	queue_work(rns_completion_wq, &context->cleanup);
	return;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

/**
 * rns_remove_prepare - prepare removal at its original legal lock context
 * @dentry: original victim held by the native caller
 * @value: complete effective attribution
 * @value__sz: exact attribution snapshot size
 * @directory: rmdir holds the victim lock; unlink path-hook leaves it unlocked
 *
 * Publish the internal context before M4 preparation so nested preservation
 * operations cannot recursively record themselves. Own final release storage
 * before any M4 side effects; unsuccessful preparation removes the context.
 * Return: Zero for prepared/excluded work, otherwise the original error.
 */
static int rns_remove_prepare(struct dentry *dentry, const void *value,
			      u32 value__sz, bool directory)
{
	struct rns_metadata_context *context;
	struct rns_seed_value tag;
	struct path target;
	unsigned long flags;
	unsigned int nofs;
	void *record;
	int ret;

	if (value__sz != sizeof(tag) || !d_inode(dentry) ||
	    !!S_ISDIR(d_inode(dentry)->i_mode) != directory ||
	    (directory && IS_DEADDIR(d_inode(dentry))))
		return -EINVAL;
	memcpy(&tag, value, sizeof(tag));
	nofs = memalloc_nofs_save();
	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (!context || !context->removal_view || context->dentry ||
	    context->view_child != dentry || !context->parent_view.mnt ||
	    context->type != (directory ? S_IFDIR : 0) ||
	    READ_ONCE(dentry->d_parent) != context->parent_view.dentry) {
		ret = -EAGAIN;
		goto restore;
	}
	target = (struct path) {
		.mnt = context->parent_view.mnt,
		.dentry = dentry,
	};
	ret = rns_capture_path_enter(&tag, &target, NULL, GFP_NOFS, &context->scope);
	if (ret)
		goto restore;
	if (!context->scope.chain)
		goto restore;
	context->task = current;
	context->super = dentry->d_sb;
	atomic_inc(&context->super->s_active);
	context->dentry = dget(dentry);
	context->parent_lock = &d_inode(dentry->d_parent)->i_rwsem;
	context->victim = d_inode(dentry);
	ihold(context->victim);
	if (directory) {
		record = rns_cr_rmdir_prepare(context->scope.chain,
					      context->scope.event, &target,
					      GFP_KERNEL);
	} else {
		record = rns_cr_unlink_prepare(context->scope.chain,
					       context->scope.event, &target,
					       GFP_KERNEL);
	}
	if (IS_ERR(record) || (!record && directory)) {
		ret = PTR_ERR_OR_ZERO(record);
		rns_capture_scope_leave(&context->scope);
		if (!context->unlink_wrapper) {
			spin_lock_irqsave(&rns_metadata_lock, flags);
			hash_del(&context->node);
			spin_unlock_irqrestore(&rns_metadata_lock, flags);
			queue_work(rns_completion_wq, &context->cleanup);
		}
		/* Wrapper lifetime ends at the later native parent-unlock callback. */
		goto restore;
	}
	if (directory) {
		context->rmdir = record;
	} else {
		context->unlink = record;
		context->unlink_prepared = true;
	}
	ret = 0;
restore:
	memalloc_nofs_restore(nofs);
	return ret;
}

__bpf_kfunc int rns_kf_rmdir_prepare(struct dentry *dentry,
				     const void *value, u32 value__sz)
{
	return rns_remove_prepare(dentry, value, value__sz, true);
}

__bpf_kfunc int rns_kf_unlink_ready(struct dentry *dentry)
{
	struct rns_metadata_context *context;
	unsigned long flags;
	bool ready;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	ready = context && context->unlink_prepared && context->dentry == dentry;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return ready ? 0 : -EAGAIN;
}

__bpf_kfunc void rns_kf_unlink_enter(struct dentry *dentry)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (context) {
		if (context->unlink_prepared && context->dentry == dentry &&
		    !context->unlink_started && !context->depth)
			context->unlink_started = true;
		else
			context->depth++;
	}
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

__bpf_kfunc void rns_kf_unlink_finish(struct dentry *dentry, int result)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_finish_outer_locked();
	if (!context)
		goto unlock;
	if (!context->unlink_prepared || context->dentry != dentry)
		goto unlock;
	hash_del(&context->node);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	rns_cr_unlink_finish(context->unlink, context->victim, result);
	rns_capture_scope_leave(&context->scope);
	queue_work(rns_completion_wq, &context->cleanup);
	return;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

/**
 * rns_unlink_wrapper - prepare preservation after original path permissions
 * @parent: exact native parent, already locked by the unlink caller
 * @child: original target, whose victim inode is still unlocked
 * Return: Original permission error or actual preservation preparation result.
 */
static int rns_unlink_wrapper(const struct path *parent, struct dentry *child)
{
	struct rns_metadata_context *context;
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (!context || !context->unlink_wrapper || context->view_child != child ||
	    !path_equal(&context->parent_view, parent))
		return -EAGAIN;
	/* The module caller bypasses only our redirect, preserving native LSMs. */
	ret = security_path_unlink(parent, child);
	if (!ret)
		ret = rns_remove_prepare(child, &context->unlink_tag,
					 sizeof(context->unlink_tag), false);
	/* Parent unlock retires a rejected frame after this wrapper has returned. */
	return ret;
}

static struct ftrace_ops rns_unlink_ops;
static DEFINE_PER_CPU(bool, rns_unlink_redirecting);

/**
 * rns_unlink_redirect - use the existing BPF attribution before native deletion
 * @ip: original security_path_unlink entry
 * @parent_ip: original caller, used to allow our native permission call
 * @ops: exact registered entry hook
 * @regs: native arguments and redirect state
 * Context: Atomic ftrace callback; only the replacement may sleep.
 */
static void notrace rns_unlink_redirect(unsigned long ip, unsigned long parent_ip,
					struct ftrace_ops *ops,
					struct ftrace_regs *regs)
{
	struct rns_tag_query query = { .error = -EOPNOTSUPP, .owner = current };
	const struct path *parent = (void *)ftrace_regs_get_argument(regs, 0);
	struct dentry *child = (void *)ftrace_regs_get_argument(regs, 1);
	struct rns_metadata_context *context;
	unsigned long flags;
	int ret;

	if (within_module(parent_ip, THIS_MODULE))
		return;
	/* VFS rejects directory unlink before reaching the inode unlink hook. */
	if (d_is_dir(child))
		return;
	preempt_disable_notrace();
	if (this_cpu_read(rns_unlink_redirecting))
		goto enable;
	this_cpu_write(rns_unlink_redirecting, true);
	if (current->flags & PF_IO_WORKER || rns_write_nested() ||
	    rns_metadata_nested() || rns_task_is_replayer() ||
	    !try_module_get(THIS_MODULE))
		goto clear;
	ret = rns_capture_tag_query(current, &query);
	if (!query.answered || (!ret && !query.value.handle))
		goto put;
	if (!ret)
		ret = rns_metadata_view(parent, child, 0, true);
	if (ret) {
		ftrace_regs_set_return_value(regs, ret);
		rns_ftrace_override_return(regs);
	} else {
		spin_lock_irqsave(&rns_metadata_lock, flags);
		context = rns_metadata_current();
		context->unlink_wrapper = true;
		context->unlink_tag = query.value;
		spin_unlock_irqrestore(&rns_metadata_lock, flags);
		ftrace_regs_set_instruction_pointer(regs,
						    (unsigned long)rns_unlink_wrapper);
	}
put:
	module_put(THIS_MODULE);
clear:
	this_cpu_write(rns_unlink_redirecting, false);
enable:
	preempt_enable_notrace();
}

/**
 * rns_unlink_register - install the same native-wrapper facility as range I/O
 * Return: Zero or actual filter/registration error, with no active failed hook.
 */
static int rns_unlink_register(void)
{
	char name[] = "security_path_unlink";
	int ret;

	rns_unlink_ops = (struct ftrace_ops) {
		.func = rns_unlink_redirect,
		.flags = FTRACE_OPS_FL_SAVE_ARGS | FTRACE_OPS_FL_IPMODIFY,
	};
	ret = ftrace_set_filter(&rns_unlink_ops, name, strlen(name), 1);
	if (!ret)
		ret = register_ftrace_function(&rns_unlink_ops);
	if (ret)
		ftrace_free_filter(&rns_unlink_ops);
	return ret;
}

/**
 * rns_unlink_unregister - withdraw the redirect before draining capture work
 */
static void rns_unlink_unregister(void)
{
	unregister_ftrace_function(&rns_unlink_ops);
	ftrace_free_filter(&rns_unlink_ops);
}

/**
 * rns_truncate_complete - transfer the tail before ending serialization
 * @context: exclusively owned size-change context; a native path frame survives
 * @executed: whether the original notify_change continued past preparation
 * @result: native result or preparation failure
 */
static void rns_truncate_complete(struct rns_metadata_context *context,
				  bool executed, int result)
{
	struct rns_truncate_record *record = context->truncate;

	if (record)
		rns_cr_truncate_finish(record, executed, result,
				       record->source ? i_size_read(record->source) : 0);
	context->truncate = NULL;
	if (context->serial)
		up(&context->serial->semaphore);
	rns_capture_scope_leave(&context->scope);
	if (!context->truncate_path)
		queue_work(rns_completion_wq, &context->cleanup);
}

__bpf_kfunc int rns_kf_truncate_frame(const struct path *path)
{
	struct rns_metadata_context *context;

	context = rns_budget_kzalloc(sizeof(*context), GFP_ATOMIC);
	if (!context) {
		struct rns_pwrite_window *window = rns_io_window_current();

		if (window && window->truncate_syscall)
			window->early_error = -ENOMEM;
		return -ENOMEM;
	}
	context->task = current;
	context->truncate_path = path;
	INIT_WORK(&context->cleanup, rns_metadata_cleanup);
	__module_get(THIS_MODULE);
	if (!rns_metadata_publish(context)) {
		queue_work(rns_completion_wq, &context->cleanup);
		return -EAGAIN;
	}
	return 0;
}

__bpf_kfunc void rns_kf_truncate_unframe(const struct path *path, long result)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_finish_outer_locked();
	if (!context)
		goto unlock;
	if (context->truncate_path != path)
		goto unlock;
	hash_del(&context->node);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (context->truncate)
		rns_truncate_complete(context, true, result);
	queue_work(rns_completion_wq, &context->cleanup);
	return;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

__bpf_kfunc void rns_kf_setattr_enter(struct dentry *dentry, struct iattr *attr)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (context && !(context->truncate_path && !context->dentry &&
			 !context->depth &&
			 context->truncate_path->dentry == dentry &&
			 (attr->ia_valid & ATTR_SIZE)))
		context->depth++;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

__bpf_kfunc int rns_kf_rename_path(const struct path *source, struct dentry *old,
				   const struct path *target, struct dentry *new,
				   unsigned int flags)
{
	struct rns_metadata_context *context;
	unsigned long irqflags;
	struct inode *source_dir, *target_dir;

	if (!source || !target || !source->mnt || !target->mnt ||
	    !source->dentry || !target->dentry || !old || !new ||
	    READ_ONCE(old->d_parent) != source->dentry ||
	    READ_ONCE(new->d_parent) != target->dentry)
		return -EINVAL;
	source_dir = d_inode(source->dentry);
	target_dir = d_inode(target->dentry);
	if (!source_dir || !target_dir || !S_ISDIR(source_dir->i_mode) ||
	    !S_ISDIR(target_dir->i_mode) || source_dir->i_sb != source->mnt->mnt_sb ||
	    target_dir->i_sb != target->mnt->mnt_sb)
		return -EINVAL;
	spin_lock_irqsave(&rns_metadata_lock, irqflags);
	context = rns_metadata_current();
	spin_unlock_irqrestore(&rns_metadata_lock, irqflags);
	if (context)
		return -EAGAIN;
	context = rns_budget_kzalloc(sizeof(*context), GFP_ATOMIC);
	if (!context)
		return -ENOMEM;
	context->task = current;
	context->parent_view = *source;
	path_get(&context->parent_view);
	context->view_child = dget(old);
	context->parent_lock = &source_dir->i_rwsem;
	context->rename_target_view = *target;
	path_get(&context->rename_target_view);
	context->rename_target_child = dget(new);
	context->rename_view = true;
	context->rename_flags = flags;
	INIT_WORK(&context->cleanup, rns_metadata_cleanup);
	__module_get(THIS_MODULE);
	if (!rns_metadata_publish(context)) {
		queue_work(rns_completion_wq, &context->cleanup);
		return -EAGAIN;
	}
	return 0;
}

__bpf_kfunc int rns_kf_rename_enter(struct renamedata *rd)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (context) {
		if (context->rename_view && !context->rename_data && !context->depth &&
		    context->view_child == rd->old_dentry &&
		    context->rename_target_child == rd->new_dentry &&
		    context->rename_flags == rd->flags &&
		    d_inode(context->parent_view.dentry) == rd->old_dir &&
		    d_inode(context->rename_target_view.dentry) == rd->new_dir &&
		    mnt_idmap(context->parent_view.mnt) == rd->old_mnt_idmap &&
		    mnt_idmap(context->rename_target_view.mnt) == rd->new_mnt_idmap)
			context->rename_data = rd;
		else
			context->depth++;
	}
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	return !!context;
}

__bpf_kfunc int rns_kf_rename_frame(struct renamedata *rd)
{
	struct rns_metadata_context *context;

	context = rns_budget_kzalloc(sizeof(*context), GFP_ATOMIC);
	if (!context)
		return -ENOMEM;
	context->task = current;
	context->rename_data = rd;
	INIT_WORK(&context->cleanup, rns_metadata_cleanup);
	__module_get(THIS_MODULE);
	if (!rns_metadata_publish(context)) {
		queue_work(rns_completion_wq, &context->cleanup);
		return -EAGAIN;
	}
	return 0;
}

__bpf_kfunc int rns_kf_rename_prepare(struct dentry *old, struct dentry *new,
				      const void *value, u32 value__sz)
{
	struct rns_metadata_context *context;
	struct rns_rename_record *record;
	struct rns_seed_value tag;
	struct renamedata *rd;
	struct path source, target;
	unsigned long flags;
	unsigned int nofs;
	int ret;

	if (value__sz != sizeof(tag))
		return -EINVAL;
	memcpy(&tag, value, sizeof(tag));
	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (!context || !context->rename_data || !context->rename_view)
		return -EAGAIN;
	rd = context->rename_data;
	if (context->dentry ||
	    !((old == rd->old_dentry && new == rd->new_dentry) ||
	      ((rd->flags & RENAME_EXCHANGE) &&
	       old == rd->new_dentry && new == rd->old_dentry)))
		return -EIO;
	source = (struct path) {
		.mnt = context->parent_view.mnt,
		.dentry = rd->old_dentry,
	};
	target = (struct path) {
		.mnt = context->rename_target_view.mnt,
		.dentry = rd->new_dentry,
	};
	ret = rns_capture_path_enter(&tag, &source, &target, GFP_NOFS, &context->scope);
	if (ret || !context->scope.chain)
		return ret;
	/* Mark preparation before M4 work and the second EXCHANGE LSM call. */
	context->dentry = dget(rd->old_dentry);
	context->super = rd->old_dentry->d_sb;
	atomic_inc(&context->super->s_active);
	nofs = memalloc_nofs_save();
	record = rns_cr_rename_prepare(context->scope.chain, context->scope.event,
				       rd, &source, &target, GFP_KERNEL);
	memalloc_nofs_restore(nofs);
	if (IS_ERR_OR_NULL(record)) {
		rns_capture_scope_leave(&context->scope);
		return PTR_ERR_OR_ZERO(record);
	}
	context->rename = record;
	return 0;
}

__bpf_kfunc void rns_kf_whiteout_candidate(struct inode *inode, struct inode *dir,
					   const struct qstr *name)
{
	struct rns_metadata_context *context;
	struct renamedata *rd;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (!context || context->depth || !context->rename)
		goto unlock;
	rd = context->rename_data;
	/* ext4 initializes this exact name before publishing its whiteout. */
	if (!(rd->flags & RENAME_WHITEOUT) || dir != rd->old_dir || !name ||
	    inode->i_sb != dir->i_sb || strcmp(inode->i_sb->s_type->name, "ext4") ||
	    !S_ISCHR(inode->i_mode) || !(inode->i_state & I_NEW) ||
	    name->len != rd->old_dentry->d_name.len ||
	    memcmp(name->name, rd->old_dentry->d_name.name, name->len))
		goto unlock;
	context->whiteout_candidate = inode;
	context->whiteout_ino = inode->i_ino;
	context->whiteout_generation = inode->i_generation;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

__bpf_kfunc void rns_kf_whiteout_ready(struct inode *inode)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (!context || context->whiteout_candidate != inode)
		goto unlock;
	context->whiteout_candidate = NULL;
	/* ext4 clears nlink before unlocking every abandoned new inode. */
	if (!inode->i_nlink || inode->i_ino != context->whiteout_ino ||
	    inode->i_generation != context->whiteout_generation ||
	    !S_ISCHR(inode->i_mode) || inode->i_rdev != WHITEOUT_DEV)
		goto unlock;
	if (context->whiteout) {
		context->whiteout_ambiguous = true;
		goto unlock;
	}
	ihold(inode);
	context->whiteout = inode;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

__bpf_kfunc void rns_kf_rename_finish(struct renamedata *rd, int result)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_finish_outer_locked();
	if (!context)
		goto unlock;
	if (context->rename_data != rd)
		goto unlock;
	hash_del(&context->node);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (context->rename)
		rns_cr_rename_finish(context->rename, rd, result,
				     context->whiteout_ambiguous ? NULL : context->whiteout);
	rns_capture_scope_leave(&context->scope);
	queue_work(rns_completion_wq, &context->cleanup);
	return;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

static int (*rns_truncate_original)(struct mnt_idmap *, struct dentry *, loff_t,
				    unsigned int, struct file *);
static struct ftrace_ops rns_truncate_wait_ops;
static bool rns_truncate_wait_ready;

/* A syscall window owns the module until the independent syscall-exit hook. */
static int rns_truncate_invoke(struct rns_pwrite_window *window,
			       struct mnt_idmap *idmap, struct dentry *dentry,
			       loff_t size, unsigned int attrs, struct file *file)
{
	int ret;

	window->truncate_native = true;
	ret = rns_truncate_original(idmap, dentry, size, attrs, file);
	window->truncate_native = false;
	return ret;
}

static int rns_truncate_wait(struct mnt_idmap *idmap, struct dentry *dentry,
			     loff_t size, unsigned int attrs, struct file *file)
{
	struct rns_pwrite_window *window = rns_io_window_current();
	struct rns_metadata_context *context;
	struct rns_budget_ticket meta = {};
	struct rns_inode_serial *serial;
	struct rns_chain *chain;
	struct inode *inode = d_inode(dentry);
	const struct path *path = file ? &file->f_path : NULL;
	u64 bytes, actual, metadata, epoch;
	unsigned long flags;
	loff_t old_size;
	bool excluded;
	int ret;

	if (size < 0 || !inode || !S_ISREG(inode->i_mode))
		return rns_truncate_invoke(window, idmap, dentry, size, attrs, file);
	if (window->early_error)
		return window->early_error;
	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	if (!path && context)
		path = context->truncate_path;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (!path || path->dentry != dentry)
		return -EAGAIN;
	chain = rns_tcc_resolve(&window->tag);
	if (IS_ERR(chain))
		return PTR_ERR(chain);
	if (!chain)
		return rns_truncate_invoke(window, idmap, dentry, size, attrs, file);
	ret = rns_cr_capture_excluded_snapshot(chain, window->tag.event_id,
					       path, GFP_NOFS, &excluded);
	rns_chain_put(chain);
	if (ret)
		return ret;
	if (excluded)
		return rns_truncate_invoke(window, idmap, dentry, size, attrs, file);
	for (;;) {
		ret = rns_tcc_prewrite_validate_current(file, &window->tag);
		if (ret)
			return ret;
		metadata = rns_cr_capture_record_bytes();
		if (check_add_overflow(metadata,
				       rns_budget_kvcharge(sizeof(*serial)), &metadata) ||
		    (!context && check_add_overflow(metadata,
				 rns_budget_kvcharge(sizeof(*context)), &metadata)))
			return -EOVERFLOW;
		ret = rns_budget_meta_try_reserve(metadata, &meta);
		if (ret)
			return ret;
		old_size = i_size_read(inode);
		ret = rns_preimage_bytes(size < old_size ? old_size - size : 0, &bytes);
		if (ret) {
			rns_budget_ticket_cancel(&meta);
			return ret;
		}
		epoch = rns_budget_epoch();
		ret = rns_budget_data_try_reserve(bytes, &window->truncate_data);
		rns_budget_ticket_cancel(&meta);
		if (ret == -EAGAIN) {
			ret = rns_tcc_prewrite_validate_current(file, &window->tag);
			if (!ret)
				ret = rns_budget_data_wait(bytes, epoch);
			if (ret)
				return ret;
			continue;
		}
		if (ret)
			return ret;
		serial = rns_serial_get(inode, false, GFP_NOFS);
		if (IS_ERR(serial)) {
			rns_budget_ticket_cancel(&window->truncate_data);
			return PTR_ERR(serial);
		}
		old_size = i_size_read(inode);
		ret = rns_preimage_bytes(size < old_size ? old_size - size : 0, &actual);
		if (!ret && actual > window->truncate_data.remaining) {
			up(&serial->semaphore);
			rns_serial_put(serial);
			rns_budget_ticket_cancel(&window->truncate_data);
			continue;
		}
		if (!ret)
			ret = rns_tcc_prewrite_validate_current(file, &window->tag);
		if (!ret) {
			window->truncate_serial = serial;
			window->truncate_inode = inode;
			ret = rns_truncate_invoke(window, idmap, dentry, size, attrs, file);
			window->truncate_serial = NULL;
			window->truncate_inode = NULL;
		}
		up(&serial->semaphore);
		rns_serial_put(serial);
		rns_budget_ticket_cancel(&window->truncate_data);
		return ret;
	}
}

static void notrace rns_truncate_wait_redirect(unsigned long ip, unsigned long parent,
					       struct ftrace_ops *ops,
					       struct ftrace_regs *regs)
{
	struct rns_pwrite_window *window;
	long nr;

	if (!READ_ONCE(rns_truncate_wait_ready) ||
	    !READ_ONCE(rns_pwrite_active_bits) || rns_task_is_replayer() ||
	    rns_write_nested() || current->flags & PF_IO_WORKER)
		return;
	window = rns_io_window_current();
	if (window && (!window->truncate_syscall || window->truncate_native))
		return;
	if (rns_pwrite_window_failed()) {
		if (!window) {
			if (!current->mm)
				return;
			nr = syscall_get_nr(current, task_pt_regs(current));
			if (!rns_is_truncate_syscall(nr))
				return;
		}
		ftrace_regs_set_return_value(regs, -ENOMEM);
		rns_ftrace_override_return(regs);
		return;
	}
	if (!window)
		return;
	ftrace_regs_set_instruction_pointer(regs, (unsigned long)rns_truncate_wait);
}

static void rns_truncate_wait_unregister(void)
{
	if (!rns_truncate_wait_ready)
		return;
	WRITE_ONCE(rns_truncate_wait_ready, false);
	unregister_ftrace_function(&rns_truncate_wait_ops);
	ftrace_free_filter(&rns_truncate_wait_ops);
}

static int rns_truncate_wait_register(void)
{
	struct kprobe probe = { .symbol_name = "do_truncate" };
	char symbol[KSYM_SYMBOL_LEN], name[] = "do_truncate";
	char *plus, *slash;
	unsigned long address, offset;
	int ret;

	ret = register_kprobe(&probe);
	if (ret)
		return ret;
	address = (unsigned long)probe.addr;
	sprint_symbol(symbol, address);
	unregister_kprobe(&probe);
	plus = strchr(symbol, '+');
	slash = plus ? strchr(plus, '/') : NULL;
	if (!plus || !slash)
		return -EOPNOTSUPP;
	*plus = 0;
	*slash = 0;
	if (strcmp(symbol, name) || kstrtoul(plus + 1, 0, &offset) || offset > address)
		return -EOPNOTSUPP;
	/* kprobe may skip an architecture landing pad; call the native entry. */
	rns_truncate_original = (void *)(address - offset);
	rns_truncate_wait_ops = (struct ftrace_ops) {
		.func = rns_truncate_wait_redirect,
		.flags = FTRACE_OPS_FL_SAVE_ARGS | FTRACE_OPS_FL_IPMODIFY,
	};
	ret = ftrace_set_filter(&rns_truncate_wait_ops, name, strlen(name), 1);
	if (!ret)
		ret = register_ftrace_function(&rns_truncate_wait_ops);
	if (ret)
		ftrace_free_filter(&rns_truncate_wait_ops);
	else
		WRITE_ONCE(rns_truncate_wait_ready, true);
	return ret;
}

__bpf_kfunc int rns_kf_truncate_prepare(struct dentry *dentry, struct iattr *attr,
					const void *value, u32 value__sz)
{
	struct rns_metadata_context *context;
	struct rns_truncate_record *record;
	struct rns_seed_value tag;
	struct inode *inode;
	const struct path *path;
	unsigned long flags;
	unsigned int nofs;
	loff_t old_size, size;
	bool framed;
	struct rns_pwrite_window *window = rns_io_window_current();
	bool reserved;
	int ret;

	if (value__sz != sizeof(tag) || !attr || !(attr->ia_valid & ATTR_SIZE) ||
	    attr->ia_size < 0 || !d_inode(dentry) ||
	    !S_ISREG(d_inode(dentry)->i_mode))
		return -EINVAL;
	size = attr->ia_size;
	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_current();
	framed = context && context->truncate_path;
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	if (attr->ia_valid & ATTR_FILE) {
		if (!attr->ia_file)
			return -EINVAL;
		path = &attr->ia_file->f_path;
	} else {
		path = framed ? context->truncate_path : NULL;
	}
	if (!path || path->dentry != dentry)
		return -EAGAIN;
	if (framed && context->dentry)
		return -EALREADY;
	memcpy(&tag, value, sizeof(tag));
	nofs = memalloc_nofs_save();
	if (!framed)
		context = rns_budget_kzalloc(sizeof(*context), GFP_KERNEL);
	if (!context) {
		ret = -ENOMEM;
		goto restore;
	}
	ret = rns_capture_path_enter(&tag, path, NULL, GFP_NOFS, &context->scope);
	if (ret || !context->scope.chain) {
		if (!framed)
			rns_budget_kfree(context);
		goto restore;
	}
	context->task = current;
	context->super = dentry->d_sb;
	atomic_inc(&context->super->s_active);
	context->dentry = dget(dentry);
	if (!framed) {
		INIT_WORK(&context->cleanup, rns_metadata_cleanup);
		__module_get(THIS_MODULE);
		if (!rns_metadata_publish(context)) {
			ret = -EAGAIN;
			rns_truncate_complete(context, false, ret);
			goto restore;
		}
	}
	record = rns_cr_truncate_prepare(context->scope.chain,
					 context->scope.event, path, GFP_KERNEL);
	if (IS_ERR_OR_NULL(record)) {
		ret = PTR_ERR_OR_ZERO(record);
		goto cancel;
	}
	context->truncate = record;
	inode = record->source;
	ret = -EIO;
	if (!inode || !S_ISREG(inode->i_mode))
		goto cancel;
	reserved = window && window->truncate_syscall && window->truncate_native &&
		   window->truncate_inode == inode && window->truncate_serial;
	if (!reserved) {
		context->serial = rns_serial_get(inode, true, GFP_NOFS);
		if (IS_ERR(context->serial)) {
			ret = PTR_ERR(context->serial);
			context->serial = NULL;
			goto cancel;
		}
	}
	old_size = i_size_read(inode);
	record->requested = size;
	record->atime = inode_get_atime(inode);
	record->mtime = inode_get_mtime(inode);
	ret = rns_preimage_capture(inode, NULL, size,
				   size < old_size ? old_size - size : 0,
				   &record->before, false,
				   reserved ? &window->truncate_data : NULL, NULL);
	if (!ret)
		goto restore;
cancel:
	if (!framed) {
		spin_lock_irqsave(&rns_metadata_lock, flags);
		hash_del(&context->node);
		spin_unlock_irqrestore(&rns_metadata_lock, flags);
	}
	rns_truncate_complete(context, false, ret);
restore:
	memalloc_nofs_restore(nofs);
	return ret;
}

__bpf_kfunc void rns_kf_truncate_finish(struct dentry *dentry, int result)
{
	struct rns_metadata_context *context;
	unsigned long flags;

	spin_lock_irqsave(&rns_metadata_lock, flags);
	context = rns_metadata_finish_outer_locked();
	if (!context)
		goto unlock;
	if (!context->truncate || context->dentry != dentry)
		goto unlock;
	if (!context->truncate_path)
		hash_del(&context->node);
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
	rns_truncate_complete(context, true, result);
	return;
unlock:
	spin_unlock_irqrestore(&rns_metadata_lock, flags);
}

__bpf_kfunc int rns_kf_mkdir_prepare(struct dentry *dentry, umode_t mode,
				     const void *value, u32 value__sz)
{
	struct rns_seed_value tag;

	if (value__sz != sizeof(tag))
		return -EINVAL;
	memcpy(&tag, value, sizeof(tag));
	return rns_create_prepare(dentry, (mode & ~S_IFMT) | S_IFDIR, &tag);
}

__bpf_kfunc int rns_kf_mknod_prepare(struct dentry *dentry, umode_t mode,
				     const void *value, u32 value__sz)
{
	struct rns_seed_value tag;

	if (value__sz != sizeof(tag))
		return -EINVAL;
	if (!S_ISFIFO(mode) && !S_ISCHR(mode) && !S_ISBLK(mode) && !S_ISSOCK(mode))
		return -EOPNOTSUPP;
	memcpy(&tag, value, sizeof(tag));
	return rns_create_prepare(dentry, mode, &tag);
}

__bpf_kfunc void rns_kf_mkdir_finish(struct dentry *dentry, int result)
{
	rns_create_finish(dentry, S_IFDIR, result);
}

__bpf_kfunc void rns_kf_mknod_finish(struct dentry *dentry, umode_t mode,
				     int result)
{
	rns_create_finish(dentry, mode & S_IFMT, result);
}

__bpf_kfunc int rns_kf_write_candidate(struct file *file, int mask)
{
	struct rns_file_wrapper *wrapper;
	unsigned long flags;
	bool wrapped;

	if (current->flags & PF_IO_WORKER || !(mask & MAY_WRITE) ||
	    !(file->f_mode & FMODE_WRITE) ||
	    !(file->f_mode & FMODE_OPENED) ||
	    !S_ISREG(file_inode(file)->i_mode) ||
	    rns_control_fs(file_inode(file)->i_sb) ||
	    rns_write_nested() || rns_task_is_replayer())
		return 0;
	spin_lock_irqsave(&rns_files_lock, flags);
	wrapper = xa_load(&rns_wrapped_files, (unsigned long)file);
	wrapped = wrapper && wrapper->ops == READ_ONCE(file->f_op);
	spin_unlock_irqrestore(&rns_files_lock, flags);
	if (wrapped && !rns_pwrite_window_failed() &&
	    !(rns_pwrite_window_current() &&
	      (rns_pwrite_window_current()->sys_armed ||
	       rns_pwrite_window_current()->early_error)))
		return 0;
	return 1;
}

__bpf_kfunc int rns_kf_capture_error(const void *value, u32 value__sz, int error)
{
	struct rns_seed_value tag;
	struct rns_chain *chain;

	if (error != -ENOMEM || value__sz != sizeof(tag))
		return error;
	memcpy(&tag, value, sizeof(tag));
	chain = rns_tcc_resolve(&tag);
	if (!IS_ERR_OR_NULL(chain)) {
		rns_cr_capture_alloc_failed(chain);
		rns_chain_put(chain);
	}
	return error;
}

__bpf_kfunc int rns_kf_arm_write_or_deny(struct file *file, const void *request,
					 u32 request__sz)
{
	const struct file_operations methods = {
		.write = rns_capture_write,
		.write_iter = rns_capture_write_iter,
		.fallocate = rns_capture_fallocate,
		.splice_write = rns_capture_splice_write,
	};

	int ret = rns_capture_wrap_file(file, &methods);

	if (!ret && request)
		ret = rns_pwrite_arm(file, request, request__sz);
	return ret;
}

__bpf_kfunc bool rns_kf_tag_revoked(const void *value, u32 value__sz)
{
	struct rns_seed_value tag;

	if (value__sz != sizeof(tag))
		return false;
	memcpy(&tag, value, sizeof(tag));
	return rns_tcc_tag_revoked(&tag);
}

__bpf_kfunc void rns_kf_tag_answer(struct rns_tag_query *query, const void *value,
				   __u32 value__sz, int error)
{
	query->value = (struct rns_seed_value) {};
	if (query->answered || value__sz != sizeof(query->value) ||
	    error > 0 || error < -MAX_ERRNO)
		error = -EIO;
	query->answered = true;
	query->error = error;
	if (!error)
		memcpy(&query->value, value, sizeof(query->value));
}

__bpf_kfunc void rns_kf_fput_enter(struct file *file)
{
	struct rns_file_wrapper *wrapper;
	unsigned long flags;

	spin_lock_irqsave(&rns_files_lock, flags);
	wrapper = xa_erase(&rns_wrapped_files, (unsigned long)file);
	if (wrapper) {
		wrapper->executor = current;
		wrapper->depth = 1;
		hash_add(rns_closing_files, &wrapper->closing, (unsigned long)current);
	} else {
		wrapper = rns_closing_current();
		if (wrapper)
			wrapper->depth++;
	}
	spin_unlock_irqrestore(&rns_files_lock, flags);
}

__bpf_kfunc int rns_kf_fput_exit(void)
{
	struct rns_file_wrapper *wrapper;
	unsigned long flags;

	spin_lock_irqsave(&rns_files_lock, flags);
	wrapper = rns_closing_current();
	if (wrapper && --wrapper->depth) {
		spin_unlock_irqrestore(&rns_files_lock, flags);
		return 0;
	}
	if (wrapper)
		hash_del(&wrapper->closing);
	spin_unlock_irqrestore(&rns_files_lock, flags);
	if (!wrapper)
		return 0;
	fops_put(wrapper->original);
	rns_budget_kfree(wrapper);
	rns_runtime_file_closed();
	module_put(THIS_MODULE);
	return 1;
}

__bpf_kfunc int rns_kf_confirm_task(struct task_struct *task, const void *request,
				    u32 request__sz)
{
	struct rns_seed_value snapshot;

	if (request__sz != sizeof(snapshot))
		return -EINVAL;
	memcpy(&snapshot, request, sizeof(snapshot));
	return rns_tcc_confirm_task(task, &snapshot);
}

__bpf_kfunc struct task_struct *rns_kf_query_task(struct rns_tag_query *query)
{
	return query->owner;
}

__bpf_kfunc int rns_kf_query_confirm(struct rns_tag_query *query,
				     const void *request, u32 request__sz)
{
	return rns_kf_confirm_task(query->owner, request, request__sz);
}

__bpf_kfunc struct rns_fork_context *
rns_kf_fork_prepare(struct task_struct *child, const void *request,
		    u32 request__sz, int *error)
{
	struct rns_fork_context *context;
	struct rns_seed_value snapshot;
	int ret;

	*error = -EINVAL;
	if (request__sz != sizeof(snapshot))
		return NULL;
	memcpy(&snapshot, request, sizeof(snapshot));
	context = rns_budget_kmalloc(sizeof(*context), GFP_ATOMIC);
	if (!context) {
		*error = -ENOMEM;
		return NULL;
	}
	for (;;) {
		context->reservation = rns_tcc_fork_prepare(child, &snapshot);
		if (!IS_ERR(context->reservation) ||
		    PTR_ERR(context->reservation) != -ERESTARTSYS)
			break;
		ret = rns_tcc_fork_wait(&snapshot);
		if (ret) {
			*error = ret;
			rns_budget_kfree(context);
			return NULL;
		}
	}
	if (IS_ERR_OR_NULL(context->reservation)) {
		*error = PTR_ERR_OR_ZERO(context->reservation);
		rns_budget_kfree(context);
		return NULL;
	}
	*error = 0;
	return context;
}

__bpf_kfunc int rns_kf_fork_commit(struct rns_fork_context *context,
				   struct task_struct *child, void *value,
				   u32 value__sz)
{
	struct rns_seed_value snapshot;
	int ret;

	if (value__sz != sizeof(snapshot))
		return -EINVAL;
	ret = rns_tcc_fork_commit(context->reservation, child, &snapshot);
	memcpy(value, &snapshot, sizeof(snapshot));
	return ret;
}

__bpf_kfunc void rns_kf_fork_release(struct rns_fork_context *context)
{
	rns_tcc_fork_release(context->reservation);
	rns_budget_kfree(context);
}

__bpf_kfunc int rns_kf_ipc_allowed(struct task_struct *peer, const void *value,
				   u32 value__sz)
{
	struct rns_seed_value snapshot;

	if (value__sz != sizeof(snapshot))
		return -EINVAL;
	memcpy(&snapshot, value, sizeof(snapshot));
	return rns_tcc_ipc_allowed(peer, &snapshot);
}

__bpf_kfunc struct rns_ipc_context *
rns_kf_ipc_begin(struct task_struct *peer, void *request,
		 u32 request__sz, int *error)
{
	struct rns_ipc_request snapshot;
	struct rns_ipc_context *context;

	*error = -EINVAL;
	if (request__sz != sizeof(snapshot))
		return NULL;
	memcpy(&snapshot, request, sizeof(snapshot));
	memset(&snapshot.result, 0, sizeof(snapshot.result));
	context = rns_budget_kmalloc(sizeof(*context), GFP_ATOMIC);
	if (!context) {
		*error = -ENOMEM;
		goto copy_result;
	}
	context->publication = rns_tcc_ipc_begin(peer, &snapshot.source,
						 &snapshot.expected, &snapshot.result);
	if (IS_ERR_OR_NULL(context->publication)) {
		*error = PTR_ERR_OR_ZERO(context->publication);
		rns_budget_kfree(context);
		context = NULL;
	} else {
		*error = 0;
	}
copy_result:
	memcpy(request, &snapshot, sizeof(snapshot));
	return context;
}

__bpf_kfunc void rns_kf_ipc_end(struct rns_ipc_context *context)
{
	rns_tcc_ipc_end(context->publication);
	rns_budget_kfree(context);
}

__bpf_kfunc struct task_struct *rns_kf_peer_task(struct sock *listener)
{
	struct task_struct *task;
	struct pid *pid;

	if (!listener || listener->sk_family != AF_UNIX ||
	    listener->sk_type != SOCK_STREAM)
		return NULL;
	spin_lock(&listener->sk_peer_lock);
	pid = get_pid(listener->sk_peer_pid);
	spin_unlock(&listener->sk_peer_lock);
	rcu_read_lock();
	task = pid_task(pid, PIDTYPE_TGID);
	/* Match the native bpf_task_release lifetime, not task->usage. */
	if (task && ((READ_ONCE(task->flags) & PF_EXITING) ||
		     !refcount_inc_not_zero(&task->rcu_users)))
		task = NULL;
	rcu_read_unlock();
	put_pid(pid);
	return task;
}

#ifdef __bpf_kfunc_end_defs
__bpf_kfunc_end_defs();
#else
__diag_pop();
#endif

RNS_KFUNCS_START(rns_kfunc_ids)
BTF_ID_FLAGS(func, rns_kf_truncate_prepare, KF_SLEEPABLE | KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_rename_frame)
BTF_ID_FLAGS(func, rns_kf_rename_path)
BTF_ID_FLAGS(func, rns_kf_rename_enter)
BTF_ID_FLAGS(func, rns_kf_rename_prepare, KF_SLEEPABLE | KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_rename_finish)
BTF_ID_FLAGS(func, rns_kf_whiteout_candidate)
BTF_ID_FLAGS(func, rns_kf_whiteout_ready)
BTF_ID_FLAGS(func, rns_kf_truncate_finish)
BTF_ID_FLAGS(func, rns_kf_truncate_frame)
BTF_ID_FLAGS(func, rns_kf_truncate_unframe)
BTF_ID_FLAGS(func, rns_kf_setattr_enter)
BTF_ID_FLAGS(func, rns_kf_unlink_finish)
BTF_ID_FLAGS(func, rns_kf_unlink_ready, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_unlink_enter)
BTF_ID_FLAGS(func, rns_kf_rmdir_prepare, KF_SLEEPABLE | KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_open_frame)
BTF_ID_FLAGS(func, rns_kf_regular_frame)
BTF_ID_FLAGS(func, rns_kf_regular_prepare, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_regular_finish)
BTF_ID_FLAGS(func, rns_kf_open_unlock)
BTF_ID_FLAGS(func, rns_kf_open_finish)
BTF_ID_FLAGS(func, rns_kf_metadata_task, KF_RET_NULL)
BTF_ID_FLAGS(func, rns_kf_metadata_confirm)
BTF_ID_FLAGS(func, rns_kf_create_enter)
BTF_ID_FLAGS(func, rns_kf_metadata_enter)
BTF_ID_FLAGS(func, rns_kf_create_path)
BTF_ID_FLAGS(func, rns_kf_mkdir_path)
BTF_ID_FLAGS(func, rns_kf_rmdir_path)
BTF_ID_FLAGS(func, rns_kf_path_rejected)
BTF_ID_FLAGS(func, rns_kf_mkdir_prepare, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_mknod_prepare, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_mkdir_finish)
BTF_ID_FLAGS(func, rns_kf_mknod_finish)
BTF_ID_FLAGS(func, rns_kf_capture_error)
BTF_ID_FLAGS(func, rns_kf_write_candidate, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_arm_write_or_deny, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_pwrite_permission_return)
BTF_ID_FLAGS(func, rns_kf_pwrite_vfs_entry)
BTF_ID_FLAGS(func, rns_kf_tag_revoked)
BTF_ID_FLAGS(func, rns_kf_tag_answer)
BTF_ID_FLAGS(func, rns_kf_query_task, KF_RET_NULL)
BTF_ID_FLAGS(func, rns_kf_query_confirm)
BTF_ID_FLAGS(func, rns_kf_fput_enter)
BTF_ID_FLAGS(func, rns_kf_fput_exit)
BTF_ID_FLAGS(func, rns_kf_confirm_task, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_fork_prepare,
	     KF_ACQUIRE | KF_RET_NULL | KF_TRUSTED_ARGS | KF_SLEEPABLE)
BTF_ID_FLAGS(func, rns_kf_fork_commit, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_fork_release, KF_RELEASE)
BTF_ID_FLAGS(func, rns_kf_peer_task, KF_ACQUIRE | KF_RET_NULL | KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_ipc_allowed, KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_ipc_begin, KF_ACQUIRE | KF_RET_NULL | KF_TRUSTED_ARGS)
BTF_ID_FLAGS(func, rns_kf_ipc_end, KF_RELEASE)
RNS_KFUNCS_END(rns_kfunc_ids)

BTF_ID_LIST(rns_pwrite_ids)
BTF_ID(func, rns_kf_pwrite_permission_return)
BTF_ID(func, rns_kf_pwrite_vfs_entry)

BTF_ID_LIST(rns_fork_dtor_ids)
BTF_ID(struct, rns_fork_context)
BTF_ID(func, rns_kf_fork_release)

BTF_ID_LIST(rns_fput_ids)
BTF_ID(func, rns_kf_fput_enter)
BTF_ID(func, rns_kf_fput_exit)

BTF_ID_LIST(rns_tag_answer_ids)
BTF_ID(func, rns_kf_tag_answer)
BTF_ID(func, rns_kf_query_task)
BTF_ID(func, rns_kf_query_confirm)

BTF_ID_LIST(rns_arm_ids)
BTF_ID(func, rns_kf_write_candidate)
BTF_ID(func, rns_kf_arm_write_or_deny)

BTF_ID_LIST(rns_create_ids)
BTF_ID(func, rns_kf_metadata_task)
BTF_ID(func, rns_kf_metadata_confirm)
BTF_ID(func, rns_kf_mkdir_prepare)
BTF_ID(func, rns_kf_mknod_prepare)
BTF_ID(func, rns_kf_create_enter)
BTF_ID(func, rns_kf_mkdir_finish)
BTF_ID(func, rns_kf_mknod_finish)

BTF_ID_LIST(rns_path_view_ids)
BTF_ID(func, rns_kf_create_path)
BTF_ID(func, rns_kf_mkdir_path)
BTF_ID(func, rns_kf_rmdir_path)
BTF_ID(func, rns_kf_path_rejected)
BTF_ID(func, rns_kf_metadata_enter)
BTF_ID(func, rns_kf_rename_path)

BTF_ID_LIST(rns_truncate_ids)
BTF_ID(func, rns_kf_truncate_prepare)
BTF_ID(func, rns_kf_truncate_finish)
BTF_ID(func, rns_kf_truncate_frame)
BTF_ID(func, rns_kf_truncate_unframe)
BTF_ID(func, rns_kf_setattr_enter)

BTF_ID_LIST(rns_rename_ids)
BTF_ID(func, rns_kf_rename_frame)
BTF_ID(func, rns_kf_rename_prepare)
BTF_ID(func, rns_kf_rename_finish)
BTF_ID(func, rns_kf_whiteout_candidate)
BTF_ID(func, rns_kf_whiteout_ready)
BTF_ID(func, rns_kf_rename_enter)

BTF_ID_LIST(rns_unlink_ids)
BTF_ID(func, rns_kf_unlink_finish)
BTF_ID(func, rns_kf_unlink_ready)
BTF_ID(func, rns_kf_unlink_enter)

BTF_ID_LIST(rns_rmdir_ids)
BTF_ID(func, rns_kf_rmdir_prepare)

BTF_ID_LIST(rns_regular_ids)
BTF_ID(func, rns_kf_open_frame)
BTF_ID(func, rns_kf_regular_frame)
BTF_ID(func, rns_kf_regular_prepare)
BTF_ID(func, rns_kf_regular_finish)
BTF_ID(func, rns_kf_open_unlock)
BTF_ID(func, rns_kf_open_finish)

/**
 * rns_kfunc_filter - restrict finalization to its exact native entry and exit
 * @prog: program being verified against the module's kfunc set
 * @id: requested kfunc BTF identifier
 * Return: Zero for a permitted call, otherwise -EACCES.
 */
static int rns_kfunc_filter(const struct bpf_prog *prog, u32 id)
{
	enum bpf_attach_type expected;
	const char *function = "__fput";
	const char *attached = prog->aux->attach_func_name;
	bool regular_entry = attached && (!strcmp(attached, "open_last_lookups") ||
		!strcmp(attached, "vfs_create") || !strcmp(attached, "vfs_mkobj"));
	bool path_entry = attached && (!strcmp(attached, "security_path_mknod") ||
		!strcmp(attached, "security_path_mkdir") ||
		!strcmp(attached, "security_path_rmdir") ||
		!strcmp(attached, "security_path_rename"));
	bool rename_modify = attached &&
		!strcmp(attached, "security_path_rename") &&
		prog->type == BPF_PROG_TYPE_TRACING &&
		prog->expected_attach_type == BPF_MODIFY_RETURN;

	if (id == rns_pwrite_ids[1])
		return prog->type == BPF_PROG_TYPE_TRACING &&
				       prog->expected_attach_type ==
					       BPF_TRACE_FENTRY &&
				       attached &&
				       !strcmp(attached, "vfs_write") ?
			       0 :
			       -EACCES;
	if (id == rns_pwrite_ids[0])
		return prog->type == BPF_PROG_TYPE_TRACING &&
				       prog->expected_attach_type ==
					       BPF_TRACE_FEXIT &&
				       attached &&
				       !strcmp(attached,
					       "security_file_permission") ?
			       0 :
			       -EACCES;
	if (id == rns_path_view_ids[5])
		return rename_modify ? 0 : -EACCES;
	if (id == rns_path_view_ids[4])
		return prog->type == BPF_PROG_TYPE_TRACING &&
		       prog->expected_attach_type == BPF_TRACE_FENTRY && attached &&
		       (!strcmp(attached, "vfs_create") || !strcmp(attached, "vfs_mkobj") ||
			!strcmp(attached, "vfs_mkdir") || !strcmp(attached, "vfs_mknod")) ?
		       0 : -EACCES;
	if (id == rns_path_view_ids[3])
		return prog->type == BPF_PROG_TYPE_TRACING &&
		       prog->expected_attach_type == BPF_TRACE_FEXIT && path_entry ?
		       0 : -EACCES;
	if (id == rns_path_view_ids[0] || id == rns_path_view_ids[1] ||
	    id == rns_path_view_ids[2]) {
		const char *target = id == rns_path_view_ids[0] ? "security_path_mknod" :
			id == rns_path_view_ids[1] ? "security_path_mkdir" :
			"security_path_rmdir";

		return prog->type == BPF_PROG_TYPE_TRACING &&
		       prog->expected_attach_type == BPF_TRACE_FENTRY && attached &&
		       !strcmp(attached, target) ? 0 : -EACCES;
	}

	if (id == rns_create_ids[0] || id == rns_create_ids[1]) {
		if (rename_modify)
			return 0;
		if (prog->type == BPF_PROG_TYPE_TRACING &&
		    prog->expected_attach_type == BPF_TRACE_FENTRY && attached &&
		    (regular_entry || path_entry || !strcmp(attached, "vfs_rename") ||
		     !strcmp(attached, "vfs_truncate")))
			return 0;
		if (prog->type == BPF_PROG_TYPE_LSM &&
		    prog->expected_attach_type == BPF_LSM_MAC && attached &&
		    (!strcmp(attached, "bpf_lsm_inode_create") ||
		     !strcmp(attached, "bpf_lsm_inode_rmdir") ||
		     !strcmp(attached, "bpf_lsm_inode_unlink") ||
		     !strcmp(attached, "bpf_lsm_inode_rename") ||
		     !strcmp(attached, "bpf_lsm_inode_setattr")))
			return 0;
	}
	if (id == rns_rename_ids[1])
		return prog->type == BPF_PROG_TYPE_LSM &&
		       prog->expected_attach_type == BPF_LSM_MAC && attached &&
		       !strcmp(attached, "bpf_lsm_inode_rename") ? 0 : -EACCES;
	if (id == rns_truncate_ids[0])
		return prog->type == BPF_PROG_TYPE_LSM &&
		       prog->expected_attach_type == BPF_LSM_MAC && attached &&
		       !strcmp(attached, "bpf_lsm_inode_setattr") ? 0 : -EACCES;
	if (id == rns_unlink_ids[1])
		return prog->type == BPF_PROG_TYPE_LSM &&
		       prog->expected_attach_type == BPF_LSM_MAC && attached &&
		       !strcmp(attached, "bpf_lsm_inode_unlink") ? 0 : -EACCES;
	if (id == rns_rmdir_ids[0])
		return prog->type == BPF_PROG_TYPE_LSM &&
		       prog->expected_attach_type == BPF_LSM_MAC && attached &&
		       !strcmp(attached, "bpf_lsm_inode_rmdir") ? 0 : -EACCES;
	if (id == rns_regular_ids[2])
		return prog->type == BPF_PROG_TYPE_LSM &&
		       prog->expected_attach_type == BPF_LSM_MAC && attached &&
		       !strcmp(attached, "bpf_lsm_inode_create") ? 0 : -EACCES;
	if (id == rns_regular_ids[1] || id == rns_regular_ids[3]) {
		expected = id == rns_regular_ids[1] ? BPF_TRACE_FENTRY : BPF_TRACE_FEXIT;
		return prog->type == BPF_PROG_TYPE_TRACING &&
		       prog->expected_attach_type == expected && attached &&
		       (!strcmp(attached, "vfs_create") ||
			!strcmp(attached, "vfs_mkobj")) ? 0 : -EACCES;
	}

	if (id == rns_create_ids[0] || id == rns_create_ids[1] ||
	    id == rns_create_ids[2] || id == rns_create_ids[3]) {
		if (prog->type != BPF_PROG_TYPE_LSM ||
		    prog->expected_attach_type != BPF_LSM_MAC || !attached)
			return -EACCES;
		if (!strcmp(attached, "bpf_lsm_inode_mkdir"))
			return id == rns_create_ids[3] ? -EACCES : 0;
		if (!strcmp(attached, "bpf_lsm_inode_mknod"))
			return id == rns_create_ids[2] ? -EACCES : 0;
		return -EACCES;
	}
	if (id == rns_create_ids[4]) {
		if (prog->type != BPF_PROG_TYPE_TRACING ||
		    prog->expected_attach_type != BPF_TRACE_FENTRY || !attached)
			return -EACCES;
		return regular_entry || !strcmp(attached, "vfs_mkdir") ||
		       !strcmp(attached, "vfs_mknod") ||
		       !strcmp(attached, "vfs_unlink") ||
		       !strcmp(attached, "vfs_rename") ||
		       !strcmp(attached, "vfs_truncate") ||
		       !strcmp(attached, "notify_change") ? 0 : -EACCES;
	}

	if (id == rns_arm_ids[0] || id == rns_arm_ids[1]) {
		if (prog->type != BPF_PROG_TYPE_LSM ||
		    prog->expected_attach_type != BPF_LSM_MAC ||
		    !prog->aux->attach_func_name ||
		    strcmp(prog->aux->attach_func_name, "bpf_lsm_file_permission"))
			return -EACCES;
		return 0;
	}
	if (id == rns_rename_ids[3] || id == rns_rename_ids[4]) {
		expected = BPF_TRACE_FENTRY;
		function = id == rns_rename_ids[3] ? "security_inode_init_security" :
			"unlock_new_inode";
	} else if (id == rns_rename_ids[0] || id == rns_rename_ids[2]) {
		expected = id == rns_rename_ids[0] ? BPF_TRACE_FENTRY : BPF_TRACE_FEXIT;
		function = "vfs_rename";
	} else if (id == rns_rename_ids[5]) {
		expected = BPF_TRACE_FENTRY;
		function = "vfs_rename";
	} else if (id == rns_truncate_ids[1]) {
		expected = BPF_TRACE_FEXIT;
		function = "notify_change";
	} else if (id == rns_truncate_ids[2] || id == rns_truncate_ids[3]) {
		expected = id == rns_truncate_ids[2] ?
			BPF_TRACE_FENTRY : BPF_TRACE_FEXIT;
		function = "vfs_truncate";
	} else if (id == rns_truncate_ids[4]) {
		expected = BPF_TRACE_FENTRY;
		function = "notify_change";
	} else if (id == rns_unlink_ids[0]) {
		expected = BPF_TRACE_FEXIT;
		function = "vfs_unlink";
	} else if (id == rns_unlink_ids[2]) {
		expected = BPF_TRACE_FENTRY;
		function = "vfs_unlink";
	} else if (id == rns_regular_ids[0] || id == rns_regular_ids[5]) {
		expected = id == rns_regular_ids[0] ? BPF_TRACE_FENTRY : BPF_TRACE_FEXIT;
		function = "open_last_lookups";
	} else if (id == rns_regular_ids[4]) {
		expected = BPF_TRACE_FENTRY;
		function = "up_write";
	} else if (id == rns_create_ids[5] || id == rns_create_ids[6]) {
		expected = BPF_TRACE_FEXIT;
		function = id == rns_create_ids[5] ? "vfs_mkdir" : "vfs_mknod";
	} else if (id == rns_tag_answer_ids[0] || id == rns_tag_answer_ids[1] ||
		   id == rns_tag_answer_ids[2]) {
		expected = BPF_TRACE_FENTRY;
		function = "rns_capture_tag_query";
	} else if (id == rns_fput_ids[0]) {
		expected = BPF_TRACE_FENTRY;
	} else if (id == rns_fput_ids[1]) {
		expected = BPF_TRACE_FEXIT;
	} else {
		return 0;
	}
	if (prog->type != BPF_PROG_TYPE_TRACING ||
	    prog->expected_attach_type != expected ||
	    !prog->aux->attach_func_name ||
	    strcmp(prog->aux->attach_func_name, function))
		return -EACCES;
	return 0;
}

static const struct btf_kfunc_id_set rns_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &rns_kfunc_ids,
	.filter = rns_kfunc_filter,
};

int rns_tracing_register(void)
{
	const struct btf_id_dtor_kfunc destructors[] = {
		{
			.btf_id = rns_fork_dtor_ids[0],
			.kfunc_btf_id = rns_fork_dtor_ids[1],
		},
	};
	int ret;

	if (rns_kfuncs_registered)
		return 0;
#if IS_ENABLED(CONFIG_DEBUG_INFO_BTF_MODULES)
	if (!THIS_MODULE->btf_data || !THIS_MODULE->btf_data_size)
		return -EOPNOTSUPP;
#else
	return -EOPNOTSUPP;
#endif
	/* LSM and TRACING share one kfunc hook; register this set only once. */
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_LSM, &rns_kfunc_set);
	if (ret)
		return ret;
	ret = register_btf_id_dtor_kfuncs(destructors, ARRAY_SIZE(destructors),
					  THIS_MODULE);
	if (!ret)
		rns_kfuncs_registered = true;
	return ret;
}

/**
 * rns_task_exit_probe - retire every TCC association of the exiting task
 * @unused: unused tracepoint callback data
 * @task: actual task held by the native scheduler tracepoint
 *
 * Context: Atomic. TCC owns the task index and defers final resource releases.
 * A task's current BPF tag and group-leader status do not filter this notice.
 */
static void rns_task_exit_probe(void *unused, struct task_struct *task)
{
	if (READ_ONCE(rns_pwrite_sys_trace_registered))
		rns_pwrite_window_end(task);
	rns_tcc_task_exit(task);
}

/* Run after successful exec has installed the task's new native identity. */
static void rns_task_exec_probe(void *unused, struct task_struct *task,
				pid_t old_pid, struct linux_binprm *bprm)
{
	rns_tcc_task_exec(task);
}

struct rns_task_tracepoints {
	struct tracepoint *exit;
	struct tracepoint *exec;
};

static void rns_find_task_tracepoints(struct tracepoint *tracepoint, void *data)
{
	struct rns_task_tracepoints *found = data;

	if (!strcmp(tracepoint->name, "sched_process_exit"))
		found->exit = tracepoint;
	else if (!strcmp(tracepoint->name, "sched_process_exec"))
		found->exec = tracepoint;
}

int rns_lifecycle_init(void)
{
	struct rns_task_tracepoints tracepoints = {};
	int ret;

	if (rns_exit_tracepoint)
		return -EALREADY;
	for_each_kernel_tracepoint(rns_find_task_tracepoints, &tracepoints);
	if (!tracepoints.exit || !tracepoints.exec)
		return -EOPNOTSUPP;
	ret = rns_tracing_register();
	if (ret)
		return ret;
	rns_completion_wq = alloc_workqueue("rns_capture",
					    WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!rns_completion_wq)
		return -ENOMEM;
	ret = rns_range_register();
	if (ret)
		goto destroy;
	ret = rns_signal_register();
	if (ret)
		goto unregister_range;
	ret = tracepoint_probe_register(tracepoints.exit, rns_task_exit_probe, NULL);
	if (ret)
		goto unregister_signal;
	ret = tracepoint_probe_register(tracepoints.exec, rns_task_exec_probe, NULL);
	if (ret)
		goto unregister_exit;
	ret = rns_unlink_register();
	if (ret)
		goto unregister_exec;
	rns_exec_tracepoint = tracepoints.exec;
	rns_exit_tracepoint = tracepoints.exit;
	ret = rns_pwrite_trace_init();
	if (ret) {
		rns_lifecycle_fini();
		return ret;
	}
	ret = rns_truncate_wait_register();
	if (ret) {
		rns_lifecycle_fini();
		return ret;
	}
	return 0;
unregister_exec:
	tracepoint_probe_unregister(tracepoints.exec, rns_task_exec_probe, NULL);
unregister_exit:
	tracepoint_probe_unregister(tracepoints.exit, rns_task_exit_probe, NULL);
	tracepoint_synchronize_unregister();
unregister_signal:
	rns_signal_unregister();
unregister_range:
	rns_range_unregister(ARRAY_SIZE(rns_range_hooks));
destroy:
	destroy_workqueue(rns_completion_wq);
	rns_completion_wq = NULL;
	return ret;
}

void rns_lifecycle_fini(void)
{
	if (!rns_exit_tracepoint)
		return;
	rns_truncate_wait_unregister();
	rns_pwrite_trace_fini();
	rns_unlink_unregister();
	rns_signal_unregister();
	rns_range_unregister(ARRAY_SIZE(rns_range_hooks));
	tracepoint_probe_unregister(rns_exec_tracepoint, rns_task_exec_probe,
				    NULL);
	tracepoint_probe_unregister(rns_exit_tracepoint, rns_task_exit_probe,
				    NULL);
	tracepoint_synchronize_unregister();
	rns_pwrite_bits_fini();
	rns_exec_tracepoint = NULL;
	rns_exit_tracepoint = NULL;
	destroy_workqueue(rns_completion_wq);
	rns_completion_wq = NULL;
}

int rns_tracing_scope_barrier(struct rns_area *area, struct rns_chain *scope)
{
	struct task_struct *task, *next;
	struct rns_seed_value value;
	int ret;

	if (!area)
		return -EINVAL;
	if (scope && rns_chain_retired(scope))
		return -ESRCH;
	if (!READ_ONCE(rns_exit_tracepoint) || !READ_ONCE(rns_signal_ready))
		return -EOPNOTSUPP;
	ret = rns_runtime_capture_check();
	if (ret)
		return ret;
	task = rns_tcc_pending_task(area, scope);
	while (!IS_ERR_OR_NULL(task)) {
		ret = rns_capture_task_tag(task, &value);
		if (ret) {
			put_task_struct(task);
			return ret;
		}
		next = rns_tcc_pending_task(area, scope);
		if (next == task) {
			put_task_struct(next);
			put_task_struct(task);
			return -EAGAIN;
		}
		put_task_struct(task);
		task = next;
		cond_resched();
	}
	return PTR_ERR_OR_ZERO(task);
}
