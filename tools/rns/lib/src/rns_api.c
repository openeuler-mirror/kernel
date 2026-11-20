// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <rns_api.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "mountinfo.h"

struct rns_api_identity {
	uint64_t area, chain;
	const char *workspace;
	char cwd[PATH_MAX];
};

struct rns_api_call {
	int fd, cancel_state;
};

static uint64_t hash_bytes(uint64_t hash, const void *data, size_t bytes)
{
	const unsigned char *cursor = data;
	size_t i;

	for (i = 0; i < bytes; i++) {
		hash ^= cursor[i];
		hash *= UINT64_C(1099511628211);
	}
	return hash;
}

static uint64_t identity_hash(const char *text)
{
	/* Keep the original AgentNS offset, including its historical spelling. */
	return hash_bytes(UINT64_C(1469598103934665603), text, strlen(text));
}

static int identity(const char *workspace, const char *session,
		    struct rns_api_identity *out)
{
	if (!workspace || !*workspace) {
		if (!getcwd(out->cwd, sizeof(out->cwd)))
			return -1;
		workspace = out->cwd;
	}
	out->workspace = workspace;
	out->area = identity_hash(workspace);
	out->chain = session && *session ? identity_hash(session) : 0;
	return 0;
}

static int enter(struct rns_api_call *call)
{
	int ret;

	call->fd = -1;
	ret = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &call->cancel_state);
	if (ret) {
		errno = ret;
		return -1;
	}
	return 0;
}

static int send_request(struct rns_api_call *call, unsigned long command, void *data)
{
	if (call->fd < 0) {
		call->fd = open(RNS_DEV_PATH, O_RDWR | O_CLOEXEC);
		if (call->fd < 0)
			return -1;
	}
	return ioctl(call->fd, command, data);
}

static int leave(struct rns_api_call *call, int ret)
{
	int error = errno;

	if (call->fd >= 0)
		close(call->fd);
	errno = error;
	pthread_setcancelstate(call->cancel_state, NULL);
	errno = error;
	return ret;
}

static int simple(unsigned long command, void *data)
{
	struct rns_api_call call;
	int ret;

	if (enter(&call))
		return -1;
	ret = send_request(&call, command, data);
	return leave(&call, ret);
}

static int invalid(void)
{
	errno = EINVAL;
	return -1;
}

static bool overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
	uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;

	if (!a_bytes || !b_bytes)
		return false;
	if (a_bytes > UINTPTR_MAX - x || b_bytes > UINTPTR_MAX - y)
		return true;
	return x < y + b_bytes && y < x + a_bytes;
}

static int exclusions(const struct rns_api_create_options *options,
		      char *packed, uint32_t *count, uint32_t *bytes)
{
	size_t i;

	if ((options->exclude_count && !options->exclude_paths) ||
	    options->exclude_count > SIZE_MAX / sizeof(char *))
		return invalid();
	for (i = 0; i < options->exclude_count; i++) {
		const char *given = options->exclude_paths[i];
		char *path;
		size_t length, position;

		if (!given || given[0] != '/')
			return invalid();
		path = realpath(given, NULL);
		if (!path && errno == ENOENT)
			path = strdup(given);
		if (!path)
			return -1;
		length = strlen(path);
		while (length > 1 && path[length - 1] == '/')
			path[--length] = '\0';
		for (position = 0; position < *bytes;
		     position += strlen(packed + position) + 1)
			if (!strcmp(packed + position, path))
				break;
		if (position < *bytes) {
			free(path);
			continue;
		}
		if (*count == RNS_EXCL_MAX || length >= RNS_EXCL_BYTES_MAX - *bytes) {
			free(path);
			errno = E2BIG;
			return -1;
		}
		memcpy(packed + *bytes, path, length + 1);
		*bytes += length + 1;
		(*count)++;
		free(path);
	}
	return 0;
}

static int same_workspace(const char *path, int fd)
{
	struct statx named, opened;

	if (statx(fd, "", AT_EMPTY_PATH, STATX_TYPE | STATX_INO | STATX_MNT_ID, &opened) ||
	    statx(AT_FDCWD, path, 0, STATX_TYPE | STATX_INO | STATX_MNT_ID, &named))
		return -1;
	if (!(opened.stx_mask & STATX_MNT_ID) || !(named.stx_mask & STATX_MNT_ID)) {
		errno = EOPNOTSUPP;
		return -1;
	}
	if (!S_ISDIR(opened.stx_mode)) {
		errno = ENOTDIR;
		return -1;
	}
	if (opened.stx_ino != named.stx_ino || opened.stx_mnt_id != named.stx_mnt_id ||
	    opened.stx_dev_major != named.stx_dev_major ||
	    opened.stx_dev_minor != named.stx_dev_minor) {
		errno = ESTALE;
		return -1;
	}
	return 0;
}

int rns_create(const char *workspace, const char *session,
	       const struct rns_api_create_options *inputs)
{
	const struct rns_api_create_options defaults = RNS_API_CREATE_OPTIONS_INIT;
	struct rns_api_create_options options = inputs ? *inputs : defaults;
	struct rns_api_mounts mounts = { 0 };
	struct rns_api_identity id;
	struct rns_api_call call;
	struct rns_create request = { 0 };
	char *packed = NULL;
	int directory = -1, ret = -1, error;

	if (options.use_workspace_fd && options.workspace_fd < 0)
		return invalid();
	if (identity(workspace, session, &id) || enter(&call))
		return -1;
	directory = options.use_workspace_fd ? options.workspace_fd : -1;
	if (directory < 0)
		directory = open(id.workspace, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (directory < 0 || same_workspace(id.workspace, directory))
		goto out;
	packed = malloc(RNS_EXCL_BYTES_MAX);
	if (!packed || exclusions(&options, packed, &request.excl_count,
				  &request.excl_bytes) ||
	    rns_api_mounts_prepare(directory, &mounts) ||
	    same_workspace(id.workspace, directory))
		goto out;
	request.area_id = id.area;
	request.chain_id = id.chain;
	request.main_pid = options.main_pid > 0 ? options.main_pid : getpid();
	request.workspace_fd = directory;
	request.excl_ptr = request.excl_bytes ? (uintptr_t)packed : 0;
	request.mounts_count = mounts.count;
	request.mounts_ptr = (uintptr_t)mounts.entries;
	if (options.area_name && *options.area_name) {
		uint32_t uid = geteuid();
		unsigned char bytes[5] = { uid, uid >> 8, uid >> 16, uid >> 24, 0 };
		uint64_t hash = hash_bytes(UINT64_C(1469598103934665603), bytes, sizeof(bytes));

		request.remap_from = id.area;
		request.area_id = hash_bytes(hash, options.area_name, strlen(options.area_name));
		request.flags = RNS_CREATE_BIND_AREA;
	}
	ret = send_request(&call, RNS_CREATE, &request);
out:
	error = errno;
	rns_api_mounts_release(&mounts);
	free(packed);
	if (directory >= 0 && !options.use_workspace_fd)
		close(directory);
	errno = error;
	return leave(&call, ret);
}

int rns_attach(const char *workspace, const char *session, int target_tid,
	       enum rns_api_task_scope scope, uint64_t event_id)
{
	struct rns_api_identity id;
	struct rns_attach request = { .target_tid = target_tid, .event_id = event_id };

	if (target_tid < 0 || (scope != RNS_API_TASK_THREAD && scope != RNS_API_TASK_THREAD_GROUP))
		return invalid();
	if (identity(workspace, session, &id))
		return -1;
	request.area_id = id.area;
	request.chain_id = id.chain;
	request.flags = scope == RNS_API_TASK_THREAD_GROUP ? RNS_ATTACH_SEED_SIBLINGS : 0;
	return simple(RNS_ATTACH, &request);
}

int rns_detach(int target_tid, enum rns_api_task_scope scope)
{
	struct rns_detach request = { .target_tid = target_tid };

	if (target_tid < 0 || (scope != RNS_API_TASK_THREAD && scope != RNS_API_TASK_THREAD_GROUP))
		return invalid();
	request.flags = scope == RNS_API_TASK_THREAD_GROUP ? RNS_DETACH_SIBLINGS : 0;
	return simple(RNS_DETACH, &request);
}

int rns_cur_event(const char *workspace, const char *session, uint64_t *event_id_out)
{
	struct rns_api_identity id;
	struct rns_cur_event request = { 0 };
	int ret;

	if (identity(workspace, session, &id))
		return -1;
	request.area_id = id.area;
	request.chain_id = id.chain;
	ret = simple(RNS_CUREVENT, &request);
	if (!ret && event_id_out)
		*event_id_out = request.event_id_out;
	return ret;
}

int rns_ckpt(const char *workspace, const char *session, const char *label,
	     uint64_t *event_id_out)
{
	struct rns_api_identity id;
	struct rns_ckpt request = { 0 };
	int ret;

	request.label_len = label ? strnlen(label, RNS_API_LABEL_MAX) : 0;
	if (identity(workspace, session, &id))
		return -1;
	request.area_id = id.area;
	request.chain_id = id.chain;
	request.label_ptr = request.label_len ? (uintptr_t)label : 0;
	ret = simple(RNS_CKPT, &request);
	if (!ret && event_id_out)
		*event_id_out = request.event_id_out;
	return ret;
}

int rns_exit(const char *workspace, const char *session)
{
	struct rns_api_identity id;
	struct rns_exit request = { 0 };

	if (identity(workspace, session, &id))
		return -1;
	request.area_id = id.area;
	request.chain_id = id.chain;
	return simple(RNS_EXIT, &request);
}

static int delete_area(const char *workspace, uint32_t flags)
{
	struct rns_api_identity id;
	struct rns_del request = { .flags = flags };

	if (identity(workspace, NULL, &id))
		return -1;
	request.area_id = id.area;
	return simple(RNS_DEL, &request);
}

int rns_del(const char *workspace)
{
	return delete_area(workspace, 0);
}

int rns_del_corrupt(const char *workspace)
{
	return delete_area(workspace, RNS_DEL_CORRUPT);
}

int rns_list(const char *workspace, const char *session,
	     enum rns_api_history_scope scope, struct rns_api_turn *entries,
	     size_t capacity, struct rns_api_list_result *out)
{
	struct rns_api_identity id;
	struct rns_api_call call;
	struct rns_list page;
	struct rns_turn *rows = NULL;
	uint64_t total = 0, version = 0, before_ns = 0, before_order = 0;
	size_t written = 0, amount = capacity < RNS_LIST_MAX ? capacity : RNS_LIST_MAX;
	int ret = -1, error;

	if (!out || (capacity && !entries) || capacity > SIZE_MAX / sizeof(*entries) ||
	    (scope != RNS_API_HISTORY_AREA && scope != RNS_API_HISTORY_SESSION) ||
	    overlaps(out, sizeof(*out), entries, capacity * sizeof(*entries)))
		goto invalid_request;
	if (identity(workspace, session, &id))
		goto local_failure;
	*out = (struct rns_api_list_result) { 0 };
	if (enter(&call))
		return -1;
	if (amount) {
		rows = calloc(amount, sizeof(*rows));
		if (!rows)
			goto out;
	}
	for (;;) {
		size_t i;

		page = (struct rns_list) {
			.area_id = id.area, .chain_id = id.chain,
			.scope = scope == RNS_API_HISTORY_AREA ? RNS_LIST_AREA : RNS_LIST_SESSION,
			.entries_ptr = (uintptr_t)rows, .max = amount,
			.version = version, .offset = written, .count = total,
			.before_ns = before_ns, .before_order = before_order,
		};
		if (send_request(&call, RNS_LIST, &page))
			goto out;
		if (page.response_valid != 1 || !page.version || page.written > amount ||
		    page.offset > page.count || page.written > page.count - page.offset ||
		    page.next_offset != page.offset + page.written ||
		    (version && (page.version != version || page.count != total)))
			goto protocol;
		version = page.version;
		before_ns = page.before_ns;
		before_order = page.before_order;
		total = page.count;
		for (i = 0; i < page.written; i++) {
			struct rns_api_turn *to = &entries[written + i];

			if (rows[i].label_len >= sizeof(rows[i].label) ||
			    rows[i].label[rows[i].label_len])
				goto protocol;
			*to = (struct rns_api_turn) {
				.event_id = rows[i].event_id, .chain_id = rows[i].chain_id,
				.ended_ns = rows[i].ended_ns, .label_len = rows[i].label_len,
				.state = rows[i].state,
			};
			memcpy(to->label, rows[i].label, rows[i].label_len);
		}
		written += page.written;
		if (written == total || written == capacity)
			break;
		if (!page.written)
			goto protocol;
		amount = capacity - written < RNS_LIST_MAX ? capacity - written : RNS_LIST_MAX;
	}
	*out = (struct rns_api_list_result) {
		.total_count = total, .written_count = written, .truncated = written < total,
	};
	ret = 0;
	goto out;
protocol:
	errno = EPROTO;
out:
	error = errno;
	free(rows);
	errno = error;
	return leave(&call, ret);
invalid_request:
	errno = EINVAL;
local_failure:
	if (out)
		*out = (struct rns_api_list_result) { 0 };
	return -1;
}

int rns_restore(const char *workspace, const char *session,
		const struct rns_api_restore_target *input, unsigned int flags,
		struct rns_api_restore_result *out)
{
	struct rns_api_restore_target target;
	struct rns_api_task_entry *tasks = out ? out->tasks : NULL;
	size_t capacity = out ? out->task_capacity : 0, count, i;
	struct rns_task_entry *rows = NULL;
	struct rns_api_identity id;
	struct rns_api_call call;
	struct rns_restore request;
	int ret, error;

	if (!input)
		goto invalid_request;
	target = *input;
	if (flags & ~RNS_API_RESTORE_SESSION_ONLY ||
	    !(target.request_id[0] | target.request_id[1]) ||
	    target.action < RNS_API_RESTORE_START || target.action > RNS_API_RESTORE_CONTINUE ||
	    !!tasks != !!capacity || capacity > UINT32_MAX ||
	    capacity > SIZE_MAX / sizeof(*rows) || capacity > SIZE_MAX / sizeof(*tasks) ||
	    overlaps(out, out ? sizeof(*out) : 0, tasks, capacity * sizeof(*tasks)))
		goto invalid_request;
	if (target.action == RNS_API_RESTORE_START) {
		if (target.kind == RNS_API_RESTORE_TURNS ?
		    !target.turns_back || target.target_event_id :
		    target.kind != RNS_API_RESTORE_EVENT || target.turns_back)
			goto invalid_request;
	} else if (target.kind || target.turns_back || target.target_event_id) {
		goto invalid_request;
	}
	if (identity(workspace, session, &id))
		goto local_failure;
	if (out)
		*out = (struct rns_api_restore_result) {
			.tasks = tasks, .task_capacity = capacity,
		};
	if (enter(&call))
		return -1;
	ret = -1;
	if (capacity) {
		rows = calloc(capacity, sizeof(*rows));
		if (!rows) {
			error = errno;
			goto finish;
		}
	}
	request = (struct rns_restore) {
		.area_id = id.area, .chain_id = id.chain,
		.request_id = { target.request_id[0], target.request_id[1] },
		.target_kind = target.kind, .turns_back = target.turns_back,
		.target_event_id = target.target_event_id, .action = target.action,
		.flags = flags, .killed_buf_ptr = (uintptr_t)rows, .killed_buf_cap = capacity,
	};
	ret = send_request(&call, RNS_RESTORE, &request);
	error = errno;
	if ((ret && error == EFAULT) || !request.valid_fields)
		goto unknown;
	if (request.valid_fields & ~UINT64_C(31) ||
	    request.error > 0 || request.error == INT_MIN ||
	    ((request.valid_fields & RNS_API_VALID_PHASE) &&
	     (request.phase < RNS_RESTORE_DRAIN || request.phase > RNS_RESTORE_DONE)) ||
	    ((request.valid_fields & RNS_API_VALID_TASKS) && !rows))
		goto unknown;
	count = request.killed_count < capacity ? request.killed_count : capacity;
	if (request.valid_fields & RNS_API_VALID_TASKS)
		for (i = 0; i < count; i++)
			if (rows[i].reserved || rows[i].comm[15])
				goto unknown;
	if (out) {
		out->operation_errno = -request.error;
		if (request.valid_fields & RNS_API_VALID_EVENT)
			out->event_id_out = request.event_id_out;
		if (request.valid_fields & RNS_API_VALID_PHASE)
			out->phase = request.phase;
		if (request.valid_fields & RNS_API_VALID_UNRESTORED)
			out->unrestored_count = request.unrestored_count;
		if (request.valid_fields & RNS_API_VALID_OVERLAP)
			out->overlap_count = request.overlap_count;
		if (request.valid_fields & RNS_API_VALID_TASKS) {
			for (i = 0; i < count; i++) {
				tasks[i].event_id = rows[i].event_id;
				tasks[i].tgid = rows[i].tgid;
				memcpy(tasks[i].comm, rows[i].comm, sizeof(tasks[i].comm));
			}
			out->task_total_count = request.killed_count;
			out->task_written_count = count;
			out->task_truncated = count < request.killed_count;
		}
		out->valid_fields = request.valid_fields | RNS_API_VALID_ERROR;
	}
	goto finish;
unknown:
	if (!ret) {
		ret = -1;
		error = EPROTO;
	}
finish:
	errno = error;
	free(rows);
	errno = error;
	return leave(&call, ret);
invalid_request:
	errno = EINVAL;
local_failure:
	if (out)
		*out = (struct rns_api_restore_result) {
			.tasks = tasks, .task_capacity = capacity,
		};
	return -1;
}
