/* SPDX-License-Identifier: GPL-2.0 */
#ifndef RNS_API_H
#define RNS_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__)
#define RNS_API_EXPORT __attribute__((visibility("default")))
#else
#define RNS_API_EXPORT
#endif

enum rns_api_task_scope {
	RNS_API_TASK_THREAD,
	RNS_API_TASK_THREAD_GROUP,
};

enum rns_api_history_scope {
	RNS_API_HISTORY_AREA,
	RNS_API_HISTORY_SESSION,
};

/**
 * enum rns_api_turn_state_flags - retained checkpoint conditions from LIST
 * @RNS_API_TURN_INCOMPLETE: known missing or invalid history; unsafe to replay
 * @RNS_API_TURN_RESTORING: an identified restore owns this retained checkpoint
 * @RNS_API_TURN_RESTORE_FAILED: restore stopped with retained material/progress
 *
 * Zero means no reported condition. Flags may be combined; a state change does
 * not by itself mean that the checkpoint was consumed or deleted.
 */
enum rns_api_turn_state_flags {
	RNS_API_TURN_INCOMPLETE = 1U << 0,
	RNS_API_TURN_RESTORING = 1U << 1,
	RNS_API_TURN_RESTORE_FAILED = 1U << 2,
};

enum rns_api_restore_action {
	RNS_API_RESTORE_START = 1,
	RNS_API_RESTORE_QUERY,
	RNS_API_RESTORE_CONTINUE,
};

enum rns_api_restore_kind {
	RNS_API_RESTORE_TURNS = 1,
	RNS_API_RESTORE_EVENT,
};

enum rns_api_restore_phase {
	RNS_API_RESTORE_DRAIN = 1,
	RNS_API_RESTORE_REPLAY,
	RNS_API_RESTORE_COMMIT,
	RNS_API_RESTORE_DONE,
};

#define RNS_API_RESTORE_SESSION_ONLY 1U
#define RNS_API_VALID_EVENT (UINT64_C(1) << 0)
#define RNS_API_VALID_PHASE (UINT64_C(1) << 1)
#define RNS_API_VALID_UNRESTORED (UINT64_C(1) << 2)
#define RNS_API_VALID_OVERLAP (UINT64_C(1) << 3)
#define RNS_API_VALID_TASKS (UINT64_C(1) << 4)
#define RNS_API_VALID_ERROR (UINT64_C(1) << 5)
#define RNS_API_LABEL_MAX 255U

/**
 * struct rns_api_create_options - explicit creation inputs
 * @main_pid: positive lifecycle PID, otherwise the calling process
 * @exclude_paths: borrowed absolute exclusion paths, or NULL for no entries
 * @exclude_count: number of exclusion paths
 * @workspace_fd: borrowed matching directory fd when use_workspace_fd is true
 * @use_workspace_fd: explicitly borrow workspace_fd; false opens workspace
 * @area_name: optional effective-UID-scoped area name
 */
struct rns_api_create_options {
	int main_pid;
	const char *const *exclude_paths;
	size_t exclude_count;
	int workspace_fd;
	bool use_workspace_fd;
	const char *area_name;
};

#define RNS_API_CREATE_OPTIONS_INIT { 0, NULL, 0, -1, false, NULL }

/**
 * struct rns_api_turn - caller-owned retained checkpoint description
 * @event_id: stable event identity
 * @chain_id: original session identity
 * @ended_ns: seal timestamp
 * @label_len: displayed bytes, excluding the terminating NUL
 * @state: bitmask of enum rns_api_turn_state_flags; zero reports no condition
 * @label: initialized NUL-terminated raw bytes, at most RNS_API_LABEL_MAX bytes
 */
struct rns_api_turn {
	uint64_t event_id, chain_id, ended_ns;
	uint32_t label_len, state;
	char label[256];
};

/**
 * struct rns_api_list_result - counts valid only on a successful LIST
 * @total_count: complete count in the selected scope
 * @written_count: initialized entries in the caller's array
 * @truncated: the successful call omitted some retained entries
 */
struct rns_api_list_result {
	uint64_t total_count;
	size_t written_count;
	bool truncated;
};

/**
 * struct rns_api_restore_target - explicit identity, action and initial target
 * @action: START, QUERY or CONTINUE; no automatic continuation
 * @request_id: caller-generated nonzero 128-bit identity, retained for retries
 * @kind: TURNS or EVENT for START; zero for QUERY/CONTINUE
 * @turns_back: positive count for TURNS, zero otherwise
 * @target_event_id: event for EVENT; explicit zero selects the baseline
 */
struct rns_api_restore_target {
	enum rns_api_restore_action action;
	uint64_t request_id[2];
	enum rns_api_restore_kind kind;
	uint32_t turns_back;
	uint64_t target_event_id;
};

/**
 * struct rns_api_task_entry - caller-owned termination observation
 * @event_id: original fixed task event
 * @tgid: caller-visible process ID; zero in a reloaded historical report
 * @comm: original command bytes, at most 15 bytes and a terminating NUL
 */
struct rns_api_task_entry {
	uint64_t event_id;
	uint32_t tgid;
	char comm[16];
};

/**
 * struct rns_api_restore_result - borrowed input storage and reliable outputs
 * @valid_fields: RNS_API_VALID_* bitmap; inspect even when the API fails
 * @phase: confirmed four-stage progress, independent of the last error
 * @operation_errno: positive retained operation error, or zero; VALID_ERROR
 * @event_id_out: confirmed surviving boundary, including valid baseline zero
 * @unrestored_count: unfinished operations in the original plan
 * @overlap_count: confirmed overlap count
 * @tasks: input array, borrowed only for this synchronous call
 * @task_capacity: input capacity in entries; NULL/zero omits the report
 * @task_total_count: total report entries, independent of capacity
 * @task_written_count: initialized public task entries
 * @task_truncated: some report entries could not fit
 */
struct rns_api_restore_result {
	uint64_t valid_fields;
	uint32_t phase;
	int operation_errno;
	uint64_t event_id_out, unrestored_count, overlap_count;
	struct rns_api_task_entry *tasks;
	size_t task_capacity;
	uint64_t task_total_count;
	size_t task_written_count;
	bool task_truncated;
};

/**
 * rns_create - prepare an area/session without attaching any task
 * @workspace: stable literal workspace identity; NULL/empty uses getcwd
 * @session: session identity; NULL/empty selects the anonymous session
 * @options: borrowed explicit inputs; NULL or zero initialization uses defaults
 * Return: Zero or -1/errno; preparation failure sends no CREATE.
 */
RNS_API_EXPORT int rns_create(const char *workspace, const char *session,
			      const struct rns_api_create_options *options);
/**
 * rns_attach - explicitly attach a task to an existing session
 * @workspace: workspace identity
 * @session: session identity
 * @target_tid: caller-visible TID; zero is current
 * @task_scope: one thread or its existing thread group
 * @event_id: fixed event, or zero to follow the current event
 * Return: Zero or -1/errno, preserving partial-operation errors.
 */
RNS_API_EXPORT int rns_attach(const char *workspace, const char *session,
			      int target_tid, enum rns_api_task_scope task_scope,
			      uint64_t event_id);
/**
 * rns_detach - remove attribution without ending a session
 * @target_tid: caller-visible TID; zero is current
 * @task_scope: one thread or its existing thread group
 * Return: Zero or -1/errno.
 */
RNS_API_EXPORT int rns_detach(int target_tid, enum rns_api_task_scope task_scope);
/**
 * rns_cur_event - query without creating an event or binding a task
 * @workspace: workspace identity
 * @session: session identity
 * @event_id_out: optional caller-owned output
 * Return: Zero or -1/errno.
 */
RNS_API_EXPORT int rns_cur_event(const char *workspace, const char *session,
				 uint64_t *event_id_out);
/**
 * rns_ckpt - seal the current event with an explicit label
 * @workspace: workspace identity
 * @session: session identity
 * @label: optional NUL-terminated raw bytes; only the first RNS_API_LABEL_MAX
 * bytes are used
 * @event_id_out: optional sealed-event output
 * Return: Zero or -1/errno; failure can retain already confirmed effects.
 */
RNS_API_EXPORT int rns_ckpt(const char *workspace, const char *session,
			    const char *label, uint64_t *event_id_out);
/**
 * rns_list - read bounded pages from one consistent history version
 * @workspace: workspace identity
 * @session: exact session when scope is SESSION
 * @history_scope: AREA or SESSION; anonymous SESSION differs from AREA
 * @entries: caller-owned output array, NULL permitted for zero capacity
 * @capacity: available entries; zero queries the count
 * @result_out: required caller-owned counts; cleared on failure
 * Return: Zero or -1/errno. EAGAIN requires caller-decided requery; array
 * contents on failure are unspecified, and no complete result is published.
 */
RNS_API_EXPORT int rns_list(const char *workspace, const char *session,
			    enum rns_api_history_scope history_scope,
			    struct rns_api_turn *entries, size_t capacity,
			    struct rns_api_list_result *result_out);
/**
 * rns_restore - start, query or continue one explicitly identified request
 * @workspace: workspace identity
 * @session: target's session identity, independent of cascade scope
 * @target: borrowed explicit request identity, action and initial target
 * @flags: zero for area cascade, RNS_API_RESTORE_SESSION_ONLY for one session
 * @result_out: optional results; local failure clears outputs, keeps descriptors
 * Return: Zero or -1/errno. Reliable valid_fields survive operation errors;
 * incomplete transport results remain unknown. operation_errno is reliable only
 * with RNS_API_VALID_ERROR; QUERY success does not clear a retained error.
 * No implicit retry is issued.
 */
RNS_API_EXPORT int rns_restore(const char *workspace, const char *session,
			       const struct rns_api_restore_target *target,
			       unsigned int flags,
			       struct rns_api_restore_result *result_out);
/**
 * rns_exit - end activity while retaining history
 * @workspace: workspace identity
 * @session: session identity
 * Return: Zero or -1/errno.
 */
RNS_API_EXPORT int rns_exit(const char *workspace, const char *session);
/**
 * rns_del - explicitly discard an authorized area's history
 * @workspace: workspace identity
 * Return: Zero or -1/errno; never invoked implicitly by other APIs.
 */
RNS_API_EXPORT int rns_del(const char *workspace);
/**
 * rns_del_corrupt - explicitly discard an offline area's damaged STOP history
 * @workspace: workspace identity
 *
 * Requires native management authority, an initialized runtime, and an area
 * that is not live. This does not restore files or fall back to ordinary DEL.
 * Retry an unfinished discard explicitly with the same workspace and API.
 * Return: Zero on confirmed deletion, otherwise -1/errno.
 */
RNS_API_EXPORT int rns_del_corrupt(const char *workspace);

#ifdef __cplusplus
}
#endif
#endif
