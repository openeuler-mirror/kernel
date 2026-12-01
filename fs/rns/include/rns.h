/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef RNS_UAPI_H
#define RNS_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define RNS_DEV_PATH "/dev/rns"
#define RNS_IOC_MAGIC 0x52
#define RNS_ABI_VERSION 1
#define RNS_TURN_LABEL_MAX 256
#define RNS_EXCL_MAX 16
#define RNS_EXCL_BYTES_MAX 8192
#define RNS_MOUNT_PATH_MAX 4095 /* Linux PATH_MAX minus the terminating NUL */
#define RNS_LIST_MAX 1024U
/* Keep one-shot task and stop reports bounded like a LIST page. */
#define RNS_REPORT_MAX RNS_LIST_MAX
#define RNS_LIST_AREA 0U
#define RNS_LIST_SESSION 1U
#define RNS_CREATE_BIND_AREA 1U
#define RNS_ATTACH_SEED_SIBLINGS 1U
#define RNS_DETACH_SIBLINGS 1U
#define RNS_RESTORE_SESSION_ONLY 1U
#define RNS_CONFIG_MAX_BYTES 65536U

/**
 * enum rns_setup_action - management operation within SETUP
 * @RNS_SETUP_CONFIG: prepare one immutable configuration and claim management
 * @RNS_SETUP_MAP: install the shared attribution map
 * @RNS_SETUP_READY: validate all required facilities before opening admission
 * @RNS_SETUP_QUERY: query state without taking management ownership
 * @RNS_SETUP_ADOPT: verify and reclaim an orphaned runtime generation
 */
enum rns_setup_action {
	RNS_SETUP_CONFIG = 1,
	RNS_SETUP_MAP,
	RNS_SETUP_READY,
	RNS_SETUP_QUERY,
	RNS_SETUP_ADOPT,
};

/**
 * enum rns_state - controller state reported by SETUP
 * @RNS_STATE_EMPTY: no prepared configuration
 * @RNS_STATE_CONFIGURED: configuration held, admission remains closed
 * @RNS_STATE_READY: all required facilities available for managed work
 */
enum rns_state {
	RNS_STATE_EMPTY,
	RNS_STATE_CONFIGURED,
	RNS_STATE_READY,
};

#define RNS_RUNTIME_OWNER 1U
#define RNS_RUNTIME_STARTED 2U

/**
 * enum rns_log_level - configured diagnostic verbosity
 * @RNS_LOG_ERROR: errors only
 * @RNS_LOG_WARNING: errors and warnings
 * @RNS_LOG_INFO: normal operational messages
 * @RNS_LOG_DEBUG: development diagnostics
 */
enum rns_log_level {
	RNS_LOG_ERROR,
	RNS_LOG_WARNING,
	RNS_LOG_INFO,
	RNS_LOG_DEBUG,
};

/**
 * struct rns_config - complete immutable configuration without nested pointers
 * @version: RNS_ABI_VERSION
 * @bytes: total bytes including this header and all string data
 * @memory_limit_mb: same value as the SETUP transport field
 * @log_level: enum rns_log_level
 * @storage_bytes: absolute storage path size, including its terminating NUL
 * @group_bytes: device group size including NUL; an empty name is root-only
 * @excl_count: number of absolute exclusion strings, at most RNS_EXCL_MAX
 * @excl_bytes: packed bytes including NULs, at most RNS_EXCL_BYTES_MAX
 * @reserved: must be zero
 * @data: storage path, group name, then packed exclusions; no trailing bytes
 */
struct rns_config {
	__u32 version, bytes;
	__u64 memory_limit_mb;
	__u32 log_level, storage_bytes, group_bytes, excl_count, excl_bytes;
	__u32 reserved;
	__u8 data[];
};

/**
 * struct rns_mount - one CREATE mount record
 * @dev: kernel device number represented as a fixed-width integer
 * @mount_id: mountinfo identity used when validating the submitted path
 * @path_ptr: user address of the absolute mount path
 * @path_len: 1 to RNS_MOUNT_PATH_MAX bytes, excluding the terminating NUL
 * @reserved: must be zero
 */
struct rns_mount {
	__u64 dev, mount_id;
	__aligned_u64 path_ptr;
	__u32 path_len, reserved;
};

/**
 * struct rns_create - prepare an area and chain without attaching a task
 * @area_id: external history area identity
 * @chain_id: chain identity within the area
 * @main_pid: lifecycle task in the caller's PID namespace; zero is current
 * @flags: RNS_CREATE_BIND_AREA or zero
 * @excl_count: number of explicitly supplied exclusion prefixes
 * @excl_bytes: total packed prefix bytes, including each terminating NUL
 * @excl_ptr: user address of the packed exclusion prefixes
 * @workspace_fd: workspace directory fd; any negative value skips preparation
 * @mounts_count: number of struct rns_mount records
 * @remap_from: external area identity to map when BIND_AREA is set
 * @mounts_ptr: user address of the mount array
 * @reserved: must be zero
 */
struct rns_create {
	__u64 area_id, chain_id;
	__s32 main_pid;
	__u32 flags, excl_count, excl_bytes;
	__aligned_u64 excl_ptr;
	__s32 workspace_fd;
	__u32 mounts_count;
	__u64 remap_from;
	__aligned_u64 mounts_ptr;
	__u64 reserved;
};

/**
 * struct rns_attach - attach a task or its existing thread group
 * @area_id: external area identity
 * @chain_id: existing chain identity
 * @target_tid: caller-visible TID; zero is current
 * @flags: RNS_ATTACH_SEED_SIBLINGS or zero
 * @event_id: zero follows the current event; nonzero fixes the event
 */
struct rns_attach {
	__u64 area_id, chain_id;
	__s32 target_tid;
	__u32 flags;
	__u64 event_id;
};

/**
 * struct rns_detach - remove task attribution without deleting history
 * @target_tid: caller-visible TID; zero is current
 * @flags: RNS_DETACH_SIBLINGS or zero
 */
struct rns_detach {
	__s32 target_tid;
	__u32 flags;
};

/**
 * struct rns_cur_event - query the current open event
 * @area_id: external area identity
 * @chain_id: existing chain identity
 * @event_id_out: current event, or zero if no event is open
 */
struct rns_cur_event {
	__u64 area_id, chain_id, event_id_out;
};

/**
 * struct rns_ckpt_stats - counters for the sealed event
 * @ops_captured: completed operation records
 * @bytes_logged: recorded preimage bytes
 * @started_ns: event start timestamp
 * @ended_ns: event seal timestamp
 */
struct rns_ckpt_stats {
	__u64 ops_captured, bytes_logged, started_ns, ended_ns;
};

/**
 * struct rns_ckpt - seal the current event and prepare the next event
 * @area_id: external area identity
 * @chain_id: existing chain identity
 * @event_id_out: successfully sealed event identity
 * @stats_ptr: optional user address of struct rns_ckpt_stats
 * @label_ptr: optional user address of the event label
 * @label_len: label byte count, truncated to RNS_TURN_LABEL_MAX - 1 bytes
 * @reserved: must be zero
 */
struct rns_ckpt {
	__u64 area_id, chain_id, event_id_out;
	__aligned_u64 stats_ptr;
	__aligned_u64 label_ptr;
	__u32 label_len, reserved;
};

/**
 * enum rns_turn_state_flags - retained checkpoint conditions returned by LIST
 * @RNS_TURN_INCOMPLETE: known missing or invalid history; not safe to replay
 * @RNS_TURN_RESTORING: an identified restoration owns this retained history
 * @RNS_TURN_RESTORE_FAILED: restoration stopped with retained material/progress
 *
 * Zero means no reported condition. These flags do not consume the checkpoint.
 */
enum rns_turn_state_flags {
	RNS_TURN_INCOMPLETE = 1U << 0,
	RNS_TURN_RESTORING = 1U << 1,
	RNS_TURN_RESTORE_FAILED = 1U << 2,
};

/**
 * struct rns_turn - one retained checkpoint including unfinished restores
 * @event_id: stable event identity
 * @ended_ns: event seal timestamp
 * @chain_id: owning chain identity
 * @label_len: label bytes before the terminating NUL
 * @state: bitwise combination of enum rns_turn_state_flags
 * @label: completely initialized NUL-terminated label
 */
struct rns_turn {
	__u64 event_id, ended_ns, chain_id;
	__u32 label_len, state;
	char label[RNS_TURN_LABEL_MAX];
};

/**
 * struct rns_list - enumerate retained checkpoints
 * @area_id: external area identity
 * @entries_ptr: user address of an output array of struct rns_turn
 * @max: array capacity, clipped to RNS_LIST_MAX; zero only queries the total
 * @chain_id: exact session when scope is RNS_LIST_SESSION
 * @version: zero for a first page; returned original view token for continuation
 * @offset: number of earlier entries in this view
 * @next_offset: next page position
 * @count: output-only complete 64-bit selected-scope count
 * @before_ns: opaque directory continuation cookie; return unchanged on the next page
 * @before_order: opaque entry cookie paired with before_ns
 * @written: initialized entries in this page
 * @scope: RNS_LIST_AREA or RNS_LIST_SESSION
 * @response_valid: zero on input; one in a complete response
 */
struct rns_list {
	__u64 area_id;
	__aligned_u64 entries_ptr;
	__u64 chain_id, version, offset, next_offset, count;
	__u64 before_ns, before_order;
	__u32 max, written, scope, response_valid;
};

/**
 * struct rns_task_entry - one terminated registered process
 * @event_id: fixed event associated with the process
 * @tgid: process ID visible to the caller, zero for a reloaded historical report
 * @reserved: must be zero on output
 * @comm: completely initialized task command name
 */
struct rns_task_entry {
	__u64 event_id;
	__u32 tgid;
	char comm[16];
	__u32 reserved;
};

/**
 * enum rns_restore_action - explicit request handling within RESTORE
 * @RNS_RESTORE_START: start a request, or return its existing result
 * @RNS_RESTORE_QUERY: read the phase and result without executing effects
 * @RNS_RESTORE_CONTINUE: continue the existing request and fixed plan
 */
enum rns_restore_action {
	RNS_RESTORE_START = 1,
	RNS_RESTORE_QUERY,
	RNS_RESTORE_CONTINUE,
};

/**
 * enum rns_restore_phase - retained progress, independent of the last error
 * @RNS_RESTORE_DRAIN: admission closed; termination or final selection pending
 * @RNS_RESTORE_REPLAY: inverse plan fixed; completed steps will not repeat
 * @RNS_RESTORE_COMMIT: inverse effects complete; history confirmation pending
 * @RNS_RESTORE_DONE: history consumed and new capture events published
 */
enum rns_restore_phase {
	RNS_RESTORE_DRAIN = 1,
	RNS_RESTORE_REPLAY,
	RNS_RESTORE_COMMIT,
	RNS_RESTORE_DONE,
};

/**
 * enum rns_restore_target - mutually exclusive target encoding
 * @RNS_RESTORE_TURNS: use a positive turns_back count on the selected chain
 * @RNS_RESTORE_EVENT: use target_event_id, including explicit zero for all
 */
enum rns_restore_target {
	RNS_RESTORE_TURNS = 1,
	RNS_RESTORE_EVENT,
};

/**
 * struct rns_restore - identify, query or continue one fixed restore request
 * @area_id: external area identity
 * @chain_id: target chain identity
 * @request_id: nonzero caller-generated 128-bit request identity
 * @target_event_id: event target when target_kind is RNS_RESTORE_EVENT
 * @event_id_out: surviving event identity after complete recovery
 * @killed_buf_ptr: optional user address of an array of struct rns_task_entry
 * @killed_buf_cap: report capacity, at most RNS_REPORT_MAX entries
 * @killed_count: total terminated tasks; zero when no report was requested
 * @overlap_count: reported overlapping operations
 * @unrestored_count: remaining operation records
 * @turns_back: positive count when target_kind is RNS_RESTORE_TURNS
 * @flags: RNS_RESTORE_SESSION_ONLY or zero
 * @action: enum rns_restore_action encoded as a fixed-width integer
 * @target_kind: enum rns_restore_target encoded as a fixed-width integer
 * @phase: current phase reported by M4
 * @error: retained operation error, separate from result-copy failure
 * @reserved: must be zero
 * @valid_fields: zero on input; reliable output groups, using SDK bit positions
 */
struct rns_restore {
	__u64 area_id, chain_id;
	__u64 request_id[2];
	__u64 target_event_id, event_id_out;
	__aligned_u64 killed_buf_ptr;
	__u32 killed_buf_cap, killed_count, overlap_count, unrestored_count;
	__u32 turns_back, flags, action, target_kind, phase;
	__s32 error;
	__u64 reserved;
	__u64 valid_fields;
};

/**
 * struct rns_exit - inactivate a chain while retaining valid history
 * @area_id: external area identity
 * @chain_id: chain identity
 * @flags: must be zero
 * @reserved: must be zero
 */
struct rns_exit {
	__u64 area_id, chain_id;
	__u32 flags, reserved;
};

/**
 * struct rns_del - explicitly discard an area under management authorization
 * @area_id: external area identity
 * @flags: RNS_DEL_CORRUPT for a verified stopped, unloaded area; otherwise zero
 * @reserved: must be zero
 */
struct rns_del {
	__u64 area_id;
	__u32 flags, reserved;
};

#define RNS_DEL_CORRUPT (1U << 0)

/**
 * struct rns_setup - manager operation and immutable configuration transfer
 * @action: enum rns_setup_action
 * @flags: must be zero
 * @seed_map_fd: HASH map fd for MAP; original ADOPT fd or -1 if its pin is gone;
 *	ignored for other actions
 * @storage_root_fd: trusted storage directory fd for configuration
 * @memory_limit_mb: CKPT reference threshold, not a capture memory hard limit
 * @config_ptr: user address of the complete versioned configuration snapshot
 * @config_bytes: snapshot byte count
 * @links_count: number of required BPF link descriptors
 * @links_ptr: user address of the BPF link descriptor array; ADOPT uses -1 for
 *	a pin that is gone while preserving the complete required-link count
 * @generation_out: current manager generation
 * @state_out: current controller readiness state
 * @reserved: must be zero
 * @expected_generation: required nonzero retained generation for ADOPT;
 *	optional consistency guard for QUERY; zero for other actions
 * @runtime_flags: output RNS_RUNTIME_OWNER/STARTED; zero on input
 * @response_valid: one only in a complete response; zero on input
 */
struct rns_setup {
	__u32 action, flags;
	__s32 seed_map_fd, storage_root_fd;
	__u64 memory_limit_mb;
	__aligned_u64 config_ptr;
	__u32 config_bytes, links_count;
	__aligned_u64 links_ptr;
	__u64 generation_out;
	__u32 state_out, reserved;
	__u64 expected_generation;
	__u32 runtime_flags, response_valid;
};

/**
 * struct rns_stop_area - one area result for normal stopping
 * @area_id: external area identity
 * @state: committed, failed or not yet processed
 * @error: area-specific error
 */
struct rns_stop_area {
	__u64 area_id;
	__u32 state;
	__s32 error;
};

/**
 * enum rns_stop_action - explicit actions for one manager generation
 * @RNS_STOP_REQUEST: request or explicitly resume normal stopping
 * @RNS_STOP_QUERY: read retained stop status without executing effects
 * @RNS_STOP_CANCEL: request cancellation after required state preparation
 */
enum rns_stop_action {
	RNS_STOP_REQUEST = 1,
	RNS_STOP_QUERY,
	RNS_STOP_CANCEL,
};

/**
 * enum rns_stop_state - retained normal-stop progress
 * @RNS_STOP_NOT_STARTED: complete capture resources admit managed operations
 * @RNS_STOP_DRAINING: admission closed; admitted producers are draining
 * @RNS_STOP_SAVING: histories are sealed and complete directories are saving
 * @RNS_STOP_SAVED: every area committed and runtime references were returned
 * @RNS_STOP_FAILED: last action failed; admission and required resources retained
 */
enum rns_stop_state {
	RNS_STOP_NOT_STARTED,
	RNS_STOP_DRAINING,
	RNS_STOP_SAVING,
	RNS_STOP_SAVED,
	RNS_STOP_FAILED,
};

#define RNS_STOP_AREA_PENDING 0U
#define RNS_STOP_AREA_COMMITTED 1U
#define RNS_STOP_AREA_FAILED 2U

/**
 * struct rns_save_and_stop - manage a normal stop without deleting history
 * @action: request stop, query status or request cancellation
 * @flags: must be zero
 * @generation: expected manager generation
 * @areas_ptr: optional output array of struct rns_stop_area
 * @areas_cap: report capacity, at most RNS_REPORT_MAX entries; processing is
 *	independent
 * @areas_count: total affected areas
 * @state_out: current stop stage
 * @error_out: retained stop error
 * @reserved: must be zero
 * @response_valid: one for a complete result group; zero on input
 * @response_reserved: must be zero
 */
struct rns_save_and_stop {
	__u32 action, flags;
	__u64 generation;
	__aligned_u64 areas_ptr;
	__u32 areas_cap, areas_count, state_out;
	__s32 error_out;
	__u64 reserved;
	__u32 response_valid, response_reserved;
};

#define RNS_CREATE _IOW(RNS_IOC_MAGIC, 0x01, struct rns_create)
#define RNS_ATTACH _IOW(RNS_IOC_MAGIC, 0x02, struct rns_attach)
#define RNS_DETACH _IOW(RNS_IOC_MAGIC, 0x03, struct rns_detach)
#define RNS_CUREVENT _IOWR(RNS_IOC_MAGIC, 0x04, struct rns_cur_event)
#define RNS_CKPT _IOWR(RNS_IOC_MAGIC, 0x05, struct rns_ckpt)
#define RNS_LIST _IOWR(RNS_IOC_MAGIC, 0x06, struct rns_list)
#define RNS_RESTORE _IOWR(RNS_IOC_MAGIC, 0x07, struct rns_restore)
#define RNS_EXIT _IOW(RNS_IOC_MAGIC, 0x08, struct rns_exit)
#define RNS_DEL _IOW(RNS_IOC_MAGIC, 0x09, struct rns_del)
#define RNS_SETUP _IOWR(RNS_IOC_MAGIC, 0x0a, struct rns_setup)
#define RNS_SAVE_AND_STOP _IOWR(RNS_IOC_MAGIC, 0x0b, struct rns_save_and_stop)

#endif /* RNS_UAPI_H */
