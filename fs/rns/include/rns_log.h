/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_LOG_H
#define _RNS_LOG_H

#include <linux/types.h>

struct rns_area;
struct pid;
struct rns_restore;
struct rns_restore_selection;
struct rns_log_ref;
struct rns_log_item;
struct rns_catalog;
struct rns_catalog_info;
struct rns_catalog_request;
struct rns_catalog_killed;
struct rns_catalog_event;
struct rns_log_index;
struct rns_task_entry;
struct rns_restore_result;

/**
 * struct rns_log_completion - borrowed completed-request export
 * @saved: prospective DONE receipt; confirmed only after disk commit
 * @event_highwater: current global event allocator high-water mark
 * @order_highwater: current global ordering high-water mark
 * @context: exclusively executing M4 request
 * @member: read original resident event IDs, one per call
 * @chain: read a termination chain's original ID and history baseline
 * @killed: read one original observation and transfer an owned PID reference
 * @confirmed_generation: optional output assigned only after full consumption commit
 *
 * The member and chain callbacks receive indices within their snapshot counts.
 * The killed callback returns one row, zero at end, or errno. The callbacks
 * read retained memory without acquiring history control or changing the
 * held request. M5 enumerates selected cold rounds from its own directory. All
 * references remain borrowed through the synchronous commit call, except each
 * successful killed callback transfers its PID reference to M5. M5 releases
 * those references on commit failure or final receipt teardown; they never
 * enter the persistent format.
 */
struct rns_log_completion {
	const struct rns_catalog_request *saved;
	u64 event_highwater, order_highwater;
	void *context;
	void (*member)(void *context, u64 index, u64 *identity);
	void (*chain)(void *context, u64 index, u64 *identity, u64 *baseline);
	u64 *confirmed_generation;
	int (*killed)(void *context, u64 index, struct rns_catalog_killed *view,
		      struct pid **pid);
};

/**
 * rns_log_open - prepare persistent admission for a private newly created area
 * @area: exclusively owned area with no published chain or bound task
 *
 * Context: Sleepable, before M2 publishes the first chain. Validates the actual
 * disk directory, loads supported STOPPED histories behind M2 admission, and
 * durably marks the area ACTIVE before publication. Loaded histories remain
 * frozen; the caller may unfreeze only after success. Reopened storage queues
 * collection of rounds an earlier session consumed but did not remove.
 * Existing ACTIVE and DISCARDED storage are rejected without changing the
 * retained evidence.
 * Unsupported dependencies and cleanup errors fail before admission.
 * Return: Zero before new work may be published, or errno without admission.
 */
int rns_log_open(struct rns_area *area);

/**
 * rns_log_discard_corrupt - explicitly discard a damaged stopped area
 * @area: private area with configured storage and original root view
 *
 * Context: CAP_SYS_ADMIN management caller; CREATE serialization held.
 * Verifies and retires owned trash before removing the persistent history.
 * Return: Zero only after cleanup is complete, or a negative errno.
 */
int rns_log_discard_corrupt(struct rns_area *area);

/**
 * rns_log_mark_active - revoke normal-stop load eligibility before new work
 * @area: held area with admission closed throughout this call
 *
 * Context: Sleepable. The caller has completed history/dependency validation
 * and publication for an existing checkpoint, or owns a newly created area.
 * This only changes the persistent state; it neither validates a whole loaded
 * area nor opens its gate. Original directory rows and segment references stay
 * intact. Call before admitting new modifications, not on each file write.
 * Return: Zero after durable ACTIVE publication, or errno. On failure the caller
 * must keep admission closed, including when publication durability is unknown.
 */
int rns_log_mark_active(struct rns_area *area);

/**
 * rns_log_stop_resolve - confirm an uncertain STOP batch before thaw
 * @area: held area with admission closed
 *
 * Context: Sleepable, outside M4 control. Uses only the existing candidate.
 * Return: Zero if no batch remains pending, or errno keeping it pending.
 */
int rns_log_stop_resolve(struct rns_area *area);

/**
 * rns_log_flush - commit a complete stopped-area directory
 * @area: held stopped parent, prevented from reopening throughout the call
 * @catalog: exclusively owned complete M4 stopped reservation for this area
 * @info: unchanged counts returned when acquiring that catalog
 * Context: Sleepable on the catalog's acquiring task, outside M4 control.
 * Return: Zero after STOPPED publication, or errno preserving source history.
 * Caller retains the catalog on every result and releases saved memory only
 * after all required areas commit. Incomplete restore requests return -EBUSY;
 * no unfinished execution state is written to disk.
 */
int rns_log_flush(struct rns_area *area, struct rns_catalog *catalog,
		  const struct rns_catalog_info *info);

/**
 * rns_log_save - confirm one record's round data and alternating commit header
 * @item: held unread M4 export with stable original fields and references
 * @stored: owned output, initialized to NULL on failure
 * Context: Sleepable outside M4 control. M5 serializes each area. M4 retains
 * resident ownership until confirmation and successful disk-cursor handoff.
 * Retries recognize the original record, including an uncertain prior commit.
 * Return: Zero with one confirmed reference, or actual errno.
 */
int rns_log_save(struct rns_log_item *item, struct rns_log_ref **stored);

/**
 * rns_log_save_event - confirm stable metadata in its original round file
 * @area: held original parent
 * @event: borrowed original metadata, configuration and exclusions
 * @confirmed: empty owned directory output; caller returns it with index_put
 * Context: Sleepable outside M4 control; the caller reserves the source event.
 * Return: Zero with an independently held round reader, or errno with no output.
 * This neither consumes history nor decides whether an event can be unloaded.
 */
int rns_log_save_event(struct rns_area *area,
		       const struct rns_catalog_event *event,
		       struct rns_log_index **confirmed);

/**
 * rns_log_restore_result - read an original completed receipt without materializing it
 * @area: held authorized original parent
 * @input: immutable request identity and selector, compared with the saved request
 * @killed: output buffer, NULL when capacity is zero
 * @capacity: caller's observation capacity; total is returned independently
 * @result: completed result output, unchanged for an absent receipt or error
 * Context: Sleepable. Uses a held directory and constant working memory.
 * Return: One for a matching completed receipt, zero if absent, or errno.
 * Only DONE receipts survive a clean stop; this never executes a restore.
 */
int rns_log_restore_result(struct rns_area *area, const struct rns_restore *input,
			   struct rns_task_entry *killed, u32 capacity,
			   struct rns_restore_result *result);

/**
 * struct rns_log_location - confirmed storage identity for one original record
 * @area: actual held parent whose committed directory owns the reference
 * @chain_id: original record chain identity
 * @event_id: original event identity
 * @order: original global completion order
 * @generation: nonzero per-round record commit generation
 * @segment: original round identity
 * @offset: encoded operation start within that round file
 * @length: nonzero encoded record extent, including its metadata
 * @payload_length: logical before-image byte count, independent of its encoding
 *
 * This is an in-kernel descriptor, never the on-disk format. A reference is
 * issued only after durable publication and pins every required storage object.
 */
struct rns_log_location {
	struct rns_area *area;
	u64 chain_id, event_id, order, generation, segment;
	u64 offset, length, payload_length;
};

/**
 * rns_log_describe - inspect one owned confirmed storage reference
 * @ref: owned reference returned by M5 after publication
 * @location: required output, cleared on failure
 * Context: Sleepable under M4 control; no I/O or callback into M4 control.
 * Return: Zero for an immutable confirmed descriptor, or errno.
 */
int rns_log_describe(const struct rns_log_ref *ref,
		     struct rns_log_location *location);

/**
 * rns_log_read - read verified logical before-image bytes through a held reference
 * @ref: owned confirmed reference, retained throughout the read
 * @offset: logical before-image offset, not a serialized file offset
 * @buffer: caller-owned kernel buffer
 * @length: exact requested bytes, nonzero and at most PAGE_SIZE
 * Context: Sleepable, outside M4 control. Validate bounds, identity and integrity
 * before returning data; zero return confirms every requested byte. A short read
 * is an error. Failure does not acknowledge bytes or authorize inverse progress.
 * Return: Zero or actual errno; absent M5 returns -EOPNOTSUPP.
 */
int rns_log_read(struct rns_log_ref *ref, u64 offset, void *buffer, size_t length);

/**
 * rns_log_put - return an owned storage reference without consuming history
 * @ref: owned reference or NULL
 * Context: Sleepable; no callback into M4 control. Final memory release is not
 * disk deletion: M5 garbage collection separately requires committed retirement.
 */
void rns_log_put(struct rns_log_ref *ref);

/**
 * rns_log_ref_discard - reserve one exclusively held owner for area deletion
 * @ref: owned record reference or NULL
 * @reserved: add an owner reservation, or return that same reservation
 * Context: Sleepable; the caller keeps the owner until both calls complete.
 * Every reservation is paired within one disposal attempt. Other owners block
 * physical deletion even when they share the same immutable descriptor.
 */
void rns_log_ref_discard(struct rns_log_ref *ref, bool reserved);

/**
 * rns_log_collect - scan a bounded slice of an area's retired log segments
 * @area: held parent with stable lifecycle ownership
 * @budget: maximum directory entries to examine, nonzero
 * @removed: confirmed removals in this call, initialized to zero
 * @done: true at scan end; a later call starts another scan
 * Context: Sleepable, outside storage control. Checks the confirmed directory
 * and all in-flight storage references before removing a framed log file.
 * Temporary files and independent resources use separate retirement paths.
 * A file whose cleanup fails is kept for a later scan, and this scan goes on.
 * Return: Zero or errno; at scan end, the first such cleanup error. Earlier
 * removals remain confirmed; on a final unlink or sync error the last file may
 * already be absent. History commit is separate.
 */
int rns_log_collect(struct rns_area *area, u32 budget, u32 *removed, bool *done);

/**
 * rns_log_restore_commit - confirm consumption of one completed inverse plan
 * @area: held parent, with the selected scope frozen and drained
 * @request: immutable original request identity and selector
 * @selection: complete held suffix and its original boundary
 * @completion: stable prospective result and original scope/report exporters
 * @storage: receipt, membership and scratch prepared before restore effects
 * Context: Sleepable under M4 history control; must not reenter that mutex.
 * M5 confirms persistent consumption and required identity/progress state.
 * Repeating the same request after an error is idempotent. Failure retains
 * recovery material and does not authorize M4 to remove public history.
 * Return: Zero after confirmation, or errno; absent M5 returns -EOPNOTSUPP.
 */
int rns_log_restore_commit(struct rns_area *area,
			   const struct rns_restore *request,
			   const struct rns_restore_selection *selection,
			   const struct rns_log_completion *completion,
			   struct rns_restore_storage *storage);

/**
 * rns_log_abort_create - undo this open's empty initial storage after CREATE fails
 * @area: exclusively owned private area whose first chain was never published
 * Context: Sleepable under CREATE serialization, without M4/storage locks.
 * Loaded storage is untouched. Only this context's initial empty ACTIVE
 * manifest can enter discard; a nonempty or uncertain manifest is retained.
 * A cleanup failure is returned to the caller, never treated as success.
 * Return: Zero for completed cleanup or no newly created manifest, or errno.
 */
int rns_log_abort_create(struct rns_area *area);

/**
 * rns_log_discard - invalidate and dispose of one area's persistent history
 * @area: held area with exclusive deletion ownership and no history users
 * @changed: false on entry; set before any irreversible storage effect
 *
 * Context: Sleepable, under M4 history control mutex, without metadata locks.
 * M5 must not call back into M4 history control. Success confirms that saved
 * history cannot be loaded again and storage disposal is complete. Failure
 * retains material needed for retry; changed=false guarantees no side effect.
 * This does not release M4 event ownership or treat teardown as deletion.
 * A bounded row batch may return -EAGAIN with changed=true; an explicit DEL
 * retry continues while admission remains closed. An uncertain round save that
 * cannot be confirmed is dropped instead of blocking disposal. Unknown files
 * are retained, and unsupported resource/rebind dependencies return -EOPNOTSUPP.
 * Return: Zero or negative errno; no failure is reported as completed disposal.
 */
int rns_log_discard(struct rns_area *area, bool *changed);

#endif /* _RNS_LOG_H */
