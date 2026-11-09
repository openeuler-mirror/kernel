/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _RNS_PERSIST_H
#define _RNS_PERSIST_H

#include "rns_cr.h"
#include <linux/gfp_types.h>

struct file;
struct rns_persist_area;
struct rns_log_index;
struct rns_restore_storage;

u64 rns_persist_workspace_bytes(void);
u64 rns_persist_handoff_bytes(void);
struct rns_log_ref *rns_persist_ref_prepare(gfp_t gfp);
struct rns_log_index *rns_persist_index_prepare(gfp_t gfp);
void rns_persist_ref_cancel(struct rns_log_ref *ref);
void rns_persist_index_cancel(struct rns_log_index *index);
void rns_persist_reclaim_begin(struct rns_log_ref **ref, struct rns_log_index **index);
void rns_persist_reclaim_end(void);
struct rns_restore_storage *
rns_persist_restore_prepare(const struct rns_restore_selection *selection,
			    size_t chains, size_t tasks);
void rns_persist_restore_free(struct rns_restore_storage *storage);

/* A reader pins the area, not every file or an obsolete directory version. */
struct rns_manifest_header {
	u64 event_highwater, order_highwater;
};

struct rns_persist_reader {
	struct rns_log_index *owner;
	struct rns_area *area;
	const struct rns_manifest_header *header;
	u64 chain_id, event_id;
	bool chain_bound;
};

struct rns_event_cursor {
	loff_t chain_position, event_position, next_chain_position;
	u64 chain_id;
	bool opened, done;
};

struct rns_manifest_event {
	struct rns_catalog_event event;
	u64 config_id;
};

struct rns_manifest_record {
	u64 chain_id, event_id, order, offset, length, payload_length, generation;
	u64 previous;
};

int rns_persist_init(void);
void rns_persist_quiesce(void);
void rns_persist_fini(void);
int rns_persist_check_root(struct file *root);
struct rns_persist_area *rns_persist_area_alloc(struct file *root, u64 id, kuid_t owner);
void rns_persist_area_free(struct rns_persist_area *store);
bool rns_persist_history_admitted(struct rns_area *area);
struct rns_log_index *rns_persist_index_area(struct rns_area *area);
struct rns_log_index *rns_persist_index_current(struct rns_log_ref *ref);
struct rns_log_index *rns_persist_index_open(const struct rns_persist_reader *reader,
					     struct rns_area *area, u64 event_id);
const struct rns_persist_reader *rns_persist_index_reader(struct rns_log_index *index);
void rns_persist_index_discard(struct rns_log_index *index, bool reserved);
void rns_persist_index_put(struct rns_log_index *index);
int rns_persist_event_next(const struct rns_persist_reader *reader, const u64 *chain_id,
			   struct rns_event_cursor *cursor, struct rns_manifest_event *event);
int rns_persist_event_read(const struct rns_persist_reader *reader,
			   u64 chain_id, u64 event_id,
			   struct rns_manifest_event *event);
int rns_persist_visit_event(const struct rns_persist_reader *reader, u64 event_id,
			    int (*visit)(void *, const struct rns_catalog_event *,
					 struct rns_exclusions **),
			    void *context);
int rns_persist_chain_info(const struct rns_persist_reader *reader, u64 chain_id,
			   struct rns_rebuild_info *info);
/* index is a physical block number; zero starts at the committed tail. */
int rns_persist_record_next(const struct rns_persist_reader *reader, u64 event_id, bool reverse,
			    u64 *index, struct rns_manifest_record *record);
int rns_persist_visit_record(const struct rns_persist_reader *reader, struct rns_area *area,
			     u64 index,
			     int (*visit)(void *, const struct rns_log_view *,
					  struct rns_log_ref **, struct rns_trash_ref **),
			     void *context);
int rns_persist_directory_resolve(struct rns_log_index *index,
				  const struct rns_file_identity *original,
				  struct rns_file_identity *identity);
/* Build removed-directory evidence once, before decoding the selected stream. */
int rns_persist_prepare_directories(struct rns_log_index *index);
#endif
