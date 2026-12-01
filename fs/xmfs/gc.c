// SPDX-License-Identifier: GPL-2.0-only
#include "xmfs_i.h"
#include <linux/dcache.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/cacheflush.h>
#include <linux/pagemap.h>
#include <linux/vmalloc.h>

/*
 * xmfs_mark_page_dead()/xmfs_mark_page_live() update the live_page_count
 * of the data trunk that owns data_offset. Accounting is owned by the
 * node whose pool holds that page (Phase 3: each node has its own pool).
 * xmfs_addr_is_local() gates the update; non-owners return immediately.
 * The owner maps the page via its own sbi->kaddr, so plain load/store is
 * enough - no remote CAS.
 *
 * Callers: the allocating node may mark live/dead directly on publish.
 * A replaying node may call these only when the extent is local to it
 * (same gate). See design/phase1/page_liveness_ownership.md (D7) and
 * design/phase3/memory_pool.md.
 */
void xmfs_mark_page_dead(struct xmfs_sb_info *sbi, unsigned long data_offset)
{
	struct xmfs_data_trunk_header *header;
	unsigned long trunk_offset, trunk_index, off;

	if (!xmfs_addr_is_local(sbi, data_offset))
		return;
	off = xmfs_addr_offset(data_offset);
	if (off == 0 || off < sbi->data_area_offset)
		return;

	trunk_offset = off & ~(sbi->trunk_size - 1);
	if (trunk_offset < sbi->data_area_offset)
		return;
	trunk_index = xmfs_trunk_index(sbi, trunk_offset);

	header = xmfs_trunk_header(sbi, trunk_index);
	if (header->magic != XMFS_DATA_TRUNK_MAGIC)
		return;
	atomic_long_dec_if_positive(&header->live_page_count);
}
EXPORT_SYMBOL(xmfs_mark_page_dead);

void xmfs_maybe_seal_trunk(struct xmfs_sb_info *sbi, unsigned long data_offset,
			   unsigned long version)
{
	struct xmfs_data_trunk_header *hdr;
	unsigned long trunk_off, trunk_idx;

	if (!xmfs_addr_is_local(sbi, data_offset))
		return;
	data_offset = xmfs_addr_offset(data_offset);
	if (data_offset == 0 || data_offset < sbi->data_area_offset)
		return;

	trunk_off = data_offset & ~(sbi->trunk_size - 1);
	if (trunk_off < sbi->data_area_offset)
		return;
	trunk_idx = xmfs_trunk_index(sbi, trunk_off);
	hdr = xmfs_trunk_header(sbi, trunk_idx);
	if (hdr->magic != XMFS_DATA_TRUNK_MAGIC)
		return;
	if (hdr->total_page_count < XMFS_TRUNK_DATA_PAGES)
		return;
	if (version > hdr->last_modify_version)
		hdr->last_modify_version = version;
}

void xmfs_pending_grant_add(struct xmfs_sb_info *sbi,
			    struct xmfs_rw_msg *grant)
{
	struct xmfs_pending_grant *pg;

	if (!grant || grant->type != MSG_RW_GRANT ||
	    grant->log_trunk_addr == 0 || grant->log_slot_count <= 0)
		return;

	pg = kzalloc(sizeof(*pg), GFP_ATOMIC);
	if (!pg)
		return;

	pg->ops = grant->ops;
	pg->i_ino = grant->i_ino;
	pg->log_trunk_addr = grant->log_trunk_addr;
	pg->log_slot_start = grant->log_slot_start;
	pg->log_slot_count = grant->log_slot_count;
	pg->extent_count = grant->extent_count;
	memcpy(pg->extents, grant->extents, sizeof(pg->extents));
	pg->size = grant->size;
	pg->version = grant->version;
	spin_lock(&sbi->pending_grant_lock);
	list_add_tail(&pg->list, &sbi->pending_grants);
	spin_unlock(&sbi->pending_grant_lock);
}

void xmfs_pending_grant_remove(struct xmfs_sb_info *sbi,
			       unsigned long log_trunk_addr, int slot)
{
	struct xmfs_pending_grant *pg, *tmp;
	int e, i;
	bool all_done;

	spin_lock(&sbi->pending_grant_lock);
	list_for_each_entry_safe(pg, tmp, &sbi->pending_grants, list) {
		if (pg->log_trunk_addr != log_trunk_addr)
			continue;
		if (slot < pg->log_slot_start ||
		    slot >= pg->log_slot_start + pg->log_slot_count)
			continue;
		e = slot - pg->log_slot_start;
		if (e >= 0 && e < BITS_PER_LONG)
			pg->slots_done |= 1UL << e;
		all_done = true;
		for (i = 0; i < pg->log_slot_count; i++) {
			if (!(pg->slots_done & (1UL << i))) {
				all_done = false;
				break;
			}
		}
		if (all_done) {
			list_del(&pg->list);
			kfree(pg);
		}
		break;
	}
	spin_unlock(&sbi->pending_grant_lock);
}

static void xmfs_fill_abort_log(struct xmfs_log *xm_log,
				struct xmfs_pending_grant *pg, int slot)
{
	int e = slot - pg->log_slot_start;

	memset(xm_log, 0, sizeof(*xm_log));
	xm_log->ops = XMFS_ABORT;
	xm_log->i_ino = pg->i_ino;
	xm_log->writer_id = 0;
	xm_log->version = pg->version + e;
	if (e >= 0 && e < pg->extent_count) {
		xm_log->data_offset = pg->extents[e].addr;
		xm_log->end_index = pg->extents[e].pages;
	}
}

bool xmfs_host_fill_empty_slot(struct xmfs_sb_info *sbi,
			       unsigned long log_trunk_addr, int slot,
			       unsigned long fallback_version)
{
	struct xmfs_pending_grant *pg, *found = NULL;
	struct xmfs_pending_grant local = {};
	struct xmfs_log xm_log = {};
	unsigned long log_off;
	int e, i, err;
	bool all_done;
	bool have_grant = false;

	if (sbi->id != 0)
		return false;

	spin_lock(&sbi->pending_grant_lock);
	list_for_each_entry(pg, &sbi->pending_grants, list) {
		if (pg->log_trunk_addr != log_trunk_addr)
			continue;
		if (slot < pg->log_slot_start ||
		    slot >= pg->log_slot_start + pg->log_slot_count)
			continue;
		local = *pg;
		have_grant = true;
		break;
	}
	spin_unlock(&sbi->pending_grant_lock);

	if (have_grant) {
		e = slot - local.log_slot_start;
		if (local.ops == XMFS_UPDATE) {
			/*
			 * Keep reserved data pages. total_page_count already
			 * went up at grant; live_page_count never did.
			 */
			xmfs_fill_abort_log(&xm_log, &local, slot);
		} else if (local.ops == XMFS_DELETE ||
			   local.ops == XMFS_SETATTR) {
			memset(&xm_log, 0, sizeof(xm_log));
			xm_log.ops = local.ops;
			xm_log.i_ino = local.i_ino;
			xm_log.size = local.size;
			xm_log.version = local.version + e;
			xm_log.writer_id = 0;
		} else {
			xmfs_fill_abort_log(&xm_log, &local, slot);
		}
	} else {
		/*
		 * Remount / grant already dropped, but the reserved slot is
		 * still empty. Synthesize ABORT so replay can pass the hole.
		 */
		xm_log.ops = XMFS_ABORT;
		xm_log.writer_id = 0;
		xm_log.version = fallback_version ? fallback_version : 1;
	}

	log_off = log_trunk_addr + offsetof(struct xmfs_log_trunk, log[0]) +
		  slot * sizeof(xm_log);
	err = xmfs_data_write(sbi, log_off, &xm_log, sizeof(xm_log));
	if (err)
		return false;

	if (have_grant) {
		spin_lock(&sbi->pending_grant_lock);
		list_for_each_entry(pg, &sbi->pending_grants, list) {
			if (pg->log_trunk_addr != log_trunk_addr)
				continue;
			if (slot < pg->log_slot_start ||
			    slot >= pg->log_slot_start + pg->log_slot_count)
				continue;
			found = pg;
			break;
		}
		if (found) {
			e = slot - found->log_slot_start;
			if (e >= 0 && e < BITS_PER_LONG)
				found->slots_done |= 1UL << e;
			all_done = true;
			for (i = 0; i < found->log_slot_count; i++) {
				if (!(found->slots_done & (1UL << i))) {
					all_done = false;
					break;
				}
			}
			if (all_done) {
				list_del(&found->list);
				kfree(found);
			}
		}
		spin_unlock(&sbi->pending_grant_lock);
	}

	return true;
}

void xmfs_mark_page_live(struct xmfs_sb_info *sbi, unsigned long data_offset)
{
	struct xmfs_data_trunk_header *header;
	unsigned long trunk_offset, trunk_index, off;

	if (!xmfs_addr_is_local(sbi, data_offset))
		return;
	off = xmfs_addr_offset(data_offset);
	if (off == 0 || off < sbi->data_area_offset)
		return;

	trunk_offset = off & ~(sbi->trunk_size - 1);
	if (trunk_offset < sbi->data_area_offset)
		return;
	trunk_index = xmfs_trunk_index(sbi, trunk_offset);

	header = xmfs_trunk_header(sbi, trunk_index);
	if (header->magic != XMFS_DATA_TRUNK_MAGIC)
		return;
	atomic_long_inc(&header->live_page_count);
}
EXPORT_SYMBOL(xmfs_mark_page_live);

int xmfs_quiesce_wait(struct xmfs_sb_info *sbi)
{
	int ret;

	ret = wait_event_interruptible(sbi->gc_ctl.wait,
				       !READ_ONCE(sbi->gc_ctl.gc_running));

	if (ret)
		return ret;

	return 0;
}
EXPORT_SYMBOL(xmfs_quiesce_wait);

long xmfs_find_free_slot(struct xmfs_sb_index *xmsi, struct xmfs_sb_info *sbi)
{
	unsigned long limit = min(XMFS_BITMAP_CAPACITY, sbi->max_chunk);
	unsigned long i;

	if (xmsi->count < limit)
		return xmsi->count;

	for (i = 0; i < xmsi->count && i < limit; i++) {
		if (xmsi->bitmap[i] == 'u')
			return i;
	}

	return -1;
}

long xmfs_alloc_and_mark_slot(struct xmfs_sb_index *xmsi,
			      struct xmfs_sb_info *sbi, char type)
{
	unsigned long limit = min_t(unsigned long, XMFS_BITMAP_CAPACITY,
				     sbi->max_chunk);
	unsigned long i, c, used;
	long slot = -1;
	bool reused = false;

	/*
	 * One pool, many nodes. A private scan of bitmap[] races: two
	 * mounts both see 'u' or the same count and write the same trunk.
	 * Claim with cmpxchg so Host and Slave each get a distinct slot.
	 */
	for (i = 0; i < limit; i++) {
		if (cmpxchg((u8 *)&xmsi->bitmap[i], (u8)'u', (u8)type) ==
		    (u8)'u') {
			slot = i;
			reused = true;
			break;
		}
	}
	if (slot < 0) {
		do {
			c = READ_ONCE(xmsi->count);
			if (c >= limit)
				return -1;
		} while (cmpxchg(&xmsi->count, c, c + 1) != c);
		slot = c;
		WRITE_ONCE(xmsi->bitmap[slot], type);
	}
	if (reused)
		memset(sbi->kaddr + sbi->data_area_offset +
			       slot * sbi->trunk_size,
		       0, sbi->trunk_size);
	if (type == 'd') {
		struct xmfs_data_trunk_header *hdr;

		hdr = xmfs_trunk_header(sbi, slot);
		if (hdr) {
			hdr->magic = XMFS_DATA_TRUNK_MAGIC;
			hdr->last_modify_version = 0;
			atomic_long_set(&hdr->live_page_count, 0);
		}
	}
	do {
		used = READ_ONCE(xmsi->used_trunk_count);
	} while (cmpxchg(&xmsi->used_trunk_count, used, used + 1) != used);
	return slot;
}

static void write_log_entry_fields(struct xmfs_log_trunk *xmlt,
				   struct xmfs_log *xm_log, unsigned long ino,
				   unsigned long version, int slot,
				   size_t namelen)
{
	xmlt->log[slot].index = xm_log->index;
	xmlt->log[slot].end_index = xm_log->end_index;
	xmlt->log[slot].ops = xm_log->ops;
	xmlt->log[slot].data_offset = xm_log->data_offset;
	xmlt->log[slot].mode = xm_log->mode;
	xmlt->log[slot].size = xm_log->size;
	xmlt->log[slot].i_ino = ino;
	xmlt->log[slot].offset = xm_log->offset;
	xmlt->log[slot].version = version;
	xmlt->log[slot].writer_id = xm_log->writer_id;

	if (xm_log->ops != XMFS_UPDATE) {
		memcpy(xmlt->log[slot].name, xm_log->name, namelen);
		xmlt->log[slot].name[namelen] = '\0';
		xmlt->log[slot].p_ino = xm_log->p_ino;
	}
}

/*
 * Replay starts at log_start and follows next_trunk. A current trunk
 * that is not on that chain is invisible, so host keeps the inode size
 * and never installs shared_pages.
 */
static void xmfs_ensure_log_chain(struct xmfs_sb_info *sbi,
				  struct xmfs_sb_index *xmsi)
{
	unsigned long off;
	unsigned int guard = 0;
	struct xmfs_log_trunk *t;

	if (!xmsi->log_current)
		return;
	if (!xmsi->log_start) {
		xmsi->log_start = xmsi->log_current;
		return;
	}
	off = xmsi->log_start;
	while (off && off != xmsi->log_current && guard++ < 64) {
		t = get_log_trunk(sbi, off);
		if (!t)
			return;
		if (!t->next_trunk) {
			t->next_trunk = xmsi->log_current;
			put_log_trunk(sbi, t);
			return;
		}
		off = t->next_trunk;
		put_log_trunk(sbi, t);
	}
}

unsigned long xmfs_add_log_v3(struct xmfs_log *xm_log, struct xmfs_sb_info *sbi,
			      size_t namelen, unsigned long ino,
			      bool update_version)
{
	unsigned long version;
	struct xmfs_sb_index *xmsi;
	struct xmfs_log_trunk *xmlt;
	unsigned long addr;
	long slot;

	(void)update_version;

	down_read(&sbi->chain_rwsem);
	spin_lock(&sbi->space_lock);

	xmsi = get_xmsi(sbi);
	if (!xmsi) {
		spin_unlock(&sbi->space_lock);
		up_read(&sbi->chain_rwsem);
		return (unsigned long)-1;
	}

	/*
	 * Same source as grant-reserved UPDATE slots so create/setattr
	 * cannot reuse a version already handed out.
	 */
	version = xmsi->last_update + 1;
	xmsi->last_update = version;

	/*
	 * Only consume this record when replay is already sitting on the
	 * previous one. Jumping sbi->last_update to the tip would hide
	 * slave records that are in the log but not yet applied, and Host
	 * would keep the inode size from the table with no page mapping.
	 */
	spin_lock(&sbi->version_lock);
	if (sbi->last_update + 1 == version)
		sbi->last_update = version;
	spin_unlock(&sbi->version_lock);

	xm_log->writer_id = 0;

	if (xmsi->log_current == 0)
		xmsi->log_current = xmsi->log_start;
	if (xmsi->log_current == 0) {
		slot = xmfs_alloc_and_mark_slot(xmsi, sbi, 'l');
		if (slot < 0) {
			put_xmsi(sbi, xmsi);
			spin_unlock(&sbi->space_lock);
			up_read(&sbi->chain_rwsem);
			return (unsigned long)-1;
		}
		addr = sbi->data_area_offset + slot * sbi->trunk_size;
		xmlt = get_log_trunk(sbi, addr);
		xmlt->used = 0;
		xmlt->next_trunk = 0;
		xmlt->version_base = version;
		xmlt->version_max = 0;

		xmsi->log_start = addr;
		xmsi->log_current = addr;
	} else {
		xmlt = get_log_trunk(sbi, xmsi->log_current);
	}

	if (xmlt->used >= MAX_LOG_PER_TRUNK) {
		xmlt->version_max = version - 1;

		slot = xmfs_alloc_and_mark_slot(xmsi, sbi, 'l');
		if (slot < 0) {
			put_xmsi(sbi, xmsi);
			spin_unlock(&sbi->space_lock);
			up_read(&sbi->chain_rwsem);
			return (unsigned long)-1;
		}
		addr = sbi->data_area_offset + slot * sbi->trunk_size;
		xmlt->next_trunk = addr;
		put_log_trunk(sbi, xmlt);
		xmlt = get_log_trunk(sbi, addr);
		xmlt->used = 0;
		xmlt->next_trunk = 0;
		xmlt->version_base = version;
		xmlt->version_max = 0;
		xmsi->log_current = addr;
	}

	write_log_entry_fields(xmlt, xm_log, ino, version, xmlt->used, namelen);
	xmlt->used++;

	addr = xmsi->log_current;

	if (xm_log->ops == XMFS_UPDATE)
		xmfs_maybe_seal_trunk(sbi, xm_log->data_offset, version);
	else if (xm_log->ops == XMFS_XATTR &&
		 xm_log->data_offset >= sbi->data_area_offset)
		xmfs_maybe_seal_trunk(sbi, xm_log->data_offset, version);
	else if (xm_log->ops == XMFS_SYMLINK &&
		 xm_log->end_index >= sbi->data_area_offset)
		xmfs_maybe_seal_trunk(sbi, xm_log->end_index, version);

	xmfs_ensure_log_chain(sbi, xmsi);
	put_log_trunk(sbi, xmlt);
	put_xmsi(sbi, xmsi);
	spin_unlock(&sbi->space_lock);
	up_read(&sbi->chain_rwsem);
	/* Host log growth: refresh own counter locally (not Slave publish). */
	if (sbi->id == 0)
		xmfs_host_set_node_free_pages(sbi, 0, xmfs_local_free_pages(sbi));

	return addr + offsetof(struct xmfs_log_trunk, log[0]) +
	       (xmlt->used - 1) * sizeof(struct xmfs_log);
}

static void gc_tail_compact(struct xmfs_sb_index *xmsi)
{
	while (xmsi->count > 0 && xmsi->count <= XMFS_BITMAP_CAPACITY &&
	       xmsi->bitmap[xmsi->count - 1] == 'u')
		xmsi->count--;
}

static unsigned long gc_reclaim_log_trunks(struct xmfs_sb_info *sbi,
					   unsigned long safe_version)
{
	struct xmfs_sb_index *xmsi;
	struct xmfs_log_trunk *xmlt;
	unsigned long trunk_offset;
	unsigned long next_trunk_offset;
	unsigned long max_ver_reclaimed = 0;
	unsigned long reclaimed = 0;
	unsigned long first_surviving_trunk = 0;

	xmsi = get_xmsi(sbi);
	if (!xmsi)
		return 0;
	if (safe_version == 0) {
		put_xmsi(sbi, xmsi);
		return 0;
	}

	trunk_offset = xmsi->log_start;

	while (trunk_offset != 0) {
		xmlt = get_log_trunk(sbi, trunk_offset);
		if (!xmlt)
			break;

		/*
		 * version_max stays 0 until the trunk is sealed. That is
		 * not "older than every reader": the records are still the
		 * only copy, and the host replay cursor may not have
		 * reached them yet.
		 */
		if (xmlt->version_max == 0 ||
		    xmlt->version_max > safe_version) {
			if (first_surviving_trunk == 0)
				first_surviving_trunk = trunk_offset;
			put_log_trunk(sbi, xmlt);
			break;
		}

		if (xmlt->version_max > max_ver_reclaimed)
			max_ver_reclaimed = xmlt->version_max;

		next_trunk_offset = xmlt->next_trunk;
		put_log_trunk(sbi, xmlt);

		spin_lock(&sbi->space_lock);
		unsigned long idx = (trunk_offset - sbi->data_area_offset) /
				    sbi->trunk_size;

		memset(sbi->kaddr + trunk_offset, 0, sbi->trunk_size);
		if (idx < XMFS_BITMAP_CAPACITY)
			xmsi->bitmap[idx] = 'u';
		if (xmsi->used_trunk_count > 0)
			xmsi->used_trunk_count--;
		sbi->full = false;
		spin_unlock(&sbi->space_lock);
		reclaimed++;

		trunk_offset = next_trunk_offset;
	}

	if (first_surviving_trunk != 0)
		xmsi->log_start = first_surviving_trunk;
	xmfs_info(sbi->sb, "gc log ends, gc to %ld, release %ld",
		  first_surviving_trunk, reclaimed);
	spin_lock(&sbi->space_lock);
	while (xmsi->count > 0 && xmsi->count <= XMFS_BITMAP_CAPACITY &&
	       xmsi->bitmap[xmsi->count - 1] == 'u')
		xmsi->count--;
	spin_unlock(&sbi->space_lock);

	put_xmsi(sbi, xmsi);
	if (reclaimed)
		xmfs_publish_local_free_pages(sbi);
	return max_ver_reclaimed;
}

static void gc_scan_data_trunks(struct xmfs_sb_info *sbi,
				unsigned long safe_version)
{
	struct xmfs_sb_index *xmsi;
	struct xmfs_data_trunk_header *header;
	unsigned long trunk_offset;
	unsigned long trunk_index;
	unsigned long batch_count = 0;
	unsigned long skip_partial = 0, skip_live = 0, skip_ver = 0;
	unsigned long skip_magic = 0, scanned = 0;

	xmsi = get_xmsi(sbi);
	if (!xmsi)
		return;

	for (trunk_index = sbi->gc_ctl.gc_cursor;
	     trunk_index <
	     sbi->max_chunk /*&& batch_count < sbi->gc_ctl.gc_batch*/;
	     trunk_index++) {
		if (trunk_index < XMFS_BITMAP_CAPACITY &&
		    xmsi->bitmap[trunk_index] != 'd')
			continue;

		scanned++;
		trunk_offset = sbi->data_area_offset +
			       trunk_index * sbi->trunk_size;
		header = xmfs_trunk_header(sbi, trunk_index);
		if (header->magic != XMFS_DATA_TRUNK_MAGIC) {
			skip_magic++;
			continue;
		}

		if (header->total_page_count < XMFS_TRUNK_DATA_PAGES) {
			skip_partial++;
			continue;
		}
		if (atomic_long_read(&header->live_page_count) > 0) {
			skip_live++;
			continue;
		}
		/*
		 * last_modify_version==0: trunk was never sealed (Slave own-
		 * UPDATE used to skip maybe_seal). Still reclaim if fully
		 * dead; otherwise wait until version is covered by safe.
		 */
		if (header->last_modify_version &&
		    header->last_modify_version > safe_version) {
			skip_ver++;
			continue;
		}

		xmfs_info(sbi->sb,
			  "gc: reclaiming data trunk[%lu] live_pages=%ld ver=%lu",
			  trunk_index,
			  atomic_long_read(&header->live_page_count),
			  header->last_modify_version);
		spin_lock(&sbi->space_lock);
		memset(sbi->kaddr + trunk_offset, 0, sbi->trunk_size);
		/*
		 * The trunk itself no longer carries a header (D6, option
		 * B); its entry lives in HEADER_TABLE and must be reset
		 * explicitly so a stale magic/version doesn't survive until
		 * the slot is reused.
		 */
		memset(header, 0, sizeof(*header));
		/*
		 * Drop the occupancy count before publishing 'u'. A Slave
		 * claims with cmpxchg(u -> d) and then increments the count;
		 * the other order lets that claim observe a count that was
		 * never decremented.
		 */
		if (xmsi->used_trunk_count > 0) {
			unsigned long used = READ_ONCE(xmsi->used_trunk_count);

			if (used)
				cmpxchg(&xmsi->used_trunk_count, used,
					used - 1);
		}
		if (trunk_index < XMFS_BITMAP_CAPACITY)
			WRITE_ONCE(xmsi->bitmap[trunk_index], 'u');
		sbi->full = false;
		batch_count++;
		spin_unlock(&sbi->space_lock);
	}

	spin_lock(&sbi->space_lock);
	sbi->gc_ctl.gc_cursor = trunk_index;
	if (sbi->gc_ctl.gc_cursor >= sbi->max_chunk)
		sbi->gc_ctl.gc_cursor = 0;
	gc_tail_compact(xmsi);
	spin_unlock(&sbi->space_lock);

	put_xmsi(sbi, xmsi);
	if (scanned)
		xmfs_info(sbi->sb,
			  "gc data: scanned=%lu reclaimed=%lu skip(partial=%lu live=%lu ver=%lu magic=%lu) safe=%lu",
			  scanned, batch_count, skip_partial, skip_live,
			  skip_ver, skip_magic, safe_version);
	if (batch_count)
		xmfs_publish_local_free_pages(sbi);
}

static unsigned long gc_compute_safe_version(struct xmfs_sb_info *sbi);

static void gc_scan_local_data_trunks(struct xmfs_sb_info *sbi)
{
	struct xmfs_data_trunk_header *header;
	unsigned long trunk_offset, trunk_index;
	unsigned long safe_version = gc_compute_safe_version(sbi);
	unsigned long reclaimed = 0;
	unsigned long skip_partial = 0, skip_live = 0, skip_ver = 0;
	unsigned long skip_magic = 0, scanned = 0;

	if (!sbi->local_bitmap)
		return;

	for (trunk_index = 0; trunk_index < sbi->max_chunk; trunk_index++) {
		if (sbi->local_bitmap[trunk_index] != 'd')
			continue;
		scanned++;
		trunk_offset = sbi->data_area_offset +
			       trunk_index * sbi->trunk_size;
		header = xmfs_trunk_header(sbi, trunk_index);
		if (!header || header->magic != XMFS_DATA_TRUNK_MAGIC) {
			skip_magic++;
			continue;
		}
		if (header->total_page_count < XMFS_TRUNK_DATA_PAGES) {
			skip_partial++;
			continue;
		}
		if (atomic_long_read(&header->live_page_count) > 0) {
			skip_live++;
			continue;
		}
		/*
		 * Shared-memory portions stay with the node. A full trunk
		 * whose pages are all dead can be reused by that node
		 * without waiting for every peer's replay cursor: the
		 * bytes are no longer named by an inode on the owner.
		 * URMA still waits, so a slow peer does not read a trunk
		 * this node has already given back to its private pool.
		 */
		if (sbi->mode != XMFS_SHARED_MEM_MODE &&
		    header->last_modify_version &&
		    header->last_modify_version > safe_version) {
			skip_ver++;
			continue;
		}
		spin_lock(&sbi->space_lock);
		memset(sbi->kaddr + trunk_offset, 0, sbi->trunk_size);
		memset(header, 0, sizeof(*header));
		sbi->local_bitmap[trunk_index] = 'u';
		if (sbi->local_data_current &&
		    xmfs_trunk_index(sbi, sbi->local_data_current &
					     ~(sbi->trunk_size - 1)) ==
			    trunk_index) {
			sbi->local_data_current = 0;
			sbi->local_data_count = 0;
		}
		if (sbi->local_used_trunks)
			sbi->local_used_trunks--;
		reclaimed++;
		spin_unlock(&sbi->space_lock);
	}
	if (scanned)
		xmfs_info(sbi->sb,
			  "gc local: scanned=%lu reclaimed=%lu skip(partial=%lu live=%lu ver=%lu magic=%lu) safe=%lu used=%lu",
			  scanned, reclaimed, skip_partial, skip_live,
			  skip_ver, skip_magic, safe_version,
			  sbi->local_used_trunks);
	if (reclaimed)
		xmfs_publish_local_free_pages(sbi);
}

static unsigned long gc_compute_safe_version(struct xmfs_sb_info *sbi)
{
	struct mount_msg_info *mm_info;
	unsigned long safe_version;
	int i;

	/*
	 * Slave local GC only cares about this node's replay tip. Reading
	 * Host mount_msg every cycle was spamming safe_version=… max_slave=0.
	 */
	if (sbi->id != 0)
		return sbi->last_update;

	safe_version = sbi->last_update;

	if (sbi->mode == XMFS_SHARED_MEM_MODE ||
	    sbi->mode == XMFS_HYBRID_MODE) {
		mm_info = sbi->kaddr + MOUNT_MSG_OFFSET;
	} else {
		mm_info = get_mnt_msg(sbi);
		if (!mm_info)
			return safe_version;
	}

	for (i = 1; i <= sbi->max_slave_id && i < 64; i++) {
		if (mm_info->msg[i] == 'D') {
			unsigned long sv = mm_info->slave_versions[i];

			/*
			 * 0 means the Slave has never published a tip (or
			 * the URMA write failed). Including it collapses
			 * safe_version to 0 and then every sealed trunk
			 * (last_modify_version > 0) is skipped forever —
			 * Host df stays ~100% after delete.
			 */
			if (!sv)
				continue;
			if (sv < safe_version)
				safe_version = sv;
		}
	}

	if (sbi->mode == XMFS_URMA_MODE)
		put_mnt_msg(sbi, mm_info);

	xmfs_info(sbi->sb,
		  "gc: safe_version=%lu (last_update=%lu, max_slave=%d)",
		  safe_version, sbi->last_update, sbi->max_slave_id);
	return safe_version;
}

static void xmfs_gc_run(struct xmfs_sb_info *sbi)
{
	unsigned long safe_version;
	struct mount_msg_info *mm_info;
#ifdef CONFIG_XMFS_FS_URMA
	struct xmfs_rw_msg req;
#endif
	bool all_caught_up = true;
	int i;

	if (sbi->id != 0)
		return;

	xmfs_replay_new_entries(sbi, NULL, -1);

	spin_lock(&sbi->gc_ctl.gc_lock);
	if (sbi->gc_ctl.gc_running) {
		spin_unlock(&sbi->gc_ctl.gc_lock);
		return;
	}
	WRITE_ONCE(sbi->gc_ctl.gc_running, true);
	spin_unlock(&sbi->gc_ctl.gc_lock);

	safe_version = gc_compute_safe_version(sbi);

	mm_info = get_mnt_msg(sbi);

	if (mm_info) {
#ifdef CONFIG_XMFS_FS_URMA
		for (i = 1; i < 16; i++) {
			if (!sbi->urma_cfg.send_tjettys[i])
				continue;
			req.ops = XMFS_GC;
			req.status = 2;
			xmfs_send_request(sbi, &req, NULL, i);
		}
#endif
		all_caught_up = true;
		for (i = 1; i <= sbi->max_slave_id && i < 64; i++) {
			unsigned long sv;

			if (mm_info->msg[i] != 'D')
				continue;
			sv = mm_info->slave_versions[i];
			/* Same as safe_version: 0 means "never reported". */
			if (!sv)
				continue;
			if (sv < safe_version) {
				all_caught_up = false;
				break;
			}
		}

		if (!all_caught_up) {
			xmfs_info(sbi->sb,
				  "gc: waiting for slaves to catch up to version %lu",
				  safe_version);
			schedule_timeout_interruptible(10 * HZ);
			mm_info = get_mnt_msg(sbi);
			if (mm_info) {
				all_caught_up = true;
				for (i = 1; i <= sbi->max_slave_id && i < 64;
				     i++) {
					unsigned long sv;

					if (mm_info->msg[i] != 'D')
						continue;
					sv = mm_info->slave_versions[i];
					if (!sv)
						continue;
					if (sv < safe_version) {
						all_caught_up = false;
						break;
					}
				}
				put_mnt_msg(sbi, mm_info);
			}
		}
	}

	down_write(&sbi->chain_rwsem);
	if (all_caught_up) {
#ifdef CONFIG_XMFS_FS_URMA
		for (i = 1; i < 16; i++) {
			if (!sbi->urma_cfg.send_tjettys[i])
				continue;
			req.ops = XMFS_GC;
			req.status = 1;
			xmfs_send_request(sbi, &req, NULL, i);
		}
#endif
		gc_reclaim_log_trunks(sbi, safe_version);
#ifdef CONFIG_XMFS_FS_URMA
		for (i = 1; i < 16; i++) {
			if (!sbi->urma_cfg.send_tjettys[i])
				continue;
			req.ops = XMFS_GC;
			req.status = 0;
			xmfs_send_request(sbi, &req, NULL, i);
		}
#endif
	}
	gc_scan_data_trunks(sbi, safe_version);
	up_write(&sbi->chain_rwsem);

	spin_lock(&sbi->gc_ctl.gc_lock);
	WRITE_ONCE(sbi->gc_ctl.gc_running, false);
	wake_up_all(&sbi->gc_ctl.wait);
	spin_unlock(&sbi->gc_ctl.gc_lock);
}

int xmfs_gc_main(struct xmfs_sb_info *sbi)
{
	xmfs_gc_run(sbi);
	return 0;
}

int xmfs_gc_thread_fn(void *data)
{
	struct xmfs_sb_info *sbi = data;
	struct xmfs_sb_index *xmsi;
	unsigned long interval;

	interval = sbi->gc_interval ? sbi->gc_interval :
				      XMFS_GC_INTERVAL_DEFAULT;

	while (!kthread_should_stop()) {
		bool slice_busy = false;

		xmsi = get_xmsi(sbi);
		/*
		 * Shared memory splits the device into per-node portions.
		 * used_trunk_count only tracks log trunks, so the 80% mark
		 * of the whole device never trips after a node fills its
		 * own portion. Reclaim inside that portion instead.
		 */
		if (sbi->mode == XMFS_SHARED_MEM_MODE && sbi->local_bitmap &&
		    sbi->slice_nr &&
		    (sbi->full ||
		     sbi->local_used_trunks >= sbi->slice_nr * 80 / 100))
			slice_busy = true;
		if (slice_busy) {
			gc_scan_local_data_trunks(sbi);
			if (sbi->local_used_trunks < sbi->slice_nr)
				sbi->full = false;
		} else if (xmsi &&
			   (xmsi->used_trunk_count >=
				    sbi->max_chunk * 80 / 100 ||
			    sbi->full)) {
			xmfs_gc_run(sbi);
		}
		if (xmsi)
			put_xmsi(sbi, xmsi);
		schedule_timeout_interruptible(interval * HZ);
	}

	return 0;
}

int xmfs_gc_thread_slave_fn(void *data)
{
	struct xmfs_sb_info *sbi = data;
	unsigned long interval;

	interval = sbi->gc_interval ? sbi->gc_interval :
				      XMFS_GC_INTERVAL_DEFAULT;

	while (!kthread_should_stop()) {
		if (sbi->gc_ctl.need_replay) {
			xmfs_info(sbi->sb, "gc need to replay");
			xmfs_replay_new_entries(sbi, NULL, -1);
			xmfs_info(sbi->sb, "gc need to replay done");
			sbi->gc_ctl.need_replay = false;
		}
		if (sbi->local_bitmap &&
		    (sbi->local_used_trunks >=
			     (sbi->slice_nr ? sbi->slice_nr : sbi->max_chunk) *
				     80 / 100 ||
		     sbi->full)) {
			WRITE_ONCE(sbi->gc_ctl.gc_running, true);
			gc_scan_local_data_trunks(sbi);
			if (!sbi->slice_nr ||
			    sbi->local_used_trunks < sbi->slice_nr)
				sbi->full = false;
			WRITE_ONCE(sbi->gc_ctl.gc_running, false);
			wake_up_all(&sbi->gc_ctl.wait);
		}
		schedule_timeout_interruptible(interval * HZ);
	}

	return 0;
}

/*
 * Append a freshly allocated [addr, addr + pages * PAGE_SIZE) run to
 * result->extents[]. If it happens to start exactly where the previous
 * extent ends, grow the previous extent in place instead of consuming a
 * new slot. Since trunk headers moved out of the data area into
 * HEADER_TABLE (see design/phase1/header_table.md, D6), two trunks with
 * adjacent slot numbers are byte-contiguous, so this actually merges
 * extents when allocation happens to hand out consecutive slots.
 */
static void xmfs_extent_add(struct xmfs_data_reserve_result *result,
			    unsigned long addr, unsigned long pages, u32 node_id)
{
	if (result->extent_count > 0) {
		struct xmfs_data_extent *prev =
			&result->extents[result->extent_count - 1];

		if (prev->node_id == node_id &&
		    prev->addr + prev->pages * PAGE_SIZE == addr) {
			prev->pages += pages;
			return;
		}
	}

	result->extents[result->extent_count].addr = addr;
	result->extents[result->extent_count].pages = pages;
	result->extents[result->extent_count].node_id = node_id;
	result->extent_count++;
}

static long xmfs_alloc_local_slot(struct xmfs_sb_info *sbi);

/*
 * Allocate from this node's portion. Caller holds space_lock.
 * No sleeping: the mailbox thread calls this with the lock held.
 */
static int xmfs_slice_reserve_locked(struct xmfs_sb_info *sbi,
				     unsigned long page_count,
				     struct xmfs_data_reserve_result *result)
{
	unsigned long data_current, data_count, remaining, use;
	unsigned long requested = page_count;
	unsigned long allocated = 0;
	struct xmfs_data_trunk_header *hdr;
	long slot;

	memset(result, 0, sizeof(*result));
	data_current = sbi->local_data_current;
	data_count = sbi->local_data_count;
	remaining = XMFS_TRUNK_DATA_PAGES - data_count;

	if (data_current && remaining) {
		use = min(page_count, remaining);
		hdr = xmfs_trunk_header(sbi, xmfs_trunk_index(sbi,
				data_current & ~(sbi->trunk_size - 1)));
		xmfs_extent_add(result, data_current, use, sbi->id);
		sbi->local_data_current = data_current + use * PAGE_SIZE;
		sbi->local_data_count = data_count + use;
		if (hdr)
			hdr->total_page_count = data_count + use;
		page_count -= use;
		allocated += use;
	}

	while (page_count && result->extent_count < XMFS_MAX_DATA_EXTENTS) {
		slot = xmfs_alloc_local_slot(sbi);
		if (slot < 0)
			break;
		data_current = sbi->data_area_offset + slot * sbi->trunk_size;
		hdr = xmfs_trunk_header(sbi, slot);
		if (hdr) {
			hdr->magic = XMFS_DATA_TRUNK_MAGIC;
			hdr->last_modify_version = 0;
			atomic_long_set(&hdr->live_page_count, 0);
		}
		use = min_t(unsigned long, page_count, XMFS_TRUNK_DATA_PAGES);
		xmfs_extent_add(result, data_current, use, sbi->id);
		if (hdr)
			hdr->total_page_count = use;
		if (use < XMFS_TRUNK_DATA_PAGES) {
			sbi->local_data_current = data_current +
						  use * PAGE_SIZE;
			sbi->local_data_count = use;
		} else {
			sbi->local_data_current = 0;
			sbi->local_data_count = XMFS_TRUNK_DATA_PAGES;
		}
		page_count -= use;
		allocated += use;
	}

	if (!allocated)
		return -ENOSPC;
	result->allocated_pages = allocated;
	result->remaining_pages = requested - allocated;
	return 0;
}

/*
 * Reserve up to page_count data pages. After GC, free data trunks need not
 * be adjacent, so the result is an explicit extent list rather than a
 * "first/second segment" pair. At most XMFS_MAX_DATA_EXTENTS extents are
 * returned; if more space is needed than that, only the first
 * XMFS_MAX_DATA_EXTENTS extents worth is allocated and result->remaining_pages
 * tells the caller how many pages it still needs to request in a follow-up
 * call. See fs/xmfs/design/phase1/alloc_noncontig.md.
 */
static int xmfs_host_reserve_data_space(struct xmfs_sb_info *sbi,
					unsigned long page_count,
					struct xmfs_data_reserve_result *result)
{
	struct xmfs_sb_index *xmsi;
	unsigned long data_current, data_count;
	long slot;
	struct xmfs_data_trunk_header *hdr;
	unsigned long remaining;
	unsigned long usable;
	unsigned long requested_pages = page_count;
	unsigned long allocated_pages = 0;

	/*
	 * Shared memory is one pmem split into per-node portions. Host
	 * data comes out of Host's portion. Caller already holds
	 * space_lock; do not take it again and do not sleep.
	 */
	if (sbi->mode == XMFS_SHARED_MEM_MODE)
		return xmfs_slice_reserve_locked(sbi, page_count, result);

	xmsi = get_xmsi(sbi);
	if (!xmsi)
		return -ENOSPC;

	memset(result, 0, sizeof(*result));

	data_current = xmsi->data_current;
	data_count = xmsi->data_count;
	remaining = XMFS_TRUNK_DATA_PAGES - data_count;

	/*
	 * Fail the whole request up front if it can never be satisfied,
	 * rather than handing out a partial allocation for a write that is
	 * doomed to come back for more pages that do not exist.
	 * Use used_trunk_count (live occupancy), not bitmap high-water
	 * xmsi->count: after GC frees middle trunks, count stays high and
	 * usable would stay falsely low → ENOSPC while holes exist
	 * (128000 > 51712 style failures on the second fill).
	 */
	usable = remaining +
		 XMFS_TRUNK_DATA_PAGES *
			 (sbi->max_chunk - xmsi->used_trunk_count);
	if (usable < page_count) {
		xmfs_info(sbi->sb,
			  "try to allocate more than usable space %lu > %lu",
			  page_count, usable);
		put_xmsi(sbi, xmsi);
		return -ENOSPC;
	}

	/*
	 * Do not reject the whole request just because page_count exceeds
	 * what fits in one grant/8 extents: allocate as much as is
	 * available (capped at XMFS_MAX_DATA_EXTENTS extents below) and let
	 * the caller request the rest via result->remaining_pages.
	 */

	if (data_current != 0 && remaining > 0) {
		unsigned long use = min(page_count, remaining);
		unsigned long trunk_base = data_current &
					   ~(sbi->trunk_size - 1);
		unsigned long trunk_idx = xmfs_trunk_index(sbi, trunk_base);

		hdr = xmfs_trunk_header(sbi, trunk_idx);
		xmfs_extent_add(result, data_current, use, sbi->id);

		xmsi->data_current = data_current + use * PAGE_SIZE;
		xmsi->data_count = data_count + use;
		hdr->total_page_count = data_count + use;

		page_count -= use;
		allocated_pages += use;
	}

	while (page_count > 0 && result->extent_count < XMFS_MAX_DATA_EXTENTS) {
		unsigned long use;

		slot = xmfs_alloc_and_mark_slot(xmsi, sbi, 'd');
		if (slot < 0)
			break;
		/*
		 * Header lives in HEADER_TABLE (D6, option B), so the whole
		 * trunk is data and starts right at data_current; no page
		 * needs to be skipped for a header anymore, which is what
		 * lets xmfs_extent_add() merge this with an adjacent trunk.
		 */
		data_current = sbi->data_area_offset + slot * sbi->trunk_size;
		hdr = xmfs_trunk_header(sbi, slot);

		use = min_t(unsigned long, page_count, XMFS_TRUNK_DATA_PAGES);

		xmfs_extent_add(result, data_current, use, sbi->id);

		hdr->total_page_count = use;

		if (use < XMFS_TRUNK_DATA_PAGES) {
			xmsi->data_current = data_current + use * PAGE_SIZE;
			xmsi->data_count = use;
		} else {
			xmsi->data_current = 0;
			xmsi->data_count = XMFS_TRUNK_DATA_PAGES;
		}

		page_count -= use;
		allocated_pages += use;
	}

	put_xmsi(sbi, xmsi);

	if (allocated_pages == 0)
		return -ENOSPC;

	result->allocated_pages = allocated_pages;
	result->remaining_pages = requested_pages - allocated_pages;
	return 0;
}

unsigned long xmfs_local_free_pages(struct xmfs_sb_info *sbi)
{
	struct xmfs_sb_index *xmsi;
	unsigned long remaining = 0;
	unsigned long used;

	/*
	 * Use live occupied trunks, not bitmap high-water (xmsi->count).
	 * count only shrinks on tail compact, so freeing middle log/data
	 * trunks would leave df stuck until compact — Host looks like it
	 * is "floating" while Slave churns Host log trunks.
	 */
	if (sbi->mode == XMFS_SHARED_MEM_MODE && sbi->slice_nr) {
		if (sbi->local_data_current)
			remaining = XMFS_TRUNK_DATA_PAGES - sbi->local_data_count;
		used = sbi->local_used_trunks;
		if (used > sbi->slice_nr)
			return remaining;
		return remaining +
		       XMFS_TRUNK_DATA_PAGES * (sbi->slice_nr - used);
	}
	if (sbi->id == 0) {
		xmsi = get_xmsi(sbi);
		if (!xmsi)
			return 0;
		if (xmsi->data_current)
			remaining = XMFS_TRUNK_DATA_PAGES - xmsi->data_count;
		used = xmsi->used_trunk_count;
		put_xmsi(sbi, xmsi);
		if (used > sbi->max_chunk)
			return remaining;
		return remaining +
		       XMFS_TRUNK_DATA_PAGES * (sbi->max_chunk - used);
	}
	if (sbi->local_data_current)
		remaining = XMFS_TRUNK_DATA_PAGES - sbi->local_data_count;
	used = sbi->local_used_trunks;
	if (used > sbi->max_chunk)
		return remaining;
	return remaining + XMFS_TRUNK_DATA_PAGES * (sbi->max_chunk - used);
}

/*
 * Host-only: write one node's free-page counter into the local Host xmsi.
 * Used when Host handles a request (updates the requester) or refreshes
 * its own counter after Host-side alloc / Host GC.
 */
void xmfs_host_set_node_free_pages(struct xmfs_sb_info *sbi, int node,
				   unsigned long free_pages)
{
	struct xmfs_sb_index *xmsi;

	if (!sbi || sbi->id != 0 || node < 0 || node >= XMFS_MAX_NODES)
		return;
	xmsi = (struct xmfs_sb_index *)(sbi->kaddr + SB_OFFSET);
	WRITE_ONCE(xmsi->node_free_pages[node], free_pages);
}

/*
 * After local GC only:
 *   Host — refresh node_free_pages[0] in local xmsi
 *   Slave — one URMA WRITE of its free pages into Host xmsi
 * Allocation paths must not call this; Host updates counters when it
 * receives the request.
 */
int xmfs_publish_local_free_pages(struct xmfs_sb_info *sbi)
{
	unsigned long free_pages;
	unsigned long offset;

	if (!sbi || sbi->id < 0 || sbi->id >= XMFS_MAX_NODES)
		return -EINVAL;

	free_pages = xmfs_local_free_pages(sbi);
	if (sbi->id == 0) {
		xmfs_host_set_node_free_pages(sbi, 0, free_pages);
		return 0;
	}

	offset = SB_OFFSET +
		 offsetof(struct xmfs_sb_index, node_free_pages) +
		 sbi->id * sizeof(unsigned long);
	return xmfs_pmem_write(sbi, offset, &free_pages, sizeof(free_pages));
}

bool xmfs_should_spill(struct xmfs_sb_info *sbi, unsigned long need)
{
	unsigned long free_pages = xmfs_local_free_pages(sbi);

	if (free_pages < need)
		return true;
	if (free_pages < XMFS_SPILL_THRESHOLD_PAGES)
		return true;
	return false;
}

int xmfs_claim_data_slice(struct xmfs_sb_info *sbi)
{
	struct xmfs_sb_index *xmsi;
	unsigned long c, base, left, take, i, parts, owned;
	int id;

	if (!sbi || sbi->mode != XMFS_SHARED_MEM_MODE)
		return 0;
	if (sbi->id < 0 || sbi->id >= XMFS_MAX_NODES)
		return -EINVAL;
	if (sbi->max_chunk <= XMFS_LOG_RESERVE_TRUNKS)
		return -ENOSPC;

	id = sbi->id;
	xmsi = get_xmsi(sbi);
	if (!xmsi)
		return -EIO;

	for (;;) {
		c = READ_ONCE(xmsi->slice_cursor);
		if (c == 0) {
			if (cmpxchg(&xmsi->slice_cursor, 0UL,
				    (unsigned long)XMFS_LOG_RESERVE_TRUNKS) != 0)
				continue;
			c = XMFS_LOG_RESERVE_TRUNKS;
		}
		if (c >= sbi->max_chunk) {
			put_xmsi(sbi, xmsi);
			return -ENOSPC;
		}
		left = sbi->max_chunk - c;
		owned = 0;
		for (i = 0; i < XMFS_MAX_NODES; i++) {
			if (READ_ONCE(xmsi->slice_len[i]))
				owned++;
		}
		parts = 4;
		if (owned + 1 >= parts)
			take = left;
		else
			take = left / (parts - owned);
		if (!take || take > left)
			take = left;
		if (cmpxchg(&xmsi->slice_cursor, c, c + take) == c) {
			base = c;
			break;
		}
	}

	if (!sbi->local_bitmap) {
		sbi->local_bitmap = vzalloc(sbi->max_chunk);
		if (!sbi->local_bitmap) {
			put_xmsi(sbi, xmsi);
			return -ENOMEM;
		}
	}
	memset(sbi->local_bitmap, 'x', sbi->max_chunk);
	for (i = base; i < base + take && i < sbi->max_chunk; i++) {
		u8 cur = READ_ONCE(xmsi->bitmap[i]);

		if (cur == 'u' &&
		    cmpxchg((u8 *)&xmsi->bitmap[i], (u8)'u', (u8)'s') ==
		    (u8)'u')
			sbi->local_bitmap[i] = 'u';
		else if (!cur) {
			WRITE_ONCE(xmsi->bitmap[i], (char)'s');
			sbi->local_bitmap[i] = 'u';
		}
	}
	sbi->slice_base = base;
	sbi->slice_nr = take;
	sbi->slice_off = sbi->data_area_offset + base * sbi->trunk_size;
	sbi->slice_len = take * sbi->trunk_size;
	WRITE_ONCE(xmsi->slice_off[id], sbi->slice_off);
	WRITE_ONCE(xmsi->slice_len[id], sbi->slice_len);
	sbi->members[id].node_id = id;
	sbi->members[id].flags = XMFS_POOL_LOCAL;
	sbi->members[id].data_area_offset = sbi->slice_off;
	sbi->members[id].size = sbi->slice_off + sbi->slice_len;
	sbi->members[id].kaddr = sbi->kaddr;
	put_xmsi(sbi, xmsi);
	xmfs_info(sbi->sb, "node %d owns trunks %lu + %lu at %lu",
		  id, base, take, sbi->slice_off);
	return 0;
}

static long xmfs_alloc_local_slot(struct xmfs_sb_info *sbi)
{
	unsigned long i;

	if (!sbi->local_bitmap)
		return -1;
	for (i = 0; i < sbi->max_chunk; i++) {
		if (sbi->local_bitmap[i] != 'u')
			continue;
		sbi->local_bitmap[i] = 'd';
		sbi->local_used_trunks++;
		return i;
	}
	return -1;
}

int xmfs_reserve_local_data(struct xmfs_sb_info *sbi, unsigned long page_count,
			    struct xmfs_data_reserve_result *result)
{
	int ret;

	if (sbi->id == 0 && sbi->mode != XMFS_SHARED_MEM_MODE)
		return xmfs_host_reserve_data_space(sbi, page_count, result);

	if (xmfs_quiesce_wait(sbi))
		return -EINTR;

	spin_lock(&sbi->space_lock);
	ret = xmfs_slice_reserve_locked(sbi, page_count, result);
	spin_unlock(&sbi->space_lock);
	if (ret == -ENOSPC && sbi->mode == XMFS_SHARED_MEM_MODE)
		sbi->full = true;
	return ret;
}

static unsigned long xmfs_host_reserve_log_space(struct xmfs_sb_info *sbi,
						 unsigned long ino,
						 int entry_count);

/*
 * Publish n complete log records. Bytes are stored before used and
 * last_update move, so a replay that observes the new tip never sees an
 * empty slot. Caller holds space_lock. versions are assigned here.
 */
static int xmfs_host_emit_logs(struct xmfs_sb_info *sbi, struct xmfs_log *logs,
			       int n, struct xmfs_rw_msg *grant, int slave_i)
{
	struct xmfs_log_trunk *xmlt;
	struct xmfs_sb_index *xmsi;
	unsigned long log_addr, version;
	int i;

	if (n <= 0)
		return 0;

	log_addr = xmfs_host_reserve_log_space(sbi, grant->i_ino, n);
	if (!log_addr)
		return -ENOSPC;

	xmsi = get_xmsi(sbi);
	xmlt = get_log_trunk(sbi, log_addr);
	if (!xmsi || !xmlt) {
		if (xmsi)
			put_xmsi(sbi, xmsi);
		if (xmlt)
			put_log_trunk(sbi, xmlt);
		return -EIO;
	}

	version = xmsi->last_update + 1;
	for (i = 0; i < n; i++) {
		logs[i].version = version + i;
		memcpy(&xmlt->log[xmlt->used + i], &logs[i], sizeof(logs[i]));
	}
	/* Log bytes land before last_update moves. */
	smp_wmb();
	grant->log_trunk_addr = log_addr;
	grant->log_slot_start = xmlt->used;
	grant->log_slot_count = n;
	grant->version = version;
	xmlt->used += n;
	xmsi->last_update += n;
	if (slave_i == 0) {
		spin_lock(&sbi->version_lock);
		/*
		 * This emit is the next record only when replay has already
		 * consumed everything before it. Otherwise leave the cursor
		 * so the gap, including slave UPDATEs, is applied on lookup.
		 */
		if (sbi->last_update + 1 == version)
			sbi->last_update = xmsi->last_update;
		spin_unlock(&sbi->version_lock);
	}
	put_log_trunk(sbi, xmlt);
	put_xmsi(sbi, xmsi);
	return 0;
}

static unsigned long xmfs_host_reserve_log_space(struct xmfs_sb_info *sbi,
						 unsigned long ino,
						 int entry_count)
{
	struct xmfs_sb_index *xmsi = get_xmsi(sbi);
	struct xmfs_log_trunk *xmlt;
	struct xmfs_log_trunk *old;
	unsigned long addr;
	long slot;

	if (!xmsi)
		return 0;

	if (!xmsi->log_current)
		xmsi->log_current = xmsi->log_start;
	xmlt = xmsi->log_current ? get_log_trunk(sbi, xmsi->log_current) : NULL;
	if (!xmlt || xmlt->used + entry_count > MAX_LOG_PER_TRUNK) {
		if (xmlt) {
			xmlt->version_max = xmsi->last_update;
			put_log_trunk(sbi, xmlt);
		}
		slot = xmfs_alloc_and_mark_slot(xmsi, sbi, 'l');
		if (slot < 0 || slot >= sbi->max_chunk) {
			xmfs_info(sbi->sb,
				  "cannot get a correct slot %ld, maybe space is full",
				  slot);
			put_xmsi(sbi, xmsi);
			return 0;
		}
		addr = sbi->data_area_offset + slot * sbi->trunk_size;
		xmlt = get_log_trunk(sbi, addr);
		memset(xmlt, 0, sbi->trunk_size);
		xmlt->used = 0;
		xmlt->next_trunk = 0;
		xmlt->version_base = xmsi->last_update + 1;
		xmlt->version_max = 0;
		put_log_trunk(sbi, xmlt);

		old = xmsi->log_current ?
			get_log_trunk(sbi, xmsi->log_current) : NULL;
		if (old && xmsi->log_current != addr) {
			old->next_trunk = addr;
			put_log_trunk(sbi, old);
		}
		if (!xmsi->log_start)
			xmsi->log_start = addr;
		xmsi->log_current = addr;
		sbi->log_current =
			addr + offsetof(struct xmfs_log_trunk, log[0]);
		xmlt = get_log_trunk(sbi, addr);
	}

	addr = xmsi->log_current;
	xmfs_ensure_log_chain(sbi, xmsi);
	put_log_trunk(sbi, xmlt);
	put_xmsi(sbi, xmsi);
	return addr;
}

void xmfs_host_handle_urma_request(struct xmfs_sb_info *sbi, int slave_i,
				   struct xmfs_rw_msg *req,
				   struct xmfs_rw_msg *grant)
{
	struct xmfs_data_reserve_result dr;
	struct xmfs_log xm_log = {};
	int data_err;
	int err = 0;
	int n = 0;
	unsigned int e;
	unsigned long index;
	const char *link_name;
	const char *extra;

	/*
	 * Host pool only. A URMA slave's kaddr is its own memory; the
	 * shared inode table and log are updated from the grant this
	 * function sends back, not by the slave calling in here.
	 */
	if (sbi->id != 0) {
		grant->type = MSG_RW_ERROR;
		return;
	}

	if (req->ops == XMFS_SETATTR) {
		struct iattr *attr = (struct iattr *)req->name;
		struct xmfs_inode_table *tbl;
		unsigned long ci;

		/*
		 * This runs in hard IRQ context when reached through the
		 * URMA JFC completion callback (xmfs_recv_jfc_callback() ->
		 * xmfs_host_recv(), itself invoked via an
		 * atomic_notifier_call_chain() out of a non-threaded
		 * request_irq() handler, see ubase_ceq_int_handler()); the
		 * host-local call site in xmfs_file_write_iter() is the
		 * only one in normal process context. Never call anything
		 * here that can sleep (iget5_locked()/ilookup5(), xa_*
		 * with GFP_KERNEL, etc.) - only touch raw shared-memory
		 * structures under sbi->space_lock, exactly like every
		 * other branch of this function does.
		 *
		 * A size change additionally needs a log entry so every
		 * other node's *already cached* inode reconciles
		 * shared_pages/live_page_count too (xmfs_replay_setattr(),
		 * see B3 in design/phase1/page_liveness_ownership.md §11);
		 * reserve a raw log slot for it here (xmfs_host_reserve_log_space()
		 * only touches shared memory, same as the rest of this
		 * function) and hand it back in the grant - it is the
		 * caller (Host's own xmfs_setattr(), or the Slave once it
		 * gets this grant back) that actually writes the log
		 * record's contents, in normal process context.
		 */
		spin_lock(&sbi->space_lock);
		tbl = (void *)(sbi->kaddr + INODE_TABLE_OFFSET);
		for (ci = 0; ci < tbl->count; ci++) {
			if (tbl->entries[ci].i_ino == req->i_ino) {
				if (attr->ia_valid & ATTR_SIZE)
					tbl->entries[ci].size = attr->ia_size;
				if (attr->ia_valid & ATTR_MODE)
					tbl->entries[ci].mode = attr->ia_mode;
				if (attr->ia_valid & ATTR_ATIME)
					tbl->entries[ci].atime = attr->ia_atime;
				if (attr->ia_valid & ATTR_MTIME)
					tbl->entries[ci].mtime = attr->ia_mtime;
				if (attr->ia_valid & ATTR_CTIME)
					tbl->entries[ci].ctime = attr->ia_ctime;
				xmfs_itable_note(tbl, ci);
				break;
			}
		}

		if (!(attr->ia_valid & ATTR_SIZE)) {
			spin_unlock(&sbi->space_lock);
			return;
		}

		/*
		 * Size change is fully described by the request. Write the
		 * SETATTR record before last_update moves; the caller does
		 * not come back to fill the slot.
		 */
		grant->type = MSG_RW_GRANT;
		grant->request_id = req->request_id;
		grant->slave_id = req->slave_id;
		grant->ops = req->ops;
		grant->i_ino = req->i_ino;
		grant->size = attr->ia_size;
		memset(&xm_log, 0, sizeof(xm_log));
		xm_log.ops = XMFS_SETATTR;
		xm_log.i_ino = req->i_ino;
		xm_log.size = attr->ia_size;
		xm_log.writer_id = req->slave_id;
		err = xmfs_host_emit_logs(sbi, &xm_log, 1, grant, slave_i);
		if (err) {
			spin_unlock(&sbi->space_lock);
			grant->type = MSG_RW_ERROR;
			return;
		}
		spin_unlock(&sbi->space_lock);
		xmfs_host_set_node_free_pages(sbi, 0, xmfs_local_free_pages(sbi));
		return;
	}

	grant->type = MSG_RW_GRANT;
	grant->request_id = req->request_id;
	grant->slave_id = req->slave_id;
	grant->ops = req->ops;
	spin_lock(&sbi->space_lock);
	grant->target_node = req->slave_id;
	/*
	 * Host owns xmsi->node_free_pages[]. On Slave UPDATE, record the
	 * requester's free pages here (post local prep). Host's own slot
	 * is refreshed once at the end of this handler after any Host
	 * data/log reserve — do not write node 0 twice.
	 */
	/*
	 * commit=1 reuses the same message and does not refill
	 * local_free_pages. Storing that zero wipes the counter the
	 * address request just published, and spill then skips a node
	 * that still has room.
	 */
	if (req->ops == XMFS_UPDATE && !req->commit && req->slave_id > 0 &&
	    req->slave_id < XMFS_MAX_NODES) {
		sbi->peer_free_pages[req->slave_id] = req->local_free_pages;
		xmfs_host_set_node_free_pages(sbi, req->slave_id,
					      req->local_free_pages);
	}
	if (req->data_pages > 0 && req->ops != XMFS_UPDATE) {
		data_err =
			xmfs_host_reserve_data_space(sbi, req->data_pages, &dr);
		if (data_err) {
			spin_unlock(&sbi->space_lock);
			grant->type = MSG_RW_ERROR;
			return;
		}
		grant->target_node = 0;
		grant->extent_count = dr.extent_count;
		grant->allocated_pages = dr.allocated_pages;
		grant->remaining_pages = dr.remaining_pages;
		memcpy(grant->extents, dr.extents, sizeof(grant->extents));
	} else if (req->ops == XMFS_UPDATE && req->extent_count > 0) {
		/*
		 * Slave already allocated local data and told us the exact
		 * extent list — reserve matching log slots only.
		 */
		data_err = 0;
		grant->target_node = req->slave_id;
		grant->extent_count = req->extent_count;
		grant->allocated_pages = req->allocated_pages;
		grant->remaining_pages = req->remaining_pages;
		memcpy(grant->extents, req->extents, sizeof(grant->extents));
	} else if (req->data_pages > 0 && req->spill) {
		data_err =
			xmfs_host_reserve_data_space(sbi, req->data_pages, &dr);
		if (!data_err) {
			grant->target_node = 0;
			grant->extent_count = dr.extent_count;
			grant->allocated_pages = dr.allocated_pages;
			grant->remaining_pages = dr.remaining_pages;
			memcpy(grant->extents, dr.extents,
			       sizeof(grant->extents));
		} else {
			struct xmfs_sb_index *xmsi_free;
			int t;

			data_err = 0;
			grant->extent_count = 0;
			grant->allocated_pages = 0;
			grant->remaining_pages = req->data_pages;
			grant->target_node = 0;
			xmsi_free = (void *)(sbi->kaddr + SB_OFFSET);
			for (t = 1; t < XMFS_ALLOC_NODES; t++) {
				if (t == req->slave_id)
					continue;
				if (xmsi_free->node_free_pages[t] < req->data_pages)
					continue;
				grant->target_node = t;
				break;
			}
			if (!grant->target_node) {
				spin_unlock(&sbi->space_lock);
				grant->type = MSG_RW_ERROR;
				return;
			}
		}
	} else if (req->data_pages > 0) {
		data_err = 0;
		grant->extent_count = 0;
		grant->allocated_pages = 0;
		grant->remaining_pages = req->data_pages;
		grant->target_node = req->slave_id;
	} else {
		data_err = 0;
		grant->extent_count = 0;
		grant->allocated_pages = 0;
		grant->remaining_pages = 0;
	}

	if ((req->ops == XMFS_SYMLINK || req->ops == XMFS_XATTR) &&
	    req->extent_count > 0 && grant->extent_count == 0) {
		grant->extent_count = req->extent_count;
		grant->allocated_pages = req->allocated_pages;
		grant->remaining_pages = req->remaining_pages;
		memcpy(grant->extents, req->extents, sizeof(grant->extents));
	}

	/*
	 * Address-only: the caller still has to store bytes. Do not publish
	 * a log record or move last_update. A later commit=1 request writes
	 * the record after those bytes are in place.
	 */
	if ((req->ops == XMFS_UPDATE && !req->commit) ||
	    (req->ops == XMFS_XATTR && req->data_pages > 0 && !req->commit) ||
	    (req->ops == XMFS_SYMLINK && req->data_pages > 0 && !req->commit &&
	     req->extent_count == 0)) {
		grant->log_trunk_addr = 0;
		grant->log_slot_count = 0;
		grant->i_ino = req->i_ino;
		grant->size = req->size;
		spin_unlock(&sbi->space_lock);
		xmfs_host_set_node_free_pages(sbi, 0,
					      xmfs_local_free_pages(sbi));
		return;
	}

	if (req->i_ino == 0)
		grant->assigned_ino = get_next_ino();
	else
		grant->assigned_ino = req->i_ino;

	if (req->ops == XMFS_CREATE || req->ops == XMFS_MKDIR ||
	    req->ops == XMFS_SYMLINK || req->ops == XMFS_LINK) {
		struct xmfs_inode_table *tbl =
			(void *)(sbi->kaddr + INODE_TABLE_OFFSET);
		struct timespec64 ts;
		unsigned int nlink;
		unsigned long max_entries =
			(INODE_TABLE_SIZE - 4096) /
			sizeof(struct xmfs_inode_entry);

		if (tbl->count >= max_entries) {
			spin_unlock(&sbi->space_lock);
			grant->type = MSG_RW_ERROR;
			return;
		}
		struct xmfs_inode_entry *e = &tbl->entries[tbl->count];

		memset(e, 0, sizeof(*e));
		e->i_ino = grant->assigned_ino;
		e->p_ino = req->p_ino;
		e->mode = req->mode;
		if (req->ops != XMFS_LINK)
			e->nlink = 1;
		memcpy(e->name, req->name, strnlen(req->name, 255));
		e->name[strnlen(req->name, 255)] = '\0';
		e->size = req->size;
		ktime_get_real_ts64(&ts);
		e->ctime = ts;
		e->mtime = ts;
		e->atime = ts;
		tbl->count++;
		xmfs_itable_note(tbl, tbl->count - 1);
		if (req->ops == XMFS_LINK) {
			nlink = xmfs_inode_table_sync_nlink(tbl, req->i_ino);
			if (nlink == 1)
				xmfs_warning(sbi->sb,
					     "LINK inode %lu not found in table",
					     req->i_ino);
		}
	}

	if (req->ops == XMFS_DELETE) {
		struct xmfs_inode_table *tbl =
			(void *)(sbi->kaddr + INODE_TABLE_OFFSET);

		xmfs_inode_table_remove(tbl, req->i_ino, req->p_ino,
					req->name);
		xmfs_inode_table_sync_nlink(tbl, req->i_ino);
	}

	if (req->ops == XMFS_RENAME) {
		struct xmfs_inode_table *rtbl =
			(void *)(sbi->kaddr + INODE_TABLE_OFFSET);
		const char *old_name = req->name;
		size_t old_len = strnlen(old_name, sizeof(req->name));
		size_t new_len, remain;
		const char *new_name;
		unsigned long victim_ino = 0;
		unsigned int victim_nlink = 0;
		int rerr;

		/*
		 * Slave packs old and new names as two NUL-terminated
		 * strings in req->name. The new parent ino is
		 * req->assigned_ino. grant->status returns the victim's
		 * remaining name count, or -1 when the new name was free.
		 */
		if (old_len == 0 || old_len >= sizeof(req->name) - 1) {
			spin_unlock(&sbi->space_lock);
			grant->type = MSG_RW_ERROR;
			return;
		}
		new_name = old_name + old_len + 1;
		remain = (req->name + sizeof(req->name)) - new_name;
		new_len = strnlen(new_name, remain);
		if (new_len == 0 || new_len >= remain) {
			spin_unlock(&sbi->space_lock);
			grant->type = MSG_RW_ERROR;
			return;
		}
		rerr = xmfs_inode_table_rename(rtbl, req->i_ino, req->p_ino,
					       old_name, req->assigned_ino,
					       new_name,
					       req->status & RENAME_NOREPLACE,
					       &victim_ino, &victim_nlink);
		if (rerr) {
			spin_unlock(&sbi->space_lock);
			grant->type = MSG_RW_ERROR;
			grant->status = rerr;
			return;
		}
		grant->status = victim_ino ? (int)victim_nlink : -1;
		if (victim_ino)
			grant->assigned_ino = victim_ino;
	}

	if (req->ops == XMFS_UPDATE && req->commit) {
		struct xmfs_inode_table *ctbl =
			(void *)(sbi->kaddr + INODE_TABLE_OFFSET);
		unsigned long ci;
		bool found = false;

		for (ci = 0; ci < ctbl->count; ci++) {
			if (ctbl->entries[ci].i_ino != req->i_ino)
				continue;
			ctbl->entries[ci].size = req->size;
			xmfs_itable_note(ctbl, ci);
			found = true;
			break;
		}
		if (!found)
			xmfs_warning(sbi->sb,
				     "UPDATE grant: ino %lu not in inode table (size %lld)",
				     req->i_ino, (long long)req->size);
	}

	grant->i_ino = req->i_ino;
	grant->size = req->size;

	memset(&xm_log, 0, sizeof(xm_log));
	n = 0;
	err = 0;
	index = req->file_index;
	link_name = req->name;
	extra = NULL;
	xm_log.writer_id = req->slave_id;
	xm_log.i_ino = grant->assigned_ino ? grant->assigned_ino :
					     req->i_ino;
	xm_log.p_ino = req->p_ino;
	xm_log.mode = req->mode;
	xm_log.size = req->size;

	switch (req->ops) {
	case XMFS_CREATE:
		xm_log.ops = XMFS_CREATE;
		xm_log.data_offset = ktime_get_real_seconds();
		xm_log.offset = ktime_get_real_ns() % NSEC_PER_SEC;
		if (!S_ISREG(req->mode) && !S_ISDIR(req->mode) &&
		    !S_ISLNK(req->mode)) {
			xm_log.index = 1;
			xm_log.end_index = req->file_index;
		}
		memcpy(xm_log.name, req->name, strnlen(req->name, 255));
		n = 1;
		break;
	case XMFS_MKDIR:
		xm_log.ops = XMFS_MKDIR;
		xm_log.data_offset = ktime_get_real_seconds();
		xm_log.offset = ktime_get_real_ns() % NSEC_PER_SEC;
		xm_log.size = req->size ? req->size : 4096;
		memcpy(xm_log.name, req->name, strnlen(req->name, 255));
		n = 1;
		break;
	case XMFS_LINK:
		xm_log.ops = XMFS_LINK;
		xm_log.end_index = req->i_ino;
		xm_log.i_ino = req->i_ino;
		xm_log.data_offset = ktime_get_real_seconds();
		xm_log.offset = ktime_get_real_ns() % NSEC_PER_SEC;
		memcpy(xm_log.name, req->name, strnlen(req->name, 255));
		n = 1;
		break;
	case XMFS_DELETE:
		xm_log.ops = XMFS_DELETE;
		xm_log.i_ino = req->i_ino;
		memcpy(xm_log.name, req->name, strnlen(req->name, 255));
		n = 1;
		break;
	case XMFS_XATTR:
		xm_log.ops = XMFS_XATTR;
		xm_log.i_ino = req->i_ino;
		xm_log.index = req->size;
		xm_log.size = req->mode;
		memcpy(xm_log.name, req->name, strnlen(req->name, 255));
		xm_log.end_index = strnlen(xm_log.name, 255);
		if (grant->extent_count > 0)
			xm_log.data_offset = grant->extents[0].addr;
		n = 1;
		break;
	case XMFS_UPDATE: {
		int slot0 = -1;
		unsigned long ver0 = 0;

		if (!grant->extent_count) {
			err = -EINVAL;
			break;
		}
		for (e = 0; e < grant->extent_count; e++) {
			struct xmfs_log one = {};

			one.ops = XMFS_UPDATE;
			one.i_ino = req->i_ino;
			one.writer_id = req->slave_id;
			one.index = index;
			one.end_index = index + grant->extents[e].pages;
			one.data_offset = xmfs_pack_addr(
				grant->extents[e].node_id,
				grant->extents[e].addr);
			one.size = req->size;
			index = one.end_index;
			err = xmfs_host_emit_logs(sbi, &one, 1, grant,
						 slave_i);
			if (err)
				break;
			if (slot0 < 0) {
				slot0 = grant->log_slot_start;
				ver0 = grant->version;
			}
		}
		if (!err && slot0 >= 0) {
			grant->log_slot_start = slot0;
			grant->log_slot_count = grant->extent_count;
			grant->version = ver0;
		}
		n = 0;
		break;
	}
	case XMFS_SYMLINK:
		xm_log.ops = XMFS_SYMLINK;
		xm_log.data_offset = ktime_get_real_seconds();
		memcpy(xm_log.name, link_name,
		       strnlen(link_name, 255));
		err = xmfs_host_emit_logs(sbi, &xm_log, 1, grant,
					  slave_i);
		if (!err) {
			struct xmfs_log xm_log1 = {};
			size_t link_len = strnlen(link_name, 255);

			extra = link_name + link_len + 1;
			xm_log1.ops = XMFS_SYMLINK;
			xm_log1.i_ino = grant->assigned_ino;
			xm_log1.p_ino = req->p_ino;
			xm_log1.writer_id = req->slave_id;
			if (grant->extent_count > 0) {
				xm_log1.index = req->size + 1;
				xm_log1.end_index = xmfs_pack_addr(
					grant->extents[0].node_id,
					grant->extents[0].addr);
			} else if (extra < req->name + sizeof(req->name)) {
				/*
				 * end_index 0 means the target is
				 * inline in name[]. index must be
				 * non-zero or readers skip the record.
				 */
				xm_log1.index = req->size ? req->size : 1;
				xm_log1.end_index = 0;
				memcpy(xm_log1.name, extra,
				       strnlen(extra, 255));
			}
			err = xmfs_host_emit_logs(sbi, &xm_log1, 1,
						  grant, slave_i);
			/*
			 * First record's slot is log_slot_start - 1
			 * after the second emit advanced it. Callers
			 * that read the target use slot_start of the
			 * second record. Keep the second slot.
			 */
		}
		n = 0;
		break;
	case XMFS_RENAME: {
		struct xmfs_log xm_log1 = {};
		size_t old_len = strnlen(req->name, 255);
		const char *new_name = req->name + old_len + 1;

		xm_log.ops = XMFS_RENAME;
		xm_log.i_ino = req->i_ino;
		xm_log.p_ino = req->p_ino;
		xm_log.end_index = -1;
		memcpy(xm_log.name, req->name, old_len);
		err = xmfs_host_emit_logs(sbi, &xm_log, 1, grant,
					  slave_i);
		if (err)
			break;
		xm_log1.ops = XMFS_RENAME;
		xm_log1.i_ino = req->i_ino;
		xm_log1.p_ino = req->assigned_ino;
		xm_log1.writer_id = req->slave_id;
		memcpy(xm_log1.name, new_name, strnlen(new_name, 255));
		err = xmfs_host_emit_logs(sbi, &xm_log1, 1, grant,
					  slave_i);
		n = 0;
		break;
	}
	default:
		n = 0;
		break;
	}
	if (n == 1)
		err = xmfs_host_emit_logs(sbi, &xm_log, 1, grant,
					  slave_i);
	if (err) {
		spin_unlock(&sbi->space_lock);
		grant->type = MSG_RW_ERROR;
		return;
	}

	spin_unlock(&sbi->space_lock);
	xmfs_host_set_node_free_pages(sbi, 0, xmfs_local_free_pages(sbi));
}
