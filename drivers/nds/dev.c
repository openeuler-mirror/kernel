// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "p2p: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kdev_t.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/ioctl.h>
#include <linux/vmalloc.h>
#include <linux/limits.h>
#include <linux/overflow.h>
#include <linux/mutex.h>
#include <linux/percpu-refcount.h>
#include <linux/pid.h>
#include <linux/ratelimit.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <linux/wait.h>
#include <linux/ktime.h>
#ifdef CALC_CRC32
#include <linux/crc32.h>
#endif

#include <linux/blk-integrity.h>
#include <linux/blkdev.h>
#include <linux/bvec.h>
#include <linux/file.h>
#include <linux/fileattr.h>
#include <linux/magic.h>
#include <linux/pci.h>
#include <linux/pfn.h>
#include <linux/uio.h>

#include <linux/p2p_dev_uapi.h>
#include "mem.h"
#include "debugfs.h"
#include "provider.h"

#define P2P_MAX_IOV 65536U
#define P2P_MAX_IOV_SIZE (2U << 30)
#define P2P_MIN_PAGE_SIZE (4U << 10)
/* Power-of-two CQ; caps in-flight and unharvested I/O per batch. */
#define P2P_CQ_SIZE P2P_MAX_IO_NR
#define P2P_CQ_MASK (P2P_CQ_SIZE - 1)

struct p2p_pa_iov {
	u64 addr;
	u64 len;
};

struct p2p_iov_map {
	u64 aligned_addr;
	struct p2p_page_table *page_table;
	u32 page_size;
	u32 page_shift;
	u32 pa_num;
};

struct p2p_pinned_pa {
	struct p2p_iov_map *maps;
	unsigned int pinned_map_nr;
};

struct p2p_mem_region {
	u64 addr;
	u64 end;
	struct p2p_iov_map map;
	atomic_t table_refs;
	struct completion unused;
	struct list_head node;
};

/* Immutable translation snapshot. I/O may outlive the publishing fd. */
struct p2p_mem_table {
	unsigned int nr_regions;
	u32 min_page_shift;
	pid_t owner_pid;
	u64 *reg_starts;
	struct p2p_mem_region **regions;
	struct p2p_provider *provider;
	struct percpu_ref io_refs;
	struct list_head debugfs_node;
	struct work_struct release_work;
	struct rcu_head rcu;
};

struct p2p_pinned_io_mem {
	bool pinned;
	bool reg_mem;
	union {
		struct p2p_pinned_pa *pinned_pa;
		struct p2p_mem_table *mem_table;
	};
};

struct p2p_pinned_iov {
	struct p2p_pa_iov *pa_iov;
	unsigned int pa_iov_nr;
	struct p2p_pinned_io_mem pinned_mem;
};

struct p2p_io_context;

struct p2p_batch {
	/* Cached from the first buffer; later requests reuse it. */
	struct p2p_provider *provider;

	/* Accepted CQ slots not yet retired; limited to P2P_CQ_SIZE. */
	atomic_t io_cnt;

	/*
	 * AIO-style completion ring (fs/aio.c shape): the producer publishes
	 * slots and advances cq_tail under completion_lock only; the consumer
	 * reads slots and advances cq_head under the ring_lock mutex only.
	 * Neither side takes the other's lock on the hot path.
	 */
	struct p2p_io_context **cq;
	unsigned int cq_head;
	unsigned int cq_tail;
	/* Completed I/Os published to the CQ but not yet harvested. */
	atomic_t ready_events;
	/* Accepted I/Os not yet harvested, including ready_events. */
	atomic_t outstanding_events;
	/* Producer side: serializes CQ slot stores and the cq_tail / ready_events updates. */
	spinlock_t completion_lock;
	/* Serializes completion collection and final close. */
	struct mutex ring_lock;

	wait_queue_head_t wait;
	/* Serializes registered-memory updates and mem_table publication. */
	struct mutex mem_lock;
	struct pid *mem_owner_tgid;
	struct list_head mem_regions;
	unsigned int mem_region_nr;
	struct p2p_mem_table __rcu *mem_table;
};

struct p2p_io_context {
	u32 op;
	struct file *file;
	struct kiocb kiocb;
	/* One bvec for each physically contiguous run. */
	struct bio_vec *bvec;
	unsigned int bvec_nr;
	struct p2p_pinned_io_mem pinned_mem;
	u64 data_size;
	u64 user_data;
	struct completion io_done;
	/* One reference for the submitter and one for the VFS completion. */
	atomic_t io_ref;
	s64 io_res;
	struct p2p_batch *batch;
#if defined(CALC_CRC32) || defined(DUMP_CONTENT)
	struct work_struct finalize_work;
#endif
};

static dev_t dev;
static struct class *dev_class;
static struct cdev p2p_cdev;

static LIST_HEAD(p2p_mem_table_list);
static DEFINE_SPINLOCK(p2p_mem_table_list_lock);
static struct workqueue_struct *p2p_mem_wq;

static int p2p_open(struct inode *inode, struct file *file);
static int p2p_release(struct inode *inode, struct file *file);
static long p2p_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
static void p2p_release_io(struct p2p_batch *batch);
static void p2p_revoke_mem_table(struct p2p_batch *batch,
				 struct list_head *revoked);
static void p2p_destroy_mem_regions(struct list_head *revoked);
static void p2p_io_ctx_put(struct p2p_io_context *io_ctx);
static void p2p_publish_io_done(struct p2p_io_context *io_ctx);
#if defined(CALC_CRC32) || defined(DUMP_CONTENT)
static void p2p_finalize_io_work(struct work_struct *work);
#endif

static DEFINE_RATELIMIT_STATE(P2P_RATELIMIT_STATE, 5 * HZ, 20);

#define p2p_pr_err_rl(fmt, ...)						\
	do {								\
		if (__ratelimit(&P2P_RATELIMIT_STATE))			\
			pr_err(fmt, ##__VA_ARGS__);			\
	} while (0)

static const struct file_operations dev_p2p_fops = {
	.owner = THIS_MODULE,
	.open = p2p_open,
	.release = p2p_release,
	.unlocked_ioctl = p2p_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct p2p_mem_table *p2p_get_mem_table(struct p2p_batch *batch)
{
	struct p2p_mem_table *table;

	rcu_read_lock();
	for (;;) {
		table = rcu_dereference(batch->mem_table);
		if (!table || percpu_ref_tryget_live(&table->io_refs))
			break;
		/* Publication of the replacement precedes killing this table. */
		cpu_relax();
	}
	rcu_read_unlock();
	return table;
}

int p2p_debugfs_memory_show(struct seq_file *seq, void *unused)
{
	struct p2p_mem_table *table;

	rcu_read_lock();
	list_for_each_entry_rcu(table, &p2p_mem_table_list, debugfs_node) {
		unsigned int i;

		if (!percpu_ref_tryget_live(&table->io_refs))
			continue;
		seq_printf(seq, "pid=%d ranges=%u span=0x%llx-0x%llx\n",
			   table->owner_pid, table->nr_regions, table->reg_starts[0],
			   table->regions[table->nr_regions - 1]->end);
		for (i = 0; i < table->nr_regions; i++) {
			const struct p2p_mem_region *region = table->regions[i];

			seq_printf(seq, "  segment %u: va [0x%llx, 0x%llx) aligned 0x%llx page_size 0x%x\n",
				   i, region->addr, region->end, region->map.aligned_addr,
				   region->map.page_size);
		}
		percpu_ref_put(&table->io_refs);
	}
	rcu_read_unlock();
	return 0;
}

static int p2p_open(struct inode *inode, struct file *file)
{
	struct p2p_batch *batch;

	batch = kzalloc(sizeof(*batch), GFP_KERNEL);
	if (!batch)
		return -ENOMEM;

	batch->cq = kcalloc(P2P_CQ_SIZE, sizeof(*batch->cq), GFP_KERNEL);
	if (!batch->cq) {
		kfree(batch);
		return -ENOMEM;
	}

	spin_lock_init(&batch->completion_lock);
	mutex_init(&batch->ring_lock);
	init_waitqueue_head(&batch->wait);
	INIT_LIST_HEAD(&batch->mem_regions);
	mutex_init(&batch->mem_lock);
	batch->mem_owner_tgid = get_task_pid(current, PIDTYPE_TGID);
	atomic_set(&batch->io_cnt, 0);
	/* Cross the unsigned counter wrap after eight completions. */
	batch->cq_head = -8U;
	batch->cq_tail = -8U;
	atomic_set(&batch->ready_events, 0);
	atomic_set(&batch->outstanding_events, 0);
	file->private_data = batch;

	return 0;
}

static int p2p_release(struct inode *inode, struct file *file)
{
	struct p2p_batch *batch = file->private_data;
	LIST_HEAD(revoked_mems);

	/* Last close is exclusive with ioctls and fdget() on this file. */
	p2p_revoke_mem_table(batch, &revoked_mems);

	if (atomic_read(&batch->io_cnt) > 0)
		p2p_release_io(batch);

	p2p_destroy_mem_regions(&revoked_mems);
	put_pid(batch->mem_owner_tgid);

	kfree(batch->cq);
	kfree(batch);

	file->private_data = NULL;

	return 0;
}

static int p2p_pin_va_range(u64 addr, u64 size, struct p2p_iov_map *map)
{
	struct p2p_page_table *page_table = NULL;
	u64 end, get_addr, get_end, retry_end, aligned_addr, aligned_end;
	u64 page_size, page_num;
	bool retry_2m = false;
	u32 page_shift;
	int err;

	/* Start with 4 KiB alignment, independent of the host page size. */
	get_addr = round_down(addr, (u64)P2P_MIN_PAGE_SIZE);
	if (check_add_overflow(addr, size, &end) ||
	    check_add_overflow(end, (u64)P2P_MIN_PAGE_SIZE - 1, &get_end))
		return -EOVERFLOW;
	get_end = round_down(get_end, (u64)P2P_MIN_PAGE_SIZE);

	err = p2p_mem_get_pages(get_addr, get_end - get_addr, &page_table);
	/* Some A2 drivers require the query to cover whole 2 MiB HBM pages. */
	if (err == -EOPNOTSUPP &&
	    (!IS_ALIGNED(get_addr, SZ_2M) || !IS_ALIGNED(get_end, SZ_2M)) &&
	    !check_add_overflow(end, (u64)SZ_2M - 1, &retry_end)) {
		get_addr = round_down(addr, (u64)SZ_2M);
		get_end = round_down(retry_end, (u64)SZ_2M);
		retry_2m = true;
		err = p2p_mem_get_pages(get_addr, get_end - get_addr, &page_table);
	}
	if (err) {
		p2p_pr_err_rl("get page table for VA %#llx@%#llx, HAL [%#llx, %#llx): error %d\n",
			      addr, size, get_addr, get_end, err);
		return err < 0 ? err : -EIO;
	}

	page_size = page_table ? page_table->page_size : 0;
	if (!page_table || page_table->version != P2P_GET_PAGE_VERSION || !page_table->pages_info ||
	    page_size < P2P_MIN_PAGE_SIZE || page_size > U32_MAX || !is_power_of_2(page_size) ||
	    (retry_2m && page_size != SZ_2M)) {
		p2p_pr_err_rl("bad table: VA %#llx@%#llx, HAL [%#llx, %#llx): ver %u page %#llx\n",
			      addr, size, get_addr, get_end,
			      page_table ? page_table->version : 0, page_size);
		err = -EINVAL;
		goto put_pages;
	}

	/* The first PA is for the base of the returned page containing addr. */
	aligned_addr = round_down(addr, page_size);
	if (check_add_overflow(end, page_size - 1, &aligned_end)) {
		err = -EOVERFLOW;
		goto put_pages;
	}
	aligned_end = round_down(aligned_end, page_size);
	page_shift = ilog2(page_size);
	page_num = (aligned_end - aligned_addr) >> page_shift;
	if (page_num > U32_MAX || page_table->page_num != page_num) {
		p2p_pr_err_rl("VA %#llx@%#llx, HAL [%#llx, %#llx): page count %llu expected %llu\n",
			      addr, size, get_addr, get_end, page_table->page_num, page_num);
		err = -EINVAL;
		goto put_pages;
	}

	pr_debug("VA %#llx@%#llx, HAL [%#llx, %#llx): version %u page size %#llx count %llu\n",
		 addr, size, get_addr, get_end, page_table->version, page_size, page_num);

	*map = (struct p2p_iov_map) {
		.aligned_addr = aligned_addr,
		.page_table = page_table,
		.page_size = page_size,
		.page_shift = page_shift,
		.pa_num = page_num,
	};
	return 0;

put_pages:
	if (page_table)
		p2p_mem_put_pages(page_table);
	return err;
}

/*
 * Select one provider for a request or registration. The first PA needs a
 * lookup; later PAs normally need only a range check. @provider is shared by
 * all maps, so the lookup cost does not grow with the IOV count.
 */
static int p2p_check_pa_list(struct p2p_provider **provider, const struct p2p_iov_map *map)
{
	u32 i;

	for (i = 0; i < map->pa_num; i++) {
		struct p2p_provider *found;
		u64 pa = map->page_table->pages_info[i].pa;

		if (likely(*provider &&
			   p2p_provider_contains(*provider, pa, map->page_size)))
			continue;
		found = p2p_provider_find(pa, map->page_size);
		if (!found) {
			p2p_pr_err_rl("PA 0x%llx is outside every HBM window\n", pa);
			return -EFAULT;
		}
		if (*provider && found != *provider) {
			p2p_pr_err_rl("PA 0x%llx belongs to %s, not %s\n", pa,
				      pci_name(found->pdev), pci_name((*provider)->pdev));
			return -EXDEV;
		}
		*provider = found;
	}
	return 0;
}

static int p2p_bind_provider(struct p2p_batch *batch, struct p2p_provider *provider)
{
	struct p2p_provider *bound;

	/* Pointer comparison only; provider identity is already initialized. */
	bound = READ_ONCE(batch->provider);
	if (likely(bound))
		return bound == provider ? 0 : -EXDEV;
	bound = cmpxchg(&batch->provider, NULL, provider);
	return !bound || bound == provider ? 0 : -EXDEV;
}

static void p2p_put_pinned_pa(struct p2p_pinned_pa *pinned_pa)
{
	unsigned int i;

	for (i = 0; i < pinned_pa->pinned_map_nr; i++)
		p2p_mem_put_pages(pinned_pa->maps[i].page_table);

	kvfree(pinned_pa->maps);
	kfree(pinned_pa);
}

static void p2p_free_mem_table_rcu(struct rcu_head *rcu)
{
	struct p2p_mem_table *table = container_of(rcu, struct p2p_mem_table, rcu);

	percpu_ref_exit(&table->io_refs);
	kfree(table);
}

static void p2p_free_mem_table_arrays(struct p2p_mem_table *table)
{
	kvfree(table->regions);
	kvfree(table->reg_starts);
}

static void p2p_mem_table_release_work(struct work_struct *work)
{
	struct p2p_mem_table *table =
		container_of(work, struct p2p_mem_table, release_work);
	unsigned int i;

	for (i = 0; i < table->nr_regions; i++) {
		struct p2p_mem_region *region = table->regions[i];

		if (atomic_dec_and_test(&region->table_refs)) {
			pr_debug("memory range [%#llx, %#llx) is unused, waking up the waiter\n",
				 region->addr, region->end);
			complete(&region->unused);
		}
	}
	p2p_free_mem_table_arrays(table);
	call_rcu(&table->rcu, p2p_free_mem_table_rcu);
}

static void p2p_mem_table_release(struct percpu_ref *ref)
{
	struct p2p_mem_table *table = container_of(ref, struct p2p_mem_table, io_refs);

	queue_work(p2p_mem_wq, &table->release_work);
}

static struct p2p_mem_table *p2p_alloc_mem_table(struct p2p_batch *batch, unsigned int nr,
						 struct p2p_provider *provider)
{
	struct p2p_mem_table *table;
	struct p2p_mem_region *region;
	unsigned int i = 0;
	int err = -ENOMEM;

	if (!nr)
		return NULL;
	table = kzalloc(sizeof(*table), GFP_KERNEL);
	if (!table)
		return ERR_PTR(-ENOMEM);
	table->reg_starts = kvmalloc_array(nr, sizeof(*table->reg_starts), GFP_KERNEL);
	table->regions = kvmalloc_array(nr, sizeof(*table->regions), GFP_KERNEL);
	if (!table->reg_starts || !table->regions)
		goto free_table;

	INIT_WORK(&table->release_work, p2p_mem_table_release_work);
	err = percpu_ref_init(&table->io_refs, p2p_mem_table_release, 0, GFP_KERNEL);
	if (err)
		goto free_table;
	err = p2p_bind_provider(batch, provider);
	if (err) {
		percpu_ref_exit(&table->io_refs);
		goto free_table;
	}

	table->nr_regions = nr;
	table->provider = provider;
	table->owner_pid = pid_nr(batch->mem_owner_tgid);
	table->min_page_shift = U32_MAX;
	list_for_each_entry(region, &batch->mem_regions, node) {
		table->reg_starts[i] = region->addr;
		table->min_page_shift = min(table->min_page_shift, region->map.page_shift);
		table->regions[i++] = region;
		atomic_inc(&region->table_refs);
	}
	return table;

free_table:
	p2p_free_mem_table_arrays(table);
	kfree(table);
	return ERR_PTR(err);
}

static void p2p_publish_mem_table(struct p2p_batch *batch, struct p2p_mem_table *table)
{
	struct p2p_mem_table *old;

	old = rcu_dereference_protected(batch->mem_table, lockdep_is_held(&batch->mem_lock));
	spin_lock(&p2p_mem_table_list_lock);
	if (old)
		list_del_rcu(&old->debugfs_node);
	if (table)
		list_add_tail_rcu(&table->debugfs_node, &p2p_mem_table_list);
	rcu_assign_pointer(batch->mem_table, table);
	spin_unlock(&p2p_mem_table_list_lock);
	if (old)
		percpu_ref_kill(&old->io_refs);
}

static void p2p_revoke_mem_table(struct p2p_batch *batch, struct list_head *revoked)
{
	mutex_lock(&batch->mem_lock);
	p2p_publish_mem_table(batch, NULL);
	list_splice_init(&batch->mem_regions, revoked);
	batch->mem_region_nr = 0;
	mutex_unlock(&batch->mem_lock);
}

static void p2p_unpin_mem_region(struct p2p_mem_region *region)
{
	p2p_mem_put_pages(region->map.page_table);
	kfree(region);
}

static void p2p_destroy_mem_regions(struct list_head *revoked)
{
	struct p2p_mem_region *region, *next;

	list_for_each_entry_safe(region, next, revoked, node) {
		list_del(&region->node);
		pr_debug("waiting for memory range [%#llx, %#llx) to become unused\n",
			 region->addr, region->end);
		wait_for_completion(&region->unused);
		pr_debug("memory range [%#llx, %#llx) is unused\n", region->addr, region->end);
		p2p_unpin_mem_region(region);
	}
}

static struct p2p_mem_region *p2p_pin_mem_region(const struct p2p_mem_range *range,
						 struct p2p_provider **provider)
{
	struct p2p_mem_region *region;
	struct p2p_iov_map *map;
	int err;

	region = kzalloc(sizeof(*region), GFP_KERNEL);
	if (!region)
		return ERR_PTR(-ENOMEM);
	region->addr = range->addr;
	region->end = range->addr + range->size;
	atomic_set(&region->table_refs, 0);
	init_completion(&region->unused);
	map = &region->map;

	err = p2p_pin_va_range(range->addr, range->size, map);
	if (err) {
		kfree(region);
		return ERR_PTR(err);
	}
	err = p2p_check_pa_list(provider, map);
	if (err)
		goto unpin;
	return region;

unpin:
	p2p_unpin_mem_region(region);
	return ERR_PTR(err);
}

/* Move a sorted set of disjoint regions into the sorted destination. */
static void p2p_merge_mem_regions(struct list_head *dest, struct list_head *source)
{
	struct p2p_mem_region *region, *next;
	struct list_head *pos = dest->next;

	list_for_each_entry_safe(region, next, source, node) {
		while (pos != dest && list_entry(pos, struct p2p_mem_region, node)->addr <
		       region->addr)
			pos = pos->next;
		list_move_tail(&region->node, pos);
	}
}

static int p2p_mem_range_cmp(const void *a, const void *b)
{
	const struct p2p_mem_range *ra = a;
	const struct p2p_mem_range *rb = b;

	if (ra->addr < rb->addr)
		return -1;
	return ra->addr > rb->addr;
}

/* Sort ranges by VA and reject empty, overflowing, or overlapping ones. */
static int p2p_sort_mem_ranges(struct p2p_mem_range *ranges, unsigned int nr)
{
	unsigned int i;
	u64 end;

	for (i = 0; i < nr; i++) {
		if (!ranges[i].size)
			return -EINVAL;
		if (check_add_overflow(ranges[i].addr, ranges[i].size, &end))
			return -EOVERFLOW;
	}

	sort(ranges, nr, sizeof(*ranges), p2p_mem_range_cmp, NULL);
	for (i = 1; i < nr; i++) {
		if (ranges[i].addr < ranges[i - 1].addr + ranges[i - 1].size)
			return -EINVAL;
	}
	return 0;
}

static int p2p_update_mem_ranges(struct p2p_batch *batch, const struct p2p_mem_range *ranges,
				 unsigned int nr, bool add, struct list_head *removed)
{
	struct p2p_provider *provider = READ_ONCE(batch->provider);
	struct p2p_mem_region **regions;
	struct p2p_mem_table *table;
	struct list_head *head = &batch->mem_regions;
	struct list_head *pos = head->next;
	LIST_HEAD(changed);
	unsigned int total, i;
	int err = 0;

	if (batch->mem_owner_tgid != task_tgid(current))
		return -EPERM;
	if (add && batch->mem_region_nr + nr > P2P_MEM_MAX_TOTAL_RANGES)
		return -E2BIG;

	regions = kvmalloc_array(nr, sizeof(*regions), GFP_KERNEL);
	if (!regions)
		return -ENOMEM;

	/* Validate every range before pinning memory or changing the list. */
	for (i = 0; i < nr; i++) {
		struct p2p_mem_region *region = NULL;
		u64 addr = ranges[i].addr;
		u64 end = addr + ranges[i].size;

		while (pos != head) {
			region = list_entry(pos, struct p2p_mem_region, node);
			if (region->end > addr)
				break;
			pos = pos->next;
		}
		if (add) {
			if (pos != head && region->addr < end) {
				pr_err_ratelimited("register [%#llx, %#llx) overlaps [%#llx, %#llx)\n",
						   addr, end, region->addr, region->end);
				err = -EEXIST;
				goto free_regions;
			}
		} else {
			if (pos == head || region->addr != addr || region->end != end) {
				pr_err_ratelimited("unregister [%#llx, %#llx) has no matching registration\n",
						   addr, end);
				err = -EINVAL;
				goto free_regions;
			}
			regions[i] = region;
		}
	}

	if (add) {
		for (i = 0; i < nr; i++) {
			regions[i] = p2p_pin_mem_region(&ranges[i], &provider);
			if (IS_ERR(regions[i])) {
				err = PTR_ERR(regions[i]);
				goto unpin_new;
			}
			list_add_tail(&regions[i]->node, &changed);
		}
		err = p2p_provider_prepare(provider);
		if (err)
			goto unpin_new;
		p2p_merge_mem_regions(head, &changed);
		total = batch->mem_region_nr + nr;
	} else {
		for (i = 0; i < nr; i++)
			list_move_tail(&regions[i]->node, &changed);
		total = batch->mem_region_nr - nr;
	}

	table = p2p_alloc_mem_table(batch, total, provider);
	if (IS_ERR(table)) {
		err = PTR_ERR(table);
		if (add)
			goto unpin_new;
		p2p_merge_mem_regions(head, &changed);
		goto free_regions;
	}

	batch->mem_region_nr = total;
	p2p_publish_mem_table(batch, table);
	if (!add)
		list_splice_init(&changed, removed);
	goto free_regions;

unpin_new:
	while (i) {
		struct p2p_mem_region *region = regions[--i];

		list_del(&region->node);
		p2p_unpin_mem_region(region);
	}
free_regions:
	kvfree(regions);
	return err;
}

static int p2p_update_mem(struct p2p_batch *batch, void __user *arg, bool add)
{
	/* Both memory update ioctls have the same input layout. */
	struct p2p_mem_register_param param;
	struct p2p_mem_range *ranges;
	LIST_HEAD(removed);
	size_t bytes;
	int err;

	static_assert(sizeof(param) == sizeof(struct p2p_mem_unregister_param));
	if (copy_from_user(&param, arg, sizeof(param)))
		return -EFAULT;
	if (param.flags || memchr_inv(param.reserved, 0, sizeof(param.reserved)) ||
	    !param.ranges || !param.nr || param.nr > P2P_MEM_MAX_RANGES)
		return -EINVAL;

	bytes = array_size(param.nr, sizeof(*ranges));
	ranges = kvmalloc(bytes, GFP_KERNEL);
	if (!ranges)
		return -ENOMEM;
	if (copy_from_user(ranges, u64_to_user_ptr(param.ranges), bytes)) {
		err = -EFAULT;
		goto free_ranges;
	}
	err = p2p_sort_mem_ranges(ranges, param.nr);
	if (err)
		goto free_ranges;

	mutex_lock(&batch->mem_lock);
	err = p2p_update_mem_ranges(batch, ranges, param.nr, add, &removed);
	mutex_unlock(&batch->mem_lock);
	/* Other updates can proceed while the retired snapshots drain. */
	p2p_destroy_mem_regions(&removed);
free_ranges:
	kvfree(ranges);
	return err;
}

#ifdef DUMP_CONTENT
static void dump_bvec_content(const struct bio_vec *bvec)
{
	u64 pa = page_to_phys(bvec->bv_page) + bvec->bv_offset;
	unsigned int data_len = min_t(unsigned int, bvec->bv_len, SZ_8K);
	char prefix[64];
	void *addr;

	addr = ioremap(pa, data_len);
	if (!addr)
		return;

	scnprintf(prefix, sizeof(prefix), "p2p: PA 0x%llx content: ", pa);
	print_hex_dump(KERN_INFO, prefix, DUMP_PREFIX_ADDRESS, 16, 1, addr, data_len, false);

	iounmap(addr);
}
#else
static inline void dump_bvec_content(const struct bio_vec *bvec)
{
}
#endif

static int get_pa_iov(struct p2p_batch *batch,
		      const struct p2p_iov *iov, unsigned int iov_nr,
		      struct p2p_pinned_iov *result)
{
	struct p2p_provider *provider = READ_ONCE(batch->provider);
	struct p2p_pinned_pa *pinned_pa;
	struct p2p_pa_iov *new_pa_iov;
	struct p2p_iov_map *maps;
	u64 next_pa = ULLONG_MAX;
	unsigned int new_pa_iov_nr;
	unsigned int n = 0, i;
	int err;

	pinned_pa = kzalloc(sizeof(*pinned_pa), GFP_KERNEL);
	if (!pinned_pa)
		return -ENOMEM;
	pinned_pa->maps = kvcalloc(iov_nr, sizeof(*pinned_pa->maps), GFP_KERNEL);
	if (!pinned_pa->maps) {
		err = -ENOMEM;
		goto put_pinned_pa;
	}
	maps = pinned_pa->maps;

	new_pa_iov_nr = 0;
	for (i = 0; i < iov_nr; i++) {
		err = p2p_pin_va_range(iov[i].addr, iov[i].size, &maps[i]);
		if (err)
			goto put_pinned_pa;
		pinned_pa->pinned_map_nr++;

		err = p2p_check_pa_list(&provider, &maps[i]);
		if (err)
			goto put_pinned_pa;
		if (check_add_overflow(new_pa_iov_nr, maps[i].pa_num, &new_pa_iov_nr)) {
			err = -E2BIG;
			goto put_pinned_pa;
		}
	}

	new_pa_iov = kvmalloc_array(new_pa_iov_nr, sizeof(*new_pa_iov), GFP_KERNEL);
	if (!new_pa_iov) {
		err = -ENOMEM;
		goto put_pinned_pa;
	}

	for (i = 0; i < iov_nr; i++) {
		const struct p2p_iov_map *map = &maps[i];
		const struct p2p_page_info *pages = map->page_table->pages_info;
		u32 remaining = iov[i].size;
		u32 offset = iov[i].addr - map->aligned_addr;
		unsigned int j;

		for (j = 0; j < map->pa_num; j++) {
			u64 pa = pages[j].pa + offset;
			u32 len = min(remaining, map->page_size - offset);

			if (n && pa == next_pa)
				new_pa_iov[n - 1].len += len;
			else
				new_pa_iov[n++] = (struct p2p_pa_iov) { .addr = pa, .len = len };
			next_pa = pa + len;
			remaining -= len;
			offset = 0;
		}
	}

	err = p2p_provider_prepare(provider);
	if (err)
		goto free_pa_iov;
	err = p2p_bind_provider(batch, provider);
	if (err)
		goto free_pa_iov;
	*result = (struct p2p_pinned_iov) {
		.pa_iov = new_pa_iov,
		.pa_iov_nr = n,
		.pinned_mem = {
			.pinned = true,
			.pinned_pa = pinned_pa,
		},
	};
	return 0;

free_pa_iov:
	kvfree(new_pa_iov);
put_pinned_pa:
	p2p_put_pinned_pa(pinned_pa);
	return err;
}

static struct p2p_mem_table *p2p_get_mem_table_fd(int mem_fd)
{
	struct p2p_mem_table *table;
	struct fd fd;

	if (mem_fd < 0)
		return ERR_PTR(-EBADF);
	fd = fdget(mem_fd);
	if (!fd.file)
		return ERR_PTR(-EBADF);
	if (fd.file->f_op != &dev_p2p_fops) {
		table = ERR_PTR(-EINVAL);
	} else {
		table = p2p_get_mem_table(fd.file->private_data);
		if (!table)
			table = ERR_PTR(-ENOENT);
	}
	fdput(fd);
	return table;
}

/* Check the current range and its successor before the binary search. */
static unsigned int p2p_mem_find_region(const struct p2p_mem_table *table, u64 addr,
					unsigned int cursor)
{
	unsigned int first = 0;
	unsigned int count = table->nr_regions;

	if (addr >= table->reg_starts[cursor] && addr < table->regions[cursor]->end)
		return cursor;
	cursor++;
	if (cursor < count && addr >= table->reg_starts[cursor] &&
	    addr < table->regions[cursor]->end)
		return cursor;
	if (count == 1 || addr < table->reg_starts[0])
		return count;

	/* Find the last start at or below addr using conditional selection. */
	while (count > 1) {
		unsigned int half = count / 2;
		unsigned int mid = first + half;

		first = table->reg_starts[mid] <= addr ? mid : first;
		count -= half;
	}
	return addr < table->regions[first]->end ? first : table->nr_regions;
}

static int get_registered_pa_iov(struct p2p_batch *batch, int mem_fd,
				 const struct p2p_iov *iov, unsigned int iov_nr,
				 u64 data_size, struct p2p_pinned_iov *result)
{
	struct p2p_mem_table *table;
	struct p2p_pa_iov *pa_iov;
	u64 next_pa = ULLONG_MAX;
	size_t max_pa_iov;
	unsigned int cursor = 0;
	unsigned int n = 0, i;
	int err;

	table = p2p_get_mem_table_fd(mem_fd);
	if (IS_ERR(table))
		return PTR_ERR(table);
	err = p2p_bind_provider(batch, table->provider);
	if (err)
		goto put_table;

	/* Each IOV can add at most two partial pages to its whole pages. */
	max_pa_iov = (data_size >> table->min_page_shift) + 2ULL * iov_nr;
	pa_iov = kvmalloc_array(max_pa_iov, sizeof(*pa_iov), GFP_KERNEL);
	if (!pa_iov) {
		err = -ENOMEM;
		goto put_table;
	}

	for (i = 0; i < iov_nr; i++) {
		const struct p2p_mem_region *region;
		const struct p2p_iov_map *map;
		u64 addr = iov[i].addr;
		u64 offset, page_idx;
		u32 remaining = iov[i].size;
		u32 page_offset;

		cursor = p2p_mem_find_region(table, addr, cursor);
		if (cursor == table->nr_regions) {
			p2p_pr_err_rl("IOV %u VA %#llx@%#x has no registered range\n",
				      i, addr, remaining);
			goto range_error;
		}
		region = table->regions[cursor];
		if (remaining > region->end - addr) {
			p2p_pr_err_rl("IOV %u %#llx@%#x crosses registered range [%#llx, %#llx)\n",
				      i, addr, remaining, region->addr, region->end);
			goto range_error;
		}

		map = &region->map;
		offset = addr - map->aligned_addr;
		page_idx = offset >> map->page_shift;
		page_offset = offset & (map->page_size - 1);
		while (remaining) {
			u64 pa = map->page_table->pages_info[page_idx++].pa + page_offset;
			u32 len = min(remaining, map->page_size - page_offset);

			if (n && pa == next_pa)
				pa_iov[n - 1].len += len;
			else
				pa_iov[n++] = (struct p2p_pa_iov) { .addr = pa, .len = len };
			next_pa = pa + len;
			remaining -= len;
			page_offset = 0;
		}
	}

	*result = (struct p2p_pinned_iov) {
		.pa_iov = pa_iov,
		.pa_iov_nr = n,
		.pinned_mem = {
			.pinned = true,
			.reg_mem = true,
			.mem_table = table,
		},
	};
	return 0;

range_error:
	err = -ERANGE;
	kvfree(pa_iov);
put_table:
	percpu_ref_put(&table->io_refs);
	return err;
}

static void p2p_unpin_io_mem(struct p2p_pinned_io_mem *pinned_mem)
{
	if (!pinned_mem->pinned)
		return;

	pinned_mem->pinned = false;
	if (pinned_mem->reg_mem)
		percpu_ref_put(&pinned_mem->mem_table->io_refs);
	else
		p2p_put_pinned_pa(pinned_mem->pinned_pa);
}

static void free_io_ctx(struct p2p_io_context *io_ctx)
{
	p2p_unpin_io_mem(&io_ctx->pinned_mem);
	kvfree(io_ctx->bvec);
	fput(io_ctx->file);
	kfree(io_ctx);
}

static struct p2p_io_context *new_io_ctx(u32 op, struct file *file, struct bio_vec *bvec,
					 unsigned int bvec_nr, struct p2p_pinned_io_mem *pinned_mem,
					 u64 data_size, u64 user_data)
{
	struct p2p_io_context *io_ctx;

	io_ctx = kzalloc(sizeof(*io_ctx), GFP_KERNEL);
	if (!io_ctx)
		return ERR_PTR(-ENOMEM);

	io_ctx->op = op;
	io_ctx->file = file;
	io_ctx->bvec = bvec;
	io_ctx->bvec_nr = bvec_nr;
	io_ctx->pinned_mem = *pinned_mem;
	io_ctx->data_size = data_size;
	io_ctx->user_data = user_data;

	atomic_set(&io_ctx->io_ref, 1);
	init_completion(&io_ctx->io_done);
#if defined(CALC_CRC32) || defined(DUMP_CONTENT)
	INIT_WORK(&io_ctx->finalize_work, p2p_finalize_io_work);
#endif

	pinned_mem->pinned = false;
	return io_ctx;
}

static void p2p_wake_batch_waiters(struct p2p_batch *batch)
{
	/*
	 * Pair condition stores (ready_events / outstanding_events / cq_tail
	 * under completion_lock, then unlock) with waitqueue_active: without
	 * this full barrier a waiter can observe !active, then miss the
	 * published condition and sleep. wait_event* still re-checks after
	 * prepare_to_wait.
	 */
	smp_mb();
	/* Unlocked queue read; the smp_mb() above orders the condition before it. */
	if (waitqueue_active(&batch->wait))
		wake_up(&batch->wait);
}

static void p2p_publish_io_done(struct p2p_io_context *io_ctx)
{
	struct p2p_batch *batch = io_ctx->batch;
	unsigned long flags;

	/*
	 * Producer hot path: completion_lock only (AIO's ctx->completion_lock
	 * shape). Always publish; final close waits
	 * for natural publish then harvests under ring_lock.
	 */
	spin_lock_irqsave(&batch->completion_lock, flags);
	WARN_ON_ONCE(batch->cq_tail - READ_ONCE(batch->cq_head) >= P2P_CQ_SIZE);
	batch->cq[batch->cq_tail & P2P_CQ_MASK] = io_ctx;
	/* Slot stores must be visible before cq_tail advances. */
	smp_wmb();
	WRITE_ONCE(batch->cq_tail, batch->cq_tail + 1);
	atomic_inc(&batch->ready_events);
	spin_unlock_irqrestore(&batch->completion_lock, flags);

	p2p_wake_batch_waiters(batch);
	/*
	 * Last touch of io_ctx: collection and close wait for io_done before
	 * freeing.
	 */
	complete(&io_ctx->io_done);
}

static const char *p2p_io_op_name(u32 op)
{
	return op == P2P_IO_WRITE ? "write" : "read";
}

#ifdef CALC_CRC32
static void dump_io_ctx_crc32(const struct p2p_io_context *io_ctx)
{
	u32 crc = ~0U;
	unsigned int i;
	void *buffer;

	buffer = kmalloc(PAGE_SIZE, GFP_KERNEL | __GFP_NOWARN);
	if (!buffer) {
		pr_err("crc32 failed file=%pD length=0x%llx err=%d\n",
		       io_ctx->file, io_ctx->data_size, -ENOMEM);
		return;
	}

	for (i = 0; i < io_ctx->bvec_nr; i++) {
		const struct bio_vec *bvec = &io_ctx->bvec[i];
		u64 pa = page_to_phys(bvec->bv_page) + bvec->bv_offset;
		void __iomem *addr;
		unsigned int offset = 0;

		addr = ioremap(pa, bvec->bv_len);
		if (!addr) {
			pr_err("crc32 failed file=%pD length=0x%llx err=%d\n",
			       io_ctx->file, io_ctx->data_size, -ENOMEM);
			kfree(buffer);
			return;
		}

		while (offset < bvec->bv_len) {
			size_t chunk = min_t(size_t, bvec->bv_len - offset, PAGE_SIZE);

			memcpy_fromio(buffer, addr + offset, chunk);
			crc = crc32_le(crc, buffer, chunk);
			offset += chunk;
		}
		iounmap(addr);
	}

	kfree(buffer);
	crc ^= ~0U;
	pr_info("crc32 file=%pD length=0x%llx crc32=0x%08x\n",
		io_ctx->file, io_ctx->data_size, crc);
}
#else
static inline void dump_io_ctx_crc32(const struct p2p_io_context *io_ctx)
{
}
#endif

#if defined(CALC_CRC32) || defined(DUMP_CONTENT)
static void p2p_finalize_io_work(struct work_struct *work)
{
	struct p2p_io_context *io_ctx =
		container_of(work, struct p2p_io_context, finalize_work);

	/* Order diagnostic CPU reads after all NVMe DMA completions. */
	dma_rmb();
	dump_io_ctx_crc32(io_ctx);
	dump_bvec_content(&io_ctx->bvec[0]);
	/*
	 * Registered unpin here (process context). One-shot stays pinned until
	 * retire; pinned_mem itself is an embedded field and remains valid.
	 */
	if (io_ctx->pinned_mem.reg_mem)
		p2p_unpin_io_mem(&io_ctx->pinned_mem);
	p2p_publish_io_done(io_ctx);
}
#endif

static void p2p_io_ctx_put(struct p2p_io_context *io_ctx)
{
	if (!atomic_dec_and_test(&io_ctx->io_ref))
		return;

#if defined(CALC_CRC32) || defined(DUMP_CONTENT)
	if (io_ctx->op == P2P_IO_READ &&
	    (u64)io_ctx->io_res == io_ctx->data_size) {
		schedule_work(&io_ctx->finalize_work);
		return;
	}
#endif

	/*
	 * Registered: drop the percpu_ref on the completion path (safe).
	 * One-shot: leave pinned until p2p_retire_cq_head so
	 * hal_kernel_p2p_put_pages never runs in interrupt context.
	 */
	if (io_ctx->pinned_mem.reg_mem)
		p2p_unpin_io_mem(&io_ctx->pinned_mem);

	p2p_publish_io_done(io_ctx);
}

/*
 * Record the VFS result of one logical I/O and drop the completion reference.
 * The event carries the byte count or negative errno exactly as returned by
 * the VFS. Runs in the context of the VFS completion: hard interrupt, a
 * workqueue, or the submitter when the VFS completed the I/O without queuing it.
 */
static void p2p_io_done(struct p2p_io_context *io_ctx, long res)
{
	int err = res < 0 ? res : 0;

	if (err)
		pr_err_ratelimited("%s file=%pD length=0x%llx result %ld err %d\n",
				   p2p_io_op_name(io_ctx->op), io_ctx->file,
				   io_ctx->data_size, res, err);
	p2p_stats_io_complete(io_ctx->op, err);
	io_ctx->io_res = res;
	p2p_io_ctx_put(io_ctx);
}

static void p2p_kiocb_complete(struct kiocb *kiocb, long res)
{
	struct p2p_io_context *io_ctx = container_of(kiocb, struct p2p_io_context, kiocb);

	/* Queued writes retain freeze protection until completion. */
	if (io_ctx->op == P2P_IO_WRITE)
		kiocb_end_write(kiocb);
	p2p_io_done(io_ctx, res);
}

/*
 * Issue one logical I/O as one direct-I/O kiocb over the HBM pages. The
 * filesystem maps the file offset and the block layer splits and DMA-maps the
 * pages as PCI P2PDMA memory. The caller holds its own io_ctx reference:
 * p2p_kiocb_complete() can run before the VFS call returns.
 */
static void p2p_issue_io(struct p2p_io_context *io_ctx, loff_t offset)
{
	struct kiocb *kiocb = &io_ctx->kiocb;
	struct iov_iter iter;
	ssize_t ret;

	init_sync_kiocb(kiocb, io_ctx->file);
	kiocb->ki_pos = offset;
	/* The fd need not be O_DIRECT: the direct path is the only P2P path. */
	kiocb->ki_flags |= IOCB_DIRECT;
	kiocb->ki_complete = p2p_kiocb_complete;

	atomic_inc(&io_ctx->io_ref);
	p2p_stats_io_issued(io_ctx->op, io_ctx->data_size);

	if (io_ctx->op == P2P_IO_WRITE) {
		kiocb->ki_flags |= IOCB_WRITE;
		iov_iter_bvec(&iter, ITER_SOURCE, io_ctx->bvec, io_ctx->bvec_nr,
			      io_ctx->data_size);
		ret = vfs_iocb_iter_write(io_ctx->file, kiocb, &iter);
	} else {
		iov_iter_bvec(&iter, ITER_DEST, io_ctx->bvec, io_ctx->bvec_nr,
			      io_ctx->data_size);
		ret = vfs_iocb_iter_read(io_ctx->file, kiocb, &iter);
	}

	/* The VFS completed this I/O; ki_complete will not run. */
	if (ret != -EIOCBQUEUED)
		p2p_io_done(io_ctx, ret);
}

static int validate_io_param(const struct p2p_io_param *param)
{
	if (param->op != P2P_IO_READ && param->op != P2P_IO_WRITE)
		return -EINVAL;
	if (param->flags & ~P2P_IO_F_MASK)
		return -EOPNOTSUPP;
	if (!param->iov_nr || param->iov_nr > P2P_MAX_IOV)
		return -EINVAL;
	if (param->mem_reserved || param->reserved ||
	    param->reserved2[0] || param->reserved2[1] || param->reserved2[2])
		return -EINVAL;
	if (param->flags & P2P_IO_F_REGISTERED_MEM) {
		if (param->host_pid)
			return -EINVAL;
		return param->mem_fd < 0 ? -EBADF : 0;
	}

	return param->host_pid == task_tgid_vnr(current) ? 0 : -EINVAL;
}

/* XFS can keep the data of a realtime file on another device than s_bdev. */
static bool p2p_is_xfs_realtime(struct file *file)
{
	struct fileattr fa = { };

	if (vfs_fileattr_get(file->f_path.dentry, &fa))
		return true;
	return fa.fsx_xflags & FS_XFLAG_REALTIME;
}

/*
 * Check the backing filesystem and queue for an fd. Filesystem checks may
 * use a directory fd; I/O checks require a file or block device with direct
 * I/O support.
 *
 * The data must reach an NVMe queue that takes P2PDMA pages, and no layer on
 * the way may touch the pages with the CPU. The checks hold no state, so they
 * run for every request.
 */
static int p2p_check_target(struct file *file, struct block_device **bdev_out,
			    bool for_io)
{
	struct inode *inode = file_inode(file);
	struct block_device *bdev;

	if (S_ISBLK(inode->i_mode)) {
		bdev = I_BDEV(file->f_mapping->host);
	} else if (S_ISREG(inode->i_mode) || (!for_io && S_ISDIR(inode->i_mode))) {
		/*
		 * Only filesystems with an iomap direct-I/O path that keeps all
		 * file data on s_bdev.
		 */
		switch (inode->i_sb->s_magic) {
		case EXT4_SUPER_MAGIC:
			break;
		case XFS_SUPER_MAGIC:
			if (S_ISREG(inode->i_mode) && p2p_is_xfs_realtime(file))
				return -EOPNOTSUPP;
			break;
		default:
			return -EOPNOTSUPP;
		}
		bdev = inode->i_sb->s_bdev;
		if (!bdev)
			return -EOPNOTSUPP;
	} else {
		return -EINVAL;
	}

	if (for_io && !(file->f_mode & FMODE_CAN_ODIRECT))
		return -EOPNOTSUPP;
	/*
	 * A bvec iterator bypasses the block layer's own P2PDMA queue check.
	 * The flag is set on a PCIe NVMe namespace queue and on dm/md queues
	 * only when their supported targets and lower devices pass P2PDMA.
	 */
	if (!blk_queue_pci_p2pdma(bdev_get_queue(bdev)))
		return -EOPNOTSUPP;
	/* Protection information is generated and verified with the CPU. */
	if (blk_get_integrity(bdev->bd_disk))
		return -EOPNOTSUPP;

	*bdev_out = bdev;
	return 0;
}

static u64 p2p_read_allowed(struct file *file, struct block_device *bdev,
			    u64 offset)
{
	unsigned int lbs = bdev_logical_block_size(bdev);
	struct inode *inode = file_inode(file);
	u64 limit;

	if (S_ISREG(inode->i_mode))
		limit = round_up((u64)i_size_read(inode), lbs);
	else if (S_ISBLK(inode->i_mode))
		limit = bdev_nr_bytes(bdev);
	else
		return U64_MAX;

	return offset < limit ? limit - offset : U64_MAX;
}

/* Validate payload bounds and file offset before translating buffers. */
static int p2p_validate_io_range(struct file *file, struct block_device *bdev,
				 struct p2p_io_param *param, struct p2p_iov *iov,
				 u64 *data_size)
{
	unsigned int lbs_mask = bdev_logical_block_size(bdev) - 1;
	u64 offset = param->offset;
	u64 allowed = U64_MAX;
	u64 size = 0;
	unsigned int i;

	/* An append kiocb ignores the offset. */
	if (file->f_flags & O_APPEND || offset > S64_MAX || (offset & lbs_mask))
		return -EINVAL;

	if (param->op == P2P_IO_READ)
		allowed = p2p_read_allowed(file, bdev, offset);

	for (i = 0; i < param->iov_nr; i++) {
		u64 end;

		if (!iov[i].size || iov[i].size > P2P_MAX_IOV_SIZE || iov[i].reserved ||
		    check_add_overflow((u64)iov[i].addr, (u64)iov[i].size, &end) ||
		    check_add_overflow(size, (u64)iov[i].size, &size))
			return -EINVAL;
		if (size >= allowed) {
			iov[i].size -= (u32)(size - allowed);
			param->iov_nr = i + 1;
			size = allowed;
			break;
		}
	}
	if (size > P2P_MAX_IO_BYTES || size > S64_MAX - offset)
		return -EINVAL;
	*data_size = size;
	return 0;
}

/* Check the actual iterator after contiguous PA segments have been merged. */
static int p2p_check_bvec_align(const struct bio_vec *bvec, unsigned int nr,
				u32 lbs)
{
	unsigned int i;

	for (i = 0; i < nr; i++) {
		u64 addr = page_to_phys(bvec[i].bv_page) + bvec[i].bv_offset;

		if (addr % lbs || bvec[i].bv_len % lbs)
			return -EINVAL;
	}
	return 0;
}

/*
 * Turn the PA segments of one request into a bvec array over the P2PDMA pages
 * of the HBM window. Every PA is inside the window (p2p_check_pa_list()), so
 * pfn_to_page() names a valid page. Adjacent segments that are physically
 * contiguous share one multi-page bvec.
 */
static struct bio_vec *p2p_build_bvec(const struct p2p_pa_iov *pa_iov, unsigned int pa_iov_nr,
				      unsigned int *bvec_nr_out)
{
	struct bio_vec *bvec;
	unsigned int n = 0;
	unsigned int i;
	u64 next_pa = 0;

	bvec = kvmalloc_array(pa_iov_nr, sizeof(*bvec), GFP_KERNEL);
	if (!bvec)
		return NULL;

	for (i = 0; i < pa_iov_nr; i++) {
		u64 pa = pa_iov[i].addr;
		u32 len = pa_iov[i].len;

		/* P2P_MAX_IO_BYTES caps the sum below UINT_MAX. */
		if (n && pa == next_pa)
			bvec[n - 1].bv_len += len;
		else
			bvec_set_page(&bvec[n++], pfn_to_page(PHYS_PFN(pa)), len,
				      offset_in_page(pa));
		next_pa = pa + len;
	}

	*bvec_nr_out = n;
	return bvec;
}

static int p2p_submit_one(struct p2p_batch *batch, struct p2p_io_param *param)
{
	struct p2p_pinned_iov pinned_iov;
	struct bio_vec *bvec;
	struct p2p_iov *iov;
	struct file *file;
	struct block_device *bdev;
	struct p2p_io_context *io_ctx;
	u64 data_size;
	unsigned int bvec_nr;
	int err;

	err = validate_io_param(param);
	if (err)
		return err;

	iov = kvmalloc_array(param->iov_nr, sizeof(*iov), GFP_KERNEL);
	if (!iov)
		return -ENOMEM;
	if (copy_from_user(iov, u64_to_user_ptr(param->iov),
			   array_size(param->iov_nr, sizeof(*iov)))) {
		err = -EFAULT;
		goto free_iov;
	}

	file = fget(param->file_fd);
	if (!file) {
		err = -EBADF;
		goto free_iov;
	}
	if (!(file->f_mode & (param->op == P2P_IO_WRITE ? FMODE_WRITE : FMODE_READ))) {
		err = -EBADF;
		goto put_file;
	}
	err = p2p_check_target(file, &bdev, true);
	if (err)
		goto put_file;
	err = p2p_validate_io_range(file, bdev, param, iov, &data_size);
	if (err)
		goto put_file;

	if (param->flags & P2P_IO_F_REGISTERED_MEM)
		err = get_registered_pa_iov(batch, param->mem_fd, iov, param->iov_nr,
					    data_size, &pinned_iov);
	else
		err = get_pa_iov(batch, iov, param->iov_nr, &pinned_iov);
	if (err)
		goto put_file;

	bvec = p2p_build_bvec(pinned_iov.pa_iov, pinned_iov.pa_iov_nr, &bvec_nr);
	kvfree(pinned_iov.pa_iov);
	if (!bvec) {
		err = -ENOMEM;
		goto unpin;
	}
	err = p2p_check_bvec_align(bvec, bvec_nr,
				   bdev_logical_block_size(bdev));
	if (err)
		goto unpin;

	io_ctx = new_io_ctx(param->op, file, bvec, bvec_nr, &pinned_iov.pinned_mem,
			    data_size, param->user_data);
	if (IS_ERR(io_ctx)) {
		err = PTR_ERR(io_ctx);
		goto unpin;
	}
	/* io_ctx owns the file, the pin and the bvec array from here on. */
	kvfree(iov);

	io_ctx->batch = batch;
	if (atomic_inc_return(&batch->io_cnt) > P2P_CQ_SIZE) {
		if (atomic_dec_and_test(&batch->io_cnt))
			p2p_wake_batch_waiters(batch);
		free_io_ctx(io_ctx);
		return -EAGAIN;
	}
	atomic_inc(&batch->outstanding_events);

	/* The item is accepted: every result from here on is an event. */
	p2p_issue_io(io_ctx, param->offset);
	p2p_io_ctx_put(io_ctx);
	return 0;

unpin:
	p2p_unpin_io_mem(&pinned_iov.pinned_mem);
	kvfree(bvec);
put_file:
	fput(file);
free_iov:
	kvfree(iov);
	return err;
}

static int p2p_submit_io(struct p2p_batch *batch, void __user *arg)
{
	struct p2p_io_batch_param param;
	struct p2p_io_param *items;
	struct blk_plug plug;
	unsigned int accepted = 0;
	unsigned int i;
	int err = 0;

	if (copy_from_user(&param, arg, sizeof(param)))
		return -EFAULT;
	/* Every accepted item needs one slot in this fd's completion queue. */
	if (!param.nr || param.nr > P2P_MAX_IO_NR || param.reserved)
		return -EINVAL;

	items = kvmalloc_array(param.nr, sizeof(*items), GFP_KERNEL);
	if (!items)
		return -ENOMEM;
	if (copy_from_user(items, u64_to_user_ptr(param.items),
			   array_size(param.nr, sizeof(*items)))) {
		err = -EFAULT;
		goto out;
	}

	if (param.nr > 1)
		blk_start_plug(&plug);
	for (i = 0; i < param.nr; i++) {
		err = p2p_submit_one(batch, &items[i]);
		if (err)
			break;
		accepted++;
	}
	if (param.nr > 1)
		blk_finish_plug(&plug);
	if (!err)
		err = accepted;
out:
	kvfree(items);
	return accepted ? accepted : err;
}

/*
 * Pop the CQ head slot and free its io_ctx. Caller holds ring_lock and must
 * have finished delivering (or discarding) the slot's single logical event.
 * Counts for remaining events were already adjusted by the caller.
 */
static void p2p_retire_cq_head(struct p2p_batch *batch)
{
	struct p2p_io_context *io_ctx;

	/* Pairs with the producer's smp_wmb() before cq_tail. */
	smp_rmb();
	io_ctx = batch->cq[batch->cq_head & P2P_CQ_MASK];
	WRITE_ONCE(batch->cq_head, batch->cq_head + 1);

	/* Publisher's complete() is its final access to the I/O context. */
	wait_for_completion(&io_ctx->io_done);
	/* Publish cq_head before returning its CQ slot to submitters. */
	smp_mb__before_atomic();
	atomic_dec(&batch->io_cnt);
	free_io_ctx(io_ctx);
}

/*
 * Final close waits for each accepted I/O, then releases its CQ entry.
 * No other fd operation can run here: the final file reference is gone.
 */
static void p2p_release_io(struct p2p_batch *batch)
{
	mutex_lock(&batch->ring_lock);
	while (atomic_read(&batch->io_cnt)) {
		/*
		 * Sleep with ring_lock held so getevents cannot interleave.
		 * Publish only takes completion_lock, so it can still wake us.
		 */
		wait_event(batch->wait,
			   batch->cq_head != READ_ONCE(batch->cq_tail) ||
			   !atomic_read(&batch->io_cnt));

		while (batch->cq_head != READ_ONCE(batch->cq_tail)) {
			atomic_dec(&batch->ready_events);
			atomic_dec(&batch->outstanding_events);
			p2p_wake_batch_waiters(batch);
			p2p_retire_cq_head(batch);
		}
	}
	mutex_unlock(&batch->ring_lock);
}

static void p2p_fill_io_event(struct p2p_io_context *io_ctx, struct p2p_io_event *out)
{
	out->user_data = io_ctx->user_data;
	out->res = io_ctx->io_res;
	out->reserved[0] = 0;
	out->reserved[1] = 0;
	out->reserved[2] = 0;
	out->reserved[3] = 0;
}

static bool p2p_cq_ready(struct p2p_batch *batch, unsigned int min_nr)
{
	unsigned int ready = atomic_read(&batch->ready_events);
	unsigned int outstanding = atomic_read(&batch->outstanding_events);

	return ready >= min_nr || ready == outstanding;
}

/*
 * AIO-style getevents: wait on ready logical I/Os, harvest under the
 * ring_lock mutex only, copy one event at a time (no kvmalloc intermediate).
 * Each CQ slot is one logical I/O / one event. On copy_to_user fault the slot
 * stays at head for the next call.
 */
static int p2p_get_io_events(struct p2p_batch *batch, void __user *arg)
{
	struct p2p_getevents_param param;
	struct p2p_io_event __user *user_events;
	struct p2p_io_context *io_ctx;
	struct p2p_io_event event;
	unsigned int total = 0;
	int ret = 0;

	if (copy_from_user(&param, arg, sizeof(param)))
		return -EFAULT;
	if (param.min_nr < 0 || param.max_nr <= 0 ||
	    param.min_nr > param.max_nr || !param.events)
		return -EINVAL;

	user_events = u64_to_user_ptr(param.events);

	if (param.timeout_ns) {
		ktime_t until = param.timeout_ns < 0 ? KTIME_MAX :
				    ns_to_ktime(param.timeout_ns);

		ret = wait_event_interruptible_hrtimeout(batch->wait,
							 p2p_cq_ready(batch, param.min_nr),
							 until);
		if (ret == -ERESTARTSYS)
			ret = -EINTR;
		else if (ret == -ETIME)
			ret = 0;
	}

	mutex_lock(&batch->ring_lock);
	while (total < (unsigned int)param.max_nr) {
		if (batch->cq_head == READ_ONCE(batch->cq_tail))
			break;
		/* Pairs with the producer's smp_wmb() before cq_tail. */
		smp_rmb();
		io_ctx = batch->cq[batch->cq_head & P2P_CQ_MASK];

		p2p_fill_io_event(io_ctx, &event);
		if (copy_to_user(&user_events[total], &event, sizeof(event))) {
			ret = -EFAULT;
			break;
		}
		total++;
		p2p_retire_cq_head(batch);
	}

	/*
	 * Single consumer under ring_lock: one atomic_sub for all successfully
	 * copied events instead of a per-event atomic_dec.
	 */
	if (total) {
		atomic_sub(total, &batch->ready_events);
		atomic_sub(total, &batch->outstanding_events);
		p2p_wake_batch_waiters(batch);
	}
	mutex_unlock(&batch->ring_lock);

	if (total)
		return (int)total;
	return ret;
}

static int p2p_check_fd(void __user *arg)
{
	struct p2p_check_fd_param param;
	struct block_device *bdev;
	struct file *file;
	int err;

	if (copy_from_user(&param, arg, sizeof(param)))
		return -EFAULT;
	if (param.flags || param.reserved)
		return -EINVAL;
	file = fget(param.fd);
	if (!file)
		return -EBADF;
	err = p2p_check_target(file, &bdev, false);
	fput(file);
	return err;
}

static int p2p_get_info(void __user *arg)
{
	const struct p2p_device_info info = { .version = P2P_UAPI_VERSION };

	return copy_to_user(arg, &info, sizeof(info)) ? -EFAULT : 0;
}

static long p2p_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct p2p_batch *batch = file->private_data;

	switch (cmd) {
	case IOCTL_GET_INFO:
		return p2p_get_info((void __user *)arg);
	case IOCTL_CHECK_FD:
		return p2p_check_fd((void __user *)arg);
	case IOCTL_SUBMIT_IO:
		return p2p_submit_io(batch, (void __user *)arg);
	case IOCTL_REGISTER_MEM:
		return p2p_update_mem(batch, (void __user *)arg, true);
	case IOCTL_UNREGISTER_MEM:
		return p2p_update_mem(batch, (void __user *)arg, false);
	case IOCTL_GET_IO_EVENTS:
		return p2p_get_io_events(batch, (void __user *)arg);
	default:
		return -ENOTTY;
	}
}

/* Root only by default; a udev rule can grant access to the XDS node. */
static char *p2p_devnode(const struct device *device, umode_t *mode)
{
	if (mode)
		*mode = 0600;
	return NULL;
}

static void p2p_destroy_devices(void)
{
	device_destroy(dev_class, dev);
}

static int p2p_create_devices(void)
{
	struct device *device;

	device = device_create(dev_class, NULL, dev, NULL, "p2p_device");
	if (IS_ERR(device)) {
		pr_err("create device err %ld\n", PTR_ERR(device));
		return PTR_ERR(device);
	}
	return 0;
}

static int __init p2p_drv_init(void)
{
	int err;

	err = p2p_mem_init();
	if (err)
		return err;

	err = p2p_providers_init();
	if (err)
		goto exit_mem;

	p2p_mem_wq = alloc_workqueue("p2p_mem", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!p2p_mem_wq) {
		err = -ENOMEM;
		goto exit_providers;
	}
	p2p_debugfs_init();

	err = alloc_chrdev_region(&dev, 0, 1, "p2p_device");
	if (err < 0) {
		pr_err("allocate major number err %d\n", err);
		goto exit_debugfs;
	}

	cdev_init(&p2p_cdev, &dev_p2p_fops);
	err = cdev_add(&p2p_cdev, dev, 1);
	if (err < 0) {
		pr_err("add the device to the system err %d\n", err);
		goto free_dev;
	}

	dev_class = class_create("p2p_class");
	if (IS_ERR(dev_class)) {
		err = PTR_ERR(dev_class);
		pr_err("create class err %d\n", err);
		goto del_cdev;
	}
	dev_class->devnode = p2p_devnode;

	err = p2p_create_devices();
	if (err)
		goto del_cls;

	pr_info("driver inserted done, major %d\n", MAJOR(dev));
	return 0;

del_cls:
	class_destroy(dev_class);
del_cdev:
	cdev_del(&p2p_cdev);
free_dev:
	unregister_chrdev_region(dev, 1);
exit_debugfs:
	p2p_debugfs_exit();
	destroy_workqueue(p2p_mem_wq);
exit_providers:
	p2p_providers_exit();
exit_mem:
	p2p_mem_exit();
	return err;
}

static void __exit p2p_drv_exit(void)
{
	p2p_debugfs_exit();
	p2p_destroy_devices();
	class_destroy(dev_class);
	cdev_del(&p2p_cdev);
	unregister_chrdev_region(dev, 1);
	destroy_workqueue(p2p_mem_wq);
	/* Drain the registered-memory RCU frees before the code goes away. */
	rcu_barrier();
	/* No fd is open any more. Release the HBM mappings and PCI devices. */
	p2p_providers_exit();
	p2p_mem_exit();
	pr_info("driver removed done\n");
}

module_init(p2p_drv_init);
module_exit(p2p_drv_exit);
MODULE_DESCRIPTION("XDS NVMe peer-to-peer I/O driver");
MODULE_LICENSE("GPL");
