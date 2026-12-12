// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "cache_ext_common.bpf.h"

char _license[] SEC("license") = "GPL";

u64 simple_fifo_list;

unsigned long isolated_stats[4] = {};
const char stat_str[16] = "isolated: ";

#define MAX_SCAN_SIZE	(1024)

SEC("struct_ops.s/simple_fifo_init")
s32 BPF_PROG(simple_fifo_init, struct mem_cgroup *memcg)
{
	simple_fifo_list = bpf_cache_ext_ds_registry_new_list(memcg);

	if (simple_fifo_list == 0)
		return -EINVAL;

	return 0;
}

static int bpf_simple_fifo_evict_cb(int idx, struct cache_ext_list_node *a)
{
	bool can_be_reclaimed = folio_test_lru(a->folio) && !folio_test_dirty(a->folio) &&
					!folio_test_writeback(a->folio);

	if (!can_be_reclaimed) {
		if (idx < MAX_SCAN_SIZE)
			return CACHE_EXT_CONTINUE_ITER;
		else
			return CACHE_EXT_STOP_ITER;
	}

	return CACHE_EXT_ISOLATE_NODE;
}

static void update_stats(int node, unsigned long nr)
{
	if (node >= 0 && node <= 3)
		__sync_fetch_and_add(&isolated_stats[node], nr);
}

SEC("struct_ops/simple_fifo_isolate_folios")
int BPF_PROG(simple_fifo_isolate_folios, struct cache_ext_isolation_ctx *eviction_ctx,
	       struct mem_cgroup *memcg)
{
	unsigned long isolated;


	bpf_cache_ext_list_iterate(memcg, simple_fifo_list, bpf_simple_fifo_evict_cb, eviction_ctx);

	isolated = eviction_ctx->nr_base_pages_isolated;

	update_stats(eviction_ctx->numa_node_id, isolated);

	return 0;
}

SEC("struct_ops/simple_fifo_folio_accessed")
void BPF_PROG(simple_fifo_folio_accessed, struct folio *folio)
{
	bpf_cache_ext_list_move(simple_fifo_list, folio, true);
}

SEC("struct_ops/simple_fifo_folio_evicted")
s64 BPF_PROG(simple_fifo_folio_evicted, struct folio *folio)
{
	return bpf_cache_ext_list_del(folio);
}

SEC("struct_ops/simple_fifo_folio_added")
void BPF_PROG(simple_fifo_folio_added, struct folio *folio, s64 cookie)
{
	bpf_cache_ext_list_add_tail(simple_fifo_list, folio);
}

SEC("struct_ops/simple_fifo_get_statistics")
void BPF_PROG(simple_fifo_get_statistics, struct lruvec *lruvec,
			struct cache_ext_stats *stats)
{
	int node = BPF_CORE_READ(lruvec, pgdat, node_id);
	char *stat = (char *)stats + offsetof(struct cache_ext_stats, names);

	if (node < 0 || node >= 4)
		return;

	stats->n = 1;

	__builtin_memcpy(stat, stat_str, sizeof(stat_str));
	stats->values[0] = READ_ONCE(isolated_stats[node]);

}

SEC(".struct_ops.link")
struct cache_ext_ops simple_fifo_ops = {
	.init = simple_fifo_init,
	.isolate_folios = simple_fifo_isolate_folios,
	.folio_accessed = simple_fifo_folio_accessed,
	.folio_evicted = simple_fifo_folio_evicted,
	.folio_added = simple_fifo_folio_added,
	.get_statistics = simple_fifo_get_statistics,
};
