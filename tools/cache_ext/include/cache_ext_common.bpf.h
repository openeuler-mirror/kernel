/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _CACHE_EXT_COMMON_BPF_H
#define _CACHE_EXT_COMMON_BPF_H

#define U32_MAX		((u32)~0U)
#define U64_MAX		((u64)~0ULL)
#define S64_MAX		((s64)(U64_MAX >> 1))

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))

#define barrier()					\
	do {						\
		asm volatile("" ::: "memory");		\
	} while (0)

typedef __u8  __attribute__((__may_alias__))  __u8_alias_t;
typedef __u16 __attribute__((__may_alias__)) __u16_alias_t;
typedef __u32 __attribute__((__may_alias__)) __u32_alias_t;
typedef __u64 __attribute__((__may_alias__)) __u64_alias_t;

#define	EINVAL		22


static __always_inline void __read_once_size(const volatile void *p, void *res, int size)
{
	switch (size) {
	case 1:
		*(__u8_alias_t  *) res = *(volatile __u8_alias_t  *) p;
		break;
	case 2:
		*(__u16_alias_t *) res = *(volatile __u16_alias_t *) p;
		break;
	case 4:
		*(__u32_alias_t *) res = *(volatile __u32_alias_t *) p;
		break;
	case 8:
		*(__u64_alias_t *) res = *(volatile __u64_alias_t *) p;
		break;
	default:
		barrier();
		__builtin_memcpy((void *)res, (const void *)p, size);
		barrier();
	}
}

#define READ_ONCE(x)					\
({							\
	union { typeof(x) __val; char __c[1]; } __u =	\
		{ .__c = { 0 } };			\
	__read_once_size(&(x), __u.__c, sizeof(x));	\
	__u.__val;					\
})


static __always_inline void __write_once_size(volatile void *p, void *res, int size)
{
	switch (size) {
	case 1:
		*(volatile  __u8_alias_t *) p = *(__u8_alias_t  *) res;
		break;
	case 2:
		*(volatile __u16_alias_t *) p = *(__u16_alias_t *) res;
		break;
	case 4:
		*(volatile __u32_alias_t *) p = *(__u32_alias_t *) res;
		break;
	case 8:
		*(volatile __u64_alias_t *) p = *(__u64_alias_t *) res;
		break;
	default:
		barrier();
		__builtin_memcpy((void *)p, (const void *)res, size);
		barrier();
	}
}

#define WRITE_ONCE(x, val)				\
({							\
	union { typeof(x) __val; char __c[1]; } __u =	\
		{ .__val = (val) };			\
	__write_once_size(&(x), __u.__c, sizeof(x));	\
	__u.__val;					\
})

int bpf_cache_ext_list_add(u64 list, struct folio *folio) __ksym;
int bpf_cache_ext_list_add_tail(u64 list, struct folio *folio) __ksym;
int bpf_cache_ext_list_del(struct folio *folio) __ksym;
int bpf_cache_ext_list_move(u64 list, struct folio *folio, bool tail) __ksym;
int bpf_cache_ext_list_iterate(struct mem_cgroup *memcg, u64 list,
				int(iter_fn)(int idx, struct cache_ext_list_node *node),
				struct cache_ext_isolation_ctx *ctx) __ksym;
int bpf_cache_ext_list_iterate_extended(struct mem_cgroup *memcg, u64 list,
					int(iter_fn)(int idx, struct cache_ext_list_node *node),
					struct cache_ext_iterate_opts *opts,
					struct cache_ext_isolation_ctx *ctx) __ksym;
int bpf_cache_ext_list_sample(struct mem_cgroup *memcg, u64 list,
					s32(score_fn)(struct cache_ext_list_node *a),
					struct sampling_options *opts,
					struct cache_ext_isolation_ctx *ctx) __ksym;
u64 bpf_cache_ext_ds_registry_new_list(struct mem_cgroup *memcg) __ksym;
bool bpf_cache_ext_filename_strstr(const char *str, struct folio *folio) __ksym;
bool bpf_cache_ext_list_empty(u64 list_id, struct mem_cgroup *memcg, int nid) __ksym;
int bpf_folio_nid(struct folio *folio) __ksym;
int bpf_cache_ext_list_splice(u64 list_id, u64 head_id,
			      struct mem_cgroup *memcg, int nid) __ksym;
int bpf_cache_ext_list_splice_tail(u64 list_id, u64 head_id,
				   struct mem_cgroup *memcg, int nid) __ksym;

#define BITS_PER_LONG 64
#define BIT_WORD(nr)		((nr) / BITS_PER_LONG)

static __always_inline bool
generic_test_bit(unsigned long nr, const volatile unsigned long *addr)
{
	/*
	 * Unlike the bitops with the '__' prefix above, this one *is* atomic,
	 * so `volatile` must always stay here with no cast-aways. See
	 * `Documentation/atomic_bitops.txt` for the details.
	 */
	return 1UL & (addr[BIT_WORD(nr)] >> (nr & (BITS_PER_LONG-1)));
}

static inline unsigned long *folio_flags(struct folio *folio, unsigned int n)
{
	struct page *page = &folio->page;

	return &page[n].flags;
}


static inline bool folio_test_uptodate(struct folio *folio)
{
	bool ret = generic_test_bit(PG_uptodate, folio_flags(folio, 0));

	return ret;
}

static inline bool folio_test_lru(struct folio *folio)
{
	bool ret = generic_test_bit(PG_lru, folio_flags(folio, 0));

	return ret;
}

static inline bool folio_test_dirty(struct folio *folio)
{
	bool ret = generic_test_bit(PG_dirty, folio_flags(folio, 0));

	return ret;
}

static inline bool folio_test_reclaim(struct folio *folio)
{
	bool ret = generic_test_bit(PG_reclaim, folio_flags(folio, 0));

	return ret;
}

static inline bool folio_test_writeback(struct folio *folio)
{
	bool ret = generic_test_bit(PG_writeback, folio_flags(folio, 0));

	return ret;
}

static inline bool folio_test_locked(struct folio *folio)
{
	bool ret = generic_test_bit(PG_locked, folio_flags(folio, 0));

	return ret;
}

#endif /* _CACHE_EXT_COMMON_BPF_H */
