/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _RNS_BPF_H
#define _RNS_BPF_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#include <linux/bpf.h>
#endif
#ifndef __aligned_u64
/* BPF scalars already have eight-byte alignment. */
#define __aligned_u64 __u64
#endif

/**
 * struct rns_seed_value - shared task attribution request in a HASH map
 * @manager_generation: configuration generation owning this channel
 * @request_generation: nonzero sequence distinguishing successive requests
 * @task_start_time: target task identity, checked before applying the request
 * @chain_generation: instance identity paired with the reusable handle
 * @event_id: zero follows current activity; nonzero fixes an event
 * @handle: positive chain handle, or zero to detach the task's attribution
 * @tgid: target process number in the initial PID namespace
 *
 * The key is the initial PID namespace TID as a u32. Installing this map does
 * not acknowledge request consumption. Both producer and BPF use this layout.
 */
struct rns_seed_value {
	__aligned_u64 manager_generation;
	__u64 request_generation;
	__u64 task_start_time;
	__u64 chain_generation;
	__u64 event_id;
	__u32 handle;
	__u32 tgid;
};

/**
 * struct rns_seed_entry - locked request and its exact consumption identity
 * @lock: sole BTF special field, at offset zero
 * @reserved: zero; keeps the shared payload naturally aligned
 * @request: copied under lock before application
 * @ack_generation: applied request generation, or zero while pending
 *
 * Producers update with BPF_F_LOCK. Consumers never delete by numeric TID;
 * after applying they acknowledge only the same request under this lock.
 */
struct rns_seed_entry {
	struct bpf_spin_lock lock;
	__u32 reserved;
	struct rns_seed_value request;
	__u64 ack_generation;
};

#endif /* _RNS_BPF_H */
