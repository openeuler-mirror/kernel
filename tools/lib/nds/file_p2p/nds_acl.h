/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NDS_ACL_H_
#define NDS_ACL_H_

#include <stddef.h>
#include <stdint.h>

struct nds_acl_ops;

struct wfb_seg {
	uint64_t src;
	uint32_t len;
};

struct wfb_copy {
	const struct nds_acl_ops *acl;
	int32_t device;
	void *batch;
	size_t batch_capacity;
};

/* Keep these helpers private in libnds and the Python module. */
#pragma GCC visibility push(hidden)
int nds_acl_load(struct wfb_copy *copy);
int nds_acl_bind(const struct wfb_copy *copy);
int nds_acl_unbind(const struct wfb_copy *copy);
int nds_acl_copy(struct wfb_copy *copy, void *host, const struct wfb_seg *segs, size_t nr);

#pragma GCC visibility pop

#endif
