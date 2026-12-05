// SPDX-License-Identifier: GPL-2.0
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nds_acl.h"

/* CANN runtime ABI. Keep the field order and the enum values from acl_rt.h. */
enum acl_mem_location_type {
	ACL_MEM_LOCATION_TYPE_HOST = 0,
	ACL_MEM_LOCATION_TYPE_DEVICE = 1,
};

enum { ACL_MEMCPY_DEVICE_TO_HOST = 2 };

struct acl_mem_location {
	uint32_t id;
	enum acl_mem_location_type type;
};

struct acl_memcpy_batch_attr {
	struct acl_mem_location dst;
	struct acl_mem_location src;
	uint8_t reserved[16];
};

struct nds_acl_ops {
	int (*get_device)(int32_t *device_id);
	int (*set_device)(int32_t device_id);
	int (*reset_device)(int32_t device_id);
	int (*memcpy)(void *dst, size_t dest_max, const void *src, size_t count, int kind);
	int (*memcpy_batch)(void **dsts, size_t *dest_maxs, void **srcs, size_t *sizes,
			    size_t count, struct acl_memcpy_batch_attr *attrs,
			    size_t *attr_indexes, size_t num_attrs, size_t *fail_index);
};

static pthread_once_t acl_once = PTHREAD_ONCE_INIT;
static struct nds_acl_ops acl;
static int acl_error;

static void load_acl(void)
{
	const char *path = getenv("NDS_LIB_ENV_ASCEND_ACL_LIB");
	void *handle = dlopen(path && *path ? path : "libascendcl.so", RTLD_NOW | RTLD_LOCAL);

	if (!handle) {
		fprintf(stderr, "nds: load ACL failed: %s\n", dlerror());
		acl_error = -ENOENT;
		return;
	}
	acl.get_device = dlsym(handle, "aclrtGetDevice");
	acl.set_device = dlsym(handle, "aclrtSetDevice");
	acl.reset_device = dlsym(handle, "aclrtResetDevice");
	acl.memcpy_batch = dlsym(handle, "aclrtMemcpyBatch");
	acl.memcpy = dlsym(handle, "aclrtMemcpy");
	if (!acl.get_device || !acl.set_device || !acl.reset_device ||
	    (!acl.memcpy_batch && !acl.memcpy)) {
		fprintf(stderr, "nds: ACL library lacks a required runtime symbol\n");
		acl_error = -EOPNOTSUPP;
	}
}

static int acl_result(const char *call, int status, int err)
{
	if (!status)
		return 0;
	fprintf(stderr, "nds: %s failed with ACL status %d\n", call, status);
	return -err;
}

int nds_acl_load(struct wfb_copy *copy)
{
	pthread_once(&acl_once, load_acl);
	if (acl_error)
		return acl_error;
	copy->acl = &acl;
	return acl_result("aclrtGetDevice", acl.get_device(&copy->device), ENODEV);
}

int nds_acl_bind(const struct wfb_copy *copy)
{
	if (!copy->acl)
		return 0;
	return acl_result("aclrtSetDevice", acl.set_device(copy->device), ENODEV);
}

int nds_acl_unbind(const struct wfb_copy *copy)
{
	if (!copy->acl)
		return 0;
	return acl_result("aclrtResetDevice", acl.reset_device(copy->device), EIO);
}

static int copy_batch(struct wfb_copy *copy, void *host, const struct wfb_seg *segs, size_t nr)
{
	/* CANN on A2 classifies the page-backed destination as HOST. */
	struct acl_memcpy_batch_attr attr = {
		.dst = { .type = ACL_MEM_LOCATION_TYPE_HOST },
		.src = { .id = copy->device, .type = ACL_MEM_LOCATION_TYPE_DEVICE },
	};
	size_t attr_index = 0, fail_index = SIZE_MAX;
	size_t i;
	char *dst = host;
	void **dsts, **srcs;
	size_t *sizes;
	int status;

	if (nr > copy->batch_capacity) {
		void *batch = realloc(copy->batch, nr * (2 * sizeof(void *) + sizeof(size_t)));

		if (!batch)
			return -ENOMEM;
		copy->batch = batch;
		copy->batch_capacity = nr;
	}
	dsts = copy->batch;
	srcs = dsts + copy->batch_capacity;
	sizes = (size_t *)(srcs + copy->batch_capacity);
	for (i = 0; i < nr; i++) {
		dsts[i] = dst;
		srcs[i] = (void *)(uintptr_t)segs[i].src;
		sizes[i] = segs[i].len;
		dst += segs[i].len;
	}
	status = acl.memcpy_batch(dsts, sizes, srcs, sizes, nr, &attr,
				  &attr_index, 1, &fail_index);
	if (!status)
		return 0;
	fprintf(stderr, "nds: aclrtMemcpyBatch failed with ACL status %d, index %zu\n",
		status, fail_index);
	return -EIO;
}

int nds_acl_copy(struct wfb_copy *copy, void *host, const struct wfb_seg *segs, size_t nr)
{
	char *dst = host;
	size_t i;

	if (copy->acl && copy->acl->memcpy_batch)
		return copy_batch(copy, host, segs, nr);
	for (i = 0; i < nr; i++) {
		const void *src = (const void *)(uintptr_t)segs[i].src;
		size_t len = segs[i].len;

		if (copy->acl) {
			int status = copy->acl->memcpy(dst, len, src, len,
						       ACL_MEMCPY_DEVICE_TO_HOST);

			if (status)
				return acl_result("aclrtMemcpy", status, EIO);
		} else {
			memcpy(dst, src, len);
		}
		dst += len;
	}
	return 0;
}
