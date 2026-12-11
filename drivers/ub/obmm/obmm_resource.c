// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright(c) Huawei Technologies Co., Ltd. 2025 All rights reserved.
 * Description: OBMM Framework's implementations.
 *
 * OBMM utilizes the iomem resource tree infrastructure to expose the physical address range of each
 * OBMM memory device to other kernel components. External accessors should never modify the
 * resource tree structure (with or without resource lock) and should take the resource lock while
 * traversing the resource tree edges. "walk_iomem_res_desc" declared in <linux/ioport.h> serves as
 * a valid accessing candidate.
 *
 * Resource Tree Structure:
 *
 * OBMM introduces two layers in the iomem resource tree:
 *
 *   1. The UBMEM resource: The UBMEM resource models a range of UB memory physical address range.
 *      The range of memory maps or may map remote memory. It is always a direct child of the iomem
 *      resource root node.
 *
 *   2. The OBMM memory device: The OBMM memory device resource models a range of UB memory physical
 *      address range which is associated with an OBMM memory device. It is always a leaf of the
 *      iomem resource tree.
 *
 * If the imported memory is manged with remote NUMA, there might an extra interior layers between
 * the two metioned above. In our context we refer to it as NUMA resource.
 *
 * Below is an example:
 *
 *   (iomem_resource)
 *      PREIMPORT_UBMEM
 *        System RAM (Remote)
 *          MEMID_1
 *          MEMID_2
 *      DIRECT_IMPORT_UBMEM
 *        System RAM (Remote)
 *          MEMID_3
 *      DIRECT_IMPORT_UBMEM
 *        MEMID_4
 *
 * Things become complicated when we are handling the removal of a memory device which shares the
 * preimport UBMEM resource with memory devices which outlives itself. Current NUMA remote
 * implementation would remove the "System RAM (Remote)" resource first and re-insert the resource
 * afterwards. The living memory devices would not be preserved. Therefore it is necessary to save
 * all the memory device descendents before shutting down the part of the preimport memory.
 *
 * Concurrency Notes:
 *
 * As metioned in the beginning, for external accessors, everything under ubmem_resource in the
 * iomem_resource tree might be read with kernel resource_lock but should never be modified (even
 * with the lock). The only exception would be memory hotplug / NUMA remote setup process which is
 * triggered by OBMM. With this presumption it is safe for OBMM itself to traverse the resource tree
 * without kernel resource lock. On contrast, all modifications to the subtree takes the kernel
 * resource lock to avoid racing with external readers. Lastly, there is a mutex per UBMEM resource
 * which synchronizes internal accesses to the subtree.
 */

#define pr_fmt(fmt) "OBMM: resource:" fmt

#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/module.h>

#include "obmm_resource.h"

#define MEMID_IORES_PREFIX "MEMID_"

struct ubmem_resource {
	struct resource res;
	bool preimport;

	/* serialize the children save-restore process (only necessary for preimport range) */
	struct mutex mutex;
	struct resource *memdev_res_shelter;
	bool memdev_restore_pending;
};

struct ubmem_resource *setup_ubmem_resource(phys_addr_t pa, resource_size_t size, bool preimport)
{
	int ret;
	struct ubmem_resource *ubmem_res;

	/* A UBMEM resource may outlive its creator on a terminal failure.  Pin
	 * the module so rmmod cannot unload the static res.name string while the
	 * resource is still visible through iomem_resource.
	 */
	if (!try_module_get(THIS_MODULE))
		return ERR_PTR(-ENODEV);

	ubmem_res = kzalloc(sizeof(struct ubmem_resource), GFP_KERNEL);
	if (!ubmem_res) {
		module_put(THIS_MODULE);
		return ERR_PTR(-ENOMEM);
	}

	ubmem_res->res.start = pa;
	ubmem_res->res.end = pa + size - 1;
	ubmem_res->res.name = preimport ? "PREIMPORT_UBMEM" : "DIRECT_IMPORT_UBMEM";
	ubmem_res->res.flags = IORESOURCE_MEM;

	ubmem_res->preimport = preimport;
	mutex_init(&ubmem_res->mutex);

	ret = insert_resource(&iomem_resource, &ubmem_res->res);
	if (ret) {
		kfree(ubmem_res);
		module_put(THIS_MODULE);
		return ERR_PTR(ret);
	}
	return ubmem_res;
}

static void free_memdev_list(struct resource *list)
{
	while (list) {
		struct resource *next = list->sibling;

		kfree(list->name);
		kfree(list);
		list = next;
	}
}

int release_ubmem_resource(struct ubmem_resource *ubmem_res)
{
	int ret;

	ret = remove_resource(&ubmem_res->res);
	if (ret)
		return ret;
	mutex_lock(&ubmem_res->mutex);
	free_memdev_list(ubmem_res->memdev_res_shelter);
	mutex_unlock(&ubmem_res->mutex);
	mutex_destroy(&ubmem_res->mutex);
	kfree(ubmem_res);
	module_put(THIS_MODULE);
	return 0;
}

/*
 * Move sheltered MEMID leaves back under the refreshed NUMA resource.
 *
 * A leaf that still conflicts is dropped from the shelter chain and leaked:
 * it has parent/sibling/child clear, is outside the resource tree, and has no
 * safe owner lookup in struct resource.  Freeing it here could race a backend
 * that still holds its pointer.  Restoring the remaining leaves keeps the
 * non-leaked part of the shared MEMID tree normal.
 */
static int restore_sheltered_memdev_locked(struct ubmem_resource *ubmem_res)
{
	struct resource *numa_res, *memdev_res, *next;

	numa_res = ubmem_res->res.child;
	if (!numa_res) {
		/* A preimport range whose NUMA re-add failed has no valid parent
		 * for its MEMID leaves. Keep them sheltered until add_memory_remote()
		 * recreates the NUMA resource; inserting them under UBMEM would
		 * make a later MEMID lookup treat a leaf as the NUMA parent.
		 */
		if (ubmem_res->preimport)
			return -EBUSY;
		numa_res = &ubmem_res->res;
	}

	memdev_res = ubmem_res->memdev_res_shelter;
	while (memdev_res) {
		/* request_resource() overwrites ->sibling with the resource-tree
		 * successor. Preserve the shelter successor before inserting and
		 * never clear ->sibling after a successful insertion.
		 */
		next = memdev_res->sibling;
		memdev_res->sibling = NULL;
		if (request_resource(numa_res, memdev_res)) {
			/* Explicitly leaked: no parent, no shelter link, no tree. */
			pr_err("failed to restore memdev resource %s under %s; leaking leaf\n",
			       memdev_res->name ? memdev_res->name : "(null)",
			       numa_res->name);
		}
		memdev_res = next;
	}
	ubmem_res->memdev_res_shelter = NULL;
	ubmem_res->memdev_restore_pending = false;
	return 0;
}

/* ubmem_res->mutex held. Save current NUMA children and append them to any
 * existing shelter chain. On failure, restore what was saved and unlock.
 */
static int lock_save_memdev_descendents_locked(struct ubmem_resource *ubmem_res)
{
	int ret;
	struct resource *numa_res, *memdev_res, *next, **shelter_tail;

	numa_res = ubmem_res->res.child;
	if (!numa_res)
		return 0;
	WARN_ON(numa_res->sibling != NULL);

	memdev_res = numa_res->child;
	if (memdev_res)
		ubmem_res->memdev_restore_pending = true;
	shelter_tail = &ubmem_res->memdev_res_shelter;
	while (*shelter_tail)
		shelter_tail = &(*shelter_tail)->sibling;
	while (memdev_res) {
		next = memdev_res->sibling;

		ret = release_resource(memdev_res);
		if (ret) {
			pr_err("failed to remove memdev resource %s: unexpected racing happened.\n",
			       memdev_res->name ? memdev_res->name : "(null)");
			goto out_restore;
		}
		memdev_res->child = memdev_res->parent = memdev_res->sibling = NULL;
		*shelter_tail = memdev_res;

		shelter_tail = &memdev_res->sibling;
		memdev_res = next;
	}
	return 0;

out_restore:
	{
		int restore_ret = restore_sheltered_memdev_locked(ubmem_res);

		if (restore_ret)
			ret = -ENOTRECOVERABLE;
	}
	mutex_unlock(&ubmem_res->mutex);
	return ret;
}

int restore_unlock_memdev_descendents(struct ubmem_resource *ubmem_res)
{
	int ret = 0;

	if (!ubmem_res->preimport)
		return 0;

	ret = restore_sheltered_memdev_locked(ubmem_res);
	mutex_unlock(&ubmem_res->mutex);
	return ret;
}

/* Reacquire the lock and shelter every live child before removing NUMA.
 * A previous restore may have left both live children and a non-empty shelter
 * chain, so pending must not skip this step.  A failed leaf is dropped by the
 * restore path and is not part of this chain anymore.
 */
int lock_memdev_descendents(struct ubmem_resource *ubmem_res)
{
	if (!ubmem_res->preimport)
		return 0;
	mutex_lock(&ubmem_res->mutex);
	return lock_save_memdev_descendents_locked(ubmem_res);
}

struct resource *setup_memdev_resource(struct ubmem_resource *ubmem_res, phys_addr_t pa,
				       resource_size_t size, int mem_id)
{
	int ret;
	struct resource *memdev_res, *parent;

	memdev_res = kzalloc(sizeof(struct resource), GFP_KERNEL);
	if (!memdev_res)
		return ERR_PTR(-ENOMEM);

	memdev_res->start = pa;
	memdev_res->end = pa + size - 1;
	memdev_res->flags = IORESOURCE_MEM | IORESOURCE_BUSY;
	memdev_res->name = kasprintf(GFP_KERNEL, MEMID_IORES_PREFIX "%d", mem_id);
	if (!memdev_res->name) {
		ret = -ENOMEM;
		goto err_free_res;
	}

	/* Be a descendent of the UBMEM resource */
	parent = &ubmem_res->res;
	mutex_lock(&ubmem_res->mutex);

	/* if NUMA resource is present, make itself a child of the NUMA resource */
	if (parent->child)
		parent = parent->child;

	ret = request_resource(parent, memdev_res);
	if (ret) {
		pr_err("failed to request resource under parent %s, ret=%pe.\n", parent->name,
		       ERR_PTR(ret));
		goto err_unlock;
	}

	mutex_unlock(&ubmem_res->mutex);
	return memdev_res;

err_unlock:
	mutex_unlock(&ubmem_res->mutex);
	kfree(memdev_res->name);
err_free_res:
	kfree(memdev_res);
	return ERR_PTR(ret);
}

/* Detach a backend-owned MEMID leaf from the tree without freeing it. */
int shelter_memdev_resource(struct ubmem_resource *ubmem_res, struct resource *memdev_res)
{
	struct resource **link;
	int ret = 0;

	mutex_lock(&ubmem_res->mutex);
	/* Transfer ownership out of the shared shelter before the backend-owned
	 * leaf is detached. This also covers a leaf kept after a partial restore.
	 */
	link = &ubmem_res->memdev_res_shelter;
	while (*link && *link != memdev_res)
		link = &(*link)->sibling;
	if (*link == memdev_res) {
		*link = memdev_res->sibling;
		memdev_res->sibling = NULL;
		if (!ubmem_res->memdev_res_shelter)
			ubmem_res->memdev_restore_pending = false;
	}
	if (memdev_res->parent) {
		ret = release_resource(memdev_res);
		if (!ret)
			memdev_res->child = memdev_res->parent = memdev_res->sibling = NULL;
	}
	mutex_unlock(&ubmem_res->mutex);
	return ret;
}

int restore_memdev_resource(struct ubmem_resource *ubmem_res, struct resource *memdev_res)
{
	struct resource *parent, **link;
	int ret = 0;

	mutex_lock(&ubmem_res->mutex);
	/* A normal shelter may still contain this backend-owned leaf. Transfer
	 * it out before reinserting it into the tree.
	 */
	link = &ubmem_res->memdev_res_shelter;
	while (*link && *link != memdev_res)
		link = &(*link)->sibling;
	if (*link == memdev_res) {
		*link = memdev_res->sibling;
		memdev_res->sibling = NULL;
		if (!ubmem_res->memdev_res_shelter)
			ubmem_res->memdev_restore_pending = false;
	}
	if (memdev_res->parent) {
		ret = 0;
		goto out;
	}
	parent = &ubmem_res->res;
	if (parent->child)
		parent = parent->child;
	else if (ubmem_res->preimport) {
		/* A preimport leaf must never be attached directly under UBMEM. */
		ret = -EBUSY;
		goto out;
	}
	memdev_res->sibling = NULL;
	ret = request_resource(parent, memdev_res);
out:
	mutex_unlock(&ubmem_res->mutex);
	return ret;
}

int free_memdev_resource(struct ubmem_resource *ubmem_res, struct resource *memdev_res)
{
	struct resource **link;
	int ret = 0;

	if (!memdev_res)
		return 0;

	if (!ubmem_res) {
		/* Preimport teardown cleared the backend's UBMEM pointer after a
		 * successful uncommit; the backend-owned leaf is then no longer on
		 * the shared shelter chain and can be freed without its mutex.
		 */
		if (memdev_res->parent)
			ret = release_resource(memdev_res);
		goto out_free;
	}

	mutex_lock(&ubmem_res->mutex);
	/* A defensive path can still have the leaf on the shared shelter;
	 * unlink it before freeing so the chain keeps no dangling node.
	 */
	link = &ubmem_res->memdev_res_shelter;
	while (*link && *link != memdev_res)
		link = &(*link)->sibling;
	if (*link == memdev_res) {
		*link = memdev_res->sibling;
		memdev_res->sibling = NULL;
		if (!ubmem_res->memdev_res_shelter)
			ubmem_res->memdev_restore_pending = false;
	}
	if (memdev_res->parent)
		ret = release_resource(memdev_res);
	mutex_unlock(&ubmem_res->mutex);
out_free:
	if (ret)
		return ret;
	kfree(memdev_res->name);
	kfree(memdev_res);
	return 0;
}
