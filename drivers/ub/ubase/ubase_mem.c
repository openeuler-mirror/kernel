// SPDX-License-Identifier: GPL-2.0+
/*
 * Copyright (c) 2026 HiSilicon Technologies Co., Ltd. All rights reserved.
 *
 */

#include <linux/kernel.h>
#if IS_ENABLED(CONFIG_IOVA_NOTIFY)
#include <linux/iova_notify.h>
#endif

#include "ubase_dtumem.h"
#include "ubase_rct.h"
#include "ubase_usc.h"
#include "ubase_mem.h"

static int ubase_eq_basic_alloc(struct ubase_dev *udev, struct ubase_eq *eq)
{
#if IS_ENABLED(CONFIG_IOVA_NOTIFY)
	eq->addr.addr = dma_alloc_coherent_with_notify(udev->dev, eq->addr.size,
						       &eq->addr.dma_addr,
						       udev->gfp);
#else
	eq->addr.addr = dma_alloc_coherent(udev->dev, eq->addr.size,
					   &eq->addr.dma_addr, udev->gfp);
#endif
	if (!eq->addr.addr)
		return -ENOMEM;

	return 0;
}

static void ubase_eq_basic_free(struct ubase_dev *udev, struct ubase_eq *eq)
{
#if IS_ENABLED(CONFIG_IOVA_NOTIFY)
	dma_free_coherent_with_notify(udev->dev, eq->addr.size, eq->addr.addr,
				      eq->addr.dma_addr);
#else
	dma_free_coherent(udev->dev, eq->addr.size, eq->addr.addr,
			  eq->addr.dma_addr);
#endif
	eq->addr.addr = NULL;
	eq->addr.dma_addr = 0;
}

static int ubase_eq_dtu_alloc(struct ubase_dev *udev, struct ubase_eq *eq)
{
	if (test_bit(UBASE_STATE_RST_HANDLING_B, &udev->state_bits) &&
	    eq->addr.page)
		return 0;

	eq->addr.addr = ubase_dtu_alloc(udev, &eq->addr.page, eq->addr.size,
					&eq->addr.dma_addr);
	if (eq->addr.addr)
		return 0;

	ubase_warn(udev, "eq dtu alloc unavailable, fallback to basic alloc.\n");

	return ubase_eq_basic_alloc(udev, eq);
}

static void ubase_eq_dtu_free(struct ubase_dev *udev, struct ubase_eq *eq)
{
	if (!eq->addr.page && !eq->addr.addr)
		return;

	/*
	 * The page pointer is used in DTU process. When the page pointer is
	 * not NULL, the addr pointer must be not NULL.
	 */
	if (eq->addr.page) {
		if (test_bit(UBASE_STATE_RST_HANDLING_B, &udev->state_bits)) {
			memset(eq->addr.addr, 0, eq->addr.size);
		} else {
			ubase_dtu_free(udev, eq->addr.page, eq->addr.size,
				       eq->addr.dma_addr);
			eq->addr.addr = NULL;
			eq->addr.page = NULL;
			eq->addr.dma_addr = 0;
		}
		return;
	}

	ubase_eq_basic_free(udev, eq);
}

static int ubase_rc_buf_basic_alloc(struct ubase_dev *udev,
				    struct ubase_rc_queue *entry, size_t size)
{
#if IS_ENABLED(CONFIG_IOVA_NOTIFY)
	entry->va = dma_alloc_coherent_with_notify(udev->dev, size,
						   &entry->iova, udev->gfp);
#else
	entry->va = dma_alloc_coherent(udev->dev, size, &entry->iova,
				       udev->gfp);
#endif
	if (!entry->va)
		return -ENOMEM;

	return 0;
}

static void ubase_rc_buf_basic_free(struct ubase_dev *udev,
				    struct ubase_rc_queue *entry, size_t size)
{
	if (!entry->va || !entry->iova)
		return;

#if IS_ENABLED(CONFIG_IOVA_NOTIFY)
	dma_free_coherent_with_notify(udev->dev, size, entry->va, entry->iova);
#else
	dma_free_coherent(udev->dev, size, entry->va, entry->iova);
#endif
	entry->va = NULL;
	entry->iova = 0;
}

static int ubase_rc_buf_usc_alloc(struct ubase_dev *udev,
				  struct ubase_rc_queue *entry, size_t size)
{
	if (!udev->usc_info.ops.alloc_mem)
		return -EINVAL;

	entry->va = udev->usc_info.ops.alloc_mem(udev->dev, &entry->iova, size,
						 UBASE_ALLOC_RC_ENTRY);
	if (!entry->va)
		return -ENOMEM;

	return 0;
}

static void ubase_rc_buf_usc_free(struct ubase_dev *udev,
				  struct ubase_rc_queue *entry, size_t size)
{
	if (!entry->va)
		return;

	udev->usc_info.ops.free_mem(udev->dev, &entry->iova, size,
				    UBASE_FREE_RC_ENTRY);
	entry->va = NULL;
}

static int ubase_rc_buf_dtu_alloc(struct ubase_dev *udev,
				  struct ubase_rc_queue *entry, size_t size)
{
	if (test_bit(UBASE_STATE_RST_HANDLING_B, &udev->state_bits) &&
	    entry->page)
		return 0;

	entry->va = ubase_dtu_alloc(udev, &entry->page, size, &entry->iova);
	if (entry->va)
		return 0;

	ubase_warn(udev, "rc buf dtu alloc unavailable, fallback to basic alloc.\n");

	return ubase_rc_buf_basic_alloc(udev, entry, size);
}

static void ubase_rc_buf_dtu_free(struct ubase_dev *udev,
				  struct ubase_rc_queue *entry, size_t size)
{
	if (!entry->page && !entry->va)
		return;

	if (entry->page) {
		if (test_bit(UBASE_STATE_RST_HANDLING_B, &udev->state_bits)) {
			memset(entry->va, 0, size);
		} else {
			ubase_dtu_free(udev, entry->page, size, entry->iova);
			entry->va = NULL;
			entry->iova = 0;
			entry->page = NULL;
		}
		return;
	}

	ubase_rc_buf_basic_free(udev, entry, size);
}

static int ubase_rc_buf_prealloc(struct ubase_dev *udev,
				 struct ubase_rc_queue *entry, size_t size)
{
	u32 rcq_size = ALIGN(udev->caps.udma_caps.rc_que_depth * UBASE_RCE_SIZE,
			     PAGE_SIZE);
	u32 rc_queue_idx = entry - udev->rc_entry;

	if (rcq_size > UBASE_PMEM_PAGE_SIZE) {
		entry->iova = udev->pmem_info.udma.dma_addr +
			      rc_queue_idx * rcq_size;
		return 0;
	}

	entry->iova = udev->pmem_info.udma.dma_addr +
		      rc_queue_idx / (UBASE_PMEM_PAGE_SIZE / rcq_size) *
		      UBASE_PMEM_PAGE_SIZE +
		      rc_queue_idx % (UBASE_PMEM_PAGE_SIZE / rcq_size) * rcq_size;

	return 0;
}

static void ubase_rc_buf_prealloc_free(struct ubase_dev *udev,
				       struct ubase_rc_queue *entry, size_t size)
{
	entry->iova = 0;
	entry->va = NULL;
}

static void ubase_mem_ops_usc_init(struct ubase_dev *udev)
{
	udev->mem_ops.eq.alloc = ubase_eq_basic_alloc;
	udev->mem_ops.eq.free = ubase_eq_basic_free;
	udev->mem_ops.rc_buf.alloc = ubase_rc_buf_usc_alloc;
	udev->mem_ops.rc_buf.free = ubase_rc_buf_usc_free;
}

static void ubase_mem_ops_dtu_init(struct ubase_dev *udev)
{
	udev->mem_ops.eq.alloc = ubase_eq_dtu_alloc;
	udev->mem_ops.eq.free = ubase_eq_dtu_free;
	udev->mem_ops.rc_buf.alloc = ubase_rc_buf_dtu_alloc;
	udev->mem_ops.rc_buf.free = ubase_rc_buf_dtu_free;
}

static void ubase_mem_ops_default_init(struct ubase_dev *udev)
{
	udev->mem_ops.eq.alloc = ubase_eq_basic_alloc;
	udev->mem_ops.eq.free = ubase_eq_basic_free;
	udev->mem_ops.rc_buf.alloc = ubase_rc_buf_basic_alloc;
	udev->mem_ops.rc_buf.free = ubase_rc_buf_basic_free;
}

void ubase_mem_ops_prealloc_init(struct ubase_dev *udev)
{
	if (ubase_dev_usc_supported(udev) || ubase_dev_dtu_supported(udev))
		return;

	udev->mem_ops.rc_buf.alloc = ubase_rc_buf_prealloc;
	udev->mem_ops.rc_buf.free = ubase_rc_buf_prealloc_free;
}

int ubase_mem_ops_init(struct ubase_dev *udev)
{
	if (ubase_dev_usc_supported(udev))
		ubase_mem_ops_usc_init(udev);
	else if (ubase_dev_dtu_supported(udev))
		ubase_mem_ops_dtu_init(udev);
	else
		ubase_mem_ops_default_init(udev);

	return 0;
}
