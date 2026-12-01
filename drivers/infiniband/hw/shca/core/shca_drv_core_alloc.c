// SPDX-License-Identifier: GPL-2.0-only

#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/numa.h>
#include <linux/bitmap.h>
#include <linux/dma-mapping.h>
#include "shca_driver.h"
#include "shca_drv_log.h"
#include "linux/gfp.h"

void *shca_drv_core_dma_zalloc_coherent_node(struct shca_core_dev *dev,
										size_t size, dma_addr_t *dma_handle,
										S32 node)
{
	struct device *device = drv_core_dma_dev(dev);
	struct shca_core_priv *priv = &dev->priv;
	S32 original_node;
	void *cpu_handle;

#ifdef HAVE_NUMA_MEM_ID
	if (node == NUMA_NO_NODE)
		node = numa_mem_id();
#endif

	mutex_lock(&priv->alloc_mutex);
	original_node = dev_to_node(device);
	set_dev_node(device, node);
	cpu_handle = dma_alloc_coherent(device, size, dma_handle, GFP_KERNEL | __GFP_ZERO);

	set_dev_node(device, original_node);
	mutex_unlock(&priv->alloc_mutex);
	return cpu_handle;
}
EXPORT_SYMBOL_GPL(shca_drv_core_dma_zalloc_coherent_node);

S32 shca_drv_core_frag_buf_alloc_node(struct shca_core_dev *dev, S32 size,
									struct shca_frag_buf *buf, S32 node)
{
	S32 i;
	S32 ret = 0;
	S32 frag_sz;
	struct shca_buf_ctx *frag;

	buf->size = size;
	buf->npages = DIV_ROUND_UP(size, PAGE_SIZE);
	buf->page_shift = PAGE_SHIFT;
	buf->frags = kcalloc(buf->npages, sizeof(struct shca_buf_ctx),
						 GFP_KERNEL);
	if (unlikely(!buf->frags)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "buf alloc failed, npages:%d, sz:%lu, errno:%d(%pe)\n",
			buf->npages, sizeof(struct shca_buf_ctx), ret, ERR_PTR(ret));
		goto end;
	}

	for (i = 0; i < buf->npages; i++) {
		frag = &buf->frags[i];
		frag_sz = min_t(S32, size, PAGE_SIZE);

		frag->buf = shca_drv_core_dma_zalloc_coherent_node(dev, frag_sz,
												&frag->map, node);
		if (unlikely(!frag->buf)) {
			ret = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(dev), "frag buf dma alloc failed, frag_sz:%d, errno:%d(%pe)\n",
				frag_sz, ret, ERR_PTR(ret));
			goto free;
		}

		if (unlikely(frag->map & ((1 << buf->page_shift) - 1))) {
			dma_free_coherent(drv_core_dma_dev(dev), frag_sz,
					  buf->frags[i].buf, buf->frags[i].map);
			ret = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(dev),
				"unexpected map alignment: %pad, page_shift:%d, errno:%d(%pe)\n",
				&frag->map, buf->page_shift, ret, ERR_PTR(ret));
			goto free;
		}
		size -= frag_sz;
	}

	goto end;

free:
	while (i--) {
		dma_free_coherent(drv_core_dma_dev(dev), PAGE_SIZE,
						buf->frags[i].buf, buf->frags[i].map);
	}
	kfree(buf->frags);
	buf->frags = NULL;
end:
	return	ret;
}
EXPORT_SYMBOL_GPL(shca_drv_core_frag_buf_alloc_node);

S32 shca_drv_core_frag_buf_alloc_node_PA(struct shca_core_dev *dev, S32 size,
									struct shca_frag_buf *buf, S32 node)
{
	S32 ret = 0;
	S32 frag_sz;
	struct shca_buf_ctx *frag;
	S32 pg_num = DIV_ROUND_UP(size, PAGE_SIZE);

	(VOID)node;
	buf->size = pg_num * PAGE_SIZE;
	buf->npages = 1;
	buf->page_shift = ilog2(2*1024*1024);
	buf->frags = kcalloc(pg_num, sizeof(struct shca_buf_ctx),
						 GFP_KERNEL);
	if (unlikely(!buf->frags)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev),
			"buf alloc failed, npages:%d, page_num:%d, sz:%lu, errno:%d(%pe)\n",
			buf->npages, pg_num, sizeof(struct shca_buf_ctx), ret, ERR_PTR(ret));
		goto end;
	}

	frag = buf->frags;
	frag_sz = buf->size;
	CMR_LOG_DEBUG(DEV_BDF(dev), "pg_num:%d,frag_sz %d\n", pg_num, frag_sz);
	frag_sz = 2*1024*1024;
	frag->buf = (void *)__get_free_pages(GFP_DMA, get_order(frag_sz));
	if (unlikely(!frag->buf)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev),
			"__get_free_pages failed, frag buf size:%d, errno:%d(%pe)\n",
			frag_sz, ret, ERR_PTR(ret));

		goto frag_free;
	}
	#ifdef HAVE_PCI_MAP_SINGLE
	frag->map = pci_map_single(dev->pdev, frag->buf, frag_sz, DMA_BIDIRECTIONAL);
	#else
	frag->map = dma_map_single(&dev->pdev->dev, frag->buf, frag_sz, DMA_BIDIRECTIONAL);
	#endif
	if (unlikely(!buf->frags->map)) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev),
			"can't map dma addr for buf, buf:%pad, page_shift:%u, errno:%d(%pe)\n",
			frag->buf, buf->page_shift, ret, ERR_PTR(ret));
		goto free;
	}

	CMR_LOG_DEBUG(DEV_BDF(dev), "frag->buf %p %pad, %d, ubuffer size:%d\n", frag->buf, &frag->map, frag_sz, size);
	goto end;

free:
	free_pages((ULong)buf->frags->buf, get_order(frag_sz));
frag_free:
	kfree(buf->frags);
end:
	return	ret;
}
EXPORT_SYMBOL_GPL(shca_drv_core_frag_buf_alloc_node_PA);

void shca_drv_core_frag_buf_free(struct shca_core_dev *dev,
								struct shca_frag_buf *buf)
{
	S32 size = buf->size;
	S32 i;
	S32 frag_sz;

	for (i = 0; i < buf->npages; i++) {
		frag_sz = min_t(S32, size, PAGE_SIZE);

		dma_free_coherent(drv_core_dma_dev(dev), frag_sz, buf->frags[i].buf,
						buf->frags[i].map);
		size -= frag_sz;
	}
	kfree(buf->frags);
	buf->frags = NULL;
}
EXPORT_SYMBOL_GPL(shca_drv_core_frag_buf_free);

void shca_drv_core_fill_page_frag_array(struct shca_frag_buf *buf,
													U64 *pbl)
{
	S32 i;

	for (i = 0; i < buf->npages; ++i)
		pbl[i] = buf->frags[i].map;
}
EXPORT_SYMBOL_GPL(shca_drv_core_fill_page_frag_array);
