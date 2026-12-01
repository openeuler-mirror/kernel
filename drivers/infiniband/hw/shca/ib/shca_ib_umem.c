// SPDX-License-Identifier: GPL-2.0-only

#include <linux/version.h>
#include <linux/module.h>
#include <rdma/ib_umem.h>
#include <linux/jiffies.h>
#include "shca_drv_ib.h"
#include "shca_drv_log.h"

#if !(defined SHCA_SUPPORT_OFED) && !(defined SHCA_HAVE_SG_APPEND_TABLE) \
	&& (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0))
void drv_ib_cont_pages(struct ib_umem *umem, u64 addr,
			unsigned long max_page_shift,
			int *shift, int *ncont)
{
	unsigned long tmp;
	unsigned long m;
	u64 base = ~0, p = 0;
	u64 len, pfn;
	int i = 0;
	struct scatterlist *sg;
	int entry;

	addr = addr >> PAGE_SHIFT;
	tmp = (unsigned long)addr;
	m = find_first_bit(&tmp, BITS_PER_LONG);
	if (max_page_shift)
		m = min_t(unsigned long, max_page_shift - PAGE_SHIFT, m);

	for_each_sg(umem->sg_head.sgl, sg, umem->nmap, entry) {
		len = sg_dma_len(sg) >> PAGE_SHIFT;
		pfn = sg_dma_address(sg) >> PAGE_SHIFT;
		if (base + p != pfn) {
			tmp = (unsigned long)(pfn | p);
			if (!IS_ALIGNED(tmp, 1 << m))
				m = find_first_bit(&tmp, BITS_PER_LONG);

			base = pfn;
			p = 0;
		}

		p += len;
		i += len;
	}

	if (i) {
		m = min_t(unsigned long, ilog2(roundup_pow_of_two(i)), m);

		*ncont = DIV_ROUND_UP(i, (1 << m));
	} else {
		m  = 0;
		*ncont = 0;
	}

	*shift = PAGE_SHIFT + m;
}

void drv_ib_populate_pas(struct shca_ib_dev *dev, struct ib_umem *umem,
				int page_shift, size_t offset, size_t num_pages,
				__be64 *pas)
{
	int shift = page_shift - PAGE_SHIFT;
	int mask = (1 << shift) - 1;
	size_t i, k, idx;
	u64 cur = 0;
	u64 base;
	size_t len;
	struct scatterlist *sg;
	int entry;

	i = 0;
	for_each_sg(umem->sg_head.sgl, sg, umem->nmap, entry) {
		len = sg_dma_len(sg) >> PAGE_SHIFT;
		base = sg_dma_address(sg);

		if (i + len < offset << shift) {
			i += len;
			continue;
		}

		if (i < offset << shift) {
			k = (offset << shift) - i;
			i = offset << shift;
		} else
			k = 0;

		for (; k < len; k++) {
			if (!(i & mask)) {
				cur = base + (k << PAGE_SHIFT);
				idx = (i >> shift) - offset;

				pas[idx] = cur;
			}
			i++;

			if (i >> shift >= offset + num_pages)
				return;
		}
	}

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "End, page_shift:%d, num_pages:%zu\n", page_shift, num_pages);
}

void shca_ib_populate_pas(struct shca_ib_dev *dev, struct ib_umem *umem,
			  int page_shift, __be64 *pas)
{
	return drv_ib_populate_pas(dev, umem, page_shift, 0,
#ifdef HAVE_RDMA_UMEM_NUM_DMA_BLOCKS
					  ib_umem_num_dma_blocks(umem, PAGE_SIZE),
#else
					  ib_umem_num_pages(umem),
#endif
					  pas);
}

int shca_ib_get_buf_offset(u64 addr, int page_shift, u32 *offset)
{
	u64 page_size;
	u64 page_mask;
	u64 off_size;
	u64 off_mask;
	u64 buf_off;

	page_size = (u64)1 << page_shift;
	page_mask = page_size - 1;
	buf_off = addr & page_mask;
	off_size = page_size >> 8;
	off_mask = off_size - 1;

	if (buf_off & off_mask)
		return -EINVAL;

	*offset = buf_off >> ilog2(off_size);
	return 0;
}
#endif
