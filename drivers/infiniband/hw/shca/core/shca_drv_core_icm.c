// SPDX-License-Identifier: GPL-2.0-only

#include <linux/vmalloc.h>
#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/bitmap.h>
#include <linux/atomic.h>
#include "shca_drv_core_icm.h"
#include "shca_drv_core_ifc.h"
#include "shca_drv_core_fw.h"
#include "shca_ifc_hw.h"
#include "shca_ifc_fw.h"
#include "shca_drv_core_traceid.h"
#include "shca_drv_traceid.h"
#include "shca_endian.h"

S32 g_pbl_entry_buddy_order = SHCA_PBL_ENTRY_ORDER;
S32 g_pbl_fpt_num = SHCA_PBL_FPT_NUM;

void *alloc_page_4k_statistics(struct shca_core_dev *core_dev, dma_addr_t *dma_addr)
{
	void *vaddr = NULL;

	vaddr = drv_core_alloc_page_4K(core_dev, dma_addr);
	if (vaddr == NULL) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc page 4K failed!\n");
		goto end;
	}
	core_dev->priv.icm_page_info.icm_dbg.icm_page_num++;
end:
	return vaddr;
}

void *alloc_pages_2M_statistics(struct shca_core_dev *core_dev, dma_addr_t *dma_addr)
{
	void *vaddr = NULL;

	vaddr = drv_core_alloc_page_2M(core_dev, dma_addr);
	if (vaddr == NULL) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc page 2M failed!\n");
		goto end;
	}
	core_dev->priv.icm_page_info.icm_dbg.icm_pages_num++;
end:
	return vaddr;
}

S32 shca_pbl_buddy_init(struct shca_pbl_buddy *buddy, S32 max_order)
{
	S32 ret	=	0;
	S32 i		=	0;
	ULong num	=	0;

	buddy->max_order = max_order;
	spin_lock_init(&buddy->buddy_lock);
	buddy->bits = kzalloc((buddy->max_order + 1) * sizeof(Long *), GFP_KERNEL);
	buddy->num_free = kzalloc((buddy->max_order + 1) * sizeof(S32 *), GFP_KERNEL);
	if ((buddy->bits == NULL) || (buddy->num_free == NULL)) {
		ret = -ENOMEM;
		goto err_out;
	}

	for (i = 0; i <= buddy->max_order; ++i) {
		num = BITS_TO_LONGS(1ul << (buddy->max_order - i));
		buddy->bits[i] = kvmalloc_array(num, sizeof(Long), GFP_KERNEL | __GFP_ZERO);
		if (!buddy->bits[i]) {
			LOG_DEV_ERROR(NULL, "kvmalloc_array s=%ld %llx bytes error\n", num, 1ULL * num * sizeof(Long));
			ret = -ENOMEM;
			goto err_out_free;
		}
	}

	set_bit(0, buddy->bits[buddy->max_order]);
	buddy->num_free[buddy->max_order] = 1;
	goto end;

err_out_free:
	for (i = 0; i <= buddy->max_order; ++i) {
		if (buddy->bits[i] != NULL)
			kvfree(buddy->bits[i]);
	}
err_out:
	kfree(buddy->bits);
	kfree(buddy->num_free);
end:
	return ret;
}

U64 shca_pbl_buddy_alloc(struct shca_pbl_buddy *buddy, S32 order)
{
	S32	cur_order	= 0;
	ULong	cur_mem_size	= 0;
	U64	seg = 0;

	spin_lock(&buddy->buddy_lock);

	for (cur_order = order; cur_order <= buddy->max_order; ++cur_order) {
		if (buddy->num_free[cur_order]) {
			cur_mem_size = 1UL << (buddy->max_order - cur_order);
			seg = find_first_bit(buddy->bits[cur_order], cur_mem_size);
			if (seg < cur_mem_size)
				goto found;
		}
	}

	spin_unlock(&buddy->buddy_lock);
	seg = SHCA_ICM_INVALID_ADDR;
	goto end;

 found:
	clear_bit(seg, buddy->bits[cur_order]);
	--buddy->num_free[cur_order];

	while (cur_order > order) {
		--cur_order;
		seg <<= 1;
		set_bit(seg ^ 1, buddy->bits[cur_order]);
		++buddy->num_free[cur_order];
	}

	spin_unlock(&buddy->buddy_lock);
	seg <<= order;

end:
	return seg;
}

void shca_pbl_buddy_free(struct shca_pbl_buddy *buddy, U64 seg, S32 order)
{
	seg >>= order;

	spin_lock(&buddy->buddy_lock);

	while (test_bit(seg ^ 1, buddy->bits[order])) {
		clear_bit(seg ^ 1, buddy->bits[order]);
		--buddy->num_free[order];
		seg >>= 1;
		++order;
	}

	set_bit(seg, buddy->bits[order]);
	++buddy->num_free[order];

	spin_unlock(&buddy->buddy_lock);
}

void shca_pbl_buddy_cleanup(struct shca_pbl_buddy *buddy)
{
	S32 i = 0;

	for (i = 0; i <= buddy->max_order; ++i)
		kvfree(buddy->bits[i]);

	kfree(buddy->bits);
	kfree(buddy->num_free);

}

S32 shca_icm_init_fpt_write(struct shca_core_dev *core_dev, U32 flag, U32 num, U32 fpt_index, U64 *paddr)
{
	S32 ret										  = 0;
	U32 in_len										  = 0;
	struct shca_ifc_fpt_write_in  *fpt_write_cmd_in   = NULL;
	struct shca_ifc_fpt_write_out fpt_write_cmd_out;

	memset(&fpt_write_cmd_out, 0, sizeof(fpt_write_cmd_out));

	(void)drv_core_trace_id_build();
	in_len = (sizeof(struct shca_ifc_fpt_write_in) + (sizeof(U64) * num));
	fpt_write_cmd_in = kvzalloc(in_len, GFP_KERNEL);
	if (fpt_write_cmd_in == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "init fpt write in alloc failed!\n");
		goto end;
	}

	fpt_write_cmd_in->in_header.opcode	 = SHCA_CMD_OP_WRITE_FPT;
	fpt_write_cmd_in->in_header.op_mod	 = 0;
	fpt_write_cmd_in->in_header.uid	 = 0;
	fpt_write_cmd_in->flag               = flag;
	fpt_write_cmd_in->fpt_index          = fpt_index;
	memcpy(fpt_write_cmd_in->fpt_entry, paddr, num * sizeof(U64));

	ret = shca_drv_core_cmd_exec(core_dev, fpt_write_cmd_in, in_len,
								 &fpt_write_cmd_out, sizeof(struct shca_ifc_fpt_write_out));
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM write fpt failed.(ret:%d)\n", ret);
		goto free;
	}
	ret = fpt_write_cmd_out.out_header.status;

free:
	kfree(fpt_write_cmd_in);
end:
	(void)drv_trace_id_set(0);
	return ret;
}

S32 shca_icm_ctx_page_record(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		core_dev->priv.icm_page_info.ctx_page_vaddr =
					vmalloc(SHCA_CONTEXT_FPT_NUM * SHCA_4K_PAGE_ENTRY_NUM * SHCA_CTX_ENTRY_SIZE);
		if (core_dev->priv.icm_page_info.ctx_page_vaddr == NULL) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx page record alloc failed!\n");
			ret = -ENOMEM;
			goto end;
		}
	}
end:
	return ret;
}

S32 shca_icm_pbl_page_record(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		core_dev->priv.icm_page_info.pbl_page_vaddr =
					vmalloc(g_pbl_fpt_num * SHCA_4K_PAGE_ENTRY_NUM * SHCA_PBL_ENTRY_SIZE);
		if (core_dev->priv.icm_page_info.pbl_page_vaddr == NULL) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page record alloc failed!\n");
			ret = -ENOMEM;
			goto end;
		}
	}
end:
	return ret;
}

S32 shca_icm_context_num_first_mode_page_alloc(struct shca_core_dev *core_dev, U64 base_addr)
{
	S32 ret						= 0;
	U32 fpt_index				= 0;
	void *spt_page_vaddr		= NULL;
	dma_addr_t spt_page_paddr	= 0;

	fpt_index = FPT_INDEX_GET(base_addr);

	spt_page_paddr = core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index];

	if (spt_page_paddr == SHCA_ICM_INVALID_ADDR) {
		spt_page_vaddr = alloc_pages_2M_statistics(core_dev, &spt_page_paddr);
		if (spt_page_vaddr == NULL) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "page alloc failed!\n");
			ret = -ENOMEM;
			goto end;
		}

		core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index] = spt_page_paddr;
		core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index] = spt_page_vaddr;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "ctx fpt index 0x%x paddr:%llx\n", fpt_index,
				core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index]);
		memset(spt_page_vaddr, SHCA_VA_INVALIED_VALUE, PAGE_SIZE_2M);
		ret = shca_icm_init_fpt_write(core_dev, SHCA_CONTEXT_WRITE_FIRSET_MODE_FLAG, 1,
									fpt_index, &core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index]);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "page alloc write fpt failed.(ret:%d)\n", ret);
			core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index] = NULL;
			core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index] = SHCA_ICM_INVALID_ADDR;
			goto page_free;
		}
	}
	goto end;

page_free:
	drv_core_dealloc_page_2M(core_dev, core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index],
				core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index]);
end:
	return ret;
}

S32 shca_icm_context_num_second_mode_page_alloc(struct shca_core_dev *core_dev, enum shca_context_type type,
																	U64 base_addr)
{
	S32 ret					= 0;
	U32 fpt_index				= 0;
	U32 spt_index				= 0;
	U64 spt_entry_paddr		= 0;
	S32  i						= 0;
	U64 *paddr					= NULL;
	void *ctx_page_vaddr[2]		= {NULL, NULL};
	dma_addr_t hw_page_paddr[2] = {0};
	S32 cnt						= 0;

	fpt_index = FPT_INDEX_GET(base_addr);

	spt_index = SPT_INDEX_GET(base_addr);

	if ((core_dev->priv.icm_page_info.ctx_fpt_index_last != fpt_index) ||
	   (core_dev->priv.icm_page_info.ctx_spt_index_last != spt_index)) {
		spt_entry_paddr = *(core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index] + spt_index);
		paddr = &spt_entry_paddr;
		if (*paddr == SHCA_ICM_INVALID_ADDR) {
			if ((type == SHCA_CONTEXT_TYPE_RESP) || (type == SHCA_CONTEXT_TYPE_IRBK) ||
				((type == SHCA_CONTEXT_TYPE_SSNT) && (core_dev->priv.cache_line_cfg == SHCA_TRUE))) {
				cnt = 2;
			} else
				cnt = 1;
			for (i = 0; i < cnt; i++) {
				ctx_page_vaddr[i] = alloc_page_4k_statistics(core_dev, &hw_page_paddr[i]);
				if (!ctx_page_vaddr[i]) {
					ret = -ENOMEM;
					goto ctx_page_free;
				}
				LOG_DEV_DEBUG(DEV_BDF(core_dev), "type:%d,context_paddr[%d]:%llx\n", type, i, hw_page_paddr[i]);
				core_dev->priv.icm_page_info.ctx_page_vaddr[fpt_index * SHCA_4K_PAGE_ENTRY_NUM + (spt_index + i)] =
									(U64)ctx_page_vaddr[i];
				memcpy((core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index] + (spt_index + i)),
							&hw_page_paddr[i], sizeof(U64));
				memset(ctx_page_vaddr[i], SHCA_VA_INVALIED_VALUE, PAGE_SIZE_4K);
			}
			core_dev->priv.icm_page_info.ctx_fpt_index_last = fpt_index;
			core_dev->priv.icm_page_info.ctx_spt_index_last = spt_index;

		}
	}
	goto end;

ctx_page_free:
	for (i = cnt - 1; i >= 0; i--) {
		if (ctx_page_vaddr[i] != NULL) {
			drv_core_dealloc_page_4K(core_dev, ctx_page_vaddr[i], hw_page_paddr[i]);
			*(core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index] + (spt_index + i))
				= SHCA_ICM_INVALID_ADDR;
		}
	}
end:
	return ret;
}

S32 shca_icm_pbl_second_mode_page_alloc(struct shca_core_dev *core_dev, U64 pbl_entry_cnt, U64 *pbl_entry_index)
{
	S32 ret				 = 0;
	U64 pbl_seg_index		 = 0;
	S32 order				 = 0;
	U64 pbl_liner_addr		 = 0;
	U32 fpt_index			 = 0;
	U64 i					 = 0;
	U64 j					 = 0;
	void *fpt_page_vaddr	 = NULL;
	dma_addr_t fpt_page_paddr = 0;

	for (order = 0, i = SHCA_PBL_ENTRY_PER_SEG; i < pbl_entry_cnt; i <<= 1)
		++order;

	pbl_seg_index = shca_pbl_buddy_alloc(&core_dev->priv.pbl_buddy, order);
	if (pbl_seg_index == SHCA_ICM_INVALID_ADDR) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl index alloc failed.\n");
		*pbl_entry_index = SHCA_ICM_INVALID_ADDR;
		goto end;
	}

	pbl_liner_addr = pbl_seg_index * SHCA_PBL_ENTRY_PER_SEG * SHCA_PBL_ENTRY_SIZE;

	for (j = 0; j < pbl_entry_cnt; j++) {
		fpt_index = FPT_INDEX_GET((pbl_liner_addr + j * SHCA_PBL_ENTRY_SIZE));
		if (core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index] == SHCA_ICM_INVALID_ADDR) {
			fpt_page_vaddr = alloc_pages_2M_statistics(core_dev, &fpt_page_paddr);
			if (fpt_page_vaddr == NULL) {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page alloc failed!\n");
				ret = -ENOMEM;
				shca_pbl_buddy_free(&core_dev->priv.pbl_buddy, pbl_seg_index, order);
				*pbl_entry_index = SHCA_ICM_INVALID_ADDR;
				goto end;
			}
			core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index] = fpt_page_paddr;
			core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[fpt_index] = fpt_page_vaddr;
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "pbl fpt index 0x%x paddr %llx", fpt_index,
						core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index]);

			ret = shca_icm_init_fpt_write(core_dev, SHCA_PBL_WRITE_FLAG, 1, fpt_index,
										&core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index]);
			if (ret != 0) {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM pbl write fpt failed.(ret:%d)\n", ret);
				core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index] = SHCA_ICM_INVALID_ADDR;
				drv_core_dealloc_page_2M(core_dev, core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[fpt_index],
					core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index]);
				shca_pbl_buddy_free(&core_dev->priv.pbl_buddy, pbl_seg_index, order);
				*pbl_entry_index = SHCA_ICM_INVALID_ADDR;
				goto end;
			}
		}
	}
	*pbl_entry_index = pbl_seg_index * SHCA_PBL_ENTRY_PER_SEG;
end:
	return ret;
}

S32 shca_icm_pbl_third_mode_page_alloc(struct shca_core_dev *core_dev, U64 pbl_entry_cnt, U64 *pbl_entry_index)
{
	S32 ret					 = 0;
	U64 pbl_seg_index		 = 0;
	S32 order				 = 0;
	U64 pbl_liner_addr		 = 0;
	U64 spt_paddr			 = 0;
	U32 fpt_index			 = 0;
	U32 spt_index			 = 0;
	U64 i					 = 0;
	U64 j					 = 0;
	void *spt_page_vaddr	 = NULL;
	dma_addr_t spt_page_paddr = 0;

	for (order = 0, i = SHCA_PBL_ENTRY_PER_SEG; i < pbl_entry_cnt; i <<= 1)
		++order;

	pbl_seg_index = shca_pbl_buddy_alloc(&core_dev->priv.pbl_buddy, order);
	if (pbl_seg_index == SHCA_ICM_INVALID_ADDR) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl index alloc failed.\n");
		ret = -ENOMEM;
		*pbl_entry_index = SHCA_ICM_INVALID_ADDR;
		goto end;
	}

	pbl_liner_addr = pbl_seg_index * SHCA_PBL_ENTRY_PER_SEG * SHCA_PBL_ENTRY_SIZE;
	for (j = 0; j < pbl_entry_cnt; j++) {
		fpt_index = FPT_INDEX_GET((pbl_liner_addr + (j * SHCA_PBL_ENTRY_SIZE)));
		spt_index = SPT_INDEX_GET((pbl_liner_addr + (j * SHCA_PBL_ENTRY_SIZE)));
		if ((core_dev->priv.icm_page_info.pbl_fpt_index_last != fpt_index) ||
			(core_dev->priv.icm_page_info.pbl_spt_index_last != spt_index)) {
			spt_paddr = *(core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[fpt_index] + spt_index);

			if (spt_paddr == SHCA_ICM_INVALID_ADDR) {
				spt_page_vaddr = alloc_page_4k_statistics(core_dev, &spt_page_paddr);
				if (spt_page_vaddr == NULL) {
					LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page alloc failed!\n");
					ret = -ENOMEM;
					shca_pbl_buddy_free(&core_dev->priv.pbl_buddy, pbl_seg_index, order);
					*pbl_entry_index = SHCA_ICM_INVALID_ADDR;
					goto end;
				}
				LOG_DEV_DEBUG(DEV_BDF(core_dev), "pbl_page_addr:%llx\n", spt_page_paddr);
				core_dev->priv.icm_page_info.pbl_page_vaddr[fpt_index * SHCA_4K_PAGE_ENTRY_NUM + spt_index] = (U64)spt_page_vaddr;
				memcpy((core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[fpt_index] + (spt_index)), &spt_page_paddr, sizeof(U64));
				memset(spt_page_vaddr, SHCA_VA_INVALIED_VALUE, PAGE_SIZE_4K);
			}
			core_dev->priv.icm_page_info.pbl_spt_index_last = spt_index;
			core_dev->priv.icm_page_info.pbl_fpt_index_last = fpt_index;

		}

	}

	*pbl_entry_index = pbl_seg_index * SHCA_PBL_ENTRY_PER_SEG;
end:
	return ret;
}

S32 shca_drv_core_qpn_init(struct shca_core_dev *core_dev)
{
	S32 ret    = 0;
	S32 qp_num = 0;

	if (g_icm_qp_num == -1) {
		qp_num =  1U << SHCA_CAP_GEN(core_dev, log_max_qp);
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "log_max_qp:%d!\n", SHCA_CAP_GEN(core_dev, log_max_qp));
	} else {
		qp_num = g_icm_qp_num;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "qp num from user intdenpent,qp num:%d!\n", g_icm_qp_num);
	}
	ret = shca_bitmap_init(core_dev, &core_dev->priv.qp_bitmap, qp_num, 0);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "qp bitmap init failed.(ret:%d)\n", ret);
		goto end;
	}

end:
	return ret;
}

S32 shca_drv_core_cqn_init(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "log_max_cq:%d!\n", SHCA_CAP_GEN(core_dev, log_max_cq));
	ret = shca_bitmap_init(core_dev, &core_dev->priv.cq_bitmap, 1 << SHCA_CAP_GEN(core_dev, log_max_cq), 0);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "cq bitmap init failed.(ret:%d)\n", ret);
		goto end;
	}

end:
	return ret;
}

S32 shca_drv_core_mkey_init(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "log_max_mkey:%d!\n", SHCA_CAP_GEN(core_dev, log_max_mkey));
	ret = shca_bitmap_init(core_dev, &core_dev->priv.mr_bitmap, 1 << SHCA_CAP_GEN(core_dev, log_max_mkey), 0);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "mr bitmap init failed.(ret:%d)\n", ret);
		goto end;
	}

end:
	return ret;
}

S32 shca_drv_core_srqn_init(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "log_max_srq:%d!\n", SHCA_CAP_GEN(core_dev, log_max_srq));
	ret = shca_bitmap_init(core_dev, &core_dev->priv.srq_bitmap, 1 << SHCA_CAP_GEN(core_dev, log_max_srq), 0);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "srq bitmap init failed.(ret:%d)\n", ret);
		goto end;
	}

end:
	return ret;
}

S32 shca_drv_core_ceqn_init(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	ret = shca_bitmap_init(core_dev, &core_dev->priv.ceq_bitmap, SHCA_CAP_GEN(core_dev, num_ceqs), 0);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ceq bitmap init failed.(ret:%d)\n", ret);
		goto end;
	}

end:
	return ret;
}

S32 shca_drv_core_aeqn_init(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	ret = shca_bitmap_init(core_dev, &core_dev->priv.aeq_bitmap, SHCA_CAP_GEN(core_dev, num_aeqs), 0);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "aeq bitmap init failed.(ret:%d)\n", ret);
		goto end;
	}

end:
	return ret;
}

S32 shca_drv_core_qp_other_ctx_alloc(struct shca_core_dev *core_dev, U32 qpn)
{
	S32 ret			= 0;
	U64 resp_base_addr	= 0;
	U64 irbk_base_addr	= 0;
	U64 ssnt_base_addr	= 0;
	U64 ssnt_size		= 0;

	resp_base_addr = SHCA_ICM_RESP_BASE_ADDR + qpn * SHCA_ICM_TYPE_RESPC_SIZE;
	irbk_base_addr = SHCA_ICM_IRBK_BASE_ADDR + qpn * SHCA_ICM_TYPE_IRBKC_SIZE;

	if (core_dev->priv.cache_line_cfg == SHCA_TRUE)
		ssnt_size = SHCA_ICM_TYPE_SSNTC_CACHELNINE_SIZE;
	else
		ssnt_size = SHCA_ICM_TYPE_SSNTC_NO_CACHELNINE_SIZE;
	ssnt_base_addr = SHCA_ICM_SSNT_BASE_ADDR + qpn * ssnt_size;

	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		ret = shca_icm_context_num_second_mode_page_alloc(core_dev, SHCA_CONTEXT_TYPE_RESP, resp_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "resp_base_addr alloc num page failed. (ret:%d)\n", ret);
			goto end;
		}

		ret = shca_icm_context_num_second_mode_page_alloc(core_dev, SHCA_CONTEXT_TYPE_IRBK, irbk_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "irbk_base_addr alloc num page failed. (ret:%d)\n", ret);
			goto end;
		}

		ret = shca_icm_context_num_second_mode_page_alloc(core_dev, SHCA_CONTEXT_TYPE_SSNT, ssnt_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ssnt_base_addr alloc num page failed. (ret:%d)\n", ret);
			goto end;
		}
	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		ret = shca_icm_context_num_first_mode_page_alloc(core_dev, resp_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "resp_base_addr alloc num page failed. (ret:%d)\n", ret);
			goto end;
		}
		ret = shca_icm_context_num_first_mode_page_alloc(core_dev, irbk_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "irbk_base_addr alloc num page failed. (ret:%d)\n", ret);
			goto end;
		}
		ret = shca_icm_context_num_first_mode_page_alloc(core_dev, ssnt_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ssnt_base_addr alloc num page failed. (ret:%d)\n", ret);
			goto end;
		}
	}

end:
	return ret;
}

S32 shca_drv_core_qpn_alloc(struct shca_core_dev *core_dev, U32 *num)
{
	S32 ret			= 0;
	U64 qp_base_addr	= 0;

	*num = shca_bitmap_alloc(&core_dev->priv.qp_bitmap);
	if (*num == SHCA_CORE_INVALID_BIT) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "shca_bitmap_alloc fail\n");
		drv_core_rsc_full_add(core_dev, SHCA_DEBUG_RSC_FULL_TYPE_QP);
		ret = -ENOMEM;
		goto end;
	}

	qp_base_addr = SHCA_ICM_QPC_BASE_ADDR + (*num) * SHCA_ICM_QPC_SIZE;

	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		ret = shca_icm_context_num_second_mode_page_alloc(core_dev, SHCA_CONTEXT_TYPE_QP, qp_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.qp_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
		ret = shca_drv_core_qp_other_ctx_alloc(core_dev, *num);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc qp other page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.qp_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		ret = shca_icm_context_num_first_mode_page_alloc(core_dev, qp_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.qp_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
		ret = shca_drv_core_qp_other_ctx_alloc(core_dev, *num);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc qp other page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.qp_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	}
	core_dev->priv.icm_page_info.icm_dbg.qp_num++;
end:
	return ret;
}

S32 shca_drv_core_cqn_alloc(struct shca_core_dev *core_dev, U32 *num)
{
	S32 ret			= 0;
	U64 cq_base_addr	= 0;

	*num = shca_bitmap_alloc(&core_dev->priv.cq_bitmap);
	if (*num == SHCA_CORE_INVALID_BIT) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "shca_bitmap_alloc fail\n");
		drv_core_rsc_full_add(core_dev, SHCA_DEBUG_RSC_FULL_TYPE_CQ);
		ret = -ENOMEM;
		goto end;
	}

	cq_base_addr = SHCA_ICM_CQC_BASE_ADDR + (*num) * SHCA_ICM_CQC_SIZE;

	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		ret = shca_icm_context_num_second_mode_page_alloc(core_dev, SHCA_CONTEXT_TYPE_CQ, cq_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.cq_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	} else {
		ret = shca_icm_context_num_first_mode_page_alloc(core_dev, cq_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.cq_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	}
	core_dev->priv.icm_page_info.icm_dbg.cq_num++;
end:
	return ret;
}

S32 shca_drv_core_mkey_alloc(struct shca_core_dev *core_dev, U32 *num)
{
	S32 ret			= 0;
	U64 mr_base_addr	= 0;

	*num = shca_bitmap_alloc(&core_dev->priv.mr_bitmap);
	if (*num == SHCA_CORE_INVALID_BIT) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "shca_bitmap_alloc fail\n");
		drv_core_rsc_full_add(core_dev, SHCA_DEBUG_RSC_FULL_TYPE_MR);
		ret = -ENOMEM;
		goto end;
	}

	mr_base_addr = SHCA_ICM_MPT_BASE_ADDR + (*num) * SHCA_ICM_MPT_SIZE;

	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		ret = shca_icm_context_num_second_mode_page_alloc(core_dev, SHCA_CONTEXT_TYPE_MR, mr_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "mr alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.mr_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		ret = shca_icm_context_num_first_mode_page_alloc(core_dev, mr_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "mr alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.mr_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	}
	core_dev->priv.icm_page_info.icm_dbg.mr_num++;
end:
	return ret;
}

S32 shca_drv_core_srqn_alloc(struct shca_core_dev *core_dev, U32 *num)
{
	S32 ret			= 0;
	U64 srq_base_addr	= 0;

	*num = shca_bitmap_alloc(&core_dev->priv.srq_bitmap);
	if (*num == SHCA_CORE_INVALID_BIT) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "shca_bitmap_alloc fail\n");
		drv_core_rsc_full_add(core_dev, SHCA_DEBUG_RSC_FULL_TYPE_SRQ);
		ret = -ENOMEM;
		goto end;
	}

	srq_base_addr = SHCA_ICM_SRQC_BASE_ADDR + (*num) * SHCA_ICM_SRQC_SIZE;

	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		ret = shca_icm_context_num_second_mode_page_alloc(core_dev, SHCA_CONTEXT_TYPE_SRQ, srq_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "srqn alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.srq_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	} else {
		ret = shca_icm_context_num_first_mode_page_alloc(core_dev, srq_base_addr);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "srqn alloc num page failed. (ret:%d)\n", ret);
			shca_bitmap_free(core_dev, &core_dev->priv.srq_bitmap, *num);
			*num = SHCA_CORE_INVALID_BIT;
			goto end;
		}
	}
	core_dev->priv.icm_page_info.icm_dbg.srq_num++;
end:
	return ret;
}

S32 shca_drv_core_ceqn_alloc(struct shca_core_dev *core_dev, U32 *num)
{
	S32 ret				= 0;

	*num = shca_bitmap_alloc(&core_dev->priv.ceq_bitmap);
	if (*num == SHCA_CORE_INVALID_BIT) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "shca_bitmap_alloc fail\n");
	}

	return ret;
}

S32 shca_drv_core_aeqn_alloc(struct shca_core_dev *core_dev, U32 *num)
{
	S32 ret				= 0;

	*num = shca_bitmap_alloc(&core_dev->priv.aeq_bitmap);
	if (*num == SHCA_CORE_INVALID_BIT) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "shca_bitmap_alloc fail\n");
		goto end;
	}
	*num = *num + SHCA_CAP_GEN(core_dev, num_ceqs);
end:
	return ret;
}

void shca_drv_core_qpn_free(struct shca_core_dev *core_dev, U32 num)
{
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "qpn free num:%d\n", num);
	shca_bitmap_free(core_dev, &core_dev->priv.qp_bitmap, num);
	core_dev->priv.icm_page_info.icm_dbg.qp_num--;
}

void shca_drv_core_cqn_free(struct shca_core_dev *core_dev, U32 num)
{
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "cqn free num:%d\n", num);
	shca_bitmap_free(core_dev, &core_dev->priv.cq_bitmap, num);
	core_dev->priv.icm_page_info.icm_dbg.cq_num--;
}

void shca_drv_core_mkey_free(struct shca_core_dev *core_dev, U32 num)
{
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "mkey free num:%d\n", num);
	shca_bitmap_free(core_dev, &core_dev->priv.mr_bitmap, num);
	core_dev->priv.icm_page_info.icm_dbg.mr_num--;
}

void shca_drv_core_srqn_free(struct shca_core_dev *core_dev, U32 num)
{
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "srqn free num:%d\n", num);
	shca_bitmap_free(core_dev, &core_dev->priv.srq_bitmap, num);
	core_dev->priv.icm_page_info.icm_dbg.srq_num--;
}

void shca_drv_core_ceqn_free(struct shca_core_dev *core_dev, U32 num)
{
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "ceqn free num:%d\n", num);
	shca_bitmap_free(core_dev, &core_dev->priv.ceq_bitmap, num);
}

void shca_drv_core_aeqn_free(struct shca_core_dev *core_dev, U32 num)
{
	U32 aeqn = 0;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "aeqn free num:%d\n", num);
	aeqn = num - SHCA_CAP_GEN(core_dev, num_ceqs);
	shca_bitmap_free(core_dev, &core_dev->priv.aeq_bitmap, aeqn);
}

S32 shca_drv_core_all_context_num_init(struct shca_core_dev *core_dev)
{
	S32 ret = 0;

	ret = shca_drv_core_qpn_init(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context qp bitmap init failed.(ret:%d)\n", ret);
		goto end;
	}

	ret = shca_drv_core_cqn_init(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context cq bitmap init failed.(ret:%d)\n", ret);
		goto qp_free;
	}

	ret = shca_drv_core_mkey_init(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context mr bitmap init failed.(ret:%d)\n", ret);
		goto cq_free;
	}

	ret = shca_drv_core_srqn_init(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context srq bitmap init failed.(ret:%d)\n", ret);
		goto mkey_free;
	}

	ret = shca_drv_core_ceqn_init(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context ceq bitmap init failed.(ret:%d)\n", ret);
		goto srq_free;
	}

	ret = shca_drv_core_aeqn_init(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context aeq bitmap init failed.(ret:%d)\n", ret);
		goto ceq_free;
	}
	goto end;

ceq_free:
	shca_bitmap_cleanup(&core_dev->priv.ceq_bitmap);
srq_free:
	shca_bitmap_cleanup(&core_dev->priv.srq_bitmap);
mkey_free:
	shca_bitmap_cleanup(&core_dev->priv.mr_bitmap);
cq_free:
	shca_bitmap_cleanup(&core_dev->priv.cq_bitmap);
qp_free:
	shca_bitmap_cleanup(&core_dev->priv.qp_bitmap);
end:
	return ret;
}

void shca_drv_core_all_context_num_exit(struct shca_core_dev *core_dev)
{
	if (core_dev->priv.qp_bitmap.table != NULL)
		shca_bitmap_cleanup(&core_dev->priv.qp_bitmap);
	if (core_dev->priv.cq_bitmap.table != NULL)
		shca_bitmap_cleanup(&core_dev->priv.cq_bitmap);
	if (core_dev->priv.mr_bitmap.table != NULL)
		shca_bitmap_cleanup(&core_dev->priv.mr_bitmap);
	if (core_dev->priv.srq_bitmap.table != NULL)
		shca_bitmap_cleanup(&core_dev->priv.srq_bitmap);
	if (core_dev->priv.ceq_bitmap.table != NULL)
		shca_bitmap_cleanup(&core_dev->priv.ceq_bitmap);
	if (core_dev->priv.aeq_bitmap.table != NULL)
		shca_bitmap_cleanup(&core_dev->priv.aeq_bitmap);
}

S32 shca_icm_context_first_mode_init(struct shca_core_dev *core_dev)
{
	S32 ret					= 0;
	U32    ack_fpt_index		= 0;
	void *ack_page_vaddr		= NULL;
	dma_addr_t ack_page_paddr	= 0;
	S32 i						= 0;
	U64 ack_timeout_liner_addr	= 0;

	for (i = 0; i < SHCA_ACK_TIMEOUT_NUM; i++) {
		ack_page_vaddr = alloc_pages_2M_statistics(core_dev, &ack_page_paddr);
		if (ack_page_vaddr == NULL) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ack first mode fpt page alloc failed!\n");
			ret = -ENOMEM;
			goto ack_page_free;
		}
		if (core_dev->priv.cache_line_cfg == SHCA_TRUE)
			ack_timeout_liner_addr = SHCA_ICM_ACK_TIMEOUT_BASE_ADDR_CACHELINE;
		else
			ack_timeout_liner_addr = SHCA_ICM_ACK_TIMEOUT_BASE_ADDR_NO_CACHELINE;
		ack_fpt_index = FPT_INDEX_GET(ack_timeout_liner_addr) + i;
		memset(ack_page_vaddr, SHCA_VA_INVALIED_VALUE, PAGE_SIZE_2M);
		core_dev->priv.icm_page_info.context_fpt_vaddr_image[ack_fpt_index] = ack_page_vaddr;
		core_dev->priv.icm_page_info.context_fpt_paddr_image[ack_fpt_index] = ack_page_paddr;
		ret = shca_icm_init_fpt_write(core_dev, SHCA_CONTEXT_WRITE_FIRSET_MODE_FLAG, 1,
								 ack_fpt_index, &core_dev->priv.icm_page_info.context_fpt_paddr_image[ack_fpt_index]);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ack first mode fpt write failed.(ret:%d)\n", ret);
			goto ack_page_free;
		}
	}
	goto end;

ack_page_free:
	for (i = SHCA_ACK_TIMEOUT_NUM - 1; i >= 0; i--) {
		ack_fpt_index = FPT_INDEX_GET(ack_timeout_liner_addr) + i;
		ack_page_paddr = core_dev->priv.icm_page_info.context_fpt_paddr_image[ack_fpt_index + i];
		if (ack_page_paddr != SHCA_ICM_INVALID_ADDR) {
			drv_core_dealloc_page_2M(core_dev, core_dev->priv.icm_page_info.context_fpt_vaddr_image[ack_fpt_index],
					core_dev->priv.icm_page_info.context_fpt_paddr_image[ack_fpt_index]);
			core_dev->priv.icm_page_info.context_fpt_vaddr_image[ack_fpt_index] = NULL;
			core_dev->priv.icm_page_info.context_fpt_paddr_image[ack_fpt_index] = SHCA_ICM_INVALID_ADDR;
		}
	}

end:
	return ret;
}

void shca_icm_context_first_mode_exit(struct shca_core_dev *core_dev)
{
	S32 i	= 0;

	for (i = 0; i < SHCA_CONTEXT_FPT_NUM; i++) {
		if (core_dev->priv.icm_page_info.context_fpt_paddr_image[i] == SHCA_ICM_INVALID_ADDR)
			continue;
		drv_core_dealloc_page_2M(core_dev, core_dev->priv.icm_page_info.context_fpt_vaddr_image[i],
								core_dev->priv.icm_page_info.context_fpt_paddr_image[i]);
		core_dev->priv.icm_page_info.context_fpt_vaddr_image[i] = NULL;
		core_dev->priv.icm_page_info.context_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
	}
}

S32 shca_icm_context_second_mode_init(struct shca_core_dev *core_dev)
{
	S32    ret									= 0;
	U32    ack_fpt_index						= 0;
	U32    ack_spt_index						= 0;
	void *ack_virt_addr						= NULL;
	S32    i									= 0;
	S32    j									= 0;
	dma_addr_t fpt_page_paddr					= 0;
	dma_addr_t ack_page_paddr					= 0;
	void *ack_page_vaddr						= NULL;
	U64 ack_timeout_liner_addr					= 0;

	for (i = 0; i < SHCA_CONTEXT_FPT_NUM; i++) {
		core_dev->priv.icm_page_info.context_fpt_vaddr_image[i] = alloc_page_4k_statistics(core_dev, &fpt_page_paddr);
		if (!core_dev->priv.icm_page_info.context_fpt_vaddr_image[i]) {
			ret = -ENOMEM;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init context second mode fpt page alloc failed.(num=%d)\n", i);
			goto fpt_page_free;
		}
		core_dev->priv.icm_page_info.context_fpt_paddr_image[i] = fpt_page_paddr;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "context_fpt_paddr_image[%d]:%llx\n", i,
					core_dev->priv.icm_page_info.context_fpt_paddr_image[i]);
		memset(core_dev->priv.icm_page_info.context_fpt_vaddr_image[i], SHCA_VA_INVALIED_VALUE, PAGE_SIZE_4K);

	}

	ret = shca_icm_init_fpt_write(core_dev, SHCA_CONTEXT_WRITE_SECOND_MODE_FLAG, SHCA_CONTEXT_FPT_NUM,
								 0, core_dev->priv.icm_page_info.context_fpt_paddr_image);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init context second mode fpt write failed.(ret:%d)\n", ret);
		goto fpt_page_free;
	}

	if (core_dev->priv.cache_line_cfg == SHCA_TRUE)
		ack_timeout_liner_addr = SHCA_ICM_ACK_TIMEOUT_BASE_ADDR_CACHELINE;
	else
		ack_timeout_liner_addr = SHCA_ICM_ACK_TIMEOUT_BASE_ADDR_NO_CACHELINE;
	for (j = 0; j < SHCA_ACK_TIMEOUT_NUM; j++) {
		ack_fpt_index = FPT_INDEX_GET((ack_timeout_liner_addr + (j * PAGE_SIZE_2M)));
		ack_spt_index = SPT_INDEX_GET((ack_timeout_liner_addr + (j * PAGE_SIZE_2M)));
		ack_virt_addr = core_dev->priv.icm_page_info.context_fpt_vaddr_image[ack_fpt_index];

		for (i = 0; i < SHCA_ACK_PAGE_NUM; i++) {
			ack_page_vaddr = alloc_page_4k_statistics(core_dev, &ack_page_paddr);
			if (!ack_page_vaddr) {
				ret = -ENOMEM;
				LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init context second mode ACK page alloc failed.(num=%d)\n", i);
				goto ack_page_free;
			}
			core_dev->priv.icm_page_info.ctx_page_vaddr[ack_fpt_index * SHCA_4K_PAGE_ENTRY_NUM + (ack_spt_index + i)]
									= (U64)ack_page_vaddr;
			memcpy((U64 *)ack_virt_addr + i, &ack_page_paddr, sizeof(ack_page_paddr));
			memset(ack_page_vaddr, SHCA_VA_INVALIED_VALUE, PAGE_SIZE_4K);
		}
	}
	goto end;

ack_page_free:
	for (j = SHCA_ACK_TIMEOUT_NUM - 1; j >= 0; j--) {
		for (i = SHCA_ACK_PAGE_NUM - 1; i >= 0; i--) {
			ack_page_paddr = *(core_dev->priv.icm_page_info.context_fpt_vaddr_image[ack_fpt_index + j] + i);
			if (ack_page_paddr != SHCA_ICM_INVALID_ADDR) {
				ack_page_vaddr = (void *)core_dev->priv.icm_page_info.ctx_page_vaddr[
					(ack_fpt_index + j)  * SHCA_4K_PAGE_ENTRY_NUM + i];
				drv_core_dealloc_page_4K(core_dev, ack_page_vaddr, ack_page_paddr);
			}
		}
	}
fpt_page_free:
	for (i = SHCA_CONTEXT_FPT_NUM - 1; i >= 0; i--) {
		if (core_dev->priv.icm_page_info.context_fpt_paddr_image[i] != SHCA_ICM_INVALID_ADDR) {
			drv_core_dealloc_page_4K(core_dev, core_dev->priv.icm_page_info.context_fpt_vaddr_image[i],
				core_dev->priv.icm_page_info.context_fpt_paddr_image[i]);
			core_dev->priv.icm_page_info.context_fpt_vaddr_image[i] = NULL;
			core_dev->priv.icm_page_info.context_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
		}
	}
end:
	return ret;
}

void shca_icm_context_second_mode_exit(struct shca_core_dev *core_dev)
{
	S32 i				= 0;
	S32 j				= 0;
	dma_addr_t paddr	= 0;
	void *vaddr			= NULL;

	for (i = 0; i < SHCA_CONTEXT_FPT_NUM; i++) {
		for (j = 0; j < SHCA_4K_PAGE_ENTRY_NUM; j++) {
			paddr =
				*(core_dev->priv.icm_page_info.context_fpt_vaddr_image[i] + j);
			if (paddr != SHCA_ICM_INVALID_ADDR) {
				vaddr = (void *)core_dev->priv.icm_page_info.ctx_page_vaddr[i * SHCA_4K_PAGE_ENTRY_NUM + j];
				drv_core_dealloc_page_4K(core_dev, vaddr, paddr);
			}
		}
		drv_core_dealloc_page_4K(core_dev, core_dev->priv.icm_page_info.context_fpt_vaddr_image[i],
					core_dev->priv.icm_page_info.context_fpt_paddr_image[i]);
		core_dev->priv.icm_page_info.context_fpt_vaddr_image[i] = NULL;
		core_dev->priv.icm_page_info.context_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
		cond_resched();
	}
	vfree(core_dev->priv.icm_page_info.ctx_page_vaddr);
	core_dev->priv.icm_page_info.ctx_page_vaddr = NULL;

	return;
}

S32 shca_icm_pbl_first_and_third_mode_init(struct shca_core_dev *core_dev)
{
	(void)core_dev;
	return 0;
}

void shca_icm_pbl_first_and_third_mode_exit(struct shca_core_dev *core_dev)
{
	(void)core_dev;
}

S32 shca_icm_pbl_third_mode_init(struct shca_core_dev *core_dev)
{
	S32 ret					= 0;
	dma_addr_t fpt_page_paddr	= 0;
	S32 i						= 0;

	for (i = 0; i < g_pbl_fpt_num; i++) {
		core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i] = alloc_page_4k_statistics(core_dev, &fpt_page_paddr);
		if (core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i] == NULL) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init pbl third mode fpt page alloc failed.(num=%d)\n", i);
			ret = -ENOMEM;
			goto fpt_page_free;
		}
		core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i] = fpt_page_paddr;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "pbl_fpt_paddr_image[%d]:%llx\n", i,
						core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i]);
		memset(core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i], SHCA_VA_INVALIED_VALUE,
				PAGE_SIZE_4K);
	}

	ret = shca_icm_init_fpt_write(core_dev, SHCA_PBL_WRITE_FLAG, g_pbl_fpt_num,
								 0, core_dev->priv.icm_page_info.pbl_fpt_paddr_image);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init pbl third mode fpt write failed.(ret:%d)\n", ret);
		goto fpt_page_free;
	}
	goto end;

fpt_page_free:
	for (i = g_pbl_fpt_num - 1; i >= 0; i--) {
		if (core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i] != SHCA_ICM_INVALID_ADDR) {
			drv_core_dealloc_page_4K(core_dev, core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i],
				core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i]);
			core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i] = NULL;
			core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
		}
	}
end:
	return ret;
}

void shca_icm_pbl_third_mode_exit(struct shca_core_dev *core_dev)
{
	S32 i			= 0;
	S32 j			= 0;
	U64 paddr		= 0;
	void *vaddr		= NULL;

	for (i = 0; i < g_pbl_fpt_num; i++) {
		for (j = 0; j < SHCA_4K_PAGE_ENTRY_NUM; j++) {
			paddr = *(core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i] + j);
			if (paddr != SHCA_ICM_INVALID_ADDR) {
				vaddr = (void *)core_dev->priv.icm_page_info.pbl_page_vaddr[i * SHCA_4K_PAGE_ENTRY_NUM + j];
				drv_core_dealloc_page_4K(core_dev, vaddr, paddr);
			}
		}
		drv_core_dealloc_page_4K(core_dev, core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i],
					core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i]);
		core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i] = NULL;
		core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
		cond_resched();
	}
	vfree(core_dev->priv.icm_page_info.pbl_page_vaddr);
	core_dev->priv.icm_page_info.pbl_page_vaddr = NULL;
	return;
}

void shca_icm_pbl_second_mode_exit(struct shca_core_dev *core_dev)
{
	S32 i	= 0;

	for (i = 0; i < g_pbl_fpt_num; i++) {
		if (core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i] == SHCA_ICM_INVALID_ADDR)
			continue;
		drv_core_dealloc_page_2M(core_dev, core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i],
						core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i]);
		core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i] = NULL;
		core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
	}
}

S32 shca_icm_pbl_second_mode_alloc(struct shca_core_dev *core_dev, enum shca_context_type type,
						U64 pbl_entry_cnt, U8 *pbl_mode, U64 *pbl_entry_index)
{
	S32 ret = 0;

	if (((type == SHCA_CONTEXT_TYPE_QP) || (type == SHCA_CONTEXT_TYPE_SRQ)) && (pbl_entry_cnt > SHCA_PBL_2M_ENTRY_NUM)) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe srq or qp cross page.\n");
		*pbl_entry_index = SHCA_ICM_INVALID_ADDR;
		*pbl_mode = SHCA_ICM_PBL_ERR_TYPE;
		ret = -EINVAL;
		goto end;

	} else {
		ret = shca_icm_pbl_second_mode_page_alloc(core_dev, pbl_entry_cnt, pbl_entry_index);
		if (ret < 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl alloc failed.\n");
			*pbl_mode = SHCA_ICM_PBL_ERR_TYPE;
			goto end;
		}
#if defined(SHCA_SUPPORT_FPGA) || defined(SHCA_SUPPORT_ASIC)
		if (((type == SHCA_CONTEXT_TYPE_CQ) || (type == SHCA_CONTEXT_TYPE_CEQ) || (type == SHCA_CONTEXT_TYPE_AEQ))
			&& (pbl_entry_cnt <= SHCA_PBL_2M_ENTRY_NUM)) {
			*pbl_mode = SHCA_ICM_PBL_FIRST;
		} else
			*pbl_mode = SHCA_ICM_PBL_SECOND;
#else
		*pbl_mode = SHCA_ICM_PBL_SECOND;
#endif
	}
end:
	return ret;
}

S32 shca_icm_pbl_third_mode_alloc(struct shca_core_dev *core_dev, enum shca_context_type type,
											U64 pbl_entry_cnt, U8 *pbl_mode, U64 *pbl_entry_index)
{
	S32 ret = 0;

	if (((type == SHCA_CONTEXT_TYPE_QP) || (type == SHCA_CONTEXT_TYPE_SRQ)) && (pbl_entry_cnt > SHCA_4K_PAGE_ENTRY_NUM)) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe srq or qp cross page.\n");
		*pbl_entry_index = SHCA_ICM_INVALID_ADDR;
		*pbl_mode = SHCA_ICM_PBL_ERR_TYPE;
		ret = -EINVAL;
		goto end;
	} else {
		ret = shca_icm_pbl_third_mode_page_alloc(core_dev, pbl_entry_cnt, pbl_entry_index);
		if (ret <  0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl alloc failed.\n");
			*pbl_mode = SHCA_ICM_PBL_ERR_TYPE;
			goto end;
		}

#if defined(SHCA_SUPPORT_FPGA) || defined(SHCA_SUPPORT_ASIC)
		if (((type == SHCA_CONTEXT_TYPE_CQ) || (type == SHCA_CONTEXT_TYPE_CEQ) || (type == SHCA_CONTEXT_TYPE_AEQ))
			&& (pbl_entry_cnt <= SHCA_4K_PAGE_ENTRY_NUM)) {
			*pbl_mode = SHCA_ICM_PBL_FIRST;
		} else
			*pbl_mode = SHCA_ICM_PBL_THIRD;
#else
		*pbl_mode = SHCA_ICM_PBL_THIRD;
#endif
	}
end:
	return ret;
}

S32 shca_icm_context_num_get(struct shca_core_dev *core_dev, enum shca_context_type type, U32 *num)
{
	S32 ret = 0;

	mutex_lock(&core_dev->priv.num_mutex);
	switch (type) {
	case SHCA_CONTEXT_TYPE_QP:
		ret = shca_drv_core_qpn_alloc(core_dev, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "qpn alloc failed.(ret:%d)\n", ret);
		break;
	case SHCA_CONTEXT_TYPE_MR:
		ret = shca_drv_core_mkey_alloc(core_dev, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "mkey alloc failed.(ret:%d)\n", ret);
		break;
	case SHCA_CONTEXT_TYPE_SRQ:
		ret = shca_drv_core_srqn_alloc(core_dev, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "srqn alloc failed.(ret:%d)\n", ret);
		break;
	case SHCA_CONTEXT_TYPE_CQ:
		ret = shca_drv_core_cqn_alloc(core_dev, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "cqn alloc failed.(ret:%d)\n", ret);
		break;
	case SHCA_CONTEXT_TYPE_CEQ:
		ret = shca_drv_core_ceqn_alloc(core_dev, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ceqn alloc failed.(ret:%d)\n", ret);
		break;
	case SHCA_CONTEXT_TYPE_AEQ:
		ret = shca_drv_core_aeqn_alloc(core_dev, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "aeqn alloc failed.(ret:%d)\n", ret);
		break;
	default:
		ret = -EDOM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe input parameter error\n");
	}

	mutex_unlock(&core_dev->priv.num_mutex);

	return ret;
}
EXPORT_SYMBOL(shca_icm_context_num_get);

void shca_icm_context_num_put(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num)
{
	mutex_lock(&core_dev->priv.num_mutex);
	switch (type) {
	case SHCA_CONTEXT_TYPE_QP:
		shca_drv_core_qpn_free(core_dev, num);
		break;
	case SHCA_CONTEXT_TYPE_MR:
		shca_drv_core_mkey_free(core_dev, num);
		break;
	case SHCA_CONTEXT_TYPE_SRQ:
		shca_drv_core_srqn_free(core_dev, num);
		break;
	case SHCA_CONTEXT_TYPE_CQ:
		shca_drv_core_cqn_free(core_dev, num);
		break;
	case SHCA_CONTEXT_TYPE_CEQ:
		shca_drv_core_ceqn_free(core_dev, num);
		break;
	case SHCA_CONTEXT_TYPE_AEQ:
		shca_drv_core_aeqn_free(core_dev, num);
		break;
	default:
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe input parameter error\n");
	}

	mutex_unlock(&core_dev->priv.num_mutex);
}
EXPORT_SYMBOL(shca_icm_context_num_put);

S32 shca_icm_context_get_ctx_len(struct shca_core_dev *core_dev, enum shca_context_type type, U32 opcode, U32 *ctx_len)
{
	S32 ret = 0;

	switch (type) {
	case SHCA_CONTEXT_TYPE_QP:
		if (opcode == SHCA_CMD_OP_READ_CTX)
			*ctx_len = SHCA_ICM_QPC_SIZE;
		else
			*ctx_len = SHCA_QPC_SOFT_REGION_LENTH;
		break;
	case SHCA_CONTEXT_TYPE_MR:
	case SHCA_CONTEXT_TYPE_SRQ:
	case SHCA_CONTEXT_TYPE_CQ:
	case SHCA_CONTEXT_TYPE_CEQ:
	case SHCA_CONTEXT_TYPE_AEQ:
		*ctx_len = SHCA_OTHER_CONTEXT_LENTH;
		break;
	default:
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe input parameter error\n");
	}
	return ret;
}

S32 shca_icm_context_create(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, void *ctx)
{
	S32 ret														= 0;
	U32 in_len													= 0;
	U32 context_len												= 0;
	struct shca_ifc_ctx_create_and_modify_in  *ctx_creat_cmd_in = NULL;
	struct shca_ifc_ctx_create_and_modify_out ctx_creat_cmd_out;

	memset(&ctx_creat_cmd_out, 0, sizeof(ctx_creat_cmd_out));

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "context create type:%d, num:%d\n", type, num);
	ret = shca_icm_context_get_ctx_len(core_dev, type, SHCA_CMD_OP_CREATE_CTX, &context_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "icm context get ctx len failed\n");
		goto end;
	}
	in_len = sizeof(struct shca_ifc_ctx_create_and_modify_in) + context_len;
	ctx_creat_cmd_in = kvzalloc(in_len, GFP_KERNEL);
	if (ctx_creat_cmd_in == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx create buffer alloc failed!\n");
		goto end;
	}
	ctx_creat_cmd_in->in_header.opcode  = SHCA_CMD_OP_CREATE_CTX;
	ctx_creat_cmd_in->in_header.op_mod  = 0;
	ctx_creat_cmd_in->in_header.uid	= 0;
	ctx_creat_cmd_in->type				= type;
	ctx_creat_cmd_in->opcode			= SHCA_CONTEXT_CREATE;
	ctx_creat_cmd_in->num				= num;
	if (type == SHCA_CONTEXT_TYPE_QP) {
		ctx_creat_cmd_in->qp_modify_state = ((struct shca_ifc_qp_write_ctx *)ctx)->qp_state_trans;
		ctx_creat_cmd_in->db_cfg		  = ((struct shca_ifc_qp_write_ctx *)ctx)->db_cfg;
		memcpy(ctx_creat_cmd_in->ctx, (U8 *)(&(((struct shca_ifc_qp_write_ctx *)ctx)->qpc)), context_len);
	} else {
		ctx_creat_cmd_in->qp_modify_state = SHCA_CTX_INVALID_BIT;
		memcpy(ctx_creat_cmd_in->ctx, (U8 *)ctx, context_len);
	}
	ret = shca_drv_core_cmd_exec(core_dev, ctx_creat_cmd_in, in_len,
			&ctx_creat_cmd_out, sizeof(struct shca_ifc_ctx_create_and_modify_out));
	if (ret != 0) {
		if (type == SHCA_CONTEXT_TYPE_CQ) {
			if ((ctx_creat_cmd_out.out_header.status) == SHCA_CMD_STAT_CQ_IS_FLUSHING ||
				(ctx_creat_cmd_out.out_header.status) == SHCA_CMD_STAT_CQ_INVALID) {
				ret = ctx_creat_cmd_out.out_header.status;
			}
		}
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx create failed.(ret:%d)\n", ret);
		goto free;
	}

free:
	kfree(ctx_creat_cmd_in);
end:
	return ret;
}
EXPORT_SYMBOL(shca_icm_context_create);

S32 shca_icm_context_modify(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, void *ctx)
{
	S32 ret														 = 0;
	U32 in_len													 = 0;
	U32 context_len												 = 0;
	struct shca_ifc_ctx_create_and_modify_in  *ctx_modify_cmd_in = NULL;
	struct shca_ifc_ctx_create_and_modify_out ctx_modify_cmd_out;

	memset(&ctx_modify_cmd_out, 0, sizeof(ctx_modify_cmd_out));

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "context modify type:%d, num:%d\n", type, num);
	ret = shca_icm_context_get_ctx_len(core_dev, type, SHCA_CMD_OP_MODIFY_CTX, &context_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "icm context get ctx len failed\n");
		goto end;
	}
	in_len = sizeof(struct shca_ifc_ctx_create_and_modify_in) + context_len;
	ctx_modify_cmd_in = kvzalloc(in_len, GFP_KERNEL);
	if (ctx_modify_cmd_in == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx modify buffer alloc failed!\n");
		goto end;
	}
	ctx_modify_cmd_in->in_header.opcode = SHCA_CMD_OP_MODIFY_CTX;
	ctx_modify_cmd_in->in_header.op_mod = 0;
	ctx_modify_cmd_in->in_header.uid	= 0;
	ctx_modify_cmd_in->type				= type;
	ctx_modify_cmd_in->opcode			= SHCA_CONTEXT_MODIFY;
	ctx_modify_cmd_in->num				= num;
	if (type == SHCA_CONTEXT_TYPE_QP) {
		ctx_modify_cmd_in->qp_modify_state = ((struct shca_ifc_qp_write_ctx *)ctx)->qp_state_trans;
		ctx_modify_cmd_in->db_cfg		   = ((struct shca_ifc_qp_write_ctx *)ctx)->db_cfg;
		memcpy(ctx_modify_cmd_in->ctx, (U8 *)(&(((struct shca_ifc_qp_write_ctx *)ctx)->qpc)), context_len);
	} else {
		ctx_modify_cmd_in->qp_modify_state = SHCA_CTX_INVALID_BIT;
		memcpy(ctx_modify_cmd_in->ctx, (U8 *)ctx, context_len);
	}
	ret = shca_drv_core_cmd_exec(core_dev, ctx_modify_cmd_in, in_len,
			&ctx_modify_cmd_out, sizeof(struct shca_ifc_ctx_create_and_modify_out));
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx modify failed.(ret:%d)\n", ret);
		goto free;
	}

free:
	kfree(ctx_modify_cmd_in);
end:
	return ret;

}
EXPORT_SYMBOL(shca_icm_context_modify);

S32 shca_icm_context_read(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, void *ctx)
{
	S32 ret	                                   = 0;
	struct shca_ifc_ctx_read_in  *ctx_read_cmd_in  = NULL;
	struct shca_ifc_ctx_read_out *ctx_read_cmd_out = NULL;
	U32 out_len                                    = 0;
	U32 context_len                                = 0;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "read type:%d, num:%d\n", type, num);
	ctx_read_cmd_in = kvzalloc(sizeof(struct shca_ifc_ctx_read_in), GFP_KERNEL);
	if (ctx_read_cmd_in == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "icm context get ctx len failed\n");
		goto end;
	}

	ctx_read_cmd_in->in_header.opcode   = SHCA_CMD_OP_READ_CTX;
	ctx_read_cmd_in->in_header.op_mod   = 0;
	ctx_read_cmd_in->in_header.uid		= 0;
	ctx_read_cmd_in->type				= type;
	ctx_read_cmd_in->opcode			= SHCA_CONTEXT_READ;
	ctx_read_cmd_in->num				= num;

	ret = shca_icm_context_get_ctx_len(core_dev, type, SHCA_CMD_OP_READ_CTX, &context_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe input parameter error\n");
		goto end;
	}
	out_len = (sizeof(struct shca_ifc_ctx_read_out) + context_len);
	ctx_read_cmd_out = kvzalloc(out_len, GFP_KERNEL);
	if (ctx_read_cmd_out == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx READ buffer alloc failed!\n");
		goto cmd_in_free;
	}

	ret = shca_drv_core_cmd_exec(core_dev, ctx_read_cmd_in, sizeof(struct shca_ifc_ctx_read_in),
		ctx_read_cmd_out, out_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx read failed.(ret:%d)\n", ret);
		goto cmd_out_free;
	}

	memcpy(ctx, ctx_read_cmd_out->ctx, context_len);

cmd_out_free:
	kfree(ctx_read_cmd_out);
cmd_in_free:
	kfree(ctx_read_cmd_in);
end:
	return ret;
}
EXPORT_SYMBOL(shca_icm_context_read);

S32 shca_icm_context_destroy(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num)
{
	S32 ret = 0;
	struct shca_ifc_ctx_destroy_in *ctx_destroy_cmd_in = NULL;
	struct shca_ifc_ctx_destroy_out ctx_destroy_cmd_out;

	memset(&ctx_destroy_cmd_out, 0, sizeof(ctx_destroy_cmd_out));

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "destroy type:%d, num:%d\n", type, num);

	ctx_destroy_cmd_in = kvzalloc(sizeof(struct shca_ifc_ctx_destroy_in), GFP_KERNEL);
	if (ctx_destroy_cmd_in == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx destroy buffer alloc failed!\n");
		goto end;
	}

	ctx_destroy_cmd_in->in_header.opcode   = SHCA_CMD_OP_DESTROY_CTX;
	ctx_destroy_cmd_in->in_header.op_mod   = 0;
	ctx_destroy_cmd_in->in_header.uid	   = 0;
	ctx_destroy_cmd_in->type			   = type;
	ctx_destroy_cmd_in->opcode			   = SHCA_CONTEXT_DESTROY;
	ctx_destroy_cmd_in->num			   = num;

	ret = shca_drv_core_cmd_exec(core_dev, ctx_destroy_cmd_in, sizeof(struct shca_ifc_ctx_destroy_in),
								 &ctx_destroy_cmd_out, sizeof(struct shca_ifc_ctx_destroy_out));
	if (ret != 0) {
		if (type == SHCA_CONTEXT_TYPE_CQ) {
			if ((ctx_destroy_cmd_out.out_header.status) == SHCA_CMD_STAT_CQ_IS_FLUSHING)
				ret = ctx_destroy_cmd_out.out_header.status;
		}
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx destroy failed.(ret:%d)\n", ret);
		goto free;
	}

free:
	kfree(ctx_destroy_cmd_in);
end:
	return ret;
}
EXPORT_SYMBOL(shca_icm_context_destroy);

S32 shca_icm_context_rewrite(struct shca_core_dev *core_dev, enum shca_context_type type,
									U32 num, void *ctxIn, void *ctxOut)
{
	S32 ret													 = 0;
	U32 in_len													 = 0;
	U32 context_in_len											 = 0;
	U32 context_out_len											 = 0;
	U32 out_len													 = 0;
	struct shca_ifc_ctx_rewrite_in  *ctx_rewrite_cmd_in			 = NULL;
	struct shca_ifc_ctx_rewrite_out *ctx_rewrite_cmd_out		 = NULL;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "context modify type:%d, num:%d\n", type, num);
	ret = shca_icm_context_get_ctx_len(core_dev, type, SHCA_CMD_OP_REWRITE, &context_in_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "icm context get ctx len failed\n");
		goto end;
	}
	in_len = sizeof(struct shca_ifc_ctx_rewrite_in) + context_in_len;
	ctx_rewrite_cmd_in = kvzalloc(in_len, GFP_KERNEL);
	if (ctx_rewrite_cmd_in == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx modify buffer alloc failed!\n");
		goto end;
	}

	ctx_rewrite_cmd_in->in_header.opcode = SHCA_CMD_OP_REWRITE;
	ctx_rewrite_cmd_in->in_header.op_mod = 0;
	ctx_rewrite_cmd_in->in_header.uid	= 0;
	ctx_rewrite_cmd_in->type			= type;
	ctx_rewrite_cmd_in->opcode			= SHCA_CONTEXT_MODIFY;
	ctx_rewrite_cmd_in->num				= num;
	if (type == SHCA_CONTEXT_TYPE_QP) {
		ctx_rewrite_cmd_in->qp_modify_state = ((struct shca_ifc_qp_write_ctx *)ctxIn)->qp_state_trans;
		ctx_rewrite_cmd_in->db_cfg		   = ((struct shca_ifc_qp_write_ctx *)ctxIn)->db_cfg;
		memcpy(ctx_rewrite_cmd_in->ctx, (U8 *)(&(((struct shca_ifc_qp_write_ctx *)ctxIn)->qpc)), context_in_len);
	} else {
		ctx_rewrite_cmd_in->qp_modify_state = SHCA_CTX_INVALID_BIT;
		memcpy(ctx_rewrite_cmd_in->ctx, (U8 *)ctxIn, context_in_len);
	}

	ret = shca_icm_context_get_ctx_len(core_dev, type, SHCA_CMD_OP_READ_CTX, &context_out_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe input parameter error\n");
		goto end;
	}
	out_len = (sizeof(struct shca_ifc_ctx_read_out) + context_out_len);
	ctx_rewrite_cmd_out = kvzalloc(out_len, GFP_KERNEL);
	if (ctx_rewrite_cmd_out == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx READ buffer alloc failed!\n");
		goto cmd_in_free;
	}

	ret = shca_drv_core_cmd_exec(core_dev, ctx_rewrite_cmd_in, in_len, ctx_rewrite_cmd_out, out_len);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx modify failed.(ret:%d)\n", ret);
		goto cmd_out_free;
	}
	memcpy(ctxOut, ctx_rewrite_cmd_out->ctx, context_out_len);

cmd_out_free:
	kfree(ctx_rewrite_cmd_out);
cmd_in_free:
	kfree(ctx_rewrite_cmd_in);
end:
	return ret;
}
EXPORT_SYMBOL(shca_icm_context_rewrite);

S32 shca_icm_quick_detroy_mpt(struct shca_core_dev *core_dev, U32 num)
{
	S32 ret  = 0;
	U32 pull = QUICK_DESTROY_MPT_DONE_PULL_MAX;
	U32 reg_val;
	ULong flags;

	reg_val = QUICK_DESTROY_MPT_REG_VAL_GET(num);
	spin_lock_irqsave(&core_dev->priv.mr_destroy_lock, flags);
	iowrite32(SHCA_HOST_TO_LE_32(reg_val), &core_dev->pci_bar_reg->bar_destroy_mpt);
	do {
		reg_val = SHCA_LE_32_TO_HOST(ioread32(&core_dev->pci_bar_reg->bar_destroy_mpt));
		if (reg_val & BIT(QUICK_DESTROY_MPT_REG_DONE_BIT)) {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "quick destroy mpt success regVal:0x%x\n", reg_val);
			goto clear_done;
		}
	} while ((--pull) != 0);
	ret = -ETIMEDOUT;
	LOG_DEV_ERROR(DEV_BDF(core_dev), "quickdestroy failed:pull time out\n");
	goto end;
clear_done:
	reg_val = SHCA_LE_32_TO_HOST(ioread32(&core_dev->pci_bar_reg->bar_destroy_mpt));
	iowrite32(SHCA_HOST_TO_LE_32(reg_val & QUICK_DESTROY_MPT_DONE_CLEAR_VAL),
		&core_dev->pci_bar_reg->bar_destroy_mpt);
end:
	spin_unlock_irqrestore(&core_dev->priv.mr_destroy_lock, flags);
	return ret;
}

S32 shca_icm_context_destroy_mr(struct shca_core_dev *core_dev, U32 num, enum destroy_mpt_flag destroy_flag)
{
	S32 ret = 0;

	if (destroy_flag == BAR_DESTROY_MPT) {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "mpt bar quick destroy mr num:%d\n", num);
		ret = shca_icm_quick_detroy_mpt(core_dev, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "mpt bar quick destroy failed.(ret:%d)\n", ret);
	} else if (destroy_flag == CMD_PATH_DESTROY_MPT) {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "mpt cmd path destroy mr num:%d\n", num);
		ret = shca_icm_context_destroy(core_dev, SHCA_CONTEXT_TYPE_MR, num);
		if (ret != 0)
			LOG_DEV_ERROR(DEV_BDF(core_dev), "mpt cmd path destroy failed.(ret:%d)\n", ret);
	} else
		LOG_DEV_ERROR(DEV_BDF(core_dev), "input flag error.(flag:%d)\n", destroy_flag);
	return ret;
}
EXPORT_SYMBOL(shca_icm_context_destroy_mr);

S32 shca_icm_pbl_alloc(struct shca_core_dev *core_dev, enum shca_context_type type, U64 pbl_entry_cnt,
								U8 *pbl_mode, U64 *pbl_entry_index)
{
	S32 ret = 0;

	mutex_lock(&core_dev->priv.pbl_mutex);
	if (pbl_entry_cnt == 0) {
		*pbl_entry_index = SHCA_PBL_ENTRY_INDEX_INVALID_VAL;
		*pbl_mode = SHCA_ICM_PBL_ERR_TYPE;
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "alloc pbl entry cnt is 0\n");
		goto end;
	}
	if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_SECOND) {
		ret = shca_icm_pbl_second_mode_alloc(core_dev, type, pbl_entry_cnt, pbl_mode, pbl_entry_index);
		if (ret < 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl index alloc failed.\n");
			goto end;
		}
	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		ret = shca_icm_pbl_third_mode_alloc(core_dev, type, pbl_entry_cnt, pbl_mode, pbl_entry_index);
		if (ret < 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl index alloc failed.\n");
			goto end;
		}
	}
end:
	mutex_unlock(&core_dev->priv.pbl_mutex);
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "pbl_entry_index:%llx, type:%d, pbl_entry_cnt:%llx\n",
				*pbl_entry_index, type, pbl_entry_cnt);
	return ret;
}
EXPORT_SYMBOL(shca_icm_pbl_alloc);

void shca_icm_pbl_free(struct shca_core_dev *core_dev, U64 pbl_entry_index, U64 pbl_entry_cnt)
{
	S32 order	= 0;
	U64 i		= 0;
	U64 pbl_seg_index = 0;

	if (pbl_entry_cnt == 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl_entry_cnt==0, pbl_entry_cnt:%llx\n", pbl_entry_index);
		goto end;
	}
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "pbl_entry_index:%llx, pbl_entry_cnt:%llx\n", pbl_entry_index, pbl_entry_cnt);
	mutex_lock(&core_dev->priv.pbl_mutex);

	for (order = 0, i = SHCA_PBL_ENTRY_PER_SEG; i < pbl_entry_cnt; i <<= 1)
		++order;

	pbl_seg_index = pbl_entry_index / SHCA_PBL_ENTRY_PER_SEG;

	shca_pbl_buddy_free(&core_dev->priv.pbl_buddy, pbl_seg_index, order);

	mutex_unlock(&core_dev->priv.pbl_mutex);
end:
	return;
}
EXPORT_SYMBOL(shca_icm_pbl_free);

U64 shca_icm_fpt_alloc(struct shca_core_dev *core_dev, enum shca_context_type type, U64 fpt_entry_cnt, U8 *pbl_mode)
{
	(void)core_dev;
	(void)type;
	(void)fpt_entry_cnt;
	(void)pbl_mode;
	return 0;
}
EXPORT_SYMBOL(shca_icm_fpt_alloc);

void shca_icm_fpt_free(struct shca_core_dev *core_dev, U64 fpt_index, U64 fpt_entry_cnt)
{
	(void)core_dev;
	(void)fpt_index;
	(void)fpt_entry_cnt;
}
EXPORT_SYMBOL(shca_icm_fpt_free);

void shca_icm_context_num2lineraddr(struct shca_core_dev *core_dev, enum shca_context_type type,
										U32 num, U64 *liner_addr)
{
	U64 ssnt_size		= 0;

	switch (type) {
	case SHCA_CONTEXT_TYPE_QP:
		*liner_addr = SHCA_ICM_QPC_BASE_ADDR + num * SHCA_ICM_QPC_SIZE;
		break;
	case SHCA_CONTEXT_TYPE_CQ:
		*liner_addr = SHCA_ICM_CQC_BASE_ADDR + num * SHCA_ICM_CQC_SIZE;
		break;
	case SHCA_CONTEXT_TYPE_SRQ:
		*liner_addr = SHCA_ICM_SRQC_BASE_ADDR + num * SHCA_ICM_SRQC_SIZE;
		break;
	case SHCA_CONTEXT_TYPE_MR:
		*liner_addr = SHCA_ICM_MPT_BASE_ADDR + num * SHCA_ICM_MPT_SIZE;
		break;
	case SHCA_CONTEXT_TYPE_RESP:
		*liner_addr = SHCA_ICM_RESP_BASE_ADDR + num * SHCA_ICM_TYPE_RESPC_SIZE;
		break;
	case SHCA_CONTEXT_TYPE_IRBK:
		*liner_addr = SHCA_ICM_IRBK_BASE_ADDR + num * SHCA_ICM_TYPE_IRBKC_SIZE;
		break;
	case SHCA_CONTEXT_TYPE_SSNT:
		if (core_dev->priv.cache_line_cfg == SHCA_TRUE)
			ssnt_size = SHCA_ICM_TYPE_SSNTC_CACHELNINE_SIZE;
		else
			ssnt_size = SHCA_ICM_TYPE_SSNTC_NO_CACHELNINE_SIZE;
		*liner_addr = SHCA_ICM_SSNT_BASE_ADDR + num * ssnt_size;
		break;
	default:
		LOG_DEV_ERROR(DEV_BDF(core_dev), "maybe input parameter error\n");
		goto end;
	}
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "%d %u liner addr:%llx.\n", type, num, *liner_addr);
end:
	return;
}

void shca_icm_context_num2vaddr(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, U64 *ctx_addr)
{
	U64 liner_addr	= 0;
	U32 fpt_index		= 0;
	U64 fpt_paddr		= 0;
	U32 spt_index		= 0;
	U64 spt_paddr		= 0;
	U64 *ctx_page_vaddr = NULL;
	U64 ctx_vaddr      = 0;

	shca_icm_context_num2lineraddr(core_dev, type, num, &liner_addr);
	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		fpt_index = FPT_INDEX_GET(liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index] = NULL;
			*ctx_addr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "input para wrong\n");
			goto end;
		}
		ctx_page_vaddr = core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index];
		*ctx_addr = ((U64)ctx_page_vaddr + (liner_addr & PAGE_OFFSET_2M));

	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		fpt_index = FPT_INDEX_GET(liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			*ctx_addr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "input para wrong\n");
			goto end;
		}

		spt_index = SPT_INDEX_GET(liner_addr);
		spt_paddr = core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index][spt_index];
		if (spt_paddr == SHCA_ICM_INVALID_ADDR) {
			*ctx_addr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "input para wrong\n");
			goto end;
		}
		ctx_vaddr = core_dev->priv.icm_page_info.ctx_page_vaddr[fpt_index * SHCA_4K_PAGE_ENTRY_NUM + spt_index];
		*ctx_addr = ctx_vaddr + (liner_addr & PAGE_OFFSET_4k);
	}
end:
	return;

}
EXPORT_SYMBOL(shca_icm_context_num2vaddr);

void shca_icm_context_num2paddr(struct shca_core_dev *core_dev, enum shca_context_type type, U32 num, U64 *ctx_paddr)
{

	U64 liner_addr	= 0;
	U32 fpt_index		= 0;
	U64 fpt_paddr		= 0;
	U32 spt_index		= 0;
	U64 spt_paddr		= 0;

	shca_icm_context_num2lineraddr(core_dev, type, num, &liner_addr);
	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		fpt_index = FPT_INDEX_GET(liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			*ctx_paddr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "input para wrong\n");
			goto end;
		}
		*ctx_paddr = fpt_paddr + (liner_addr & PAGE_OFFSET_2M);

	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		fpt_index = FPT_INDEX_GET(liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.context_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			*ctx_paddr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "input para wrong\n");
			goto end;
		}

		spt_index = SPT_INDEX_GET(liner_addr);
		spt_paddr = core_dev->priv.icm_page_info.context_fpt_vaddr_image[fpt_index][spt_index];
		if (spt_paddr == SHCA_ICM_INVALID_ADDR) {
			*ctx_paddr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "input para wrong\n");
			goto end;
		}
		*ctx_paddr = spt_paddr + (liner_addr & PAGE_OFFSET_4k);
	}
end:
	return;
}
EXPORT_SYMBOL(shca_icm_context_num2paddr);

void shca_icm_pbl_index2vaddr(struct shca_core_dev *core_dev, U64 pbl_entry_index, U64 *pbl_addr)
{
	U64 pbl_liner_addr = 0;
	U32 fpt_index	   = 0;
	U64 fpt_paddr	   = 0;
	U32 spt_index	   = 0;
	U64 spt_paddr	   = 0;
	U64 page_offset    = 0;
	U64 pbl_vaddr      = 0;
	U64 *pbl_page_vaddr = NULL;

	pbl_liner_addr = pbl_entry_index * SHCA_PBL_ENTRY_SIZE;
	if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_SECOND) {
		fpt_index = FPT_INDEX_GET(pbl_liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			*pbl_addr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "fpt_paddr input para wrong\n");
			goto end;
		}

		pbl_page_vaddr = core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[fpt_index];
		page_offset = pbl_liner_addr & PAGE_OFFSET_2M;
		*pbl_addr = ((U64)pbl_page_vaddr + page_offset);

	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		fpt_index = FPT_INDEX_GET(pbl_liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			*pbl_addr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "fpt_paddr input para wrong\n");
			goto end;
		}

		spt_index = SPT_INDEX_GET(pbl_liner_addr);
		spt_paddr = core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[fpt_index][spt_index];
		if (spt_paddr == SHCA_ICM_INVALID_ADDR) {
			*pbl_addr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "spt_paddr input para wrong\n");
			goto end;
		}

		page_offset = pbl_liner_addr & PAGE_OFFSET_4k;
		pbl_vaddr = core_dev->priv.icm_page_info.pbl_page_vaddr[fpt_index * SHCA_4K_PAGE_ENTRY_NUM + spt_index];
		*pbl_addr = pbl_vaddr + page_offset;
	}

end:
	return;

}

void shca_icm_pbl_index2paddr(struct shca_core_dev *core_dev, U64 pbl_entry_index, U64 *pbl_paddr)
{
	U64 pbl_liner_addr = 0;
	U32 fpt_index	   = 0;
	U64 fpt_paddr	   = 0;
	U32 spt_index	   = 0;
	U64 spt_paddr	   = 0;
	U64 page_offset    = 0;

	pbl_liner_addr = pbl_entry_index * SHCA_PBL_ENTRY_SIZE;
	if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_SECOND) {
		fpt_index = FPT_INDEX_GET(pbl_liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			*pbl_paddr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "fpt_paddr input para wrong\n");
			goto end;
		}

		page_offset = pbl_liner_addr & PAGE_OFFSET_2M;
		*pbl_paddr = fpt_paddr + page_offset;

	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		fpt_index = FPT_INDEX_GET(pbl_liner_addr);
		fpt_paddr = core_dev->priv.icm_page_info.pbl_fpt_paddr_image[fpt_index];
		if (fpt_paddr == SHCA_ICM_INVALID_ADDR) {
			*pbl_paddr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "fpt_paddr input para wrong\n");
			goto end;
		}

		spt_index = SPT_INDEX_GET(pbl_liner_addr);
		spt_paddr = core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[fpt_index][spt_index];
		if (spt_paddr == SHCA_ICM_INVALID_ADDR) {
			*pbl_paddr = SHCA_ICM_INVALID_ADDR;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "spt_paddr input para wrong\n");
			goto end;
		}

		page_offset = pbl_liner_addr & PAGE_OFFSET_4k;
		*pbl_paddr = spt_paddr + page_offset;
	}

end:
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "pbl_mode:%d, pbl_entry_index:%llx,pbl_liner_addr:%llx, pbl_paddr:%llx\n",
			core_dev->priv.icm_page_info.icm_info.pbl_page_mode, pbl_entry_index, pbl_entry_index, *pbl_paddr);
}
EXPORT_SYMBOL(shca_icm_pbl_index2paddr);

void shca_icm_fpt_set(struct shca_core_dev *core_dev, U64 fpt_index, U64 fpt_entry_cnt, U64 *fpt_entry)
{
	(void)core_dev;
	(void)fpt_index;
	(void)fpt_entry_cnt;
	(void)fpt_entry;
}
EXPORT_SYMBOL(shca_icm_fpt_set);

void shca_icm_pbl_set(struct shca_core_dev *core_dev, U64 pbl_entry_index, U64 pbl_entry)
{
	U64 page_vaddr	  = 0;

	shca_icm_pbl_index2vaddr(core_dev, pbl_entry_index, &page_vaddr);
	if (page_vaddr == SHCA_ICM_INVALID_ADDR) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl_index2paddr failed!\n");
		goto end;
	}
	memcpy((U64 *)page_vaddr, &pbl_entry, sizeof(U64));
end:
	return;
}
EXPORT_SYMBOL(shca_icm_pbl_set);

S32 shca_bitmap_init(struct shca_core_dev *core_dev, struct shca_context_bitmap *bitmap, U32 num, U32 reserved_bot)
{
	S32 ret = 0;
	U32 i	= 0;

	bitmap->last = 0;
	bitmap->max = num;
	bitmap->table = kvcalloc(BITS_TO_LONGS(bitmap->max), sizeof(Long), GFP_KERNEL);
	if (bitmap->table == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "bitmap init alloc failed!\n");
		goto end;
	}
	mutex_init(&bitmap->bitmap_mutex);

	for (i = 0; i < reserved_bot; i++)
		set_bit(i, bitmap->table);

end:
	return ret;
}

U32 shca_bitmap_alloc(struct shca_context_bitmap *bitmap)
{
	U32 obj;

	mutex_lock(&bitmap->bitmap_mutex);
	obj = find_next_zero_bit(bitmap->table, bitmap->max, bitmap->last);

	if (obj >= bitmap->max)
		obj = find_first_zero_bit(bitmap->table, bitmap->max);

	if (obj < bitmap->max) {
		set_bit(obj, bitmap->table);
		bitmap->last = (obj + 1);
		if (bitmap->last == bitmap->max)
			bitmap->last = 0;
	} else
		obj = SHCA_CORE_INVALID_BIT;

	mutex_unlock(&bitmap->bitmap_mutex);

	return obj;
}

void shca_bitmap_free(struct shca_core_dev *core_dev, struct shca_context_bitmap *bitmap, U32 obj)
{
	mutex_lock(&bitmap->bitmap_mutex);
	if (obj > bitmap->max) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "bitmap free failed\n");
		goto end;
	}
	clear_bit(obj, bitmap->table);
end:
	mutex_unlock(&bitmap->bitmap_mutex);
}

void shca_bitmap_cleanup(struct shca_context_bitmap *bitmap)
{
	kvfree(bitmap->table);
	bitmap->table = NULL;
	mutex_destroy(&bitmap->bitmap_mutex);
}

S32 shca_drv_core_query_fw_cacheline_cfg(struct shca_core_dev *dev, BOOL *cacheline_cfg)
{
	S32 ret;
	struct shca_cacheline_cfg cache_cfg;

	ret = shca_drv_core_query_fw_cfg(dev, FW_CFG_USER_ID, SHCA_CACHELINE_CFG_TLVID, &cache_cfg, sizeof(cache_cfg));
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "cacheline cfg get failed!(%d)\n", ret);
		goto end;
	} else
		*cacheline_cfg = cache_cfg.cacheline;
end:
	return ret;
}

VOID shca_drv_core_icm_region_type_get(struct shca_core_dev *core_dev,
														U32 *ctx_region_type,
														U32 *pbl_region_type)
{
	U8 app_mode                  = 0;

	app_mode = SHCA_CAP_GEN(core_dev, app_mode);

	if (app_mode != SHCA_ICM_APP_MOD_HPC) {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "hugetlb: app mode is custom mode, depend sub config\n");
		if (core_dev->priv.ctx_region_mode != REGION_MODE_2M) {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "hugetlb: ctx region mode is not hugepages\n");
			*ctx_region_type = SHCA_PAGE_SIZE_4K;
		} else {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "hugetlb: ctx region mode is hugepages\n");
			*ctx_region_type = SHCA_PAGE_SIZE_2M;
		}
		if (core_dev->priv.pbl_region_mode != REGION_MODE_2M) {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "hugetlb: pbl region mode is not hugepages\n");
			*pbl_region_type = SHCA_PAGE_SIZE_4K;
		} else {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "hugetlb: pbl region mode is hugepages\n");
			*pbl_region_type = SHCA_PAGE_SIZE_2M;
		}
	} else {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "hugetlb: app mode is hugepages\n");
		*ctx_region_type = SHCA_PAGE_SIZE_2M;
		*pbl_region_type = SHCA_PAGE_SIZE_2M;
	}

}

S32 shca_drv_core_icm_page_table_set(struct shca_core_dev *core_dev)
{
	U8 app_mode			= 0;
	BOOL hpc_en			= 0;
	S32 ret				= 0;

	app_mode = SHCA_CAP_GEN(core_dev, app_mode);

	hpc_en = drv_core_get_hugetlb_enabled(core_dev);
	switch (app_mode) {
	case SHCA_ICM_APP_MOD_GENERAL:
		if (hpc_en == SHCA_TRUE) {
			if (core_dev->priv.ctx_region_mode == REGION_MODE_2M) {
				core_dev->priv.icm_page_info.icm_info.context_page_mode = SHCA_ICM_CONTEXT_FIRST;
			} else if (core_dev->priv.ctx_region_mode == REGION_MODE_4K) {
				core_dev->priv.icm_page_info.icm_info.context_page_mode = SHCA_ICM_CONTEXT_SECOND;
				ret = shca_icm_ctx_page_record(core_dev);
				if (ret != 0) {
					LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx page record alloc failed\n");
					goto end;
				}
			} else {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx mode get failed.(app_mode:%d)\n", core_dev->priv.ctx_region_mode);
				goto end;
			}

			if (core_dev->priv.pbl_region_mode == REGION_MODE_2M) {
				core_dev->priv.icm_page_info.icm_info.pbl_page_mode = SHCA_ICM_PBL_SECOND;
			} else if (core_dev->priv.pbl_region_mode == REGION_MODE_4K) {
				core_dev->priv.icm_page_info.icm_info.pbl_page_mode = SHCA_ICM_PBL_THIRD;
				ret = shca_icm_pbl_page_record(core_dev);
				if (ret != 0) {
					LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page record alloc failed\n");
					goto end;
				}
			} else {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl mode get failed.(app_mode:%d)\n", core_dev->priv.pbl_region_mode);
				goto end;
			}
		} else {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "HPC mode page num is not enough, init with GENERAL mode!\n");
			core_dev->priv.icm_page_info.icm_info.context_page_mode = SHCA_ICM_CONTEXT_SECOND;
			core_dev->priv.icm_page_info.icm_info.pbl_page_mode = SHCA_ICM_PBL_THIRD;
			ret = shca_icm_ctx_page_record(core_dev);
			if (ret != 0) {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx page record alloc failed\n");
				goto end;
			}
			ret = shca_icm_pbl_page_record(core_dev);
			if (ret != 0) {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page record alloc failed\n");
				goto end;
			}
		}
		break;
	case SHCA_ICM_APP_MOD_HPC:
		if (hpc_en == SHCA_TRUE) {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "HPC mode page num is enough, init with HPC mode!\n");
			core_dev->priv.icm_page_info.icm_info.context_page_mode = SHCA_ICM_CONTEXT_FIRST;
			core_dev->priv.icm_page_info.icm_info.pbl_page_mode = SHCA_ICM_PBL_SECOND;
		} else {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "HPC mode page num is not enough, init with GENERAL mode!\n");
			core_dev->priv.icm_page_info.icm_info.context_page_mode = SHCA_ICM_CONTEXT_SECOND;
			core_dev->priv.icm_page_info.icm_info.pbl_page_mode = SHCA_ICM_PBL_THIRD;
			ret = shca_icm_ctx_page_record(core_dev);
			if (ret != 0) {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx page record alloc failed\n");
				goto end;
			}
			ret = shca_icm_pbl_page_record(core_dev);
			if (ret != 0) {
				LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page record alloc failed\n");
				goto end;
			}
		}
		break;
	case SHCA_ICM_APP_MOD_ALL_FLASH:
		core_dev->priv.icm_page_info.icm_info.context_page_mode = SHCA_ICM_CONTEXT_FIRST;
		core_dev->priv.icm_page_info.icm_info.pbl_page_mode = SHCA_ICM_PBL_HYBRID_MODE;
		break;
	default:
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM mode get failed.(app_mode:%d)\n", app_mode);
		ret = -EINVAL;
		goto end;
	}
end:
	return ret;
}

S32 drv_core_icm_init(struct shca_core_dev *core_dev)
{
	S32    ret				= 0;
	S32	i				= 0;
	U32 qpn				= 0xff;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "drv core init icm start!\n");

	ret = shca_drv_core_icm_page_table_set(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM region mode get failed!\n");
		goto end;
	}

	for (i = 0; i < SHCA_CONTEXT_FPT_NUM; i++) {
		core_dev->priv.icm_page_info.context_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
		core_dev->priv.icm_page_info.context_fpt_vaddr_image[i] = NULL;
	}

	core_dev->priv.icm_page_info.ctx_fpt_index_last = SHCA_CORE_INVALID_BIT;
	core_dev->priv.icm_page_info.ctx_spt_index_last = SHCA_CORE_INVALID_BIT;

	ret = shca_drv_core_all_context_num_init(core_dev);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init context num failed.(ret:%d)\n", ret);
		goto page_record_free;
	}

	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "ICM:ctx second mode!\n");
		ret = shca_icm_context_second_mode_init(core_dev);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init context second failed.(ret:%d)\n", ret);
			goto ctx_bitmap_exit;
		}
	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "ICM:ctx first mode!\n");
		ret = shca_icm_context_first_mode_init(core_dev);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init context first failed.(ret:%d)\n", ret);
			goto ctx_bitmap_exit;
		}
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context page mode error.(mode:%d)\n",
					core_dev->priv.icm_page_info.icm_info.context_page_mode);
		goto ctx_bitmap_exit;
	}

	mutex_init(&core_dev->priv.num_mutex);

	for (i = 0; i < g_pbl_fpt_num; i++) {
		core_dev->priv.icm_page_info.pbl_fpt_paddr_image[i] = SHCA_ICM_INVALID_ADDR;
		core_dev->priv.icm_page_info.pbl_fpt_vaddr_image[i] = NULL;
	}

	if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_HYBRID_MODE) {
		ret = shca_icm_pbl_first_and_third_mode_init(core_dev);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init pbl first_and_third mode failed.(ret:%d)\n", ret);
			goto ctx_mutex_destroy;
		}
	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "ICM:pbl third mode!\n");
		ret = shca_icm_pbl_third_mode_init(core_dev);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init pbl third mode failed.(ret:%d)\n", ret);
			goto ctx_mutex_destroy;
		}
	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_SECOND) {
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "pbl mode is second, nothing do it\n");
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page mode error.(mode:%d)\n",
					core_dev->priv.icm_page_info.icm_info.pbl_page_mode);
		goto ctx_mutex_destroy;
	}

	ret = shca_pbl_buddy_init(&core_dev->priv.pbl_buddy, g_pbl_entry_buddy_order);
	if (ret != 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ICM init buddy failed.(ret:%d)\n", ret);
		goto pbl_page_free;
	}
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "ICM init buddy order:%d.\n", g_pbl_entry_buddy_order);

	core_dev->priv.icm_page_info.pbl_fpt_index_last = SHCA_CORE_INVALID_BIT;
	core_dev->priv.icm_page_info.pbl_spt_index_last = SHCA_CORE_INVALID_BIT;

	mutex_init(&core_dev->priv.pbl_mutex);

	for (i = 0; i < SHCA_CONTEXT_QPN_START; i++) {
		ret = shca_drv_core_qpn_alloc(core_dev, &qpn);
		if (ret != 0) {
			LOG_DEV_ERROR(DEV_BDF(core_dev), "mad qpn alloc failed\n");
			goto pbl_mutex_destroy;
		}
	}

	spin_lock_init(&core_dev->priv.mr_destroy_lock);
	(void)drv_core_icm_create_debugfs_files(core_dev);
	goto end;

pbl_mutex_destroy:
	mutex_destroy(&core_dev->priv.pbl_mutex);
	(void)shca_pbl_buddy_cleanup(&core_dev->priv.pbl_buddy);
pbl_page_free:
	if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_HYBRID_MODE) {
		shca_icm_pbl_first_and_third_mode_exit(core_dev);
	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		shca_icm_pbl_third_mode_exit(core_dev);
	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_SECOND) {
		shca_icm_pbl_second_mode_exit(core_dev);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page mode error.(mode:%d)\n",
					core_dev->priv.icm_page_info.icm_info.pbl_page_mode);
	}
ctx_mutex_destroy:
	mutex_destroy(&core_dev->priv.num_mutex);
	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		shca_icm_context_second_mode_exit(core_dev);
	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		shca_icm_context_first_mode_exit(core_dev);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context page mode error.(mode:%d)\n",
					core_dev->priv.icm_page_info.icm_info.context_page_mode);
	}
ctx_bitmap_exit:
	shca_drv_core_all_context_num_exit(core_dev);
page_record_free:
	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		if (core_dev->priv.icm_page_info.pbl_page_vaddr != NULL)
			vfree(core_dev->priv.icm_page_info.pbl_page_vaddr);
		if (core_dev->priv.icm_page_info.ctx_page_vaddr != NULL)
			vfree(core_dev->priv.icm_page_info.ctx_page_vaddr);
	}
end:
	return ret;
}

S32 drv_core_icm_exit(struct shca_core_dev *core_dev)
{
	S32 ret = 0;
	S32 i	= 0;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "drv core icm exit start!\n");
	core_dev->priv.icm_page_info.icm_dbg.icm_page_num = 0;
	for (i = 0; i < SHCA_CONTEXT_QPN_START; i++)
		(void)shca_drv_core_qpn_free(core_dev, i);
	mutex_destroy(&core_dev->priv.pbl_mutex);
	(void)shca_pbl_buddy_cleanup(&core_dev->priv.pbl_buddy);
	if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_HYBRID_MODE) {
		shca_icm_pbl_first_and_third_mode_exit(core_dev);
	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_THIRD) {
		shca_icm_pbl_third_mode_exit(core_dev);
	} else if (core_dev->priv.icm_page_info.icm_info.pbl_page_mode == SHCA_ICM_PBL_SECOND) {
		shca_icm_pbl_second_mode_exit(core_dev);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page mode error.(mode:%d)\n",
					core_dev->priv.icm_page_info.icm_info.pbl_page_mode);
	}
	mutex_destroy(&core_dev->priv.num_mutex);
	shca_drv_core_all_context_num_exit(core_dev);
	if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_SECOND) {
		shca_icm_context_second_mode_exit(core_dev);
	} else if (core_dev->priv.icm_page_info.icm_info.context_page_mode == SHCA_ICM_CONTEXT_FIRST) {
		shca_icm_context_first_mode_exit(core_dev);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "context page mode error.(mode:%d)\n",
					core_dev->priv.icm_page_info.icm_info.context_page_mode);
		ret = -EINVAL;
		goto end;
	}
	drv_core_icm_clean_debug_files(core_dev);
end:
	return ret;
}

S32 drv_core_icm_qp_page_num(struct shca_core_dev *core_dev, enum huge_page_type page_type)
{
	U32 qpn_max					= 0;
	U64 qp_base_addr			= 0;
	U64 resp_base_addr			= 0;
	U64 irbk_base_addr			= 0;
	U64 ssnt_base_addr			= 0;
	S32 sum					= 0;
	U32 fpt_index				= 0;
	U32 spt_index				= 0;
	U64 ssnt_size				= 0;

	qpn_max = (1 << SHCA_CAP_GEN(core_dev, log_max_qp)) - 1;
	qp_base_addr = SHCA_ICM_QPC_BASE_ADDR + qpn_max * SHCA_ICM_QPC_SIZE;
	resp_base_addr = SHCA_ICM_RESP_BASE_ADDR + qpn_max * SHCA_ICM_TYPE_RESPC_SIZE;
	irbk_base_addr = SHCA_ICM_IRBK_BASE_ADDR + qpn_max * SHCA_ICM_TYPE_IRBKC_SIZE;
	if (core_dev->priv.cache_line_cfg == SHCA_TRUE)
		ssnt_size = SHCA_ICM_TYPE_SSNTC_CACHELNINE_SIZE;
	else
		ssnt_size = SHCA_ICM_TYPE_SSNTC_NO_CACHELNINE_SIZE;
	ssnt_base_addr = SHCA_ICM_SSNT_BASE_ADDR + qpn_max * ssnt_size;

	if (page_type == SHCA_PAGE_SIZE_4K) {
		fpt_index = FPT_INDEX_GET(qp_base_addr);
		spt_index = SPT_INDEX_GET(qp_base_addr);
		sum =  sum + (fpt_index - SHCA_QPC_FPT_INDEX + 1) +
			SHCA_4K_PAGE_ENTRY_NUM*(fpt_index - SHCA_QPC_FPT_INDEX) + spt_index;

		fpt_index = FPT_INDEX_GET(resp_base_addr);
		spt_index = SPT_INDEX_GET(resp_base_addr);
		sum = sum + (fpt_index - SHCA_RESP_FPT_INDEX + 1) +
			SHCA_4K_PAGE_ENTRY_NUM*(fpt_index - SHCA_RESP_FPT_INDEX) + spt_index;

		fpt_index = FPT_INDEX_GET(irbk_base_addr);
		spt_index = SPT_INDEX_GET(irbk_base_addr);
		sum = sum + (fpt_index - SHCA_IRBK_FPT_INDEX + 1) +
				SHCA_4K_PAGE_ENTRY_NUM*(fpt_index - SHCA_IRBK_FPT_INDEX) + spt_index;

		fpt_index = FPT_INDEX_GET(ssnt_base_addr);
		spt_index = SPT_INDEX_GET(ssnt_base_addr);
		sum = sum + (fpt_index - SHCA_SSNT_FPT_INDEX + 1) +
				SHCA_4K_PAGE_ENTRY_NUM * (fpt_index - SHCA_SSNT_FPT_INDEX) + spt_index;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "QP 4K page num:%d\n", sum);
		sum = 0;
	} else if (page_type == SHCA_PAGE_SIZE_2M) {
		fpt_index = FPT_INDEX_GET(qp_base_addr);
		sum = sum + fpt_index - SHCA_QPC_FPT_INDEX + 1;
		fpt_index = FPT_INDEX_GET(resp_base_addr);
		sum = sum + (fpt_index - SHCA_RESP_FPT_INDEX + 1);
		fpt_index = FPT_INDEX_GET(irbk_base_addr);
		sum = sum + (fpt_index - SHCA_IRBK_FPT_INDEX + 1);
		fpt_index = FPT_INDEX_GET(ssnt_base_addr);
		sum = sum + (fpt_index - SHCA_SSNT_FPT_INDEX + 1);
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "QP huge page num:%d\n", sum);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "huge page type error.(page_type:%d)\n", page_type);
		sum = -1;
	}

	return sum;

}

S32 drv_core_icm_other_component_page_num(struct shca_core_dev *core_dev, enum huge_page_type page_type)
{
	U32 mkey_max					= 0;
	U32 cqn_max						= 0;
	U32 srqn_max					= 0;
	U64 cq_base_addr				= 0;
	U64 mr_base_addr				= 0;
	U64 srq_base_addr				= 0;
	U32 fpt_index					= 0;
	U32 spt_index					= 0;
	S32 sum						= 0;

	cqn_max = (1 << SHCA_CAP_GEN(core_dev, log_max_cq)) - 1;
	mkey_max = (1 << SHCA_CAP_GEN(core_dev, log_max_mkey)) - 1;
	srqn_max = (1 << SHCA_CAP_GEN(core_dev, log_max_srq)) - 1;

	cq_base_addr = SHCA_ICM_CQC_BASE_ADDR + cqn_max * SHCA_ICM_CQC_SIZE;
	srq_base_addr = SHCA_ICM_SRQC_BASE_ADDR + srqn_max * SHCA_ICM_SRQC_SIZE;
	mr_base_addr = SHCA_ICM_MPT_BASE_ADDR + mkey_max * SHCA_ICM_MPT_SIZE;

	if (page_type == SHCA_PAGE_SIZE_4K) {
		fpt_index = FPT_INDEX_GET(cq_base_addr);
		spt_index = SPT_INDEX_GET(cq_base_addr);
		sum = sum + fpt_index-SHCA_CQC_FPT_INDEX+1 + SHCA_4K_PAGE_ENTRY_NUM * (fpt_index - SHCA_CQC_FPT_INDEX) + spt_index;

		fpt_index = FPT_INDEX_GET(srq_base_addr);
		spt_index = SPT_INDEX_GET(srq_base_addr);
		sum = sum + fpt_index-SHCA_SRQC_FPT_INDEX+1 + SHCA_4K_PAGE_ENTRY_NUM * (fpt_index - SHCA_SRQC_FPT_INDEX) + spt_index;

		fpt_index = FPT_INDEX_GET(mr_base_addr);
		spt_index = SPT_INDEX_GET(mr_base_addr);
		sum = sum + fpt_index-SHCA_MPT_FPT_INDEX+1 + SHCA_4K_PAGE_ENTRY_NUM * (fpt_index - SHCA_MPT_FPT_INDEX) + spt_index;

		sum = sum + SHCA_TMO_FPT_PAGE_NUM + (SHCA_TMO_FPT_PAGE_NUM * SHCA_ACK_PAGE_NUM);
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "icm other_component 4K page num:%d\n", sum);
		sum = 0;
	} else if (page_type == SHCA_PAGE_SIZE_2M) {
		fpt_index = FPT_INDEX_GET(cq_base_addr);
		sum = sum + fpt_index-SHCA_CQC_FPT_INDEX+1;

		fpt_index = FPT_INDEX_GET(srq_base_addr);
		sum = sum + fpt_index-SHCA_SRQC_FPT_INDEX+1;

		fpt_index = FPT_INDEX_GET(mr_base_addr);
		sum = sum + fpt_index-SHCA_MPT_FPT_INDEX+1;

		sum = sum + SHCA_TMO_FPT_PAGE_NUM;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "icm other_component huge page num:%d\n", sum);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "huge page type error.(page_type:%d)\n", page_type);
		sum = -1;
	}

	return sum;
}

S32 drv_core_icm_pbl_page_num(struct shca_core_dev *core_dev, enum huge_page_type page_type)
{
	S32 sum = 0;
	(void)core_dev;
	if (page_type == SHCA_PAGE_SIZE_4K) {
		sum = g_pbl_fpt_num + SHCA_4K_PAGE_ENTRY_NUM * g_pbl_fpt_num;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "icm pbl 4K page num:%d\n", sum);
		sum = 0;
	} else if (page_type == SHCA_PAGE_SIZE_2M) {
		sum = g_pbl_fpt_num;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "icm pbl huge page num:%d\n", sum);
	} else {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "huge page type error.(page_type:%d)\n", page_type);
		sum = -1;
	}
	return sum;
}

S32 drv_core_icm_ctx_page_num(struct shca_core_dev *core_dev, enum huge_page_type page_type)
{
	S32 qp_sum;
	S32 other_component = 0;

	qp_sum = drv_core_icm_qp_page_num(core_dev, page_type);
	if (qp_sum < 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "qp page num cal err.(sum:%d)\n", qp_sum);
		goto end;
	}
	other_component = drv_core_icm_other_component_page_num(core_dev, page_type);
	if (other_component < 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "component page num cal err.(sum:%d)\n", qp_sum);
		goto end;
	}
end:
	return qp_sum + other_component;
}

S32 drv_core_icm_page_num(struct shca_core_dev *core_dev,
									enum huge_page_type ctx_page_type,
									enum huge_page_type pbl_page_type)
{
	S32 ctx_sum;
	S32 pbl_sum			= 0;
	S32 sum			= 0;

	ctx_sum = drv_core_icm_ctx_page_num(core_dev, ctx_page_type);
	if (ctx_sum < 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx page num cal err.(ctx_sum:%d)\n", ctx_sum);
		goto end;
	}

	pbl_sum = drv_core_icm_pbl_page_num(core_dev, pbl_page_type);
	if (pbl_sum < 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl page num cal err.(pbl_sum :%d)\n", pbl_sum);
		goto end;
	}
end:

	sum = ctx_sum + pbl_sum;
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "ICM page num sum:%d(ctx:%d, pbl:%d)\n", sum, ctx_sum, pbl_sum);
	return sum;
}

VOID shca_drv_core_ctx_component_specification_set(struct shca_core_dev *core_dev, S32 ctx_region_size)
{
	S32 shift = 0;

	shift = SHCA_GET_CTX_REGION_SHIFT(ctx_region_size);
	if ((ctx_region_size < SHCA_CONTEXT_REGION_SIZE_ONE_EIGHTH) || (ctx_region_size > SHCA_CONTEXT_REGION_SIZE_DEFAULT))
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ctx region size error:%d,fallback to default value\n", ctx_region_size);

	SHCA_CAP_GEN_SET(core_dev, log_max_qp, (SHCA_QP_MAX_SPEC - shift));
	SHCA_CAP_GEN_SET(core_dev, log_max_mkey, (SHCA_MR_MAX_SPEC - shift));
	SHCA_CAP_GEN_SET(core_dev, log_max_cq, (SHCA_CQ_MAX_SPEC - shift));
	SHCA_CAP_GEN_SET(core_dev, log_max_srq, (SHCA_SRQ_MAX_SPEC - shift));
}

VOID shca_drv_core_pbl_specification_set(struct shca_core_dev *core_dev, S32 pbl_region_size)
{
	S32 shift = 0;
	S32 div = 0;

	shift = SHCA_GET_PBL_REGION_SHIFT(pbl_region_size);
	div = SHCA_GET_PBL_DIV(pbl_region_size);

	if ((pbl_region_size < SHCA_PBL_REGION_SIZE_ONE_EIGHTH) || (pbl_region_size > SHCA_PBL_REGION_SIZE_DEFAULT))
		LOG_DEV_ERROR(DEV_BDF(core_dev), "pbl region size error:%d,fallback to default value\n", pbl_region_size);

	g_pbl_fpt_num = (SHCA_PBL_FPT_NUM / div);
	g_pbl_entry_buddy_order = SHCA_PBL_ENTRY_ORDER - shift;
}
