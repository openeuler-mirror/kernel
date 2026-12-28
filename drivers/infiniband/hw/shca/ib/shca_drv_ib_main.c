// SPDX-License-Identifier: GPL-2.0-only

#include <linux/module.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/pci.h>
#include <linux/ktime.h>
#include <linux/dma-mapping.h>
#include <linux/bitmap.h>
#include <linux/sched.h>
#include <linux/delay.h>
#include <linux/bug.h>
#include <rdma/ib_verbs.h>
#include <shca_auxiliary_bus.h>
#include <linux/sysfs.h>

#include "shca_drv_core_eq.h"
#include "shca_drv_ib.h"
#include "shca_ifc.h"
#include "shca_drv_log.h"
#include "shca_drv_log_modinfo.h"
#include "shca_drv_core_uar.h"
#include "cmr/shca_user_ioctl_cmds.h"
#include "cmr/shca_ib_abi.h"
#define UVERBS_MODULE_NAME shca_ib
#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
#include "rdma/uverbs_named_ioctl.h"
#endif
#include "rdma/uverbs_ioctl.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_register.h"
#include "shca_drv_ib_post.h"
#include "shca_traceid.h"
#include "shca_drv_ib_test.h"
#include "shca_drv_traceid.h"
#include "shca_version.h"
#include "shca_drv_ib_inject_reg.h"

STATIC U16 g_drv_ib_trace_id_sn;
U16 g_drv_flush_cache;

STATIC struct workqueue_struct *g_shca_drv_ib_event_wq;

S32 g_shca_ib_pgsz_width = DRV_PGSZ_WIDTH_DEFAULT;
#ifdef SHCA_SUPPORT_DEBUG
module_param_named(pgsz_width, g_shca_ib_pgsz_width, int, 0400);
MODULE_PARM_DESC(pgsz_width,
				 "set buffer page size width. The values range from 0 to 5, Default:5");
#endif

S32 g_shca_ib_cq_dim_enable = SHCA_TRUE;
module_param_named(cq_dim_enable, g_shca_ib_cq_dim_enable, int, 0400);
MODULE_PARM_DESC(cq_dim_enable, "dynamic interrupt moderation Enable switch. 0 - Disable,1 - Enable. Default:1");

S32 g_shca_ib_send_option_mode = SHCA_DRV_SEND_OPTION_DEFAULT;
module_param_named(send_option_mode, g_shca_ib_send_option_mode, int, 0400);
MODULE_PARM_DESC(send_option_mode,
				 "set send option mode. 0 - Only send with imm enable, "
				 "1 - Only send with inv enable, 2 - Both send with imm and send with inv enable. Default: 0");

STATIC S32 shca_drv_ib_check_mkey(struct shca_core_dev *dev)
{
	S32 ret = 0;
	U8 mkey_spec = SHCA_DRV_MKEY_SPEC_DEFAULT;

	ret = drv_core_query_fw_mkey_spec(dev, &mkey_spec);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "ib device get fw mkey spec failed. errno:%d\n", ret);
		return ret;
	}

	if (shca_get_send_option_mode() == SHCA_DRV_SEND_OPTION_BOTH && mkey_spec == SHCA_DRV_MKEY_SPEC_DEFAULT) {
		LOG_DEV_ERROR(DEV_BDF(dev), "ib device mkey spec exceeds 23-bit.\n");
		return -EINVAL;
	}

	return ret;
}

VOID drv_ib_cmr_trace_id_gen(VOID)
{
	U64 trace_id;
	U64 ts = ktime_get_ns();

	trace_id = shca_cmr_trace_id_build(TRACEID_FLAG_SHCA_IB,
									   &g_drv_ib_trace_id_sn, (U64)ts);
	drv_trace_id_set(trace_id);
}

VOID drv_ib_cmr_trace_id_clear(VOID)
{
	drv_trace_id_set(0);
}

STATIC VOID drv_get_dev_fw_str(struct ib_device *ibdev, S8 *str)
{
	struct shca_ib_dev *dev = container_of(ibdev, struct shca_ib_dev, ib_dev);

	snprintf(str, IB_FW_VERSION_NAME_MAX, "%u.%u.%u.%u",
			 drv_core_get_fw_rev_major(dev->core_dev),
			 drv_core_get_fw_rev_minor(dev->core_dev),
			 drv_core_get_fw_rev_subminor(dev->core_dev),
			 drv_core_get_fw_rev_build_num(dev->core_dev));
}

#ifdef HAVE_IB_DEVICE_OPS
STATIC S32 shca_drv_ib_enable_driver(struct ib_device *ibdev)
{
	struct shca_ib_dev *dev = container_of(ibdev, struct shca_ib_dev, ib_dev);

	dev->wc_support = SHCA_TRUE;
	LOG_DEV_DEBUG(NULL, "Write-Combining %s",
			  dev->wc_support ? "supported" : "not supported");

	return 0;
}
#endif

STATIC ULong get_command(ULong offset)
{
	return (offset >> SHCA_IB_MMAP_CMD_SHIFT_8) & SHCA_IB_MMAP_CMD_MASK;
}

STATIC S32 get_arg(ULong offset)
{
	return offset & ((1 << SHCA_IB_MMAP_CMD_SHIFT_8) - 1);
}

STATIC ULong get_extended_index(ULong offset)
{
	return get_arg(offset) |
		   ((offset >> SHCA_IB_MMAP_CMD_SHIFT_16) & SHCA_IB_MMAP_CMD_MASK)
			   << SHCA_IB_MMAP_CMD_SHIFT_8;
}

#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
STATIC ULong shca_vma_to_pgoff(struct vm_area_struct *vma)
{
	ULong idx;
	U8 command;

	command = get_command(vma->vm_pgoff);
	idx		= get_extended_index(vma->vm_pgoff);

	return (command << SHCA_IB_MMAP_CMD_SHIFT_16 | idx);
}

STATIC S32 shca_drv_ib_mmap_offset(struct shca_ib_dev *dev,
								   struct vm_area_struct *vma,
								   struct ib_ucontext *ucontext)
{
	struct shca_user_mmap_entry *mentry;
	struct rdma_user_mmap_entry *entry;
	ULong pgoff;
	pgprot_t prot;
	phys_addr_t pfn;
	S32 ret;

	pgoff = shca_vma_to_pgoff(vma);
	entry = rdma_user_mmap_entry_get_pgoff(ucontext, pgoff);
	if (!entry) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"rdma_user_mmap_entry_get_pgoff failed, pgoff:%lu, errno:%d(%pe)\n",
			pgoff, ret, ERR_PTR(ret));
		goto out;
	}

	mentry = to_mmap(entry);
	pfn	   = (mentry->address >> PAGE_SHIFT);
	if (mentry->mmap_flag == SHCA_IB_MMAP_TYPE_UAR_NC)
		prot = pgprot_noncached(vma->vm_page_prot);
	else
		prot = pgprot_writecombine(vma->vm_page_prot);

	ret = rdma_user_mmap_io(ucontext, vma, pfn, entry->npages * PAGE_SIZE, prot,
							entry);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"rdma_user_mmap_io failed, npages %ld, errno:%d(%pe)\n", entry->npages, ret, ERR_PTR(ret));
	}

	rdma_user_mmap_entry_put(&mentry->rdma_entry);
out:
	return ret;
}
#else

STATIC S32 shca_drv_ib_uar_mmap(struct shca_ib_dev *dev, enum shca_ib_mmap_cmd cmd,
								   struct vm_area_struct *vma, struct ib_ucontext *ucontext)
{
	ULong idx;
	phys_addr_t pfn;
	pgprot_t prot;
	U32 uar_index;
	struct shca_ib_ucontext *ctx = to_sucontext(ucontext);
	struct shca_fwb_info *fwb_info = &ctx->fwb_info;
	S32 max_valid_idx = fwb_info->uar_total_num;
	S32 ret;

	if (vma->vm_end - vma->vm_start != PAGE_SIZE) {
		ret = -EINVAL;
		goto leave;

	}

	idx = get_extended_index(vma->vm_pgoff);

	if (idx >= max_valid_idx) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"invalid uar index %lu, max=%d, errno:%d(%pe)\n",
			idx, max_valid_idx, ret, ERR_PTR(ret));
		goto leave;
	}

	if (cmd == SHCA_IB_MMAP_ALLOC_WC)
		prot = pgprot_writecombine(vma->vm_page_prot);
	else
		prot = pgprot_noncached(vma->vm_page_prot);

	if (fwb_info->uar_indexs[idx] != SHCA_IB_INVALID_UAR_INDEX) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"wrong offset, idx %lu is busy, uar_index=%u, errno:%d(%pe)\n",
			idx, fwb_info->uar_indexs[idx], ret, ERR_PTR(ret));
		goto leave;
	}

	ret = shca_drv_core_uarn_alloc(dev->core_dev, &uar_index);
	if (ret)
		goto leave;

	pfn	= (dev->core_dev->bar_addr >> PAGE_SHIFT) + uar_index;

#ifdef HAVE_RDMA_USER_MMAP_IO
	ret = rdma_user_mmap_io(ucontext, vma, pfn, PAGE_SIZE, prot, NULL);
#else
	vma->vm_page_prot = prot;
	ret = io_remap_pfn_range(vma, vma->vm_start, pfn, PAGE_SIZE, vma->vm_page_prot);
#endif
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"rdma_user_mmap_io failed, mmap_cmd=%d, errno:%d(%pe)\n",
			cmd, ret, ERR_PTR(ret));
		goto err;
	}

	fwb_info->uar_indexs[idx] = uar_index;
	goto leave;

err:
	shca_drv_core_uarn_free(dev->core_dev, uar_index);
leave:
	return ret;
}

#endif
STATIC S32 shca_drv_ib_mmap(struct ib_ucontext *ibcontext,
							struct vm_area_struct *vma)
{
	struct shca_ib_dev *dev = to_dev(ibcontext->device);
	ULong command;
	S32 ret = 0;

	drv_ib_cmr_trace_id_gen();
	command = get_command(vma->vm_pgoff);

	switch (command) {
	case SHCA_IB_MMAP_REGULAR_PAGE:
		break;
	case SHCA_IB_MMAP_GET_CONTIGUOUS_PAGES:
		ret = -ENOSYS;
		break;
#ifndef HAVE_UVERBS_FINALIZE_UOBJ_CREATE
	case SHCA_IB_MMAP_ALLOC_WC:
	case SHCA_IB_MMAP_ALLOC_NC:
		ret = shca_drv_ib_uar_mmap(dev, command, vma, ibcontext);
		break;
#endif
	default:
#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
		ret = shca_drv_ib_mmap_offset(dev, vma, ibcontext);
#endif
		break;
	}

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "vma->vm_start:%#llx, vm_pgoff:%#lx command:%lu ret:%d\n",
					(U64)vma->vm_start, vma->vm_pgoff, command, ret);
	return ret;
}

#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
STATIC VOID shca_drv_ib_mmap_free(struct rdma_user_mmap_entry *entry)
{
	struct shca_user_mmap_entry *mentry = to_mmap(entry);
	struct shca_ib_dev *dev				= to_dev(entry->ucontext->device);

	switch (mentry->mmap_flag) {
	case SHCA_IB_MMAP_TYPE_UAR_WC:
	case SHCA_IB_MMAP_TYPE_UAR_NC:
		shca_drv_core_uarn_free(dev->core_dev, mentry->page_idx);
		kfree(mentry);
		break;
	default:
		WARN_ON(SHCA_TRUE);
	}
}

STATIC INLINE S32 drv_ib_rdma_user_mmap_entry_insert(
	struct shca_ib_ucontext *ctx, struct shca_user_mmap_entry *entry,
	size_t length)
{
	return rdma_user_mmap_entry_insert_range(
		&ctx->ibucontext, &entry->rdma_entry, length,
		(SHCA_IB_MMAP_OFFSET_START << WORD_OFFSET_16),
		((SHCA_IB_MMAP_OFFSET_END << WORD_OFFSET_16) + BIT16 - 1));
}

STATIC INLINE U64
drv_ib_entry_to_mmap_offset(struct shca_user_mmap_entry *entry)
{
	U64 cmd	  = (entry->rdma_entry.start_pgoff >> WORD_OFFSET_16) & BM16;
	U64 index = entry->rdma_entry.start_pgoff & BM16;

	return (((index >> WORD_OFFSET_8) << WORD_OFFSET_16) |
			(cmd << SHCA_IB_MMAP_CMD_SHIFT_8) | (index & BM8))
		   << PAGE_SHIFT;
}

STATIC INLINE S32 drv_ib_mmap_obj_cleanup(struct ib_uobject *uobject,
										  enum rdma_remove_reason why,
										  struct uverbs_attr_bundle *attrs)
{
	struct shca_user_mmap_entry *obj = uobject->object;
	(VOID) why;
	(VOID) attrs;
	rdma_user_mmap_entry_remove(&obj->rdma_entry);

	return 0;
}

STATIC struct shca_user_mmap_entry *
drv_ib_alloc_uar_entry(struct shca_ib_ucontext *ctx,
					   enum shca_ib_uapi_uar_alloc_type alloc_type)
{
	struct shca_user_mmap_entry *entry;
	struct shca_ib_dev *dev;
	U32 uar_index;
	S32 err;

	dev = to_dev(ctx->ibucontext.device);

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (entry == NULL) {
		entry = ERR_PTR(-ENOMEM);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"kzalloc entry failed, errno:%ld(%pe)\n", PTR_ERR(entry), ERR_PTR(PTR_ERR(entry)));
		goto end;
	}

	err = shca_drv_core_uarn_alloc(dev->core_dev, &uar_index);
	if (err)
		goto free_entry;

	entry->page_idx = uar_index;
	entry->address	= (dev->core_dev->bar_addr + uar_index * PAGE_SIZE);

	if (alloc_type == SHCA_IB_UAPI_UAR_ALLOC_TYPE_FWB)
		entry->mmap_flag = SHCA_IB_MMAP_TYPE_UAR_WC;
	else
		entry->mmap_flag = SHCA_IB_MMAP_TYPE_UAR_NC;
	err = drv_ib_rdma_user_mmap_entry_insert(ctx, entry, PAGE_SIZE);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"rdma_user_mmap_entry_insert failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto err_insert;
	}

	goto end;

err_insert:
	shca_drv_core_uarn_free(dev->core_dev, uar_index);
free_entry:
	kfree(entry);
	entry = ERR_PTR(err);
end:
	return entry;
}

STATIC S32 UVERBS_HANDLER(SHCA_IB_METHOD_UAR_OBJ_ALLOC)(
	struct uverbs_attr_bundle *attrs)
{
	struct ib_uobject *uobj =
		uverbs_attr_get_uobject(attrs, SHCA_IB_ATTR_UAR_OBJ_ALLOC_HANDLE);
	enum shca_ib_uapi_uar_alloc_type alloc_type =
		SHCA_IB_UAPI_UAR_ALLOC_TYPE_NO_FWB;
	struct shca_ib_ucontext *ctx;
	struct shca_user_mmap_entry *entry;
	U64 mmap_offset;
	U32 length;
	S32 err;
	struct shca_ib_dev *dev;

	ctx = to_sucontext(ib_uverbs_get_ucontext(attrs));
	if (IS_ERR(ctx)) {
		err = PTR_ERR(ctx);
		CMR_LOG_ERROR(NULL, "shca_ib_ucontext is null!\n");
		goto end;
	}

	dev = to_dev(ctx->ibucontext.device);

	err = uverbs_get_const(&alloc_type, attrs, SHCA_IB_ATTR_UAR_OBJ_ALLOC_TYPE);
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"uverbs_get_const failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto end;
	}

	if (alloc_type != SHCA_IB_UAPI_UAR_ALLOC_TYPE_FWB &&
		alloc_type != SHCA_IB_UAPI_UAR_ALLOC_TYPE_NO_FWB) {
		err = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"uar alloc type invalid, alloc_type :%d , errno:%d(%pe)\n", alloc_type, err, ERR_PTR(err));
		goto end;
	}

	if (!dev->wc_support &&
		alloc_type == SHCA_IB_UAPI_UAR_ALLOC_TYPE_FWB) {
		err = -EOPNOTSUPP;
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"alloc type fwb, but dev nonsupport wc, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto end;
	}

	entry = drv_ib_alloc_uar_entry(ctx, alloc_type);
	if (IS_ERR(entry)) {
		err = PTR_ERR(entry);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"alloc_uar_entry failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto end;
	}

	mmap_offset	 = drv_ib_entry_to_mmap_offset(entry);
	length		 = entry->rdma_entry.npages * PAGE_SIZE;
	uobj->object = entry;
	uverbs_finalize_uobj_create(attrs, SHCA_IB_ATTR_UAR_OBJ_ALLOC_HANDLE);

	err = uverbs_copy_to(attrs, SHCA_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET,
						 &mmap_offset, sizeof(mmap_offset));
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"uverbs_copy_to failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto end;
	}

	err = uverbs_copy_to(attrs, SHCA_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID,
						 &entry->page_idx, sizeof(entry->page_idx));
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"uverbs_copy_to failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto end;
	}

	err = uverbs_copy_to(attrs, SHCA_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH, &length,
						 sizeof(length));
	if (err) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev),
			"uverbs_copy_to failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto end;
	}

	CMR_LOG_DEBUG(DEV_BDF(dev->core_dev), "mmap_offset:%#llx, page_idx:%u, length:%u\n",
						 mmap_offset, entry->page_idx, length);

end:
	return err;
}

DECLARE_UVERBS_NAMED_METHOD(
	SHCA_IB_METHOD_UAR_OBJ_ALLOC,
	UVERBS_ATTR_IDR(SHCA_IB_ATTR_UAR_OBJ_ALLOC_HANDLE, SHCA_IB_OBJECT_UAR,
					UVERBS_ACCESS_NEW, UA_MANDATORY),
	UVERBS_ATTR_CONST_IN(SHCA_IB_ATTR_UAR_OBJ_ALLOC_TYPE,
						 enum shca_ib_uapi_uar_alloc_type, UA_MANDATORY),
	UVERBS_ATTR_PTR_OUT(SHCA_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID,
						UVERBS_ATTR_TYPE(U32), UA_MANDATORY),
	UVERBS_ATTR_PTR_OUT(SHCA_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH,
						UVERBS_ATTR_TYPE(U32), UA_MANDATORY),
	UVERBS_ATTR_PTR_OUT(SHCA_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET,
						UVERBS_ATTR_TYPE(U64), UA_MANDATORY));

DECLARE_UVERBS_NAMED_METHOD_DESTROY(
	SHCA_IB_METHOD_UAR_OBJ_DESTROY,
	UVERBS_ATTR_IDR(SHCA_IB_ATTR_UAR_OBJ_DESTROY_HANDLE,
			SHCA_IB_OBJECT_UAR,
			UVERBS_ACCESS_DESTROY,
			UA_MANDATORY));

DECLARE_UVERBS_NAMED_OBJECT(SHCA_IB_OBJECT_UAR,
							UVERBS_TYPE_ALLOC_IDR(drv_ib_mmap_obj_cleanup),
							&UVERBS_METHOD(SHCA_IB_METHOD_UAR_OBJ_ALLOC),
							&UVERBS_METHOD(SHCA_IB_METHOD_UAR_OBJ_DESTROY));
#endif

S32 shca_drv_ib_add(struct shca_ib_dev *dev,
					const struct shca_ib_profile *profile)
{
	S32 ret = 0;
	S32 i;

	dev->profile = profile;

	for (i = 0; i < SHCA_IB_STAGE_MAX; i++) {
		if (profile->stage[i].init) {
			ret = profile->stage[i].init(dev);
			drv_ib_cmr_trace_id_clear();
			if (ret) {
				ret = -ENOMEM;
				goto err_out;
			}
		}
	}

	goto end;

err_out:
	while (i) {
		i--;
		if (profile->stage[i].cleanup) {
			profile->stage[i].cleanup(dev);
			drv_ib_cmr_trace_id_clear();
		}
	}

end:
	return ret;
}

VOID shca_drv_ib_remove(struct shca_ib_dev *dev,
						const struct shca_ib_profile *profile, S32 stage)
{
	while (stage) {
		stage--;
		if (profile->stage[stage].cleanup) {
			LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "starting profile[%d] cleanup\n", stage);
			profile->stage[stage].cleanup(dev);
			LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "profile[%d] cleanup end\n", stage);
			drv_ib_cmr_trace_id_clear();
		}
	}
}

#if defined(SHCA_HAVE_PUT_TASK_STRUCT_EXPORTED) &&                                  \
	defined(SHCA_HAVE_GET_TASK_PID_EXPORTED) && defined(SHCA_HAVE_GET_PID_TASK_EXPORTED)
static VOID shca_drv_ib_disassociate_ucontext(struct ib_ucontext *ibcontext)
{
	(VOID) ibcontext;
}
#endif
#ifdef HAVE_IB_DEV_HAS_GROUP
static ssize_t fw_pages_show(struct device *device,
							 struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sysfs_emit(buf, "%d\n", dev->core_dev->priv.fw_pages);
}
static DEVICE_ATTR_RO(fw_pages);

static ssize_t reg_pages_show(struct device *device,
							  struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sysfs_emit(buf, "%d\n", atomic_read(&dev->core_dev->priv.reg_pages));
}
static DEVICE_ATTR_RO(reg_pages);

static ssize_t hca_type_show(struct device *device,
							 struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;

	return sysfs_emit(buf, "SHCA_400G_P1_%d\n", dev->core_dev->pdev->device);
}
static DEVICE_ATTR_RO(hca_type);

static ssize_t hw_rev_show(struct device *device, struct device_attribute *attr,
						   char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sysfs_emit(buf, "%x\n", dev->core_dev->rev_id);
}
static DEVICE_ATTR_RO(hw_rev);

static ssize_t board_id_show(struct device *device,
							 struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sysfs_emit(buf, "%.*s\n", SHCA_BOARD_ID_LEN,
					  dev->core_dev->board_id);
}
static DEVICE_ATTR_RO(board_id);

static struct attribute *shca_ib_class_attributes[] = {
	&dev_attr_hw_rev.attr,	 &dev_attr_hca_type.attr,  &dev_attr_board_id.attr,
	&dev_attr_fw_pages.attr, &dev_attr_reg_pages.attr, NULL,
};
#else
static ssize_t fw_pages_show(struct device *device,
							 struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sprintf(buf, "%d\n", dev->core_dev->priv.fw_pages);
}

static ssize_t reg_pages_show(struct device *device,
							  struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sprintf(buf, "%d\n", atomic_read(&dev->core_dev->priv.reg_pages));
}

static ssize_t hca_type_show(struct device *device,
							 struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;

	return sprintf(buf, "SHCA_400G_P1_%d\n", dev->core_dev->pdev->device);
}

static ssize_t hw_rev_show(struct device *device, struct device_attribute *attr,
						   char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sprintf(buf, "%x\n", dev->core_dev->rev_id);
}

static ssize_t board_id_show(struct device *device,
							 struct device_attribute *attr, char *buf)
{
#ifdef HAVE_RDMA_DEVICE_TO_DRV_DEVICE
	struct shca_ib_dev *dev =
		rdma_device_to_drv_device(device, struct shca_ib_dev, ib_dev);
#else
	struct shca_ib_dev *dev =
		container_of(device, struct shca_ib_dev, ib_dev.dev);
#endif
	(VOID) attr;
	return sprintf(buf, "%.*s\n", SHCA_BOARD_ID_LEN,
					  dev->core_dev->board_id);
}

static DEVICE_ATTR_RO(hw_rev);
static DEVICE_ATTR_RO(hca_type);
static DEVICE_ATTR_RO(board_id);
static DEVICE_ATTR_RO(fw_pages);
static DEVICE_ATTR_RO(reg_pages);

static struct device_attribute *shca_ib_class_attributes[] = {
	&dev_attr_hw_rev,
	&dev_attr_hca_type,
	&dev_attr_board_id,
	&dev_attr_fw_pages,
	&dev_attr_reg_pages,
};

STATIC S32 shca_ib_stage_class_attr_init(struct shca_ib_dev *dev)
{
	S32 ret = 0;
	S32 i = 0;

	for (i = 0; i < ARRAY_SIZE(shca_ib_class_attributes); i++) {
		ret = device_create_file(&dev->ib_dev.dev,
					 shca_ib_class_attributes[i]);
		if (ret)
			break;
	}

	return ret;
}
#endif

#ifdef HAVE_IB_DEVICE_OPS
static const struct attribute_group shca_ib_attr_group = {
	.attrs = shca_ib_class_attributes,
};

STATIC const struct ib_device_ops shca_ib_dev_ops = {
	.owner			= THIS_MODULE,
	.driver_id		= RDMA_DRIVER_UNKNOWN,
	.uverbs_abi_ver = SHCA_IB_UVERBS_ABI_VERSION,

	.alloc_ucontext	  = shca_ib_alloc_ucontext,
	.dealloc_ucontext = shca_ib_dealloc_ucontext,

	.query_device  = shca_ib_query_device,
	.modify_device = shca_ib_modify_device,
	.query_port	   = shca_ib_query_port,
	.modify_port   = shca_ib_modify_port,
	.alloc_pd	   = shca_ib_alloc_pd,
	.dealloc_pd	   = shca_ib_dealloc_pd,
	.create_ah	   = shca_ib_create_ah,
	.query_ah	   = shca_ib_query_ah,
	.destroy_ah	   = shca_ib_destroy_ah,
	.reg_user_mr   = shca_ib_reg_user_mr,
	.get_dma_mr	   = shca_ib_get_dma_mr,
	.dereg_mr	   = shca_ib_dereg_mr,

	.alloc_mr	   = shca_ib_alloc_mr,
	.map_mr_sg	   = shca_ib_map_mr_sg,

	.create_srq	   = shca_ib_create_srq,
	.modify_srq	   = shca_ib_modify_srq,
	.query_srq	   = shca_ib_query_srq,
	.destroy_srq   = shca_ib_destroy_srq,

#ifdef HAVE_IB_DEVOPS_HAS_DEVICE_GROUP
	.device_group	= &shca_ib_attr_group,
#endif
	.query_gid			= shca_ib_query_gid,
	.query_pkey			= shca_ib_query_pkey,
	.get_port_immutable = shca_ib_get_port_immutable,

	.create_cq	= shca_ib_create_cq,
	.modify_cq	= shca_ib_modify_cq,
	.destroy_cq = shca_ib_destroy_cq,

	.create_qp	= shca_ib_create_qp,
	.destroy_qp = shca_ib_destroy_qp,
	.modify_qp	= shca_ib_modify_qp,
	.query_qp	= shca_ib_query_qp,

	.attach_mcast = shca_ib_mcg_attach,
	.detach_mcast = shca_ib_mcg_detach,

	.poll_cq	   = shca_ib_poll_cq,
	.post_recv	   = shca_ib_post_recv_nodrain,
	.post_send	   = shca_ib_post_send_nodrain,
	.post_srq_recv = shca_ib_post_srq_recv,
	.req_notify_cq = shca_ib_nofity_cq,
	.drain_rq	   = shca_ib_drain_rq,
	.drain_sq	   = shca_ib_drain_sq,

	.process_mad = shca_drv_ib_process_mad,
	.mmap		 = shca_drv_ib_mmap,
#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
	.mmap_free	 = shca_drv_ib_mmap_free,
#endif
	.enable_driver	= shca_drv_ib_enable_driver,
	.get_dev_fw_str = drv_get_dev_fw_str,
#if defined(SHCA_HAVE_PUT_TASK_STRUCT_EXPORTED) &&                                  \
	defined(SHCA_HAVE_GET_TASK_PID_EXPORTED) && defined(SHCA_HAVE_GET_PID_TASK_EXPORTED)
	.disassociate_ucontext = shca_drv_ib_disassociate_ucontext,
#endif
	INIT_RDMA_OBJ_SIZE(ib_srq, shca_ib_srq, ibsrq),
	INIT_RDMA_OBJ_SIZE(ib_ah, shca_ib_ah, ibah),
	INIT_RDMA_OBJ_SIZE(ib_pd, shca_ib_pd, ibpd),
	INIT_RDMA_OBJ_SIZE(ib_cq, shca_ib_cq, ibcq),

#if defined(HAVE_CREATE_QP_HAS_PARAM_IBQP)
	INIT_RDMA_OBJ_SIZE(ib_qp, shca_ib_qp, ibqp),
#endif

	INIT_RDMA_OBJ_SIZE(ib_ucontext, shca_ib_ucontext, ibucontext),
};
#else
STATIC VOID shca_ib_set_device_ops(struct ib_device *dev)
{
	dev->owner			= THIS_MODULE;
	dev->driver_id		= RDMA_DRIVER_UNKNOWN;
	dev->uverbs_abi_ver	= SHCA_IB_UVERBS_ABI_VERSION;
	dev->alloc_ucontext	  = shca_ib_alloc_ucontext;
	dev->dealloc_ucontext = shca_ib_dealloc_ucontext;

	dev->query_device  = shca_ib_query_device;
	dev->modify_device = shca_ib_modify_device;
	dev->query_port	   = shca_ib_query_port;
	dev->modify_port   = shca_ib_modify_port;
	dev->alloc_pd	   = shca_ib_alloc_pd;
	dev->dealloc_pd	   = shca_ib_dealloc_pd;
	dev->create_ah	   = shca_ib_create_ah;
	dev->query_ah	   = shca_ib_query_ah;
	dev->destroy_ah	   = shca_ib_destroy_ah;
	dev->reg_user_mr   = shca_ib_reg_user_mr;
	dev->get_dma_mr	   = shca_ib_get_dma_mr;
	dev->dereg_mr	   = shca_ib_dereg_mr;

	dev->alloc_mr	   = shca_ib_alloc_mr;
	dev->map_mr_sg	   = shca_ib_map_mr_sg;

	dev->create_srq	   = shca_ib_create_srq;
	dev->modify_srq	   = shca_ib_modify_srq;
	dev->query_srq	   = shca_ib_query_srq;
	dev->destroy_srq   = shca_ib_destroy_srq;

	dev->query_gid			= shca_ib_query_gid;
	dev->query_pkey			= shca_ib_query_pkey;
	dev->get_port_immutable = shca_ib_get_port_immutable;

	dev->create_cq	= shca_ib_create_cq;
	dev->modify_cq	= shca_ib_modify_cq;
	dev->destroy_cq = shca_ib_destroy_cq;

	dev->create_qp	= shca_ib_create_qp;
	dev->destroy_qp = shca_ib_destroy_qp;
	dev->modify_qp	= shca_ib_modify_qp;
	dev->query_qp	= shca_ib_query_qp;

	dev->attach_mcast = shca_ib_mcg_attach;
	dev->detach_mcast = shca_ib_mcg_detach;

	dev->poll_cq    = shca_ib_poll_cq;
	dev->post_recv	   = shca_ib_post_recv_nodrain;
	dev->post_send	   = shca_ib_post_send_nodrain;
	dev->post_srq_recv = shca_ib_post_srq_recv;
	dev->req_notify_cq = shca_ib_nofity_cq;
	dev->drain_rq	   = shca_ib_drain_rq;
	dev->drain_sq	   = shca_ib_drain_sq;

	dev->process_mad = shca_drv_ib_process_mad;
	dev->mmap		 = shca_drv_ib_mmap;
#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
	dev->mmap_free	 = shca_drv_ib_mmap_free;
#endif
	dev->get_dev_fw_str = drv_get_dev_fw_str;
#if defined(SHCA_HAVE_PUT_TASK_STRUCT_EXPORTED) &&                                  \
	defined(SHCA_HAVE_GET_TASK_PID_EXPORTED) && defined(SHCA_HAVE_GET_PID_TASK_EXPORTED)
	dev->disassociate_ucontext = shca_drv_ib_disassociate_ucontext;
#endif

}
#endif

STATIC VOID drv_ib_set_has_smi_cap(struct shca_ib_dev *dev)
{
	S32 cnt;

	for (cnt = 0; cnt < dev->num_ports; cnt++)
		dev->port_caps[cnt].has_smi = SHCA_TRUE;
}

STATIC S32 shca_ib_stage_init_init(struct shca_ib_dev *dev)
{
	struct shca_core_dev *core_dev = dev->core_dev;
#ifndef HAVE_REGISTER_DEVICE_HAS_NAME
	const char *name = "shca_%d";
#endif
	S32 num_comp_eqs = core_dev->priv.eq_table->num_comp_eqs;

	dev->ib_dev.node_type	   = RDMA_NODE_IB_CA;
	dev->ib_dev.local_dma_lkey = 0;
	dev->ib_dev.phys_port_cnt  = dev->num_ports;
	dev->ib_dev.dev.parent	   = core_dev->dev;

	drv_ib_set_has_smi_cap(dev);

	if (num_comp_eqs > 1)
		dev->ib_dev.num_comp_vectors = num_comp_eqs >> 1;
	else
		dev->ib_dev.num_comp_vectors = num_comp_eqs;
	mutex_init(&dev->cap_mask_mutex);
	mutex_init(&dev->trap_mutex);
	INIT_LIST_HEAD(&dev->qp_list);
	spin_lock_init(&dev->reset_flow_resource_lock);
#ifndef HAVE_REGISTER_DEVICE_HAS_NAME
	strlcpy(dev->ib_dev.name, name, IB_DEVICE_NAME_MAX);
#endif
	return 0;
}

STATIC VOID shca_ib_stage_init_cleanup(struct shca_ib_dev *dev)
{
	mutex_destroy(&dev->trap_mutex);
	mutex_destroy(&dev->cap_mask_mutex);
}

STATIC S32 shca_ib_stage_debugfs_init(struct shca_ib_dev *dev)
{
	S32 ret = 0;

	ret = drv_ib_mr_debugfs_init(dev->core_dev);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "drv_ib_mr_debugfs_init failed, ret:%d\n", ret);
		goto end;
	}

	ret = drv_ib_srq_debugfs_init(dev->core_dev);
	if (ret) {
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "drv_ib_srq_debugfs_init failed, ret:%d\n", ret);
		goto end;
	}

	drv_ib_qp_debugfs_init(dev->core_dev);

#ifdef SHCA_SUPPORT_DEBUG
	drv_ib_debug_log_debugfs_init(dev->core_dev);
#endif
#ifdef SHCA_SUPPORT_KIB_TEST
	ret = shca_drv_ib_test_init(dev);
	if (ret)
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "test debugfs failed, ret:%d\n", ret);
#endif

end:
	return ret;
}

STATIC VOID shca_ib_stage_debugfs_cleanup(struct shca_ib_dev *dev)
{
	drv_ib_mr_debugfs_cleanup(dev->core_dev);
	drv_ib_srq_debugfs_clean(dev->core_dev);
	drv_ib_qp_debugfs_cleanup(dev->core_dev);
#ifdef SHCA_SUPPORT_DEBUG
	drv_ib_io_debug_log_debugfs_cleanup(dev->core_dev);
#endif

#ifdef SHCA_SUPPORT_KIB_TEST
	shca_drv_ib_test_uninit(dev);
#endif
}

STATIC S32 init_node_data(struct shca_ib_dev *dev)
{
	S32 ret;

	ret = shca_drv_ib_query_mad_ifc_node_desc(dev, dev->ib_dev.node_desc);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev->core_dev), "init node data node_desc fail, ret:%d\n", ret);
		return ret;
	}
	dev->core_dev->rev_id = dev->core_dev->pdev->revision;

	return shca_drv_ib_query_mad_ifc_node_guid(dev, &dev->ib_dev.node_guid);
}

#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
STATIC const struct uapi_definition shca_ib_defs[] = {
	UAPI_DEF_CHAIN_OBJ_TREE_NAMED(SHCA_IB_OBJECT_UAR),
	{
		.object_start = {.object_id = 0},
	}};
#endif
STATIC S32 shca_ib_stage_caps_init(struct shca_ib_dev *dev)
{
	S32 ret;

	dev->ib_dev.uverbs_cmd_mask	=
		(1ull << IB_USER_VERBS_CMD_GET_CONTEXT)		|
		(1ull << IB_USER_VERBS_CMD_QUERY_DEVICE)	|
		(1ull << IB_USER_VERBS_CMD_QUERY_PORT)		|
		(1ull << IB_USER_VERBS_CMD_ALLOC_PD)		|
		(1ull << IB_USER_VERBS_CMD_DEALLOC_PD)		|
		(1ull << IB_USER_VERBS_CMD_CREATE_AH)		|
		(1ull << IB_USER_VERBS_CMD_DESTROY_AH)		|
		(1ull << IB_USER_VERBS_CMD_REG_MR)			|
		(1ull << IB_USER_VERBS_CMD_DEREG_MR)		|
		(1ull << IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL)	|
		(1ull << IB_USER_VERBS_CMD_CREATE_CQ)		|
		(1ull << IB_USER_VERBS_CMD_DESTROY_CQ)		|
		(1ull << IB_USER_VERBS_CMD_CREATE_QP)		|
		(1ull << IB_USER_VERBS_CMD_MODIFY_QP)		|
		(1ull << IB_USER_VERBS_CMD_QUERY_QP)		|
		(1ull << IB_USER_VERBS_CMD_DESTROY_QP)		|
		(1ull << IB_USER_VERBS_CMD_ATTACH_MCAST)	|
		(1ull << IB_USER_VERBS_CMD_DETACH_MCAST)	|
		(1ull << IB_USER_VERBS_CMD_CREATE_SRQ)		|
		(1ull << IB_USER_VERBS_CMD_MODIFY_SRQ)		|
		(1ull << IB_USER_VERBS_CMD_QUERY_SRQ)		|
		(1ull << IB_USER_VERBS_CMD_DESTROY_SRQ);
#ifdef HAVE_IB_DEVICE_HAS_UVERBS_EX_CMD_MASK
	dev->ib_dev.uverbs_ex_cmd_mask =
		(1ull << IB_USER_VERBS_EX_CMD_QUERY_DEVICE)	|
		(1ull << IB_USER_VERBS_EX_CMD_CREATE_QP)	|
		(1ull << IB_USER_VERBS_EX_CMD_MODIFY_CQ)	|
		(1ull << IB_USER_VERBS_EX_CMD_CREATE_CQ);
#endif

#ifdef HAVE_IB_DEVICE_OPS
	ib_set_device_ops(&dev->ib_dev, &shca_ib_dev_ops);
#else
	shca_ib_set_device_ops(&dev->ib_dev);
#endif

#if defined(HAVE_UVERBS_FINALIZE_UOBJ_CREATE)
	dev->ib_dev.driver_def = shca_ib_defs;
#endif

	ret = init_node_data(dev);
	if (ret) {
		LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "init node data fail, ret:%d\n", ret);
		goto end;
	}
#ifdef HAVE_DEVICE_HAS_USE_CQ_DIM
	dev->ib_dev.use_cq_dim = (g_shca_ib_cq_dim_enable > 0) ? SHCA_TRUE : SHCA_FALSE;
	LOG_DEV_DEBUG(DEV_BDF(dev->core_dev), "dev->ib_dev.use_cq_dim:%d\n", dev->ib_dev.use_cq_dim);
#endif
end:
	return ret;
}

STATIC VOID pkey_change_handler(struct work_struct *work)
{
	struct shca_ib_port_resources *ports =
		container_of(work, struct shca_ib_port_resources, pkey_change_work);

	if (!ports->gsi) {
		LOG_DEV_WARN(NULL, "gsi not exit\n");
		goto out;
	}

	shca_ib_gsi_pkey_change(ports->gsi);

out:
	return;
}

STATIC S32 shca_ib_stage_resources_init(struct shca_ib_dev *dev)
{
	struct shca_ib_resources *dev_rsc = &dev->dev_rsc;
	struct ib_srq_init_attr attr;
	struct ib_device *ibdev		   = &dev->ib_dev;
	struct ib_cq_init_attr cq_attr = {.cqe = 1};
	ULong port;
	S32 ret = 0;

	dev_rsc->pd = ib_alloc_pd(ibdev, 0);
	if (IS_ERR(dev_rsc->pd)) {
		ret = PTR_ERR(dev_rsc->pd);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib alloc pd fail, ret:%d\n", ret);
		goto end;
	}
	dev_rsc->cq = ib_create_cq(ibdev, NULL, NULL, NULL, &cq_attr);
	if (IS_ERR(dev_rsc->cq)) {
		ret = PTR_ERR(dev_rsc->cq);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib create cq fail, ret:%d\n", ret);
		goto err_destroy_pd;
	}

	memset(&attr, 0, sizeof(attr));
	attr.attr.max_sge = 1;
	attr.attr.max_wr  = 1;
	attr.srq_type	  = IB_SRQT_BASIC;

	dev_rsc->srq = ib_create_srq(dev_rsc->pd, &attr);
	if (IS_ERR(dev_rsc->srq)) {
		ret = PTR_ERR(dev_rsc->srq);
		CMR_LOG_ERROR(DEV_BDF(dev->core_dev), "ib create srq fail, ret:%d\n", ret);
		goto err_destroy_cq;
	}

	for (port = 0; port < ARRAY_SIZE(dev_rsc->ports); port++)
		INIT_WORK(&dev_rsc->ports[port].pkey_change_work, pkey_change_handler);
	goto end;

err_destroy_cq:
	ib_destroy_cq(dev_rsc->cq);

err_destroy_pd:
	ib_dealloc_pd(dev_rsc->pd);
end:
	return ret;
}

STATIC VOID shca_ib_stage_resources_cleanup(struct shca_ib_dev *dev)
{
	struct shca_ib_resources *dev_rsc = &dev->dev_rsc;
	U32 port;

	for (port = 0; port < ARRAY_SIZE(dev_rsc->ports); ++port)
		cancel_work_sync(&dev_rsc->ports[port].pkey_change_work);

	ib_destroy_srq(dev_rsc->srq);
	ib_destroy_cq(dev_rsc->cq);
	ib_dealloc_pd(dev_rsc->pd);
}

STATIC S32 shca_ib_stage_uar_init(struct shca_ib_dev *dev)
{
	dev->core_dev->priv.uar = shca_drv_core_uar_page_get(dev->core_dev);
	return PTR_ERR_OR_ZERO(dev->core_dev->priv.uar);
}

STATIC VOID shca_ib_stage_uar_cleanup(struct shca_ib_dev *dev)
{
	shca_drv_core_uar_page_put(dev->core_dev, dev->core_dev->priv.uar);
}

STATIC S32 shca_ib_stage_fwb_init(struct shca_ib_dev *dev)
{
	return shca_drv_core_fwb_reg_alloc(dev->core_dev, &dev->fwb_reg,
									   SHCA_FALSE);
}

static VOID shca_ib_stage_fwb_cleanup(struct shca_ib_dev *dev)
{
	shca_drv_core_fwb_reg_free(dev->core_dev, &dev->fwb_reg);
}

STATIC S32 drv_ib_init_srq_table(struct shca_ib_dev *dev)
{
	struct shca_srq_table *table = &dev->srq_table;

	memset(table, 0, sizeof(*table));
	xa_init_flags(&table->array, XA_FLAGS_LOCK_IRQ);

	table->nb.notifier_call = drv_ib_srq_event_notifier;
	shca_drv_core_notifier_register(dev->core_dev, &table->nb);

	return 0;
}

STATIC VOID drv_ib_cleanup_srq_table(struct shca_ib_dev *dev)
{
	struct shca_srq_table *table = &dev->srq_table;

	shca_drv_core_notifier_unregister(dev->core_dev, &table->nb);
}

STATIC VOID drv_ib_handle_internal_error(struct shca_ib_dev *ibdev)
{
	struct shca_ib_qp *qp;
	struct shca_ib_cq *send_cq;
	struct shca_ib_cq *recv_cq;
	struct shca_drv_core_cq *tmp_cq;
	struct list_head cq_armed_list;
	ULong flags_qp;
	ULong flags_cq;
	ULong flags;

	ibdev->ib_active = SHCA_FALSE;
	ibdev->sys_err_times++;

	INIT_LIST_HEAD(&cq_armed_list);
	spin_lock_irqsave(&ibdev->reset_flow_resource_lock, flags);
	list_for_each_entry(qp, &ibdev->qp_list, qps_list) {
		spin_lock_irqsave(&qp->sq.lock, flags_qp);
		if (qp->sq.tail != qp->sq.head) {
			send_cq = to_scq(qp->ibqp.send_cq);
			spin_lock_irqsave(&send_cq->lock, flags_cq);
			if (send_cq->scq.comp && qp->ibqp.send_cq->comp_handler) {
				if (!send_cq->scq.reset_notify_added) {
					send_cq->scq.reset_notify_added = 1;
					list_add_tail(&send_cq->scq.reset_notify, &cq_armed_list);
				}
			}
			spin_unlock_irqrestore(&send_cq->lock, flags_cq);
		}
		spin_unlock_irqrestore(&qp->sq.lock, flags_qp);
		spin_lock_irqsave(&qp->rq.lock, flags_qp);
		if (!qp->ibqp.srq) {
			if (qp->rq.tail != qp->rq.head) {
				recv_cq = to_scq(qp->ibqp.recv_cq);
				spin_lock_irqsave(&recv_cq->lock, flags_cq);
				if (recv_cq->scq.comp && qp->ibqp.recv_cq->comp_handler) {
					if (!recv_cq->scq.reset_notify_added) {
						recv_cq->scq.reset_notify_added = 1;
						list_add_tail(&recv_cq->scq.reset_notify,
									  &cq_armed_list);
					}
				}
				spin_unlock_irqrestore(&recv_cq->lock, flags_cq);
			}
		}
		spin_unlock_irqrestore(&qp->rq.lock, flags_qp);
	}
	list_for_each_entry(tmp_cq, &cq_armed_list, reset_notify) {
		tmp_cq->comp(tmp_cq, NULL);
	}
	spin_unlock_irqrestore(&ibdev->reset_flow_resource_lock, flags);
}

static const char *port_state_str(U8 state)
{
	const char *str = "Unknown";

	switch (state) {
	case IB_PORT_DOWN:
		str = "Down";
		break;
	case IB_PORT_INIT:
		str = "Init";
		break;
	case IB_PORT_ARMED:
		str = "Armed";
		break;
	case IB_PORT_ACTIVE:
		str = "Active";
		break;
	}
	return str;
}

STATIC S32 drv_ib_handle_port_change(struct shca_ib_dev *shca_dev,
									 struct shca_drv_core_eqe *eqe,
									 struct ib_event *ibev)
{
	S32 ret = 0;

	U32 port = 1;

	ULong flags = 0;

	struct ib_device *ib_dev = &shca_dev->ib_dev;
	struct shca_ib_port *shca_port = &shca_dev->port[port - 1];

	union mad_eq_data *eq_data = (union mad_eq_data *)&eqe->data;

	U8 old_port_state = shca_port->port_state;

	ibev->element.port_num = port;

	switch (eqe->sub_type) {
	case SHCA_PORT_CHANGE_SUBTYPE_ACTIVE:
	case SHCA_PORT_CHANGE_SUBTYPE_DOWN:
	case SHCA_PORT_CHANGE_SUBTYPE_INITIALIZED:
		write_lock_irqsave(&shca_port->lock, flags);
		shca_port->port_state = eq_data->port_state;
		write_unlock_irqrestore(&shca_port->lock, flags);
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv port_state change event, from %s to %s\n",
			port_state_str(old_port_state), port_state_str(eq_data->port_state));
		ibev->event = (eqe->sub_type == SHCA_PORT_CHANGE_SUBTYPE_ACTIVE)
						  ? IB_EVENT_PORT_ACTIVE
						  : IB_EVENT_PORT_ERR;

		dev_info(&ib_dev->dev, "Port status changed from %s to %s\n",
			port_state_str(old_port_state), port_state_str(eq_data->port_state));
		break;

	case SHCA_PORT_CHANGE_SUBTYPE_LID:
		write_lock_irqsave(&shca_port->lock, flags);
		shca_port->local_lid = eq_data->lid;
		write_unlock_irqrestore(&shca_port->lock, flags);
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv lid change event, lid: %u\n", eq_data->lid);
		ibev->event = IB_EVENT_LID_CHANGE;
		break;

	case SHCA_PORT_CHANGE_SUBTYPE_SM_LID:
		write_lock_irqsave(&shca_port->lock, flags);
		shca_port->sm_lid = eq_data->sm_lid;
		write_unlock_irqrestore(&shca_port->lock, flags);
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv sm_lid change event, sm_lid: %u\n", eq_data->sm_lid);
		ibev->event = IB_EVENT_SM_CHANGE;
		break;

	case SHCA_PORT_CHANGE_SUBTYPE_PKEY:
		shca_ib_update_port_pkey_table(shca_dev, port);
		ibev->event = IB_EVENT_PKEY_CHANGE;
		schedule_work(&shca_dev->dev_rsc.ports[port - 1].pkey_change_work);
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv pkey change event\n");
		break;

	case SHCA_PORT_CHANGE_SUBTYPE_PREFIX:
		write_lock_irqsave(&shca_port->lock, flags);
		shca_port->prefix = eq_data->prefix;
		write_unlock_irqrestore(&shca_port->lock, flags);
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv prefix change event, prefix: 0x%llx\n", eq_data->prefix);
		ibev->event = IB_EVENT_GID_CHANGE;
		break;

	case SHCA_PORT_CHANGE_SUBTYPE_GUID:
		shca_ib_update_port_gid_table(shca_dev, port);
		ibev->event = IB_EVENT_GID_CHANGE;
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv guid change event\n");
		break;

	case SHCA_PORT_CHANGE_SUBTYPE_CLIENT_REREG:
		ibev->event = IB_EVENT_CLIENT_REREGISTER;
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv client reregister event\n");
		break;

	case SHCA_PORT_CHANGE_SUBTYPE_SYS_GUID:
		ib_dev->attrs.sys_image_guid = SHCA_HOST_TO_BE_64(eq_data->sysGuid);
		LOG_DEV_DEBUG(DEV_BDF(shca_dev->core_dev),
			"[port_change_event] recv sys_guid change event, sys_guid: 0x%llx\n", eq_data->sysGuid);
		ret = -EINVAL;
		break;

	default:
		LOG_DEV_ERROR(DEV_BDF(shca_dev->core_dev),
			"Event sub type illegal, sub type:%d", eqe->sub_type);
		ret = -EINVAL;
	}

	return ret;
}

STATIC VOID drv_ib_handle_general_event(VOID)
{
}

STATIC VOID drv_ib_handle_dev_event(struct work_struct *work)
{
	struct shca_ib_event_work *event_work =
		container_of(work, struct shca_ib_event_work, work);
	struct ib_event ibevent;

	if (!event_work->dev)
		goto end;

	switch (event_work->event) {
	case SHCA_EVENT_TYPE_SYSTEM_ERROR:
		ibevent.event = IB_EVENT_DEVICE_FATAL;
		drv_ib_handle_internal_error(event_work->dev);
		ibevent.element.port_num = (U32)(U64)event_work->param;
		break;
	case SHCA_EVENT_TYPE_PORT_CHANGE:
		if (drv_ib_handle_port_change(event_work->dev, event_work->param,
									  &ibevent)) {
			goto end;
		}
		break;
	case SHCA_EVENT_TYPE_GENERAL:
		drv_ib_handle_general_event();
		fallthrough;
	case SHCA_EVENT_TYPE_TRAP:
		shca_ib_trap_event_handle(event_work->dev, event_work->param);
		goto end;

	default:
		goto end;
	}

	ibevent.device = &event_work->dev->ib_dev;

	if (!rdma_is_port_valid(&event_work->dev->ib_dev,
							ibevent.element.port_num)) {
		LOG_DEV_ERROR(DEV_BDF(event_work->dev->core_dev),
					  "Event on illegal port, port:%d",
					  ibevent.element.port_num);
		goto end;
	}

	if (event_work->dev->sys_err_times <= 1) {
		ib_dispatch_event(&ibevent);
	}

end:
	kfree(work);
}

STATIC S32 drv_ib_event(struct notifier_block *nb, ULong event, VOID *data)
{
	struct shca_ib_event_work *work;
	S32 ret						   = NOTIFY_OK;
	struct shca_core_dev *core_dev = get_dev_by_nb(nb)->core_dev;

	if (event == SHCA_EVENT_TYPE_SYSTEM_ERROR ||
		event == SHCA_EVENT_TYPE_PORT_CHANGE ||
		event == SHCA_EVENT_TYPE_GENERAL ||
		event == SHCA_EVENT_TYPE_TRAP) {
		work = kmalloc(sizeof(*work), GFP_ATOMIC);
		if (!work) {
			ret = NOTIFY_DONE;
			LOG_DEV_ERROR(DEV_BDF(core_dev), "Alloc work fail, ret:%d", ret);
			goto end;
		}
		INIT_WORK(&work->work, drv_ib_handle_dev_event);
		work->dev	= container_of(nb, struct shca_ib_dev, dev_events);
		work->param = data;
		work->event = event;
		queue_work(g_shca_drv_ib_event_wq, &work->work);
	}

end:
	return ret;
}

STATIC S32 drv_ib_stage_dev_notifier_init(struct shca_ib_dev *dev)
{
	dev->dev_events.notifier_call = drv_ib_event;

	shca_drv_core_notifier_register(dev->core_dev, &dev->dev_events);

	shca_ib_update_port_pkey_table(dev, 1);

	return 0;
}

STATIC VOID drv_ib_stage_dev_notifier_cleanup(struct shca_ib_dev *dev)
{
	shca_drv_core_notifier_unregister(dev->core_dev, &dev->dev_events);
}

static int shca_ib_stage_ib_reg_init(struct shca_ib_dev *dev)
{
#if defined(HAVE_REGISTER_DEVICE_HAS_NAME) || defined(HAVE_REGISTER_DEVICE_HAS_NAME_TWO_PARAM)
	const char *name = "shca_%d";
#endif

#if defined(HAVE_IB_DEV_HAS_GROUP) && defined(HAVE_RDMA_SET_DEVICE_SYSFS_GROUP)
	rdma_set_device_sysfs_group(&dev->ib_dev, &shca_ib_attr_group);
#endif

	dev->ib_active = SHCA_TRUE;
	dev->sys_err_times = 0;

#if defined(HAVE_REGISTER_DEVICE_HAS_NAME)
	return ib_register_device(&dev->ib_dev, name, &dev->core_dev->pdev->dev);
#elif defined(HAVE_REGISTER_DEVICE_HAS_NAME_TWO_PARAM)
	return ib_register_device(&dev->ib_dev, name);
#else
	return ib_register_device(&dev->ib_dev, NULL);
#endif

}
static VOID shca_ib_stage_ib_reg_cleanup(struct shca_ib_dev *dev)
{
	ib_unregister_device(&dev->ib_dev);

	dev->ib_active = SHCA_FALSE;
	dev->sys_err_times++;

}

STATIC const struct shca_ib_profile pf_profile = {
	STAGE_CREATE(SHCA_IB_STAGE_INIT, shca_ib_stage_init_init,
				 shca_ib_stage_init_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_INJECT, shca_drv_ib_inject_reg,
				 shca_drv_ib_inject_unreg),
	STAGE_CREATE(SHCA_IB_STAGE_DEBUGFS, shca_ib_stage_debugfs_init,
				 shca_ib_stage_debugfs_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_CAPPS, shca_ib_stage_caps_init, NULL),
	STAGE_CREATE(SHCA_IB_STAGE_QP, shca_ib_qp_init_table,
				 shca_ib_qp_cleanup_table),
	STAGE_CREATE(SHCA_IB_STAGE_SRQ, drv_ib_init_srq_table,
				 drv_ib_cleanup_srq_table),
	STAGE_CREATE(SHCA_IB_STAGE_RESOURCES, shca_ib_stage_resources_init,
				 shca_ib_stage_resources_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_CONG_DEBUGFS, NULL, NULL),
	STAGE_CREATE(SHCA_IB_STAGE_UAR, shca_ib_stage_uar_init,
				 shca_ib_stage_uar_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_FWBREG, shca_ib_stage_fwb_init,
				 shca_ib_stage_fwb_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_PRE_IB_REG_UMR, NULL,
				 shca_drv_ib_mkey_cache_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_IB_REG, shca_ib_stage_ib_reg_init,
				 shca_ib_stage_ib_reg_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_NOTIFIER, drv_ib_stage_dev_notifier_init,
				drv_ib_stage_dev_notifier_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_TRAP, shca_ib_trap_init, shca_ib_trap_cleanup),
	STAGE_CREATE(SHCA_IB_STAGE_POST_IB_REG_UMR, shca_drv_ib_mkey_cache_init,
				 NULL),
#ifndef HAVE_IB_DEV_HAS_GROUP
	STAGE_CREATE(SHCA_IB_STAGE_ATTR_FILE_CREATE, shca_ib_stage_class_attr_init,
				 NULL),
#endif
	STAGE_CREATE(SHCA_IB_STAGE_RESTRACK, NULL, NULL),
	STAGE_CREATE(SHCA_IB_STAGE_TTL_SYSFS, NULL, NULL),
	STAGE_CREATE(SHCA_IB_STAGE_TC_SYSFS, NULL, NULL),
};

STATIC S32 shca_ib_dev_port_init(struct shca_ib_dev *shca_dev)
{
	S32 ret = 0;

	S32 i;
	S32 num_ports = 0;
	U32 port_num = 0;
	U16 pkey_cap = 0;

	struct ib_device     *ibdev    = &shca_dev->ib_dev;
	struct shca_core_dev *core_dev = shca_dev->core_dev;

	struct shca_ib_port *port = NULL;

	num_ports = SHCA_CAP_GEN(core_dev, num_ports);
	shca_dev->num_ports = num_ports;

	shca_dev->port = kcalloc(num_ports, sizeof(*shca_dev->port), GFP_KERNEL);
	if (!shca_dev->port) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ib device port alloc failed.\n");
		goto err;
	}

	shca_drv_ib_query_mad_ifc_max_pkeys(ibdev, &pkey_cap);
	shca_dev->pkey_table_len = pkey_cap;

	for (i = 0; i < num_ports; i++) {
		port_num = i + 1;
		port = shca_dev->port + i;
		ret = shca_ib_port_mad_attr_init(shca_dev, port_num, port);
		if (ret) {
			LOG_DEV_DEBUG(DEV_BDF(core_dev), "port init error, ret:%d\n", ret);
			goto err;
		}
	}

	return ret;

err:
	kfree(shca_dev->port);
	shca_dev->port = NULL;
	ret = -ENOMEM;
	return ret;
}

STATIC void shca_ib_dev_port_cleanup(struct shca_ib_dev *shca_dev)
{
	S32 num_ports = shca_dev->num_ports;
	struct shca_ib_port *port = NULL;
	S32 i;

	if (shca_dev) {
		if (shca_dev->port) {
			for (i = 0; i < num_ports; i++) {
				port = shca_dev->port + i;
				shca_ib_port_mad_attr_clean(port);
			}
			kfree(shca_dev->port);
			shca_dev->port = NULL;
		}
	}
}

STATIC S32 shca_ib_probe(struct auxiliary_device *adev,
						 const struct shca_auxiliary_device_id *id)
{
	struct shca_adev *idev = container_of(adev, struct shca_adev, adev);
	struct shca_core_dev *core_dev = idev->core_dev;
	struct shca_ib_dev *dev = NULL;
	S32 ret = 0;
	(VOID) id;

	LOG_DEV_DEBUG(DEV_BDF(core_dev), "starting ib probe\n");

	ret = shca_drv_ib_check_mkey(core_dev);
	if (ret < 0)
		goto end;

#ifdef HAVE_ALLOC_DEVICE_HAS_PARAM_IBDEV
	dev = ib_alloc_device(shca_ib_dev, ib_dev);
#else
	dev = (struct shca_ib_dev *)ib_alloc_device(sizeof(*dev));
#endif
	if (!dev) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ib device alloc failed. errno:%d(-ENOMEM)\n", ret);
		goto end;
	}

#ifdef SHCA_SUPPORT_DEBUG
	drv_ib_set_io_debug_log_enable(core_dev, SHCA_IB_IO_DEBUG_ON_QP0_QP1);
	drv_ib_set_cmr_debug_log_enable(core_dev, 0);
#endif

	dev->core_dev = core_dev;

	ret = shca_ib_dev_port_init(dev);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "shca ib device port init failed. errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto dealloc_device;
	}

	ret = shca_drv_ib_add(dev, &pf_profile);
	if (ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(core_dev), "ib device add failed. errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto port_cleanup;
	}

	auxiliary_set_drvdata(adev, dev);
	LOG_DEV_DEBUG(DEV_BDF(core_dev), "ib probe success\n");
	goto end;

port_cleanup:
	shca_ib_dev_port_cleanup(dev);
dealloc_device:
	ib_dealloc_device(&dev->ib_dev);
end:
	return ret;
}

STATIC VOID shca_ib_remove(struct auxiliary_device *adev)
{
	struct shca_ib_dev *dev;
	struct shca_core_dev *core_dev;

	dev = auxiliary_get_drvdata(adev);
	if (dev) {
		core_dev = dev->core_dev;
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "starting ib remove\n");
		shca_drv_ib_remove(dev, dev->profile, SHCA_IB_STAGE_MAX);
		shca_ib_dev_port_cleanup(dev);
		ib_dealloc_device(&dev->ib_dev);
		LOG_DEV_DEBUG(DEV_BDF(core_dev), "ib remove end\n");
	} else
		LOG_DEV_WARN(NULL, "auxiliary device is not exist, skips shca_drv_ib_remove()\n");

}

STATIC const struct shca_auxiliary_device_id shca_drv_ib_id_table[] = {
	{
		.name = SHCA_ADEV_NAME ".shca_rdma",
	},
	{
		.name = "",
	},
};

MODULE_DEVICE_TABLE(auxiliary_shca_drv_ib_id_table, shca_drv_ib_id_table);

STATIC struct auxiliary_driver shca_drv_ib_driver = {
	.name	  = "shca_rdma",
	.probe	  = shca_ib_probe,
	.remove	  = shca_ib_remove,
	.id_table = shca_drv_ib_id_table,
};

STATIC S32 __init shca_drv_ib_init(VOID)
{
	S32 ret = 0;

	drv_ib_cmr_trace_id_clear();

	LOG_DEV_DEBUG(NULL, "starting ib init\n");

	drv_core_module_info_log_print();

	g_shca_drv_ib_event_wq = alloc_ordered_workqueue("shca_ib_event_wq", 0);
	if (g_shca_drv_ib_event_wq == NULL) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(NULL, "[SHCA_IB] event wq alloc failed. ret:%d\n", ret);
		goto event_err;
	}

	ret = shca_auxiliary_driver_register(&shca_drv_ib_driver);
	if (ret) {
		LOG_DEV_ERROR(NULL, "[SHCA_IB] driver register failed. ret:%d\n", ret);
		goto dev_err;
	}

	return ret;

event_err:
	return ret;

dev_err:
	destroy_workqueue(g_shca_drv_ib_event_wq);
	g_shca_drv_ib_event_wq = NULL;
	return ret;
}

STATIC VOID __exit shca_drv_ib_cleanup(VOID)
{
	drv_ib_cmr_trace_id_clear();
	LOG_DEV_DEBUG(NULL, "starting ib cleanup\n");
	shca_auxiliary_driver_unregister(&shca_drv_ib_driver);
	destroy_workqueue(g_shca_drv_ib_event_wq);
	g_shca_drv_ib_event_wq = NULL;
	LOG_DEV_DEBUG(NULL, "ib cleanup end\n");
}

module_init(shca_drv_ib_init);
module_exit(shca_drv_ib_cleanup);

MODULE_AUTHOR("SHCA");
MODULE_DESCRIPTION("shca network adapters auxiliary rdma driver");
MODULE_LICENSE("Dual BSD/GPL");
MODULE_VERSION(SHCA_VERSION);
MODULE_INFO(basedon, "Korg 6.0-rc4");
MODULE_INFO(commit_id, SHCA_COMMIT_ID);
MODULE_INFO(branch, SHCA_BRANCH);
MODULE_INFO(build_time, SHCA_BUILD_TIME);
MODULE_INFO(make_mode, SHCA_MAKE_MODE);
MODULE_INFO(build_mode, SHCA_BUILD_MODE);
MODULE_INFO(arch, SHCA_ARCH);
MODULE_INFO(os_version, SHCA_OS_VERSION);
MODULE_INFO(docker_id, SHCA_DOCKER_ID);
MODULE_ALIAS("shca_auxiliary:shca_core.shca_rdma");
