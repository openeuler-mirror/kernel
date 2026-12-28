// SPDX-License-Identifier: GPL-2.0-only

#include <linux/notifier.h>
#include <linux/mutex.h>
#include <linux/completion.h>

#include <linux/err.h>
#include <linux/bitmap.h>
#include <linux/atomic.h>

#include <linux/bug.h>
#include <linux/pci.h>
#include <linux/dma-mapping.h>
#include <linux/dmapool.h>
#include <linux/delay.h>

#include <linux/kthread.h>
#include <linux/bitmap.h>
#include <linux/types.h>

#include "shca_types.h"
#include "shca_drv_core_ifc.h"
#include "shca_driver.h"

#include "shca_ifc_hw.h"
#include "shca_ifc_fw.h"
#include "shca_drv_core_tout.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_core_health.h"
#include "shca_drv_log.h"
#include "shca_drv_core_cmd.h"
#include "shca_drv_core_register.h"
#include "shca_drv_traceid.h"

#define CMD_MAX_BIT_MASK ((1ul << SHCA_MAX_COMMANDS) - 1)

#define CMD_MORE_TIMEOUT_MS 1000U

STATIC unsigned long drv_core_cmd_timeout_set(struct shca_core_dev *dev, U16 opcode)
{
	unsigned long timeout = 0;

	if (unlikely(opcode == SHCA_CMD_OP_IOCTL_CLI || opcode == SHCA_CMD_OP_MAD_IFC))
		timeout = msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_ERASE_FLASH_CMD_MS));
	else
		timeout = msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_CMD_MS));

	return timeout;
}

STATIC INLINE void drv_core_cmd_free_ent(struct shca_cmd_work_ent *ent)
{
	kfree(ent);
}

STATIC INLINE U8 drv_core_alloc_token(struct shca_cmd *cmd)
{
	U8 token;

	spin_lock(&cmd->token_lock);
	cmd->token++;
	if (cmd->token == 0)
		cmd->token++;
	token = cmd->token;
	spin_unlock(&cmd->token_lock);

	return token;
}

STATIC S32 drv_core_cmd_alloc_index(struct shca_cmd *cmd, unsigned long index_size,
				unsigned long offset)
{
	S32 ret;
	unsigned long flags;

	spin_lock_irqsave(&cmd->alloc_lock, flags);
	ret = find_next_bit(&cmd->bitmask, index_size, offset);
	if (ret < (S32)index_size)
		clear_bit(ret, &cmd->bitmask);
	spin_unlock_irqrestore(&cmd->alloc_lock, flags);

	return ret < (S32)index_size ? ret : -ENOMEM;
}

STATIC INLINE void drv_core_cmd_free_index(struct shca_cmd *cmd, S32 idx)
{
	lockdep_assert_held(&cmd->alloc_lock);
	set_bit(idx, &cmd->bitmask);
}

STATIC INLINE void drv_core_cmd_ent_get(struct shca_cmd_work_ent *ent)
{
	refcount_inc(&ent->refcnt);
}

STATIC void drv_core_cmd_ent_put(struct shca_cmd_work_ent *ent)
{
	unsigned long flags;
	struct shca_cmd *cmd = ent->cmd;
	struct shca_core_dev *dev = container_of(cmd, struct shca_core_dev, cmd);

	spin_lock_irqsave(&cmd->alloc_lock, flags);
	if (!refcount_dec_and_test(&ent->refcnt))
		goto out;

	if (ent->idx >= 0) {
		drv_core_cmd_free_index(cmd, ent->idx);
		up(ent->high_level_channel ? &cmd->high_level_sem : &cmd->sem);
	}

	if (ent->ret == -ETIMEDOUT)
		drv_core_free_cmd_msg(dev, ent->out);

	drv_core_cmd_free_ent(ent);
out:
	spin_unlock_irqrestore(&cmd->alloc_lock, flags);
}

STATIC INLINE struct shca_cmd_layout *drv_core_get_cmd_layout(struct shca_cmd *cmd, S32 idx)
{
	return cmd->cmd_buf + cmd->cmd_width * idx;
}

STATIC INLINE S32 drv_core_calc_cmd_blocks(struct shca_cmd_msg *msg)
{
	S32 size = msg->len;
	S32 blen = size - min_t(S32, sizeof(msg->cmd_head), size);

	return DIV_ROUND_UP(blen, SHCA_CMD_DATA_BLOCK_SIZE);
}

STATIC U8 drv_core_xor8_buf(void *buf, size_t offset, S32 len)
{
	S32 i;
	U8 *ptr = buf;
	U8 sum = 0;
	S32 end = len + offset;

	for (i = offset; i < end; i++)
		sum ^= ptr[i];

	return sum;
}

STATIC S32 drv_core_verify_block_sig(struct shca_cmd_prot_block *block)
{
	S32 err = 0;
	size_t rsvd0_off = offsetof(struct shca_cmd_prot_block, rsvd0);
	S32 xor_len = offsetof(struct shca_cmd_prot_block, sig) - sizeof(block->data);

	if (drv_core_xor8_buf(block, rsvd0_off, xor_len) != 0xff) {
		err = -EHWPOISON;
		goto out;
	}

	if (drv_core_xor8_buf(block, 0, sizeof(*block)) != 0xff)
		err = -EHWPOISON;
out:
	return err;
}

STATIC void drv_core_calc_block_sig(struct shca_cmd_prot_block *block)
{
	S32 ctrl_xor_len = offsetof(struct shca_cmd_prot_block, ctrl_sig) - sizeof(block->data);
	size_t rsvd0_off = offsetof(struct shca_cmd_prot_block, rsvd0);

	block->ctrl_sig = ~drv_core_xor8_buf(block, rsvd0_off, ctrl_xor_len);
	block->sig = ~drv_core_xor8_buf(block, 0, offsetof(struct shca_cmd_prot_block, sig));
}

STATIC void drv_core_calc_chain_sig(struct shca_cmd_msg *msg)
{
	struct shca_cmd_mailbox *next = msg->next;
	S32 n = drv_core_calc_cmd_blocks(msg);
	S32 i = 0;

	for (i = 0; i < n && next; i++) {
		drv_core_calc_block_sig(next->buf);
		next = next->next;
	}
}

STATIC void drv_core_set_signature(struct shca_cmd_work_ent *ent, BOOL bsum)
{
	ent->lay->sig = ~drv_core_xor8_buf(ent->lay, 0, sizeof(*ent->lay));
	if (bsum) {
		drv_core_calc_chain_sig(ent->in);
		drv_core_calc_chain_sig(ent->out);
	}
}

STATIC void drv_core_poll_timeout(struct shca_cmd_work_ent *ent)
{
	unsigned long poll_end;
	unsigned long vector;
	struct shca_core_dev *dev = container_of(ent->cmd, struct shca_core_dev, cmd);
	U64 cmd_to_ms;
	S32 fatal_error;

	if (unlikely(ent->opcode == SHCA_CMD_OP_IOCTL_CLI || ent->opcode == SHCA_CMD_OP_MAD_IFC))
		cmd_to_ms = drv_core_tout_ms(dev, SHCA_TO_ERASE_FLASH_CMD_MS);
	else
		cmd_to_ms = drv_core_tout_ms(dev, SHCA_TO_CMD_MS);
	LOG_DEV_DEBUG(DEV_BDF(dev), "poll timeout value is %llu\n", cmd_to_ms);
	poll_end = jiffies + msecs_to_jiffies(cmd_to_ms + CMD_MORE_TIMEOUT_MS);

	do {
		vector = drv_core_read_cmd_done(dev);
		if (test_bit(ent->idx, &vector)) {
			if (unlikely(vector == 0xffffffff ||
				drv_core_read_fw_state(dev) == SHCA_FW_FSM_DISCONNECT)) {
				LOG_DEV_ERROR(DEV_BDF(dev), "cmd_done value:0x%016lx, pci disconnect\n", vector);
				break;
			}
			ent->ret = 0;
			goto out;
		}
		fatal_error = drv_core_health_check_fatal_sensors(dev);
		if (fatal_error == -SHCA_SENSOR_PCI_COMM_ERR ||
			fatal_error == -SHCA_SENSOR_PCI_ERR) {
			LOG_DEV_ERROR(DEV_BDF(dev), "fatal error:%d, stop wait poll completion\n", fatal_error);
			break;
		}
#ifdef SHCA_SUPPORT_MRD_READ_LATENCY
		if (!test_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state) && (!time_before(jiffies, poll_end))) {
			LOG_DEV_ERROR(DEV_BDF(dev), "interface is down, polling wait end timeout, stop wait poll\n");
			break;
		}
#endif
		cond_resched();

	#ifdef SHCA_SUPPORT_MRD_READ_LATENCY
	} while (1);
	#else
	} while (time_before(jiffies, poll_end));
	#endif

	ent->ret = -ETIMEDOUT;
out:
	if (ent->ret)
		LOG_DEV_DEBUG(DEV_BDF(dev), "polling wait end timeout, errno:%d(%pe)\n", ent->ret, ERR_PTR(ent->ret));
}

STATIC S32 drv_core_verify_signature(struct shca_cmd_work_ent *ent)
{
	U8 sig;
	S32 i;
	S32 ret = 0;
	struct shca_cmd_mailbox *next = ent->out->next;
	S32 n = drv_core_calc_cmd_blocks(ent->out);

	sig = drv_core_xor8_buf(ent->lay, 0, sizeof(*ent->lay));
	if (sig != 0xff) {
		ret = -EHWPOISON;
		goto out;
	}
	for (i = 0; i < n && next; i++) {
		ret = drv_core_verify_block_sig(next->buf);
		if (ret) {
			ret = -EHWPOISON;
			goto out;
		}
		next = next->next;
	}
out:
	return ret;
}

STATIC S32 shca_drv_core_internal_err_ret_value(struct shca_core_dev *dev, U16 op,
										U32 *synd, U8 *status)
{
	S32 ret = 0;
	*synd = 0;
	*status = 0;

	switch (op) {
	case SHCA_CMD_OP_TEARDOWN_HCA:
	case SHCA_CMD_OP_DISABLE_HCA:
	case SHCA_CMD_OP_MANAGE_PAGES:
	case SHCA_CMD_OP_ACCESS_REG:
	case SHCA_CMD_OP_DETACH_FROM_MCG:
	case SHCA_CMD_OP_DESTROY_CTX:
		ret = SHCA_CMD_STAT_OK;
		break;

	case SHCA_CMD_OP_QUERY_HCA_CAP:
	case SHCA_CMD_OP_QUERY_ADAPTER:
	case SHCA_CMD_OP_INIT_HCA:
	case SHCA_CMD_OP_ENABLE_HCA:
	case SHCA_CMD_OP_QUERY_PAGES:
	case SHCA_CMD_OP_SET_HCA_CAP:
	case SHCA_CMD_OP_GEN_EQE:
	case SHCA_CMD_OP_CONFIG_INT_MODERATION:
	case SHCA_CMD_OP_ATTACH_TO_MCG:
	case SHCA_CMD_OP_MAD_IFC:
	case SHCA_CMD_OP_DUMP_LOG:
	case SHCA_CMD_OP_IOCTL_CLI:
	case SHCA_CMD_OP_FW_CORE_DUMP:
	case SHCA_CMD_OP_FW_LOG_DUMP:
	case SHCA_CMD_OP_WRITE_FPT:
	case SHCA_CMD_OP_READ_FPT:
	case SHCA_CMD_OP_CREATE_CTX:
	case SHCA_CMD_OP_READ_CTX:
	case SHCA_CMD_OP_CMD_CONCURRENT_TEST:
	case SHCA_CMD_OP_MODIFY_CTX:
	case SHCA_CMD_OP_IBDUMP:
	case SHCA_CMD_OP_QUERY_HCA_CFG:
	case SHCA_CMD_OP_REWRITE:
	case SHCA_CMD_OP_QUERY_HW_COUNTERS:
	case SHCA_CMD_OP_PCIE_SCOPE_FOM:
		*status = SHCA_DRIVER_STATUS_ABORTED;
		*synd = SHCA_DRIVER_SYND;
		ret = -ENOLINK;
		break;
	default:
		LOG_DEV_ERROR(DEV_BDF(dev), "unknown FW command (0x%0x)\n", op);
		ret = -EINVAL;
		break;
	}
	return ret;
}

STATIC S32 drv_core_cmd_status_to_err(U8 status)
{
	S32 ret;

	switch (status) {
	case SHCA_CMD_STAT_OK:
		ret = 0;
		break;
	case SHCA_CMD_STAT_RES_BUSY:
		ret = -EBUSY;
		break;
	case SHCA_CMD_STAT_LIM_ERR:
		ret = -ENOMEM;
		break;
	case SHCA_CMD_STAT_NO_RES_ERR:
	case SHCA_CMD_STAT_CQ_IS_FLUSHING:
		ret = -EAGAIN;
		break;
	case SHCA_CMD_STAT_BAD_OP_ERR:
	case SHCA_CMD_STAT_BAD_PARAM_ERR:
	case SHCA_CMD_STAT_BAD_RES_ERR:
	case SHCA_CMD_STAT_BAD_RES_STATE_ERR:
	case SHCA_CMD_STAT_IX_ERR:
	case SHCA_CMD_STAT_BAD_QP_STATE_ERR:
	case SHCA_CMD_STAT_BAD_PKT_ERR:
	case SHCA_CMD_STAT_BAD_SIZE_OUTS_CQES_ERR:
	case SHCA_CMD_STAT_CQ_INVALID:
		ret = -EINVAL;
		break;
	case SHCA_CMD_STAT_FPT_INIT_DONE_TIMEOUT:
	case SHCA_CMD_STAT_ICM_CQDMA_ERR:
	case SHCA_CMD_STAT_ICM_CMD_BUFFER_ALLOC_ERR:
	case SHCA_CMD_STAT_ICM_INVALID_OPCODE_ERR:
	case SHCA_CMD_STAT_DB_REG_DONE_TIMEOUT:
	case SHCA_CMD_STAT_CTRL_REG_DONE_TIMEOUT:
	case SHCA_CMD_STAT_MPT_NOT_SUPPORT_READ:
	case SHCA_CMD_STAT_EQN_BOUND:
	case SHCA_CMD_STAT_OPCODE_INVALIED:
	case SHCA_CMD_STAT_CTX_OPERATE_BEFORE_MASK:
	case SHCA_CMD_STAT_ICM_PADDR_ERR:
	case SHCA_CMD_STAT_QP_STATE_ERR:
	case SHCA_CMD_STAT_CTRL_RSV_STATE_ERR:
	case SHCA_CMD_STAT_CONTEXT_CQDMA_READ_ERR:
	case SHCA_CMD_STAT_CONTEXT_CQDMA_WRITE_ERR:
	case SHCA_CMD_STAT_CONTEXT_GDMA_ERR:
	case SHCA_CMD_STAT_CONTEXT_REG_DONE_SWRESET:
		ret = -ENOMSG;
		break;
	case SHCA_CMD_STAT_INT_ERR:
	case SHCA_CMD_STAT_BAD_SYS_STATE_ERR:
	case SHCA_CMD_STAT_BAD_INP_LEN_ERR:
	case SHCA_CMD_STAT_BAD_OUTP_LEN_ERR:
	default:
		ret = -EIO;
		break;
	}
	return ret;
}

INLINE void shca_drv_core_cmd_out_err(struct shca_core_dev *dev, U16 opcode, U16 op_mod, void *out)
{
	struct shca_cmd_out_header *cmd_out = out;
	U32 syndrome = cmd_out->syndrome;
	U8 status = cmd_out->status;

	LOG_DEV_ERROR(DEV_BDF(dev), "%s(0x%x) op_mod(0x%x) failed, status %s(0x%x), syndrome (0x%x), err(%d)\n",
			 shca_drv_core_command_str(opcode), opcode, op_mod,
			 drv_core_cmd_status_str(status), status, syndrome, drv_core_cmd_status_to_err(status));
}
EXPORT_SYMBOL(shca_drv_core_cmd_out_err);

STATIC void drv_core_cmd_status_print(struct shca_core_dev *dev, void *in, void *out)
{
	U16 opcode;
	U16 op_mod;
	U16 uid;
	struct shca_cmd_in_header *cmd_in = in;

	opcode = cmd_in->opcode;
	op_mod = cmd_in->op_mod;
	uid = cmd_in->uid;

	if (!uid)
		shca_drv_core_cmd_out_err(dev, opcode, op_mod, out);
}

S32 shca_drv_core_cmd_result_check(struct shca_core_dev *dev, S32 err, void *in, void *out)
{
	S32 ret;
	U32 syndrome;
	U8 status;
	struct shca_cmd_in_header *cmd_in = in;
	struct shca_cmd_out_header *cmd_out = out;
	U16 opcode = cmd_in->opcode;

	ret = err;

	drv_trace_id_set(cmd_in->trace_id);

	if (ret == -ENXIO) {
		ret = shca_drv_core_internal_err_ret_value(dev, opcode, &syndrome, &status);
		cmd_out->status = status;
		cmd_out->syndrome = syndrome;
		if (!ret)
			goto out;
	}

	if (ret && ret != -EREMOTEIO)
		goto out;

	ret = drv_core_cmd_status_to_err(cmd_out->status);
	if (ret)
		drv_core_cmd_status_print(dev, in, out);

out:
	return ret;
}
EXPORT_SYMBOL(shca_drv_core_cmd_result_check);

STATIC INLINE U16 drv_core_msg_to_opcode(struct shca_cmd_msg *in)
{
	struct shca_cmd_in_header *cmd_in = (void *)(&(in->cmd_head));

	return cmd_in->opcode;
}

STATIC INLINE BOOL drv_core_opcode_allowed(struct shca_cmd *cmd, U16 opcode)
{
	BOOL ret = SHCA_FALSE;

	if (cmd->allowed_opcode == CMD_ALLOWED_OPCODE_ALL) {
		ret = SHCA_TRUE;
		goto out;
	}

	ret = cmd->allowed_opcode == opcode;
out:
	return ret;
}

BOOL shca_drv_core_cmd_is_down(struct shca_core_dev *dev)
{
	return pci_channel_offline(dev->pdev) ||
			dev->cmd.state != SHCA_CMDIF_STATE_UP ||
			dev->state == SHCA_DEVICE_STATE_INTERNAL_ERROR;
}

STATIC S32 drv_core_deliv_status_to_err(U8 status)
{
	S32 err = 0;

	switch (status) {
	case SHCA_CMD_DELIVERY_STAT_OK:
	case SHCA_DRIVER_STATUS_ABORTED:
		err = 0;
		break;
	case SHCA_CMD_DELIVERY_STAT_SIGNAT_ERR:
	case SHCA_CMD_DELIVERY_STAT_TOK_ERR:
		err = -EBADR;
		break;
	case SHCA_CMD_DELIVERY_STAT_BAD_BLK_NUM_ERR:
	case SHCA_CMD_DELIVERY_STAT_OUT_PTR_ALIGN_ERR:
	case SHCA_CMD_DELIVERY_STAT_IN_PTR_ALIGN_ERR:
		err = -EFAULT;
		break;
	case SHCA_CMD_DELIVERY_STAT_IN_LENGTH_ERR:
	case SHCA_CMD_DELIVERY_STAT_OUT_LENGTH_ERR:
	case SHCA_CMD_DELIVERY_STAT_CMD_DESCR_ERR:
	case SHCA_CMD_DELIVERY_STAT_RES_FLD_NOT_CLR_ERR:
		err = -ENOMSG;
		break;
	case SHCA_CMD_DELIVERY_STAT_FW_ERR:
		err = -EIO;
		break;
	default:
		err = -EINVAL;
		break;
	}
	return err;
}

STATIC S32 drv_core_copy_to_msg(struct shca_cmd_msg *to, void *from, S32 size, U8 token)
{
	struct shca_cmd_prot_block *block;
	struct shca_cmd_mailbox *next;
	S32 cur_copy_num;
	S32 ret = 0;

	cur_copy_num = min_t(S32, size, sizeof(to->cmd_head.in_header));
	memcpy(&(to->cmd_head.in_header), from, cur_copy_num);
	size -= cur_copy_num;
	from += cur_copy_num;

	next = to->next;
	while (size) {
		if (!next) {
			SHCA_BUG();
			ret = -ENOMEM;
			goto out;
		}

		cur_copy_num = min_t(S32, size, SHCA_CMD_DATA_BLOCK_SIZE);
		block = next->buf;
		memcpy(block->data, from, cur_copy_num);

		from += cur_copy_num;
		size -= cur_copy_num;
		block->token = token;
		next = next->next;
	}
out:
	return ret;
}

STATIC S32 drv_core_copy_from_msg(void *to, struct shca_cmd_msg *from, S32 size)
{
	struct shca_cmd_prot_block *block;
	struct shca_cmd_mailbox *next;
	S32 copy;
	S32 ret = 0;

	copy = min_t(S32, size, sizeof(from->cmd_head.out_header));
	memcpy(to, &(from->cmd_head.out_header), copy);
	size -= copy;
	to += copy;

	next = from->next;
	while (size) {
		if (!next) {
			SHCA_BUG();
			ret = -ENOMEM;
			goto out;
		}

		copy = min_t(S32, size, SHCA_CMD_DATA_BLOCK_SIZE);
		block = next->buf;

		memcpy(to, block->data, copy);
		to += copy;
		size -= copy;
		next = next->next;
	}
out:
	return ret;
}

STATIC INLINE void drv_core_set_wq_name(struct shca_core_dev *dev)
{
	struct shca_cmd *cmd = &dev->cmd;

	snprintf(cmd->wq_name, sizeof(cmd->wq_name), "shca_cmd_%s",
		 dev_name(dev->dev));
}

void drv_core_cmd_allowed_opcode(struct shca_core_dev *dev, U16 opcode)
{
	struct shca_cmd *cmd = &dev->cmd;

	cmd->allowed_opcode = opcode;
}

STATIC void drv_core_cmd_change_mod(struct shca_core_dev *dev, S32 mode)
{
	struct shca_cmd *cmd = &dev->cmd;

	cmd->mode = mode;
}

void drv_core_cmd_use_polling(struct shca_core_dev *dev)
{
	drv_core_cmd_change_mod(dev, CMD_MODE_POLLING);

	shca_drv_core_eq_notifier_unregister(dev, &dev->cmd.nb);
}

STATIC S32  drv_core_alloc_cmd_page(struct shca_core_dev *dev, struct shca_cmd *cmd)
{
	S32 ret = 0;

	cmd->cmd_alloc_buf = dma_alloc_coherent(drv_core_dma_dev(dev), SHCA_ADAPTER_PAGE_SIZE,
						&cmd->alloc_dma, GFP_KERNEL);
	if (!cmd->cmd_alloc_buf) {
		ret = -ENOMEM;
		goto out;
	}

	if (!((uintptr_t)cmd->cmd_alloc_buf & (SHCA_ADAPTER_PAGE_SIZE - 1))) {
		cmd->cmd_buf = cmd->cmd_alloc_buf;
		memset(cmd->cmd_buf, 0, SHCA_ADAPTER_PAGE_SIZE);
		cmd->dma = cmd->alloc_dma;
		cmd->alloc_size = SHCA_ADAPTER_PAGE_SIZE;
		goto out;
	}

	dma_free_coherent(drv_core_dma_dev(dev), SHCA_ADAPTER_PAGE_SIZE, cmd->cmd_alloc_buf,
			  cmd->alloc_dma);

	cmd->cmd_alloc_buf = dma_alloc_coherent(drv_core_dma_dev(dev),
							2 * SHCA_ADAPTER_PAGE_SIZE - 1,
							&cmd->alloc_dma, GFP_KERNEL);
	if (!cmd->cmd_alloc_buf) {
		ret = -ENOMEM;
		goto out;
	}

	cmd->cmd_buf = PTR_ALIGN(cmd->cmd_alloc_buf, SHCA_ADAPTER_PAGE_SIZE);
	memset(cmd->cmd_buf, 0, SHCA_ADAPTER_PAGE_SIZE);
	cmd->dma = ALIGN(cmd->alloc_dma, SHCA_ADAPTER_PAGE_SIZE);
	cmd->alloc_size = 2 * SHCA_ADAPTER_PAGE_SIZE - 1;
out:
	return ret;
}

STATIC INLINE void drv_core_free_cmd_page(struct shca_core_dev *dev, struct shca_cmd *cmd)
{
	dma_free_coherent(drv_core_dma_dev(dev), cmd->alloc_size, cmd->cmd_alloc_buf,
						 cmd->alloc_dma);
	cmd->alloc_size = 0;
	cmd->cmd_alloc_buf = NULL;
	cmd->alloc_dma = 0;
}

STATIC struct shca_cmd_mailbox *drv_core_alloc_cmd_box(struct shca_core_dev *dev,
									gfp_t flags)
{
	struct shca_cmd_mailbox *mailbox = NULL;

	mailbox = kmalloc(sizeof(*mailbox), flags);
	if (!mailbox) {
		mailbox = ERR_PTR(-ENOMEM);
		goto out;
	}
	mailbox->buf = dma_pool_zalloc(dev->cmd.pool, flags,
						&mailbox->dma);
	if (!mailbox->buf) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc dma pool failed\n");
		kfree(mailbox);
		mailbox = ERR_PTR(-ENOMEM);
		goto out;
	}
	mailbox->next = NULL;
out:
	return mailbox;
}

STATIC INLINE void drv_core_free_cmd_box(struct shca_core_dev *dev,
			struct shca_cmd_mailbox *mailbox)
{
	dma_pool_free(dev->cmd.pool, mailbox->buf, mailbox->dma);
	kfree(mailbox);
}

void drv_core_free_cmd_msg(struct shca_core_dev *dev,
					struct shca_cmd_msg *msg)
{
	struct shca_cmd_mailbox *next;
	struct shca_cmd_mailbox *head = msg->next;

	while (head) {
		next = head->next;
		drv_core_free_cmd_box(dev, head);
		head = next;
	}
	kfree(msg);
}

struct shca_cmd_msg *drv_core_alloc_cmd_msg(struct shca_core_dev *dev,
							gfp_t flags, S32 size, U8 token)
{
	S32 n;
	S32 i;
	struct shca_cmd_prot_block *block;
	struct shca_cmd_msg *msg;
	struct shca_cmd_msg *ret_msg = NULL;
	struct shca_cmd_mailbox *tmp_mailbox = NULL;
	struct shca_cmd_mailbox *head = NULL;

	msg = kzalloc(sizeof(*msg), flags);
	if (!msg) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc msg mem failed\n");
		ret_msg = ERR_PTR(-ENOMEM);
		goto out;
	}

	msg->len = size;
	n = drv_core_calc_cmd_blocks(msg);

	for (i = 0; i < n; i++) {
		tmp_mailbox = drv_core_alloc_cmd_box(dev, flags);
		if (IS_ERR(tmp_mailbox)) {
			LOG_DEV_WARN(DEV_BDF(dev), "alloc cmd_box failed\n");
			ret_msg = ERR_PTR(PTR_ERR(tmp_mailbox));
			goto err_alloc;
		}

		block = tmp_mailbox->buf;
		tmp_mailbox->next = head;
		block->next = SHCA_HOST_TO_LE_64((tmp_mailbox->next ? tmp_mailbox->next->dma : 0));
		block->block_num = SHCA_HOST_TO_LE_32(n - i - 1);

		if (dev->cmd.state == SHCA_CMDIF_STATE_UP) {
			LOG_DEV_DEBUG(DEV_BDF(dev), "==block:%p, next:0x%016llx, block->block_num:%d\n", block, block->next,
										block->block_num);
		}
		block->token = token;
		head = tmp_mailbox;
	}
	msg->next = head;
	ret_msg = msg;
	goto out;

err_alloc:
	while (head) {
		tmp_mailbox = head->next;
		drv_core_free_cmd_box(dev, head);
		head = tmp_mailbox;
	}
	kfree(msg);
out:
	return ret_msg;
}

STATIC U32 cmd_cache_num_ent[SHCA_NUM_COMMAND_CACHES] = {
	512, 32, 16, 8, 2
};

STATIC void drv_core_create_msg_cache(struct shca_core_dev *dev)
{
	U32 i;
	S32 k;
	struct cmd_msg_cache *ch;
	struct shca_cmd_msg *msg;
	struct shca_cmd *cmd = &dev->cmd;

	for (k = 0; k < SHCA_NUM_COMMAND_CACHES; k++) {
		ch = &cmd->cache[k];
		spin_lock_init(&ch->lock);
		INIT_LIST_HEAD(&ch->head);
		ch->num_ent = cmd_cache_num_ent[k];
		ch->max_inbox_size = cmd_cache_ent_size[k];
		ch->miss = 0;
		ch->total_commands = 0;
		ch->free = 0;
		for (i = 0; i < ch->num_ent; i++) {
			msg = drv_core_alloc_cmd_msg(dev, GFP_KERNEL | __GFP_NOWARN,
						 ch->max_inbox_size, 0);
			if (IS_ERR(msg))
				break;

			msg->parent = ch;
			ch->free++;
			list_add_tail(&msg->list, &ch->head);
		}
	}

	drv_core_cmd_sysfs_init(dev);
}

STATIC void drv_core_destroy_msg_cache(struct shca_core_dev *dev)
{
	struct cmd_msg_cache *ch;
	struct shca_cmd_msg *msg;
	struct shca_cmd_msg *n;
	S32 i;

	for (i = 0; i < SHCA_NUM_COMMAND_CACHES; i++) {
		ch = &dev->cmd.cache[i];
		list_for_each_entry_safe(msg, n, &ch->head, list) {
			list_del(&msg->list);
			ch->free--;
			drv_core_free_cmd_msg(dev, msg);
		}
	}

	drv_core_cmd_sysfs_cleanup(dev);
}

STATIC INLINE void drv_core_put_msg_cache(struct shca_core_dev *dev, struct shca_cmd_msg *msg)
{
	unsigned long flags;

	if (msg->parent) {
		spin_lock_irqsave(&msg->parent->lock, flags);
		list_add_tail(&msg->list, &msg->parent->head);
		msg->parent->free++;
		spin_unlock_irqrestore(&msg->parent->lock, flags);
	} else
		drv_core_free_cmd_msg(dev, msg);
}

STATIC struct shca_cmd_msg *drv_core_get_msg_cache(struct shca_core_dev *dev, U32 in_size,
						gfp_t gfp)
{
	U32 i;
	struct shca_cmd_msg *msg = ERR_PTR(-ENOMEM);
	struct cmd_msg_cache *ch = NULL;
	struct shca_cmd *cmd = &dev->cmd;
	BOOL total_accounted = SHCA_FALSE;
	BOOL miss_accounted = SHCA_FALSE;

	if (in_size <= sizeof(struct shca_cmd_in_header))
		goto cache_alloc;

	for (i = 0; i < SHCA_NUM_COMMAND_CACHES; i++) {
		ch = &cmd->cache[i];
		if (in_size > ch->max_inbox_size) {
			continue;
		}
		spin_lock_irq(&ch->lock);
		if (!total_accounted) {
			ch->total_commands++;
			total_accounted = SHCA_TRUE;
		}
		if (list_empty(&ch->head)) {
			if (!miss_accounted) {
				ch->miss++;
				miss_accounted = SHCA_TRUE;
			}
			spin_unlock_irq(&ch->lock);
			continue;
		}
		msg = list_entry(ch->head.next, typeof(*msg), list);
		msg->len = in_size;
		list_del(&msg->list);
		ch->free--;
		spin_unlock_irq(&ch->lock);
		break;
	}

	if (!IS_ERR(msg)) {
		goto out;
	}

	atomic_inc(&cmd->real_miss);
cache_alloc:
	msg = drv_core_alloc_cmd_msg(dev, gfp, in_size, 0);
out:
	return msg;
}

STATIC INLINE BOOL drv_core_is_high_level_cmd(void *in)
{
	struct shca_cmd_in_header *cmd_in = in;

	return cmd_in->level == HIGH_LEVEL_CMD;
}

STATIC void drv_core_cmd_op_sysfs_status(struct shca_core_dev *dev, struct shca_cmd_work_ent *ent,
											U16 opcode)
{
	struct shca_op_cmd_stats *stats = NULL;
	S64 time_seg = ent->end_time - ent->start_time;
	struct shca_cmd *cmd = &dev->cmd;

	if (opcode < SHCA_CMD_OP_MAX) {
		stats = &cmd->stats[opcode];
		spin_lock_irq(&stats->lock);
		stats->sum += time_seg;
		stats->run_times++;
		if (time_seg > stats->max_duration)
			stats->max_duration = time_seg;
		spin_unlock_irq(&stats->lock);
	}
	LOG_DEV_DEBUG(DEV_BDF(dev), "[trace id: %016llx]fw exec time for %s is %lld nsec\n",
		ent->in->cmd_head.in_header.trace_id, shca_drv_core_command_str(opcode), time_seg);

}

STATIC void drv_core_cmd_comp_handler_callback(struct shca_core_dev *dev, struct shca_cmd_work_ent *ent)
{
	shca_cmd_cb_fn_t callback;
	void *context;
	S32 err;

	drv_core_cmd_op_sysfs_status(dev, ent, ent->opcode);

	callback = ent->callback;
	context = ent->context;
	err = ent->ret ? : ent->status;
	if (err > 0) {
		err = drv_core_deliv_status_to_err(err);
	}

	if (!err) {
		err = drv_core_copy_from_msg(ent->uout,
				ent->out, ent->uout_size);
	}

	if (unlikely(err != -ETIMEDOUT))
		drv_core_free_cmd_msg(dev, ent->out);

	drv_core_put_msg_cache(dev, ent->in);

	drv_core_cmd_ent_put(ent);
	callback(err, context);
}

STATIC void drv_core_cmd_timeout_comp_handler(struct shca_core_dev *dev, struct shca_cmd_work_ent *ent)
{
	if (!test_and_clear_bit(SHCA_CMD_ENT_STATE_PENDING_COMP, &ent->state))
		goto out;

	ent->end_time = ktime_get_ns();

	if (ent->callback) {
		drv_core_cmd_comp_handler_callback(dev, ent);
	} else {
		complete(&ent->done);
	}
out:
	return;
}

STATIC void drv_core_cmd_idx_comp_handler(struct shca_core_dev *dev,
										struct shca_cmd_work_ent *ent)
{
	struct shca_cmd *cmd = &dev->cmd;
	U8 own;

	if (!test_and_clear_bit(SHCA_CMD_ENT_STATE_PENDING_COMP, &ent->state)) {
		if (test_and_clear_bit(SHCA_CMD_ENT_STATE_PENDING_IRQ, &ent->state))
			drv_core_cmd_ent_put(ent);
		goto out;
	}

	if (ent->callback && cancel_delayed_work(&ent->cb_timeout_work))
		drv_core_cmd_ent_put(ent);

	if (test_and_clear_bit(SHCA_CMD_ENT_STATE_PENDING_IRQ, &ent->state))
		drv_core_cmd_ent_put(ent);

	ent->end_time = ktime_get_ns();
	memcpy(&(ent->out->cmd_head), ent->lay->out_header, sizeof(ent->out->cmd_head));

	if (!ent->ret) {
		if (!cmd->checksum_disabled)
			ent->ret = drv_core_verify_signature(ent);

		own = READ_ONCE(ent->lay->status_own);
		if (unlikely(own & CMD_OWNER_HW)) {
			ent->status = SHCA_CMD_DELIVERY_STAT_CQDMA_ERR;
			if (dev->state != SHCA_DEVICE_STATE_INTERNAL_ERROR)
				LOG_DEV_ERROR(DEV_BDF(dev), "ent->idx:%d, CMD_OWNER_HW is not cleared\n", ent->idx);
		} else
			ent->status = ent->lay->status_own >> 1;
		LOG_DEV_DEBUG(DEV_BDF(dev), "[trace id:%016llx]command completed, ret:0x%x, delivery status %s(0x%x)\n",
				ent->in->cmd_head.in_header.trace_id, ent->ret,
				drv_core_deliv_status_to_str(ent->status), ent->status);
	}
	drv_core_write_cmd_done(dev, 1 << ent->idx);
	if (ent->callback) {
		drv_core_cmd_comp_handler_callback(dev, ent);
	} else {
		complete(&ent->done);
	}
out:
	return;
}

STATIC void drv_core_cmd_idx_comp_handler_for_flush(struct shca_core_dev *dev,
										struct shca_cmd_work_ent *ent)
{
	if (!test_and_clear_bit(SHCA_CMD_ENT_STATE_PENDING_COMP, &ent->state)) {
		if (test_and_clear_bit(SHCA_CMD_ENT_STATE_PENDING_IRQ, &ent->state))
			drv_core_cmd_ent_put(ent);
		goto out;
	}

	if (ent->callback && cancel_delayed_work(&ent->cb_timeout_work))
		drv_core_cmd_ent_put(ent);
	if (test_and_clear_bit(SHCA_CMD_ENT_STATE_PENDING_IRQ, &ent->state))
		drv_core_cmd_ent_put(ent);

	ent->end_time = ktime_get_ns();

	ent->lay->status_own = CMD_OWNER_SW;
	wmb();
	drv_core_write_cmd_done(dev, 1 << ent->idx);
	if (unlikely(ent->ret != -ETIMEDOUT))
		ent->ret = -ENXIO;

	if (ent->callback) {
		drv_core_cmd_comp_handler_callback(dev, ent);
	} else {
		complete(&ent->done);
	}
out:
	return;
}

S32 drv_core_cmd_running_read(struct shca_core_dev *dev, char *tbuf)
{
	S32 i;
	S32 len = 0;
	ULong flags;
	ULong vector;
	ULong bitmask;
	struct shca_cmd_work_ent *ent;
	struct shca_cmd *cmd = &dev->cmd;

	spin_lock_irqsave(&dev->cmd.alloc_lock, flags);
	vector = (~dev->cmd.bitmask) & ((1ul << dev->cmd.cmdq_depth) - 1);
	if (!vector) {
		spin_unlock_irqrestore(&dev->cmd.alloc_lock, flags);
		goto out;
	}
	bitmask = vector;

	for_each_set_bit(i, &bitmask, cmd->cmdq_depth) {
		drv_core_cmd_ent_get(cmd->ent_arr[i]);
	}

	spin_unlock_irqrestore(&dev->cmd.alloc_lock, flags);

	for (i = 0; i < cmd->cmdq_depth; i++) {
		if (test_bit(i, &vector)) {
			ent = cmd->ent_arr[i];
			len += snprintf(tbuf + len, PAGE_SIZE - len, "traceid:[0x%llx], opcode:%s\n",
						ent->in->cmd_head.in_header.trace_id, shca_drv_core_command_str(ent->opcode));
		}
	}

	for_each_set_bit(i, &bitmask, dev->cmd.cmdq_depth) {
		drv_core_cmd_ent_put(dev->cmd.ent_arr[i]);
	}

out:
	return len;
}

STATIC void drv_core_cmd_vector_comp_handler_for_event(struct shca_core_dev *dev, U64 vec)
{
	S32 i;
	unsigned long vector;
	struct shca_cmd_work_ent *ent;
	struct shca_cmd *cmd = &dev->cmd;
	vector = vec & CMD_MAX_BIT_MASK;
	LOG_DEV_DEBUG(DEV_BDF(dev), "%s vec is %llu\n", __func__, vec);
	for (i = 0; i < cmd->cmdq_depth; i++) {
		if (test_bit(i, &vector)) {
			ent = cmd->ent_arr[i];
			drv_core_cmd_idx_comp_handler(dev, ent);
		}
	}
}

STATIC S32 drv_core_cmd_comp_notifier(struct notifier_block *nb,
					unsigned long type, void *data)
{
	struct shca_core_dev *dev;
	struct shca_cmd *cmd;
	struct shca_drv_core_eqe *eqe;
	U32 vector = 0;
	(void)type;

	cmd = shca_nb_cof(nb, struct shca_cmd, nb);
	dev = container_of(cmd, struct shca_core_dev, cmd);
	eqe = data;

	if (!eqe->sub_type) {
		vector = eqe->data.cmd.cmd_done_id;
		drv_core_cmd_vector_comp_handler_for_event(dev, vector);
	} else {
		LOG_DEV_ERROR(DEV_BDF(dev), "cmd execution failed, errno:%d(%s)\n", eqe->sub_type,
				drv_core_fw_dump_subtype_str(eqe->sub_type));
	}

	return NOTIFY_OK;
}

void drv_core_cmd_use_events(struct shca_core_dev *dev)
{
	SHCA_EVENT_NB_INIT(&dev->cmd.nb, drv_core_cmd_comp_notifier, CMD);
	shca_drv_core_eq_notifier_register(dev, &dev->cmd.nb);

	drv_core_cmd_change_mod(dev, CMD_MODE_IRQ);
	LOG_DEV_INFO(DEV_BDF(dev), "cmd mode changed to the interrupt mode\n");
}

STATIC void drv_core_cmd_trigger_completions(struct shca_core_dev *dev)
{
	unsigned long bitmask;
	unsigned long flags;
	unsigned long vector;
	S32 i;
	struct shca_cmd_work_ent *ent;
	struct shca_cmd *cmd = &dev->cmd;

	drv_core_eq_synchronize_cmd_irq(dev);
	spin_lock_irqsave(&dev->cmd.alloc_lock, flags);
	vector = (~dev->cmd.bitmask) & ((1ul << dev->cmd.cmdq_depth) - 1);
	if (!vector) {
		spin_unlock_irqrestore(&dev->cmd.alloc_lock, flags);
		goto out;
	}
	bitmask = vector;
	for_each_set_bit(i, &bitmask, cmd->cmdq_depth) {
		drv_core_cmd_ent_get(cmd->ent_arr[i]);
	}

	spin_unlock_irqrestore(&dev->cmd.alloc_lock, flags);

	LOG_DEV_DEBUG(DEV_BDF(dev), "force clean bitmap:0x%lx\n", vector);

	for (i = 0; i < cmd->cmdq_depth; i++) {
		if (test_bit(i, &vector)) {
			ent = cmd->ent_arr[i];
			drv_core_cmd_idx_comp_handler_for_flush(dev, ent);
		}
	}

	for_each_set_bit(i, &bitmask, cmd->cmdq_depth) {
		drv_core_cmd_ent_put(cmd->ent_arr[i]);
	}
out:
	return;
}

VOID drv_core_cmd_flush(struct shca_core_dev *dev)
{
	S32 i;
	struct semaphore *sem;
	struct shca_cmd *cmd = &dev->cmd;

	for (i = 0; i < SHCA_MAX_COMMANDS; i++) {
		if (i < cmd->max_reg_cmds)
			sem = &cmd->sem;
		else
			sem = &cmd->high_level_sem;

		while (down_trylock(sem)) {
			drv_core_cmd_trigger_completions(dev);
			cond_resched();
		}
	}

	for (i = 0; i < SHCA_MAX_COMMANDS; i++) {
		if (i < cmd->max_reg_cmds)
			sem = &cmd->sem;
		else
			sem = &cmd->high_level_sem;

		up(sem);
	}
}

STATIC void drv_core_cmd_callback_timeout_comp_handler(struct work_struct *work)
{
	struct delayed_work *dwork = container_of(work, struct delayed_work,
						  work);
	struct shca_cmd_work_ent *ent = container_of(dwork,
								struct shca_cmd_work_ent,
								cb_timeout_work);
	struct shca_core_dev *dev = container_of(ent->cmd, struct shca_core_dev,
						 cmd);

	drv_core_cmd_eq_recycle(dev);
	if (!test_bit(SHCA_CMD_ENT_STATE_PENDING_COMP, &ent->state)) {
		LOG_DEV_WARN(DEV_BDF(dev), "cmd[%d]: %s(0x%x) recovered after timeout\n", ent->idx,
			shca_drv_core_command_str(drv_core_msg_to_opcode(ent->in)), drv_core_msg_to_opcode(ent->in));
		goto out;
	}

	ent->ret = -ETIMEDOUT;
	LOG_DEV_WARN(DEV_BDF(dev), "cmd[%d]: %s(0x%x) timeout, it will cause a leak of a command resource\n",
		ent->idx, shca_drv_core_command_str(drv_core_msg_to_opcode(ent->in)), drv_core_msg_to_opcode(ent->in));
	drv_core_cmd_timeout_comp_handler(dev, ent);

out:
	drv_core_cmd_ent_put(ent);
}

STATIC void drv_core_cmd_work_handler(struct work_struct *work)
{
	struct shca_cmd_layout *lay;
	struct shca_core_dev *dev;
	unsigned long cb_timeout;
	struct semaphore *sem;
	S32 alloc_ret;
	S32 cmd_mode;
	struct shca_cmd_work_ent *ent = container_of(work, struct shca_cmd_work_ent, work);
	struct shca_cmd *cmd = ent->cmd;
	BOOL poll_cmd = ent->polling;
	BOOL callback_delay_work_on = SHCA_FALSE;
	S32 trylock_count = 0;

	drv_trace_id_set(ent->in->cmd_head.in_header.trace_id);

	dev = container_of(cmd, struct shca_core_dev, cmd);
	drv_core_cmd_ent_get(ent);
	complete(&ent->handling);
	if (!ent->high_level) {
		sem = &cmd->sem;
		down(sem);
	} else {
		while (1) {
			if (!down_trylock(&cmd->sem)) {
				sem = &cmd->sem;
				break;
			} else if (!down_trylock(&cmd->high_level_sem)) {
				sem = &cmd->high_level_sem;
				ent->high_level_channel = SHCA_TRUE;
				break;
			}

			if (trylock_count++ > 100) {
				trylock_count = 0;
				cond_resched();
			}
		}
	}

	if (!ent->high_level_channel) {
		alloc_ret = drv_core_cmd_alloc_index(cmd, SHCA_MAX_NORMAL_LEVEL_COMMANDS, 0);
	} else {
		alloc_ret = drv_core_cmd_alloc_index(cmd, SHCA_MAX_COMMANDS, SHCA_MAX_NORMAL_LEVEL_COMMANDS);
	}

	if (alloc_ret < 0) {
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc command entry failed\n");
		ent->ret = -EAGAIN;
		if (ent->callback) {
			ent->callback(ent->ret, ent->context);
			drv_core_free_cmd_msg(dev, ent->out);
			drv_core_put_msg_cache(dev, ent->in);
			drv_core_cmd_ent_put(ent);
		} else
			complete(&ent->done);
		up(sem);
		goto out;
	}
	ent->idx = alloc_ret;

	cmd->ent_arr[ent->idx] = ent;
	lay = drv_core_get_cmd_layout(cmd, ent->idx);
	ent->lay = lay;
	memset(lay, 0, sizeof(*lay));
	memcpy(lay->in_header, &(ent->in->cmd_head), sizeof(lay->in_header));
	ent->opcode = ((struct shca_cmd_in_header *)(lay->in_header))->opcode;
	if (ent->in->next)
		lay->in_data_ptr = SHCA_HOST_TO_LE_64(ent->in->next->dma);
	lay->in_len = SHCA_HOST_TO_LE_32(ent->in->len);
	if (ent->out->next)
		lay->out_data_ptr = SHCA_HOST_TO_LE_64(ent->out->next->dma);
	lay->out_len = SHCA_HOST_TO_LE_32(ent->out->len);
	lay->type = SHCA_PCI_CMD_XPORT;
	lay->token = ent->token;
	lay->index = (U8)ent->idx;
	lay->status_own = CMD_OWNER_HW;
	drv_core_set_signature(ent, !cmd->checksum_disabled);
	ent->start_time = ktime_get_ns();
	cmd_mode = cmd->mode;

	cb_timeout = drv_core_cmd_timeout_set(dev, ent->opcode);
	if (ent->callback) {
		INIT_DELAYED_WORK(&ent->cb_timeout_work, drv_core_cmd_callback_timeout_comp_handler);
		if (schedule_delayed_work(&ent->cb_timeout_work, cb_timeout)) {
			drv_core_cmd_ent_get(ent);
			callback_delay_work_on = SHCA_TRUE;
		}
	}
	drv_core_cmd_ent_get(ent);
	set_bit(SHCA_CMD_ENT_STATE_PENDING_COMP, &ent->state);
	set_bit(SHCA_CMD_ENT_STATE_PENDING_IRQ, &ent->state);
	down_read(&dev->internal_error_sem);
	if (shca_drv_core_cmd_is_down(dev) || !drv_core_opcode_allowed(&dev->cmd, ent->opcode)) {
		up_read(&dev->internal_error_sem);
		LOG_DEV_ERROR(DEV_BDF(dev), "-ENXIO error encountered, forcing cmd flush\n");
		drv_core_cmd_idx_comp_handler_for_flush(dev, ent);
		goto out;
	}

	LOG_DEBUG_DATA_DUMP((S8 *)lay, sizeof(*lay), "dump layout");
	LOG_DEV_DEBUG(DEV_BDF(dev), "writing 0x%x to command doorbell\n", 1 << ent->idx);
	wmb();
	drv_core_write_cmd_dbell(dev, 1 << ent->idx);
	up_read(&dev->internal_error_sem);
	if (cmd_mode == CMD_MODE_POLLING || poll_cmd) {
		drv_core_poll_timeout(ent);
		rmb();
		LOG_DEV_DEBUG(DEV_BDF(dev), "polling_result, ent->ret:%d\n", ent->ret);
		if (ent->ret == -ETIMEDOUT) {
			if (ent->callback && callback_delay_work_on) {
				goto out;
			}
			drv_core_cmd_timeout_comp_handler(dev, ent);
		} else
			drv_core_cmd_idx_comp_handler(dev, ent);
	}
out:
	drv_core_cmd_ent_put(ent);
}

#ifdef SHCA_SUPPORT_MRD_READ_LATENCY
__maybe_unused STATIC void drv_core_wait_func_handle_exec_timeout(struct shca_core_dev *dev,
						struct shca_cmd_work_ent *ent)
#else
STATIC void drv_core_wait_func_handle_exec_timeout(struct shca_core_dev *dev,
						struct shca_cmd_work_ent *ent)
#endif
{
	ULong timeout = msecs_to_jiffies(drv_core_tout_ms(dev, SHCA_TO_CMD_RECOVER_MS));

	drv_core_cmd_eq_recycle(dev);
	if (wait_for_completion_timeout(&ent->done, timeout)) {
		LOG_DEV_WARN(DEV_BDF(dev), "cmd[%d]: %s(0x%x) recovered after timeout\n", ent->idx,
			shca_drv_core_command_str(drv_core_msg_to_opcode(ent->in)), drv_core_msg_to_opcode(ent->in));
		goto out;
	}

	LOG_DEV_WARN(DEV_BDF(dev), "cmd[%d]: %s(0x%x) No done completion\n", ent->idx,
			shca_drv_core_command_str(drv_core_msg_to_opcode(ent->in)), drv_core_msg_to_opcode(ent->in));

	ent->ret = -ETIMEDOUT;
	drv_core_cmd_timeout_comp_handler(dev, ent);
out:
	return;
}

STATIC S32 drv_core_wait_func(struct shca_core_dev *dev, struct shca_cmd_work_ent *ent)
{
	S32 ret;
	unsigned long timeout;
	struct shca_cmd *cmd = &dev->cmd;
	#ifdef SHCA_SUPPORT_MRD_READ_LATENCY
	S32 fatal_error;
	#endif

	timeout = drv_core_cmd_timeout_set(dev, ent->in->cmd_head.in_header.opcode);

	#ifdef SHCA_SUPPORT_MRD_READ_LATENCY
	(void)timeout;
	wait_for_completion(&ent->handling);
	#else
	if (!wait_for_completion_timeout(&ent->handling, timeout) &&
			cancel_work_sync(&ent->work)) {
		ent->ret = -ECANCELED;
		goto out;
	}
	#endif

	#ifdef SHCA_SUPPORT_MRD_READ_LATENCY
	(void)cmd;
	while (1) {
		if (!wait_for_completion_timeout(&ent->done, timeout)) {
			fatal_error = drv_core_health_check_fatal_sensors(dev);
			if ((fatal_error == -SHCA_SENSOR_PCI_COMM_ERR ||
				fatal_error == -SHCA_SENSOR_PCI_ERR) &&
					test_bit(SHCA_CMD_ENT_STATE_PENDING_COMP, &ent->state)) {
				LOG_DEV_ERROR(DEV_BDF(dev), "fatal error:%d, stop wait done completion\n", fatal_error);
				ent->ret = -ETIMEDOUT;
				drv_core_cmd_timeout_comp_handler(dev, ent);
				break;
			}
			if (!test_bit(SHCA_INTERFACE_STATE_UP, &dev->ifc_state)) {
				LOG_DEV_ERROR(DEV_BDF(dev), "interface is down, stop wait done completion\n");
				ent->ret = -ETIMEDOUT;
				drv_core_cmd_timeout_comp_handler(dev, ent);
				break;
			}
			LOG_DEV_DEBUG(DEV_BDF(dev), "timeout, resched, ent state bits 0x%lx\n", ent->state);
			cond_resched();
		} else {
			break;
		}
	}
	#else
	if (cmd->mode == CMD_MODE_POLLING || ent->polling)
		wait_for_completion(&ent->done);
	else if (!wait_for_completion_timeout(&ent->done, timeout))
		drv_core_wait_func_handle_exec_timeout(dev, ent);
	#endif

#ifdef SHCA_SUPPORT_MRD_READ_LATENCY
	ret = ent->ret;
#else
out:
	ret = ent->ret;

	if (ret == -ETIMEDOUT) {
		LOG_DEV_WARN(DEV_BDF(dev), "%s(0x%x) timeout, it will cause a leak of a command resource\n",
					shca_drv_core_command_str(drv_core_msg_to_opcode(ent->in)),
					drv_core_msg_to_opcode(ent->in));
	} else if (ret == -ECANCELED) {
		LOG_DEV_WARN(DEV_BDF(dev), "%s(0x%x) canceled on out of queue timeout\n",
					shca_drv_core_command_str(drv_core_msg_to_opcode(ent->in)),
					drv_core_msg_to_opcode(ent->in));
	}
#endif

	LOG_DEV_DEBUG(DEV_BDF(dev), "cmd completed ret:%d, delivery status:%s(0x%x)\n",
				ret, drv_core_deliv_status_to_str(ent->status), ent->status);

	return ret;
}

struct drv_core_cmd_in_out_context {
	void *uin;
	S32 uin_size;
	struct shca_cmd_msg *in_msg;
	struct shca_cmd_msg *out_msg;
	void *uout;
	S32 uout_size;
	shca_cmd_cb_fn_t callback;
	void *callback_context;
	BOOL high_level;
	BOOL force_polling;
	U8 token;
	U8 rsv[7];
};

STATIC struct shca_cmd_work_ent *drv_core_cmd_alloc_ent(struct shca_cmd *cmd,
									struct drv_core_cmd_in_out_context *context)
{
	gfp_t alloc_flags = context->callback ? GFP_ATOMIC : GFP_KERNEL;
	struct shca_cmd_work_ent *ent;

	ent = kzalloc(sizeof(*ent), alloc_flags);
	if (!ent) {
		ent = ERR_PTR(-ENOMEM);
		goto out;
	}

	ent->idx	= -EINVAL;
	ent->in		= context->in_msg;
	ent->out	=  context->out_msg;
	ent->uout	= context->uout;
	ent->uout_size	= context->uout_size;
	ent->callback	= context->callback;
	ent->context	= context->callback_context;
	ent->cmd	= cmd;
	ent->high_level = context->high_level;
	ent->token = context->token;
	ent->polling = context->force_polling;
	ent->high_level_channel = SHCA_FALSE;
	refcount_set(&ent->refcnt, 1);
out:
	return ent;
}

STATIC S32 drv_core_cmd_send(struct shca_core_dev *dev,
							struct drv_core_cmd_in_out_context *context,
							struct shca_cmd_work_ent **p_ent)
{
	struct shca_cmd_work_ent *ent;
	struct shca_cmd *cmd = &dev->cmd;
	U8 status = 0;
	S32 ret = 0;

	if (context->callback && context->high_level) {
		ret = -EINVAL;
		LOG_DEV_ERROR(DEV_BDF(dev), "high level cmd cann't be callback op\n");
		goto out;
	}

	ent = drv_core_cmd_alloc_ent(cmd, context);
	if (IS_ERR(ent)) {
		ret = PTR_ERR(ent);
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc ent failed\n");
		goto out;
	}
	*p_ent = ent;

	init_completion(&ent->handling);
	if (!context->callback)
		init_completion(&ent->done);

	if (context->high_level) {
		drv_core_cmd_work_handler(&ent->work);
	} else {
		INIT_WORK(&ent->work, drv_core_cmd_work_handler);
		if (!queue_work(cmd->wq, &ent->work)) {
			LOG_DEV_ERROR(DEV_BDF(dev), "queue work failed\n");
			ret = -EALREADY;
			goto out_free;
		}
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "queue cmd work ok, waiting for complete\n");
	return 0;
out_free:
	status = ent->status;
	drv_core_cmd_ent_put(ent);
out:
	return ret ? : status;
}

STATIC S32 drv_core_cmd_wait_response(struct shca_core_dev *dev,
							struct drv_core_cmd_in_out_context *context,
							struct shca_cmd_work_ent *ent)
{
	U8 status;
	S32 ret = drv_core_wait_func(dev, ent);

	if (ret == -ETIMEDOUT || ret == -ECANCELED)
		goto out_free;

	drv_core_cmd_op_sysfs_status(dev, ent, context->in_msg->cmd_head.in_header.opcode);

out_free:
	status = ent->status;
	drv_core_cmd_ent_put(ent);
	return ret ? : status;
}

STATIC S32 drv_core_cmd_invoke(struct shca_core_dev *dev, struct drv_core_cmd_in_out_context *context)
{
	S32 ret;
	struct shca_cmd_work_ent *ent = NULL;

	ret = drv_core_cmd_send(dev, context, &ent);
	if (ret)
		goto out;
	else if (context->callback)
		goto out;

	ret = drv_core_cmd_wait_response(dev, context, ent);

out:
	return ret;
}

STATIC S32 drv_core_cmd_exec(struct shca_core_dev *dev, struct drv_core_cmd_in_out_context *context)
{
	struct shca_cmd_msg *in_msg;
	struct shca_cmd_msg *out_msg;
	gfp_t gfp;
	S32 ret;
	struct shca_cmd_in_header *cmd_in = context->uin;
	U16 opcode = cmd_in->opcode;

	cmd_in->trace_id = drv_trace_id_get();

	if (shca_drv_core_cmd_is_down(dev) || !drv_core_opcode_allowed(&dev->cmd, opcode)) {
		LOG_LIMIT_ERROR(DEV_BDF(dev), 1, 5, "drv_core_cmd_exec return -ENXIO, cann't exec cmd in ent\n");
		ret = -ENXIO;
		goto out;
	}

	context->high_level = drv_core_is_high_level_cmd(context->uin);
	gfp = context->callback ? GFP_ATOMIC : GFP_KERNEL;

	in_msg = drv_core_get_msg_cache(dev, context->uin_size, gfp);
	if (IS_ERR(in_msg)) {
		ret = PTR_ERR(in_msg);
		LOG_DEV_ERROR(DEV_BDF(dev), "get msg cache failed\n");
		goto out;
	}

	context->token = drv_core_alloc_token(&dev->cmd);

	LOG_DEV_DEBUG(DEV_BDF(dev), "drv_core_cmd_exec opcode:%s opmode(%s) call by [%s] pid %d\n",
		 shca_drv_core_command_str(opcode), shca_drv_mad_opmod_str(cmd_in->op_mod), current->comm, current->pid);
	ret = drv_core_copy_to_msg(in_msg, context->uin, context->uin_size, context->token);
	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "drv_core_copy_to_msg failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto free_in_msg;
	}

	out_msg = drv_core_alloc_cmd_msg(dev, gfp, context->uout_size, context->token);
	if (IS_ERR(out_msg)) {
		ret = PTR_ERR(out_msg);
		LOG_DEV_ERROR(DEV_BDF(dev), "alloc out msg failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto free_in_msg;
	}
	context->in_msg = in_msg;
	context->out_msg = out_msg;
	ret = drv_core_cmd_invoke(dev, context);
	if (context->callback) {
		if (ret < 0) {
			LOG_DEV_ERROR(DEV_BDF(dev), "invoke callback exec failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
			goto free_out_msg;
		}
		goto out;
	}

	if (ret > 0) {
		ret = drv_core_deliv_status_to_err(ret);
	}

	if (ret) {
		LOG_DEV_ERROR(DEV_BDF(dev), "invoke exec failed, errno:%d(%pe)\n", ret, ERR_PTR(ret));
		goto free_out_msg;
	}

	ret = drv_core_copy_from_msg(context->uout, context->out_msg, context->uout_size);

free_out_msg:
	if (unlikely(ret != -ETIMEDOUT))
		drv_core_free_cmd_msg(dev, out_msg);
free_in_msg:
	drv_core_put_msg_cache(dev, in_msg);
out:
	return ret;
}

STATIC void drv_core_cmd_status_sysfs_log(struct shca_core_dev *dev, U16 opcode, U8 status,
			   U32 syndrome, S32 err)
{
	struct shca_op_cmd_stats *stats;

	if (!err || shca_drv_core_cmd_is_down(dev))
		goto out;
	if (opcode < SHCA_CMD_OP_MAX) {
		stats = &dev->cmd.stats[opcode];
		spin_lock_irq(&stats->lock);
		stats->failed_num++;
		if (err < 0)
			stats->last_failed_errno = -err;
		if (err == -EREMOTEIO) {
			stats->failed_mbox_status_num++;
			stats->last_failed_mbox_status = status;
			stats->last_failed_syndrome = syndrome;
		}
		spin_unlock_irq(&stats->lock);
	} else {
		LOG_DEV_ERROR(DEV_BDF(dev), "opcode %u is bigger than max\n", opcode);
		BUG_ON(SHCA_TRUE);
	}
out:
	return;
}

STATIC S32 drv_core_cmd_status_err(struct shca_core_dev *dev, S32 err, U16 opcode, U16 op_mod, void *out)
{
	struct shca_cmd_out_header *cmd_out = out;
	U32 syndrome = cmd_out->syndrome;
	U8 status = cmd_out->status;
	(void)op_mod;

	if (err == -EREMOTEIO) {
		err = -EIO;
	} else if (!err && status != SHCA_CMD_STAT_OK)
		err = -EREMOTEIO;

	drv_core_cmd_status_sysfs_log(dev, opcode, status, syndrome, err);
	return err;
}

S32 shca_drv_core_cmd_exec_nocheck(struct shca_core_dev *dev, void *in, S32 in_size, void *out, S32 out_size)
{
	S32 ret;
	U16 opcode;
	U16 op_mod;

	struct drv_core_cmd_in_out_context context;
	struct shca_cmd_in_header *cmd_in = in;

	context.uin = in;
	context.uin_size = in_size;
	context.uout = out;
	context.uout_size = out_size;

	context.callback = NULL;
	context.callback_context = NULL;
	context.force_polling = SHCA_FALSE;

	opcode = cmd_in->opcode;
	op_mod = cmd_in->op_mod;
	if (opcode >= SHCA_CMD_OP_MAX)
		return -EINVAL;

	ret = drv_core_cmd_exec(dev, &context);

	return drv_core_cmd_status_err(dev, ret, opcode, op_mod, out);
}
EXPORT_SYMBOL(shca_drv_core_cmd_exec_nocheck);

S32 shca_drv_core_cmd_exec(struct shca_core_dev *dev, void *in, S32 in_size, void *out,
			S32 out_size)
{
	S32 ret = shca_drv_core_cmd_exec_nocheck(dev, in, in_size, out, out_size);

	return shca_drv_core_cmd_result_check(dev, ret, in, out);
}
EXPORT_SYMBOL(shca_drv_core_cmd_exec);

S32 shca_drv_core_cmd_exec_polling(struct shca_core_dev *dev, void *in, S32 in_size,
				void *out, S32 out_size)
{
	S32 ret;
	U16 opcode;
	U16 op_mod;
	struct drv_core_cmd_in_out_context context;
	struct shca_cmd_in_header *cmd_in = in;

	context.uin = in;
	context.uin_size = in_size;
	context.uout = out;
	context.uout_size = out_size;

	context.callback = NULL;
	context.callback_context = NULL;
	context.force_polling = SHCA_TRUE;

	ret = drv_core_cmd_exec(dev, &context);
	opcode = cmd_in->opcode;
	op_mod = cmd_in->op_mod;

	ret = drv_core_cmd_status_err(dev, ret, opcode, op_mod, out);
	return shca_drv_core_cmd_result_check(dev, ret, in, out);
}
EXPORT_SYMBOL(shca_drv_core_cmd_exec_polling);

void shca_drv_core_cmd_init_async_ctx(struct shca_core_dev *dev,
				struct shca_async_ctx *ctx)
{
	ctx->dev = dev;
		atomic_set(&ctx->num_inflight, 1);
	init_completion(&ctx->inflight_done);
}
EXPORT_SYMBOL(shca_drv_core_cmd_init_async_ctx);

void shca_drv_core_cmd_cleanup_async_ctx(struct shca_async_ctx *ctx)
{
	if (!atomic_dec_and_test(&ctx->num_inflight))
		wait_for_completion(&ctx->inflight_done);
}
EXPORT_SYMBOL(shca_drv_core_cmd_cleanup_async_ctx);

STATIC void drv_core_cmd_exec_cb_handler(S32 status, void *_work)
{
	struct shca_async_work *work = _work;
	struct shca_async_ctx *ctx = work->ctx;

	status = drv_core_cmd_status_err(ctx->dev, status, work->opcode, work->op_mod, work->out);
	work->user_callback(status, work);
	if (atomic_dec_and_test(&ctx->num_inflight))
		complete(&ctx->inflight_done);
}

S32 shca_drv_core_cmd_exec_cb(struct shca_async_ctx *ctx, void *in, S32 in_size,
			void *out, S32 out_size, shca_async_cb_fn_t callback,
			struct shca_async_work *work)
{
	S32 ret;
	struct drv_core_cmd_in_out_context context;
	struct shca_cmd_in_header *cmd_in = in;

	work->ctx = ctx;
	work->user_callback = callback;
	work->opcode = cmd_in->opcode;
	work->op_mod = cmd_in->op_mod;
	work->out = out;

	context.uin = in;
	context.uin_size = in_size;
	context.uout = out;
	context.uout_size = out_size;

	context.callback = drv_core_cmd_exec_cb_handler;
	context.callback_context = work;
	context.force_polling = SHCA_FALSE;

	if (WARN_ON(!atomic_inc_not_zero(&ctx->num_inflight))) {
		ret = -EIO;
		goto out;
	}

	ret = drv_core_cmd_exec(ctx->dev, &context);
	if (ret && atomic_dec_and_test(&ctx->num_inflight))
		complete(&ctx->inflight_done);
out:
	return ret;
}
EXPORT_SYMBOL(shca_drv_core_cmd_exec_cb);

STATIC U16 drv_core_cmdif_rev(struct shca_core_dev *dev)
{
	return drv_core_get_cmd_ifc_rev(dev);
}

STATIC S32 drv_core_cmd_device_match(struct shca_core_dev *dev)
{
	S32 ret;
	U16 cmd_if_rev;

	struct shca_cmd *cmd = &dev->cmd;

	cmd_if_rev = drv_core_cmdif_rev(dev);
	if (g_cmd_if_rev_check && cmd_if_rev != CMD_IF_REV) {
		LOG_DEV_ERROR(DEV_BDF(dev), "driver cmdif rev(%d) differs from firmware's(%d)\n",
					CMD_IF_REV, cmd_if_rev);
		ret = -EINVAL;
		goto out;
	}

	cmd->cmdq_depth = drv_core_read_cmdq_depth(dev);
	cmd->cmd_width = drv_core_read_cmdq_width(dev);
	if (cmd->cmdq_depth > SHCA_MAX_COMMANDS) {
		LOG_DEV_ERROR(DEV_BDF(dev), "firmware reports too many outstanding commands %d\n",
					cmd->cmdq_depth);
		ret = -EINVAL;
		goto out;
	}

	if (cmd->cmd_width * cmd->cmdq_depth > SHCA_ADAPTER_PAGE_SIZE) {
		LOG_DEV_ERROR(DEV_BDF(dev), "command queue size overflow\n");
		ret = -EINVAL;
		goto out;
	}
	ret = 0;
out:
	return ret;
}

STATIC VOID drv_core_cmd_environment_init(struct shca_core_dev *dev)
{
	S32 i;
	struct shca_cmd *cmd = &dev->cmd;

	cmd->state = SHCA_CMDIF_STATE_DOWN;
	cmd->checksum_disabled = g_cmd_checksum_disable;

	cmd->max_reg_cmds = cmd->cmdq_depth - SHCA_MAX_HIGH_LEVEL_COMMANDS;
	cmd->bitmask = (1UL << (cmd->max_reg_cmds + SHCA_MAX_HIGH_LEVEL_COMMANDS)) - 1;
	spin_lock_init(&cmd->alloc_lock);
	spin_lock_init(&cmd->token_lock);
	for (i = 0; i < SHCA_CMD_OP_MAX; i++)
		spin_lock_init(&cmd->stats[i].lock);
	sema_init(&cmd->sem, cmd->max_reg_cmds);
	sema_init(&cmd->high_level_sem, SHCA_MAX_HIGH_LEVEL_COMMANDS);

	drv_core_cmd_change_mod(dev, CMD_MODE_POLLING);
	drv_core_cmd_allowed_opcode(dev, CMD_ALLOWED_OPCODE_ALL);

	drv_core_create_msg_cache(dev);
}

S32 drv_core_cmd_init(struct shca_core_dev *dev)
{
	S32 ret;

	S32 size = sizeof(struct shca_cmd_prot_block);
	S32 align = roundup_pow_of_two(size);
	struct shca_cmd *cmd = &dev->cmd;

	memset(cmd, 0, sizeof(*cmd));

	ret = drv_core_cmd_device_match(dev);
	if (ret)
		goto out;

	cmd->pool = dma_pool_create("shca_cmd", drv_core_dma_dev(dev), size, align, 0);
	if (!cmd->pool) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(dev), "create dma pool failed, errno:%d(-ENOMEM)\n", ret);
		goto out;
	}

	ret = drv_core_alloc_cmd_page(dev, cmd);
	if (ret)
		goto err_free_pool;

	ret = drv_core_write_cmdq_dma_addr(dev, cmd->dma);
	if (unlikely(!ret)) {
		ret = -EFAULT;
		goto err_free_page;
	}
	wmb();

	LOG_DEV_DEBUG(DEV_BDF(dev), "cmdq descriptor at dma 0x%llx\n", (unsigned long long)(cmd->dma));

	drv_core_set_wq_name(dev);
	cmd->wq = create_singlethread_workqueue(cmd->wq_name);
	if (!cmd->wq) {
		LOG_DEV_ERROR(DEV_BDF(dev), "create command workqueue failed\n");
		ret = -ENOMEM;
		goto err_free_page;
	}

	drv_core_cmd_environment_init(dev);
	drv_core_cmd_create_debugfs_files(dev);
	ret = 0;
	goto out;

err_free_page:
	drv_core_free_cmd_page(dev, cmd);
err_free_pool:
	dma_pool_destroy(cmd->pool);
out:
	return ret;
}

VOID drv_core_cmd_cleanup(struct shca_core_dev *dev)
{
	struct shca_cmd *cmd = &dev->cmd;

	drv_core_cmd_clean_debug_files(dev);
	destroy_workqueue(cmd->wq);
	cmd->wq = NULL;
	drv_core_destroy_msg_cache(dev);
	drv_core_free_cmd_page(dev, cmd);
	dma_pool_destroy(cmd->pool);
	cmd->pool = NULL;
}

VOID drv_core_cmd_set_state(struct shca_core_dev *dev,
			enum shca_cmdif_state cmdif_state)
{
	dev->cmd.state = cmdif_state;
}
