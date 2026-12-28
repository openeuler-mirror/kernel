// SPDX-License-Identifier: GPL-2.0-only

#include <linux/delay.h>
#include <linux/atomic.h>
#include <linux/uaccess.h>

#include "shca_drv_core_dump.h"
#include "shca_drv_core_eq.h"
#include "shca_drv_log.h"
#include "shca_drv_traceid.h"
#include "shca_drv_core_traceid.h"

STATIC S32  drv_core_alloc_dump_dma(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	S32 ret = 0;

	fw_dump->alloc_dma_buf[dump_type] = dma_alloc_coherent(drv_core_dma_dev(fw_dump->dev),
			SHCA_FW_DUMP_DMA_SIZE, &fw_dump->alloc_dma[dump_type], GFP_KERNEL);
	if (!fw_dump->alloc_dma_buf[dump_type]) {
		ret = -ENOMEM;
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "%s alloc dump dma buf failed\n",
								drv_core_dump_type_to_str(dump_type));
		goto out;
	}

	if (!((uintptr_t)fw_dump->alloc_dma_buf[dump_type] & (SHCA_ADAPTER_PAGE_SIZE - 1))) {
		fw_dump->dma_buf[dump_type] = fw_dump->alloc_dma_buf[dump_type];
		memset(fw_dump->dma_buf[dump_type], 0, SHCA_FW_DUMP_DMA_SIZE);
		fw_dump->dma[dump_type] = fw_dump->alloc_dma[dump_type];
		fw_dump->alloc_size[dump_type] = SHCA_FW_DUMP_DMA_SIZE;

		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "dump dma buf:0x%llx, dma:0x%016llx, size:%d\n",
			(unsigned long long)fw_dump->dma_buf[dump_type], fw_dump->dma[dump_type], fw_dump->alloc_size[dump_type]);

		goto out;
	}

	dma_free_coherent(drv_core_dma_dev(fw_dump->dev), SHCA_FW_DUMP_DMA_SIZE, fw_dump->alloc_dma_buf[dump_type],
			fw_dump->alloc_dma[dump_type]);

	fw_dump->alloc_dma_buf[dump_type] = dma_alloc_coherent(drv_core_dma_dev(fw_dump->dev),
			2 * SHCA_FW_DUMP_DMA_SIZE - 1, &fw_dump->alloc_dma[dump_type], GFP_KERNEL);
	if (!fw_dump->alloc_dma_buf[dump_type]) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "%s alloc dump dma buf failed\n",
								drv_core_dump_type_to_str(dump_type));
		ret = -ENOMEM;
		goto out;
	}

	fw_dump->dma_buf[dump_type] = PTR_ALIGN(fw_dump->alloc_dma_buf[dump_type], SHCA_ADAPTER_PAGE_SIZE);
	memset(fw_dump->dma_buf[dump_type], 0, SHCA_FW_DUMP_DMA_SIZE);
	fw_dump->dma[dump_type] = ALIGN(fw_dump->alloc_dma[dump_type], SHCA_ADAPTER_PAGE_SIZE);
	fw_dump->alloc_size[dump_type] = 2 * SHCA_FW_DUMP_DMA_SIZE - 1;

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "dump dma buf:0x%llx, dma:0x%016llx, size:%d\n",
		(unsigned long long)fw_dump->dma_buf[dump_type], fw_dump->dma[dump_type], fw_dump->alloc_size[dump_type]);
out:
	return ret;
}

STATIC VOID drv_core_check_and_set_conn_data(struct drv_core_fw_dump *fw_dump,
		struct shca_drv_core_eqe *eqe, U8 dump_type)
{
	size_t file_size;
	size_t sum_file_size;

	if (dump_type == SHCA_FW_DUMP_TYPE_CORE) {
		file_size = fw_dump->core_dump_size * SHCA_FW_DUMP_KB_TO_BYTE;
		sum_file_size = fw_dump->dump[dump_type].sum_file_size;
		if (unlikely(!fw_dump->dump[dump_type].dump_buf ||
			sum_file_size + eqe->data.dump_conn.package_size > file_size)) {
			fw_dump->dump[dump_type].err_rep = SHCA_TRUE;
			goto end;
		}
	}

	if (unlikely(!eqe->data.dump_conn.package_size ||
		eqe->data.dump_conn.package_size > SHCA_FW_DUMP_DMA_SIZE ||
		(fw_dump->dump[dump_type].session != eqe->data.dump_conn.session) ||
		(eqe->data.dump_conn.package_idx != fw_dump->dump[dump_type].package_idx + 1))) {

		fw_dump->dump[dump_type].end_flag = eqe->data.dump_conn.end_flag;

		fw_dump->dump[dump_type].err_rep = SHCA_TRUE;
	} else {
		fw_dump->dump[dump_type].session = eqe->data.dump_conn.session;
		fw_dump->dump[dump_type].end_flag = eqe->data.dump_conn.end_flag;
		fw_dump->dump[dump_type].package_idx = eqe->data.dump_conn.package_idx;
		fw_dump->dump[dump_type].package_size = eqe->data.dump_conn.package_size;
	}

end:
	return;
}

STATIC S32 drv_core_init_dump_conn_data(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	size_t file_size;

	if (dump_type == SHCA_FW_DUMP_TYPE_CORE) {
		file_size = fw_dump->core_dump_size * SHCA_FW_DUMP_KB_TO_BYTE;
		if (fw_dump->dump[dump_type].dump_buf) {
			memset(fw_dump->dump[dump_type].dump_buf, 0, file_size);
		} else {
			fw_dump->dump[dump_type].dump_buf = kvzalloc(file_size, GFP_KERNEL);
			if (unlikely(!fw_dump->dump[dump_type].dump_buf))
				return -ENOMEM;
		}
	}

	fw_dump->dump[dump_type].package_idx   = 0;
	fw_dump->dump[dump_type].package_size  = 0;
	fw_dump->dump[dump_type].sum_file_size = 0;
	fw_dump->dump[dump_type].end_flag = SHCA_FALSE;
	fw_dump->dump[dump_type].err_rep  = SHCA_FALSE;

	return 0;
}

#define GET_DUMP_CHAR(dump_type) \
	(dump_type == SHCA_FW_DUMP_TYPE_CORE ? "fw_core_" : "fw_log_")

STATIC VOID drv_core_set_dump_file_name(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	S32 len;
	struct tm td;
	S8 *shca_dump_dir;
	U32 dir_name_len;

#if defined(HAVE_TIME64_TO_TM)
	struct timespec64 tv;

	ktime_get_real_ts64(&tv);
	time64_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
#else
	struct timeval tv;

	do_gettimeofday(&tv);
	time_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
#endif
	memset(fw_dump->dump[dump_type].file_name, 0, SHCA_FW_FILE_NAME_LENGTH);

	shca_dump_dir = shca_log_path_query();
	if (shca_dump_dir != NULL && shca_dump_dir[0] == '/') {
		dir_name_len = strlen(shca_dump_dir);
		if (shca_dump_dir[dir_name_len - 1] == '/') {
			len = snprintf(fw_dump->dump[dump_type].file_name, SHCA_FW_FILE_NAME_LENGTH,
				"%s%s%s_", shca_dump_dir, GET_DUMP_CHAR(dump_type), fw_dump->dev->bdf);
		} else {
			len = snprintf(fw_dump->dump[dump_type].file_name, SHCA_FW_FILE_NAME_LENGTH,
				"%s/%s%s_", shca_dump_dir, GET_DUMP_CHAR(dump_type), fw_dump->dev->bdf);
		}
	} else {
		len = snprintf(fw_dump->dump[dump_type].file_name, SHCA_FW_FILE_NAME_LENGTH,
			"%s/%s%s_", SHCA_FW_DUMP_FILE_DIR, GET_DUMP_CHAR(dump_type), fw_dump->dev->bdf);
	}

	snprintf(fw_dump->dump[dump_type].file_name + len, SHCA_FW_FILE_NAME_LENGTH - len,
		"%04ld%02d%02d_%02d%02d%02d", (long)(td.tm_year + 1900), td.tm_mon + 1, td.tm_mday,
		td.tm_hour, td.tm_min, td.tm_sec);
}

STATIC S32 drv_core_open_write_dump_file(struct drv_core_fw_dump *fw_dump, void *data,
		U8 dump_type)
{
	S32 ret = 0;
	struct file *file;
#if !defined(HAVE_KERNEL_WRITE)
	mm_segment_t old_fs;
#endif
	S32 open_flags = O_CREAT | O_RDWR | O_APPEND | O_LARGEFILE;

	if (!fw_dump->dump[dump_type].sum_file_size)
		goto end;

	file = filp_open(fw_dump->dump[dump_type].file_name, open_flags, 0666);
	if (IS_ERR(file)) {
		ret = (S32)PTR_ERR(file);
		LOG_DEV_WARN(DEV_BDF(fw_dump->dev), "core dump write file:%s failed, errno:%d(%pe)\n",
					fw_dump->dump[dump_type].file_name, ret, ERR_PTR(ret));
		goto end;
	}

#if defined(HAVE_KERNEL_WRITE)
	ret = kernel_write(file, (char *)data, fw_dump->dump[dump_type].sum_file_size,
					&file->f_pos);
#elif defined(HAVE_VFS_WRITE)
	old_fs = get_fs();
	set_fs(get_ds());

	ret = vfs_write(file, (char *)data, fw_dump->dump[dump_type].sum_file_size,
					&file->f_pos);
	set_fs(old_fs);
#else
	old_fs = get_fs();
	set_fs(get_ds());

	ret = file->f_op->write(file, (char *)data, fw_dump->dump[dump_type].sum_file_size,
					&file->f_pos);
	set_fs(old_fs);
#endif

	filp_close(file, NULL);
end:
	return ret;
}

S32 drv_core_fw_core_dump_cmd_exec(struct drv_core_fw_dump *fw_dump, U8 dump_type,
	S8 cmd_type, S8 *sub_stat)
{
	S32 err = 0;
	S32 in_len;
	S32 out_len;
	struct shca_ifc_fw_dump_in *dump_cmd_in;
	struct shca_ifc_fw_dump_out dump_cmd_out;
	struct shca_fw_dump_dma_addr_msg addr_msg;
	struct shca_fw_dump_conn_eq_rep_msg rep_msg;

	memset(&dump_cmd_out, 0, sizeof(dump_cmd_out));

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting %s fw dump cmd:%s\n",
			drv_core_dump_type_to_str(dump_type), dump_cmd_to_str(cmd_type));

	if (cmd_type == FW_DUMP_CMD_TYPE_DMA_ADDR_SET) {
		in_len = sizeof(*dump_cmd_in) + sizeof(addr_msg);
		dump_cmd_in = kzalloc(in_len, GFP_KERNEL);
		if (!dump_cmd_in) {
			LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "alloc cmd_in buffer failed\n");
			goto cmd_err;
		}
		addr_msg.dump_dma_addr = fw_dump->dma[dump_type];
		addr_msg.dump_dma_size = SHCA_FW_DUMP_DMA_SIZE_KB;
		memcpy((void *)((char *)dump_cmd_in + offsetof(struct shca_ifc_fw_dump_in, dump_msg)),
			&addr_msg, sizeof(addr_msg));
	} else if (cmd_type == FW_DUMP_CMD_TYPE_CONN_EQ_REP) {
		in_len = sizeof(*dump_cmd_in) + sizeof(rep_msg);
		dump_cmd_in = kzalloc(in_len, GFP_KERNEL);
		if (!dump_cmd_in) {
			LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "alloc cmd_in buffer failed\n");
			goto cmd_err;
		}
		rep_msg.end_flag    = fw_dump->dump[dump_type].end_flag;
		rep_msg.session     = fw_dump->dump[dump_type].session;
		rep_msg.package_idx = fw_dump->dump[dump_type].package_idx;
		rep_msg.package_sum_size = fw_dump->dump[dump_type].sum_file_size;
		memcpy((void *)((char *)dump_cmd_in + offsetof(struct shca_ifc_fw_dump_in, dump_msg)),
			&rep_msg, sizeof(rep_msg));
	} else {
		in_len = sizeof(*dump_cmd_in);
		dump_cmd_in = kzalloc(in_len, GFP_KERNEL);
		if (!dump_cmd_in) {
			LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "alloc cmd_in buffer failed\n");
			goto cmd_err;
		}
	}

	dump_cmd_in->in_header.op_mod = cmd_type;

	if (dump_type == SHCA_FW_DUMP_TYPE_CORE)
		dump_cmd_in->in_header.opcode = SHCA_CMD_OP_FW_CORE_DUMP;
	else
		dump_cmd_in->in_header.opcode = SHCA_CMD_OP_FW_LOG_DUMP;

	out_len = sizeof(dump_cmd_out);

	err = shca_drv_core_cmd_exec(fw_dump->dev, dump_cmd_in, in_len, &dump_cmd_out, out_len);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "%s fw dump cmd (%s) failed, errno:%d(%pe)\n",
			drv_core_dump_type_to_str(dump_type), dump_cmd_to_str(cmd_type), err, ERR_PTR(err));
		kfree(dump_cmd_in);
		goto cmd_err;
	}

	*sub_stat = dump_cmd_out.state;
	kfree(dump_cmd_in);

cmd_err:
	return err;
}

STATIC VOID drv_core_free_core_dump_buf(struct drv_core_fw_dump *fw_dump)
{
	U8 dump_type = SHCA_FW_DUMP_TYPE_CORE;
	VOID *buf = fw_dump->dump[dump_type].dump_buf;

	if (buf) {
		kvfree(buf);
		fw_dump->dump[dump_type].dump_buf = NULL;
	}
}

STATIC VOID drv_core_free_dump_dma(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	if (fw_dump->alloc_dma_buf[dump_type]) {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw dump dma free type is %s\n",
								drv_core_dump_type_to_str(dump_type));
		dma_free_coherent(drv_core_dma_dev(fw_dump->dev), fw_dump->alloc_size[dump_type],
			fw_dump->alloc_dma_buf[dump_type], fw_dump->alloc_dma[dump_type]);
		fw_dump->alloc_dma[dump_type] = 0;
		fw_dump->alloc_dma_buf[dump_type]   = NULL;
	}
}

STATIC VOID drv_core_fw_dump_first_work(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	S32 ret;
	S8 cmd_sub_stat;
	U8 type = dump_type;
	struct drv_core_fw_dump *dump = fw_dump;

	if (drv_core_dump_sem_down_trylock(dump, type) == SHCA_FW_DUMP_RUNNING) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "%s is runing, but first is coming\n",
							drv_core_dump_type_to_str(type));
		goto end;
	}

	ret = drv_core_init_dump_conn_data(dump, type);
	if (unlikely(ret)) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "drv_core_init_dump_conn_data failed\n");
		goto end;
	}

	ret = drv_core_fw_core_dump_cmd_exec(dump, type,
		FW_DUMP_CMD_TYPE_FIRST_EQ_REP_START, &cmd_sub_stat);
	if (ret || cmd_sub_stat == FW_DUMP_CMD_RET_STAT_DUMP_TIMEOUT) {
		LOG_DEV_ERROR(DEV_BDF(fw_dump->dev), "%s first eq rep failed:%d cmd_sub_stat:%s\n",
			drv_core_dump_type_to_str(type), ret, dump_cmd_ret_to_str(cmd_sub_stat));
		drv_core_dump_sem_up(dump, type);
		goto end;
	}

end:
	return;
}
STATIC VOID drv_core_fw_core_dump_first_work(struct work_struct *work)
{
	U8 dump_type = SHCA_FW_DUMP_TYPE_CORE;
	struct drv_core_fw_dump *fw_dump =
		container_of(work, struct drv_core_fw_dump, dump_work[SHCA_FW_DUMP_WORK_TYPE_CORE_FIRST]);

	drv_core_trace_id_build();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw core dump first work\n");

	drv_core_fw_dump_first_work(fw_dump, dump_type);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw core dump first work end\n");

	drv_trace_id_clear();
}

STATIC VOID drv_core_fw_core_dump_conn_work(struct work_struct *work)
{
	S32 cmd_ret;
	S8 cmd_sub_stat;
	size_t sum_file_size;
	ssize_t file_write_size;
	BOOL end_flag = SHCA_TRUE;
	U8 dump_type = SHCA_FW_DUMP_TYPE_CORE;
	S8 cmd_type = FW_DUMP_CMD_TYPE_CONN_EQ_REP;
	struct drv_core_fw_dump *fw_dump =
		container_of(work, struct drv_core_fw_dump, dump_work[SHCA_FW_DUMP_WORK_TYPE_CORE_CONN]);

	drv_core_trace_id_build();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw core dump conn work\n");

	drv_core_dump_sem_up(fw_dump, dump_type);

	atomic_set(&fw_dump->dump[dump_type].conn_work_flag, SHCA_FW_DUMP_WORK_CONN);

	if (unlikely(fw_dump->dump[dump_type].err_rep)) {
		LOG_DEV_WARN(DEV_BDF(fw_dump->dev), "core dump error and send err cmd: package_size %u\n",
			fw_dump->dump[dump_type].package_idx);
		cmd_type = FW_DUMP_CMD_TYPE_ERR_REP;

		goto cmd_rep;
	}

	sum_file_size = fw_dump->dump[dump_type].sum_file_size;

	memcpy(fw_dump->dump[dump_type].dump_buf + sum_file_size, fw_dump->dma_buf[dump_type],
		fw_dump->dump[dump_type].package_size);

	fw_dump->dump[dump_type].sum_file_size += fw_dump->dump[dump_type].package_size;

	end_flag = fw_dump->dump[dump_type].end_flag;
	if (!end_flag) {
		drv_core_dump_sem_down(fw_dump, dump_type);
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "current package (idx:%d) is not the last one\n",
						fw_dump->dump[dump_type].package_idx);
		goto cmd_rep;
	}

	drv_core_set_dump_file_name(fw_dump, dump_type);

	file_write_size = drv_core_open_write_dump_file(fw_dump, fw_dump->dump[dump_type].dump_buf,
										dump_type);
	if (unlikely(file_write_size <= 0)) {
		cmd_type = FW_DUMP_CMD_TYPE_ERR_REP;
	} else {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw core dump finish write name:%s, size: %ld byte\n",
							fw_dump->dump[dump_type].file_name,
										file_write_size);
	}

	kvfree(fw_dump->dump[dump_type].dump_buf);
	fw_dump->dump[dump_type].dump_buf = NULL;

cmd_rep:
	cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, dump_type, cmd_type, &cmd_sub_stat);
	if (unlikely(cmd_ret) || cmd_sub_stat == FW_DUMP_CMD_RET_STAT_DUMP_TIMEOUT) {
		if (!end_flag)
			drv_core_dump_sem_up(fw_dump, dump_type);
	}

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "core dump cmd %s, ret %d, cmd_sub_stat:%s\n",
			dump_cmd_to_str(cmd_type), cmd_ret, dump_cmd_ret_to_str(cmd_sub_stat));

	atomic_set(&fw_dump->dump[dump_type].conn_work_flag, SHCA_FW_DUMP_WORK_NO_CONN);
	drv_trace_id_clear();
}

STATIC VOID drv_core_fw_core_dump_conn_stop_work(struct work_struct *work)
{
	struct drv_core_fw_dump *fw_dump =
		container_of(work, struct drv_core_fw_dump, dump_work[SHCA_FW_DUMP_WORK_TYPE_CORE_STOP]);

	drv_trace_id_clear();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting core dump stop work\n");

	drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_CORE);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "core dump stop work end\n");
}

STATIC VOID drv_core_fw_log_dump_first_work(struct work_struct *work)
{
	U8 dump_type = SHCA_FW_DUMP_TYPE_LOG;
	struct drv_core_fw_dump *fw_dump =
		container_of(work, struct drv_core_fw_dump, dump_work[SHCA_FW_DUMP_WORK_TYPE_LOG_FIRST]);

	drv_core_trace_id_build();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw log dump first work\n");

	drv_core_fw_dump_first_work(fw_dump, dump_type);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw log dump first work end\n");

	drv_trace_id_clear();
}

STATIC VOID drv_core_fw_log_dump_conn_work(struct work_struct *work)
{
	S8 cmd_sub_stat;
	S32 cmd_ret;
	BOOL end_flag = SHCA_TRUE;
	ssize_t file_write_size;
	U8 dump_type = SHCA_FW_DUMP_TYPE_LOG;
	S8 cmd_type = FW_DUMP_CMD_TYPE_CONN_EQ_REP;
	struct drv_core_fw_dump *fw_dump =
		container_of(work, struct drv_core_fw_dump, dump_work[SHCA_FW_DUMP_WORK_TYPE_LOG_CONN]);

	drv_core_trace_id_build();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw log dump conn work\n");

	drv_core_dump_sem_up(fw_dump, dump_type);

	atomic_set(&fw_dump->dump[dump_type].conn_work_flag, SHCA_FW_DUMP_WORK_CONN);

	if (unlikely(fw_dump->dump[dump_type].err_rep)) {
		if (fw_dump->dump[dump_type].end_flag != SHCA_TRUE) {
			LOG_DEV_WARN(DEV_BDF(fw_dump->dev), "log dump error and send err cmd: package_size %u\n",
				fw_dump->dump[dump_type].package_idx);

			cmd_type = FW_DUMP_CMD_TYPE_ERR_REP;
		} else {
			LOG_DEV_WARN(DEV_BDF(fw_dump->dev), "log data length is 0\n");
		}

		goto cmd_rep;
	}

	if (fw_dump->dump[dump_type].package_idx == 1)
		drv_core_set_dump_file_name(fw_dump, dump_type);

	fw_dump->dump[dump_type].sum_file_size = fw_dump->dump[dump_type].package_size;

	file_write_size = drv_core_open_write_dump_file(fw_dump, fw_dump->dma_buf[dump_type],
								dump_type);
	if (unlikely(file_write_size <= 0)) {
		cmd_type = FW_DUMP_CMD_TYPE_ERR_REP;
		goto cmd_rep;
	} else {
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw log dump conn work file:%s, size %ld\n",
			fw_dump->dump[dump_type].file_name, file_write_size);
	}

	end_flag = fw_dump->dump[dump_type].end_flag;
	if (end_flag == SHCA_FALSE) {
		drv_core_dump_sem_down(fw_dump, dump_type);
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw log dump is not last package\n");
	}

cmd_rep:
	cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, dump_type, cmd_type, &cmd_sub_stat);
	if (unlikely(cmd_ret) || cmd_sub_stat == FW_DUMP_CMD_RET_STAT_DUMP_TIMEOUT) {
		if (!end_flag)
			drv_core_dump_sem_up(fw_dump, dump_type);
	}

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "log dump cmd %s, ret %d, cmd_sub_stat:%s\n",
			dump_cmd_to_str(cmd_type), cmd_ret, dump_cmd_ret_to_str(cmd_sub_stat));

	atomic_set(&fw_dump->dump[dump_type].conn_work_flag, SHCA_FW_DUMP_WORK_NO_CONN);
	drv_trace_id_clear();
}

STATIC VOID drv_core_fw_log_dump_conn_stop_work(struct work_struct *work)
{
	struct drv_core_fw_dump *fw_dump =
		container_of(work, struct drv_core_fw_dump, dump_work[SHCA_FW_DUMP_WORK_TYPE_LOG_STOP]);

	drv_trace_id_clear();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting log dump stop work\n");

	drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_LOG);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "log dump stop work end\n");
}

STATIC VOID drv_core_fw_dump_event(struct drv_core_fw_dump *fw_dump,
					struct shca_drv_core_eqe *dump_eqe, U8 dump_type)
{
	U8 work_type;
	U8 type = dump_type;
	struct shca_drv_core_eqe *eqe = dump_eqe;
	struct drv_core_fw_dump *dump = fw_dump;

	switch (eqe->sub_type) {
	case SHCA_FW_DUMP_SUBTYPE_FIRST:
		if (likely(!atomic_read(&dump->dump[type].conn_work_flag))) {
			dump->dump[type].session = eqe->data.dump_conn.session;

			if (!atomic_read(&dump->cancel_work_flag)) {
				LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting %s first event\n",
					drv_core_dump_type_to_str(type));
				work_type = (type == SHCA_FW_DUMP_TYPE_CORE ?
					SHCA_FW_DUMP_WORK_TYPE_CORE_FIRST : SHCA_FW_DUMP_WORK_TYPE_LOG_FIRST);
				queue_work(dump->work_queue, &dump->dump_work[work_type]);
			}
		} else {
			LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "%s conn event is active on work\n",
					drv_core_dump_type_to_str(type));
		}
		break;
	case SHCA_FW_DUMP_SUBTYPE_CONN:
		if (likely(!atomic_read(&dump->dump[dump_type].conn_work_flag))) {

			drv_core_check_and_set_conn_data(dump, eqe, type);

			LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "%s data session:%d, package_idx %d\n",
					drv_core_dump_type_to_str(type),
					dump->dump[type].session, dump->dump[type].package_idx);

			if (!atomic_read(&dump->cancel_work_flag)) {
				LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting %s conn event\n",
						drv_core_dump_type_to_str(type));
				work_type = (type == SHCA_FW_DUMP_TYPE_CORE ?
					SHCA_FW_DUMP_WORK_TYPE_CORE_CONN : SHCA_FW_DUMP_WORK_TYPE_LOG_CONN);
				queue_work(dump->work_queue, &dump->dump_work[work_type]);
			}
		} else {
			LOG_DEV_WARN(DEV_BDF(fw_dump->dev), "%s conn event is active on work\n",
						drv_core_dump_type_to_str(type));
		}
		break;
	case SHCA_FW_DUMP_SUBTYPE_CONN_STOP:
		work_type = (type == SHCA_FW_DUMP_TYPE_CORE ?
					SHCA_FW_DUMP_WORK_TYPE_CORE_STOP : SHCA_FW_DUMP_WORK_TYPE_LOG_STOP);
		queue_work(dump->work_queue, &dump->dump_work[work_type]);
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "%s stop eq coming\n", drv_core_dump_type_to_str(type));
		break;
	default:
		LOG_DEV_WARN(DEV_BDF(fw_dump->dev), "%s event with unrecognized type: %s\n",
			drv_core_dump_type_to_str(type), drv_core_fw_dump_subtype_str(eqe->sub_type));
		break;
	}
}

STATIC S32 drv_core_fw_core_dump_event(struct notifier_block *nb, ULong aciton, void *data)
{
	struct drv_core_fw_dump *fw_dump = shca_nb_cof(nb, struct drv_core_fw_dump, nb[SHCA_FW_DUMP_TYPE_CORE]);
	struct shca_drv_core_eqe *eqe = data;
	U8 dump_type = SHCA_FW_DUMP_TYPE_CORE;
	(void)aciton;

	drv_trace_id_clear();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw core dump event:(%s)\n",
					drv_core_fw_dump_subtype_str(eqe->sub_type));

	drv_core_fw_dump_event(fw_dump, eqe, dump_type);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw core dump envet finished\n");

	return NOTIFY_OK;
}

STATIC S32 drv_core_fw_log_dump_event(struct notifier_block *nb, ULong aciton, void *data)
{
	struct drv_core_fw_dump *fw_dump = shca_nb_cof(nb, struct drv_core_fw_dump, nb[SHCA_FW_DUMP_TYPE_LOG]);
	struct shca_drv_core_eqe *eqe = data;
	U8 dump_type = SHCA_FW_DUMP_TYPE_LOG;
	(void)aciton;

	drv_trace_id_clear();
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw log dump event:(%s)\n",
				drv_core_fw_dump_subtype_str(eqe->sub_type));

	drv_core_fw_dump_event(fw_dump, eqe, dump_type);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw log dump envet finished\n");

	return NOTIFY_OK;
}

void (*work_fun[SHCA_FW_DUMP_WORK_TYPE_MAX])(struct work_struct *) = {
	drv_core_fw_core_dump_first_work,
	drv_core_fw_log_dump_first_work,
	drv_core_fw_core_dump_conn_work,
	drv_core_fw_log_dump_conn_work,
	drv_core_fw_core_dump_conn_stop_work,
	drv_core_fw_log_dump_conn_stop_work,
};

struct drv_core_fw_dump *drv_core_fw_dump_create(struct shca_core_dev *dev)
{
	struct drv_core_fw_dump *fw_dump = NULL;
	S32 dma_alloc_success;
	S32 err;
	S32 i;
	S32 j;

	LOG_DEV_DEBUG(DEV_BDF(dev), "starting create struct drv_core_fw_dump\n");

	fw_dump = kvzalloc(sizeof(*fw_dump), GFP_KERNEL);
	if (unlikely(!fw_dump)) {
		LOG_DEV_ERROR(DEV_BDF(dev), "struct drv_core_fw_dump error\n");
		goto end;
	}

	fw_dump->dev = dev;

	dma_alloc_success = -1;
	for (i = 0; i < SHCA_FW_DUMP_TYPE_MAX; i++) {
		err = drv_core_alloc_dump_dma(fw_dump, i);
		if (unlikely(err))
			goto free_core_dma_buf;
		dma_alloc_success = i;
	}

	fw_dump->work_queue = create_singlethread_workqueue("shca_fw_dump");
	if (!fw_dump->work_queue) {
		LOG_DEV_ERROR(DEV_BDF(dev), "fw dump work queue failed\n");
		goto free_core_dma_buf;
	}

	for (j = 0; j < SHCA_FW_DUMP_WORK_TYPE_MAX; j++)
		INIT_WORK(&fw_dump->dump_work[j], work_fun[j]);

	err = drv_core_dump_sysfs_init(fw_dump);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev), "init fw dump sysfs failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto destory_work;
	}

	LOG_DEV_DEBUG(DEV_BDF(dev), "struct drv_core_fw_dump created\n");

	return fw_dump;

destory_work:
	destroy_workqueue(fw_dump->work_queue);

free_core_dma_buf:
	for (; dma_alloc_success >= 0; dma_alloc_success--)
		drv_core_free_dump_dma(fw_dump, dma_alloc_success);

	kvfree(fw_dump);
	fw_dump = NULL;
end:
	return NULL;
}

S32 drv_core_fw_dump_init(struct drv_core_fw_dump *fw_dump)
{
	struct shca_core_dev *dev;
	S8 cmd_sub_stat;
	S32 err = 0;
	S32 i;

	if (!fw_dump)
		return -ENOMEM;

	dev = fw_dump->dev;
	LOG_DEV_DEBUG(DEV_BDF(dev), "starting fw dump init\n");
	atomic_set(&fw_dump->cancel_work_flag, SHCA_FW_DUMP_WORK_NO_CANCEL);

	for (i = 0; i < SHCA_FW_DUMP_TYPE_MAX; i++) {
		sema_init(&fw_dump->dump[i].dump_sem, 1);
		atomic_set(&fw_dump->dump[i].conn_work_flag, SHCA_FW_DUMP_WORK_NO_CONN);
		fw_dump->dump[i].dump_buf = NULL;
	}

	fw_dump->core_dump_size = SHCA_CAP_GEN(dev, core_dump_size);
	LOG_DEV_DEBUG(DEV_BDF(dev), "core dump size %d\n", fw_dump->core_dump_size);

	SHCA_NB_INIT(&fw_dump->nb[SHCA_FW_DUMP_TYPE_CORE], drv_core_fw_core_dump_event, FW_CORE_DUMP);
	shca_drv_core_eq_notifier_register(dev, &fw_dump->nb[SHCA_FW_DUMP_TYPE_CORE]);
	SHCA_NB_INIT(&fw_dump->nb[SHCA_FW_DUMP_TYPE_LOG], drv_core_fw_log_dump_event, FW_LOG_DUMP);
	shca_drv_core_eq_notifier_register(dev, &fw_dump->nb[SHCA_FW_DUMP_TYPE_LOG]);

	drv_core_trace_id_build();
	err = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_CORE,
		FW_DUMP_CMD_TYPE_DMA_ADDR_SET, &cmd_sub_stat);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev), "fw core dump cmd failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto cmd_err;
	}
	drv_trace_id_clear();

	drv_core_trace_id_build();
	err = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_LOG,
		FW_DUMP_CMD_TYPE_DMA_ADDR_SET, &cmd_sub_stat);
	if (err) {
		LOG_DEV_ERROR(DEV_BDF(dev), "fw log dump cmd failed, errno:%d(%pe)\n", err, ERR_PTR(err));
		goto cmd_err;
	}
	drv_trace_id_clear();

	LOG_DEV_DEBUG(DEV_BDF(dev), "fw dump init end\n");

cmd_err:
	drv_trace_id_clear();
	return err;
}

VOID drv_core_fw_dump_cleanup(struct drv_core_fw_dump *fw_dump)
{
	S8 cmd_sub_stat;
	S32 cmd_ret;
	S32 i;

	if (!fw_dump)
		return;

	atomic_set(&fw_dump->cancel_work_flag, SHCA_FW_DUMP_WORK_CANCELED);
	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw dump cancel conn work\n");
	for (i = 0; i < SHCA_FW_DUMP_WORK_TYPE_CORE_STOP; i++)
		cancel_work_sync(&fw_dump->dump_work[i]);

	do {
		drv_core_trace_id_build();
		cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_CORE,
					FW_DUMP_CMD_TYPE_CONN_STOP, &cmd_sub_stat);
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw core dump wait sem up\n");
		drv_trace_id_clear();
		msleep(1000);
	} while (down_trylock(&fw_dump->dump[SHCA_FW_DUMP_TYPE_CORE].dump_sem) && !cmd_ret);
	drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_CORE);

	do {
		drv_core_trace_id_build();
		cmd_ret = drv_core_fw_core_dump_cmd_exec(fw_dump, SHCA_FW_DUMP_TYPE_LOG,
					FW_DUMP_CMD_TYPE_CONN_STOP, &cmd_sub_stat);
		LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw log dump wait sem up\n");
		drv_trace_id_clear();
		msleep(1000);
	} while (down_trylock(&fw_dump->dump[SHCA_FW_DUMP_TYPE_LOG].dump_sem) && !cmd_ret);
	drv_core_dump_sem_up(fw_dump, SHCA_FW_DUMP_TYPE_LOG);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw dump cancel stop work\n");
	cancel_work_sync(&fw_dump->dump_work[SHCA_FW_DUMP_WORK_TYPE_CORE_STOP]);
	cancel_work_sync(&fw_dump->dump_work[SHCA_FW_DUMP_WORK_TYPE_LOG_STOP]);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "starting fw dump notifier unregister\n");
	shca_drv_core_eq_notifier_unregister(fw_dump->dev, &fw_dump->nb[SHCA_FW_DUMP_TYPE_CORE]);
	shca_drv_core_eq_notifier_unregister(fw_dump->dev, &fw_dump->nb[SHCA_FW_DUMP_TYPE_LOG]);

	LOG_DEV_DEBUG(DEV_BDF(fw_dump->dev), "fw dump notifier free core dump buf\n");
	drv_core_free_core_dump_buf(fw_dump);
}

VOID drv_core_fw_dump_destroy(struct shca_core_dev *dev)
{
	struct drv_core_fw_dump *fw_dump = dev->fw_dump;

	if (!fw_dump)
		return;

	drv_core_free_dump_dma(fw_dump, SHCA_FW_DUMP_TYPE_CORE);
	drv_core_free_dump_dma(fw_dump, SHCA_FW_DUMP_TYPE_LOG);
	flush_workqueue(fw_dump->work_queue);
	destroy_workqueue(fw_dump->work_queue);
	drv_core_dump_sysfs_cleanup(fw_dump);
	kvfree(fw_dump);
}

S32 drv_core_dump_sem_down_trylock(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	S32 ret;
	S32 conn_flag;

	if (down_trylock(&fw_dump->dump[dump_type].dump_sem)) {
		ret = SHCA_FW_DUMP_RUNNING;
	} else {
		conn_flag = atomic_read(&fw_dump->dump[dump_type].conn_work_flag);
		if (conn_flag) {
			ret = SHCA_FW_DUMP_RUNNING;
			up(&fw_dump->dump[dump_type].dump_sem);
		} else
			ret = SHCA_FW_DUMP_NO_RUNNING;
	}
	return ret;
}

VOID drv_core_dump_sem_down(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	down(&fw_dump->dump[dump_type].dump_sem);
}

VOID drv_core_dump_sem_up(struct drv_core_fw_dump *fw_dump, U8 dump_type)
{
	up(&fw_dump->dump[dump_type].dump_sem);
}
