// SPDX-License-Identifier: GPL-2.0-only

#include <linux/types.h>
#include <linux/version.h>

#include "shca_config.h"
#ifdef HAVE_LINUX_STDARG_H
#include <linux/stdarg.h>
#else
#include <stdarg.h>
#endif
#include <linux/spinlock.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/kthread.h>
#include <linux/string.h>
#include <linux/pagemap.h>
#include <linux/uaccess.h>
#include <linux/fsnotify.h>
#include <linux/rtc.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/compiler.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>

#ifdef __KERNEL__
#include <linux/init.h>
#endif
#include "shca_driver.h"
#include "shca_drv_log.h"
#include "shca_drv_traceid.h"
S32 g_ramfs_test_enable;

#if defined __KERNEL__
struct shca_debug_s g_shca_debug;

#ifdef SHCA_SUPPORT_DEBUG
#define DRV_FILE_NAME_SIZE (128)
#define DRV_KLOG_OUT_WAIT (5 * 1000)
#define DRV_LOG_PATH_LEN (100)
#define DRV_LOG_FILE_SIZE_MIN_MB (10)
#define DRV_LOG_FILE_SIZE_MAX_MB (200)

#define LINE_TOTAL 16
#define LOG_DATA_MAX_BYTE 1024
S8 g_log_path_str[DRV_LOG_PATH_LEN] = {0};

#ifndef __cplusplus
STATIC char g_log_path[80] = {0};
module_param_string(g_log_path, g_log_path, 80, 0644);
MODULE_PARM_DESC(g_log_path, "the path host driver will be saved(<80 chars) Default: /var/log/shca");
#endif

STATIC U32 g_log_file_size = 200;
module_param(g_log_file_size, uint, 0644);
MODULE_PARM_DESC(g_log_file_size,
	"single driver log file size(10MB ~ 200MB), Default: 200, Unit: MB");

STATIC U32 g_log_tty;
module_param(g_log_tty, uint, 0644);
MODULE_PARM_DESC(g_log_tty,
	"allow driver log(ERROR, WARN, INFO) output to tty console, Default: 0(not allowed)");
U32 shca_log_file_size_query(void)
{
	return g_log_file_size;
}

void shca_log_file_size_modify(U32 size)
{
	g_log_file_size = size;
}

S8 *shca_log_path_query(void)
{
#ifndef __cplusplus
	return g_log_path;
#else
	return NULL;
#endif
}

U32 shca_log_tty_query(void)
{
	return g_log_tty;
}

void shca_log_tty_modify(U32 enable)
{
	g_log_tty = enable;
}

STATIC INLINE S32 time_for_log(S8 *buff, S32 buf_len)
{
	struct tm td;

#if defined(HAVE_TIME64_TO_TM)
	struct timespec64 tv;

	ktime_get_real_ts64(&tv);
	time64_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
	return snprintf(buff, buf_len, "[%04ld-%02d-%02d;%02d:%02d:%02d.%09ld]",
			td.tm_year + 1900,
			td.tm_mon + 1, td.tm_mday, td.tm_hour,
			td.tm_min, td.tm_sec,
			tv.tv_nsec);
#else
	struct timeval tv;

	do_gettimeofday(&tv);
	time_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
	return snprintf(buff, buf_len, "[%04ld-%02d-%02d;%02d:%02d:%02d.%06ld]",
			td.tm_year + 1900,
			td.tm_mon + 1, td.tm_mday, td.tm_hour,
			td.tm_min, td.tm_sec,
			tv.tv_usec);
#endif
}

STATIC INLINE S32 time_for_file_name(S8 *buff, int buf_len)
{
	struct tm td;

#if defined(HAVE_TIME64_TO_TM)
	struct timespec64 tv;

	ktime_get_real_ts64(&tv);
	time64_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
#else
	struct timeval tv;

	do_gettimeofday(&tv);
	time_to_tm(tv.tv_sec, -sys_tz.tz_minuteswest*60, &td);
#endif

	return snprintf(buff, buf_len, "%04ld%02d%02d_%02d%02d%02d",
		td.tm_year + 1900, td.tm_mon + 1, td.tm_mday,
		td.tm_hour, td.tm_min, td.tm_sec);
}

STATIC void shca_file_close(struct file **file)
{
	filp_close(*file, NULL);
	*file = NULL;
}

STATIC S32 shca_file_open(struct shca_log_s *log, struct file **pp_file)
{
	struct file *file;
	S32 flags_new     = O_CREAT | O_RDWR | O_APPEND | O_LARGEFILE;
	S32 err = 0;
	S32 len = 0;
	S8  filename[DRV_FILE_NAME_SIZE];

	memset(filename, 0, DRV_FILE_NAME_SIZE);
	len += snprintf(filename, DRV_FILE_NAME_SIZE, "%s", log->file_path);

	len += time_for_file_name(filename + len, DRV_FILE_NAME_SIZE - len);
	snprintf(filename + len, DRV_FILE_NAME_SIZE - len, ".log");

	file = filp_open(filename, flags_new, 0666);
	if (IS_ERR(file)) {
		err = (S32)PTR_ERR(file);
		shca_print_ratelimit(KERN_ERR, "open file:%s failed[errno:%d]\n", filename, err);
		goto l_out;
	}

	if (!shca_fs_requires_dev(file)) {
		shca_print_ratelimit(KERN_ERR, "unexpected filesystem, superblock flags: 0x%x\n",
			file->f_inode->i_sb->s_type->fs_flags);
		shca_file_close(&file);
		err = -EINVAL;
		goto l_out;
	}

	mapping_set_gfp_mask(file->f_path.dentry->d_inode->i_mapping, GFP_NOFS);

	shca_print(KERN_INFO, "redirect file %s\n", filename);

	*pp_file = file;

l_out:
	return err;
}

STATIC void shca_file_sync(struct file *file)
{
	struct address_space *mapping;
	void *journal;
	S32 ret = 0;
	S32 err;

	(void)ret;
	(void)err;

	if (!file || !file->f_op || !file->f_op->fsync)
		goto l_end;

	journal               = current->journal_info;
	current->journal_info = NULL;

	mapping = file->f_mapping;

	ret = filemap_fdatawrite(mapping);
#if defined(HAVE_FSYNC_HAS_4_PARAMS)
	err = file->f_op->fsync(file, 0, file->f_mapping->host->i_size, 1);
#else
	mutex_lock(&mapping->host->i_mutex);
	err = file->f_op->fsync(file, file->f_path.dentry, 1);
	if (!ret)
		ret = err;
	mutex_unlock(&mapping->host->i_mutex);
	err = filemap_fdatawait(mapping);
	if (!ret)
		ret = err;
#endif

	current->journal_info = journal;

l_end:
	return;
}

STATIC S32 shca_file_write(struct file *file, S8 *buf, S32 len)
{
	S32 ret = 0;
	void *journal;
#if !defined(HAVE_KERNEL_WRITE)
	mm_segment_t old_fs;
#endif

	journal = current->journal_info;
	current->journal_info = NULL;

	if (!file)
		return 0;
#if !defined(HAVE_KERNEL_WRITE)
	old_fs = get_fs();
	set_fs(get_ds());
#endif

	do {
		#if defined(HAVE_KERNEL_WRITE)
		ret = kernel_write(file, buf, len, &file->f_pos);
		#elif defined(HAVE_VFS_WRITE)
		ret = vfs_write(file, buf, len, &file->f_pos);
		#else
		ret = file->f_op->write(file, buf, len, &file->f_pos);
		#endif
	} while (ret == -EINTR);

#if !defined(HAVE_KERNEL_WRITE)
	set_fs(old_fs);
#endif

	if (ret >= 0) {
#if defined(HAVE_FSNOTIFY_MODIFY_PARAM_IS_STRUCT_FILE)
		fsnotify_modify(file);
#elif defined(HAVE_FSNOTIFY_MODIFY_PARAM_IS_STRUCT_DENTRY)
		if (file->f_path.dentry)
			fsnotify_modify(file->f_path.dentry);
#endif
	}

	current->journal_info = journal;

	return ret;
}

STATIC void shca_klog_in(struct shca_log_s *log, S8 *buf, S32 *length)
{
	S32 len = 0;
	S32 begin = 0;
	S32 end   = 0;
	S32 free_size;
	ULong flags;

	spin_lock_irqsave(&log->lock, flags);
	len = *length;
	if (len == 0) {
		spin_unlock_irqrestore(&log->lock, flags);
		goto out;
	}
	if (log->head > log->tail) {
		shca_print(KERN_WARNING, "FAILURE: log head exceeds log tail\n");
		SHCA_BUG_NO_SYNC();
	}

	free_size = log->buf_size - (log->tail - log->head);

	if (free_size <= len) {
		log->is_drop = 1;
		*length = 0;
		spin_unlock_irqrestore(&log->lock, flags);
		goto out;
	}

	begin = log->tail % log->buf_size;
	end   = (log->tail + len) % log->buf_size;

	if (begin < end) {
		memcpy(log->buf + begin, buf, len);
	} else {
		memcpy(log->buf + begin, buf, log->buf_size - begin);
		memcpy(log->buf, buf + log->buf_size - begin, end);
	}

	log->tail = log->tail + len;

	*length = 0;
	spin_unlock_irqrestore(&log->lock, flags);

out:
	return;
}

STATIC void shca_klog_out(struct shca_log_s *log)
{
	S32 len = 0;
	S32 rc = 0;
	S64 tail;
	S32 begin;
	S32 end;
	S32 schedule_count_th = 0;
	const S32 max_loop = DRV_KLOG_MAX_LOOP;
	struct file *file = NULL;

	if (log->file == NULL) {
		rc = shca_file_open(log, &log->file);
		shca_print_ratelimit(KERN_INFO, "log->file is null, create file:%p\n", log->file);
		if (log->file != NULL)
			log->file_pos = 0;
		else
			goto out;
	}

	do {
		tail  = log->tail;
		begin = log->head % log->buf_size;
		end   = tail % log->buf_size;
		len = 0;
		rc = 0;

		schedule_count_th++;
		if (schedule_count_th >= max_loop) {
			schedule_count_th = 0;
			schedule_timeout_interruptible(DRV_KLOG_OUT_WAIT);
		}

		if (log->is_drop) {
			rc = shca_file_write(
					log->file,
					DEBUG_DROP_LOG_STRING,
					strlen(DEBUG_DROP_LOG_STRING));
			if (rc < 0)
				break;
			log->is_drop = 0;
		}

		if (begin < end) {
			rc = shca_file_write(
					log->file,
					log->buf + begin,
					end - begin);
			if (rc > 0) {
				len += rc;
			}
		} else if (begin > end) {
			rc = shca_file_write(
					log->file,
					log->buf + begin,
					log->buf_size - begin);
			if (rc > 0) {
				len += rc;
				rc = shca_file_write(log->file, log->buf, end);
				if (rc > 0)
					len += rc;
			}
		}
		log->head += len;
		log->file_pos += len;

		LOG_BUG_ON(log->head > log->tail, "FAILURE: log head exceeds log tail\n");
	} while (log->head != log->tail && rc > 0);

	if (rc < 0) {
		shca_print(KERN_ERR, "write file %s error %d\n", log->file_path, rc);
		goto out;
	}

	if (log->file_pos >= log->file_size) {
		rc = shca_file_open(log, &file);
		shca_print(KERN_INFO, "log->file_pos:0x%016llx, rc:%d\n", log->file_pos, rc);
		if (rc >= 0 && log->file != NULL) {
			shca_file_close(&log->file);
			log->file = file;
			log->file_pos = 0;
		}
	}

out:
	return;
}

STATIC S32 shca_klog_flush(void *arg)
{
	while (!kthread_should_stop()) {
		schedule_timeout_interruptible(DRV_KLOG_OUT_WAIT);

		shca_klog_out(&g_shca_debug.log);
	}
	return 0;
}

STATIC S32 shca_klog_init(
			struct shca_log_s *log,
			long long buf_size,
			S8 *file_path,
			long long file_size)
{
	S32 rc = 0;

	memset(log, 0, sizeof(*log));
	spin_lock_init(&log->lock);

	log->buf = vmalloc(buf_size + PAGE_SIZE);
	if (!log->buf) {
		rc = -ENOMEM;
		goto l_end;
	}

	memset(log->buf, 0, buf_size + PAGE_SIZE);
	log->file = NULL;
	log->head = 0;
	log->tail = 0;
	log->buf_size  = buf_size;

	log->file_path = file_path;
	log->file_pos  = 0;
	log->file_size = file_size;

l_end:
	return rc;
}

STATIC void shca_klog_exit(struct shca_log_s *log)
{
	if (log->buf)
		vfree(log->buf);
	if (log->file)
		shca_file_close(&log->file);
}

STATIC INLINE S8 *shca_file_name_locale(S8 *file)
{
	S8 *p_slash = strrchr(file, '/');

	return (p_slash == NULL)?file:(p_slash+1);
}

void shca_level_set(S32 level)
{
	g_shca_debug.level = level;
}

S32 shca_level_get(void)
{
	return (S32)g_shca_debug.level;
}

S32 shca_snprintf(char *buf, size_t size, const char *fmt, ...)
{
	va_list args;
	Long size_check = (Long)size;
	S32 len = 0;

	if (size_check <= 0)
		return len;

	va_start(args, fmt);
	len = vsnprintf(buf, size, fmt, args);
	va_end(args);

	return len;
}

void shca_log_string(
		enum debug_level_e level,
		const S8 *file,
		const S8 *func,
		S32 line,
		const S8 *bdf,
		const S8 *fmt, ...)
{
	struct shca_ctxt_s *ctxt = NULL;
	S8 *buf = NULL;
	S32 len = 0;
	ULong flags = 0;
	va_list args;

	if (level > g_shca_debug.level)
		return;

	if (!in_interrupt()) {
		local_irq_save(flags);
	}

	ctxt = per_cpu_ptr(g_shca_debug.ctxt, get_cpu());
	put_cpu();

	buf  = ctxt->buff;
	len = ctxt->len;

	len += shca_snprintf(buf + len, PAGE_SIZE - len, "%s", shca_debug_level_name(level));
	len += time_for_log(buf + len, PAGE_SIZE - len);
	if (bdf != NULL) {
		len += shca_snprintf(buf + len, PAGE_SIZE - len, "[%d][%d][0x%016llx][%s]%s:%4d:%s:",
			raw_smp_processor_id(), current->pid, drv_trace_id_get(), bdf,
			shca_file_name_locale((S8 *)file), line, func);
	} else {
		len += shca_snprintf(buf + len, PAGE_SIZE - len, "[%d][%d][0x%016llx]%s:%4d:%s:",
			raw_smp_processor_id(), current->pid, drv_trace_id_get(),
			shca_file_name_locale((S8 *)file), line, func);
	}

	if (len < PAGE_SIZE) {
		va_start(args, fmt);
		len += vsnprintf(
				buf + len,
				PAGE_SIZE - len,
				fmt,
				args);
		va_end(args);
	}
	if (len >= PAGE_SIZE) {
		g_shca_debug.log.is_drop = 1;
		len = PAGE_SIZE;
	}

	ctxt->len = len;

	if (!in_interrupt())
		local_irq_restore(flags);

	if (shca_log_tty_query()) {
		if (buf[0] == 'I' || buf[0] == 'W')
			pr_warn_ratelimited("%s", buf + LOG_INFO_PREFIX_LEN);
		else if (buf[0] == 'E')
			pr_warn_ratelimited("%s", buf + LOG_ERROR_PREFIX_LEN);
	}
	shca_klog_in(&g_shca_debug.log, ctxt->buff, &ctxt->len);

	wake_up_process(g_shca_debug.task);
}
EXPORT_SYMBOL(shca_log_string);

void shca_log_binary(
		const S8 *file,
		const S8 *func,
		S32 line,
		S8 *ptr,
		S32 size,
		S8 *str)
{
	struct shca_ctxt_s *ctxt = NULL;
	S8 *buf = NULL;
	S32 len = 0;
	S32 i;
	ULong flags = 0;

	if (g_shca_debug.level != LEVEL_DEBUG)
		return;

	if (size > LOG_DATA_MAX_BYTE) {
		LOG_DEV_INFO(NULL, "the size(%d) is greater than 1024, use 1024.\n", size);
		size = LOG_DATA_MAX_BYTE;
	}

	if (!in_interrupt()) {
		local_irq_save(flags);
	}

	ctxt = per_cpu_ptr(g_shca_debug.ctxt, get_cpu());
	put_cpu();

	buf = ctxt->buff;
	len = ctxt->len;

	len += time_for_log(buf + len, PAGE_SIZE - len);
	len += shca_snprintf(buf + len, PAGE_SIZE - len, "[%d][0x%016llx]%s:%d:%s: %s, addr=%p, size=%d\n",
			current->pid, drv_trace_id_get(), shca_file_name_locale((S8 *)file), line,
			func, str, ptr, size);

	for (i = 0; i < size; i++) {
		if (i % LINE_TOTAL == 0) {
			len += shca_snprintf(buf + len, PAGE_SIZE - len, "%08x ", i);
		}

		len += shca_snprintf(buf + len, PAGE_SIZE - len, "%02hhx", ptr[i]);
		if ((i % LINE_TOTAL) == (LINE_TOTAL - 1) || i == (size - 1))
			len += snprintf(buf + len, PAGE_SIZE - len, "\n");
		else if ((i % LINE_TOTAL) == (LINE_TOTAL/2 - 1))
			len += shca_snprintf(buf + len, PAGE_SIZE - len, "   ");
		else
			len += shca_snprintf(buf + len, PAGE_SIZE - len, " ");
	}

	if (len >= PAGE_SIZE) {
		g_shca_debug.log.is_drop = 1;
		len = PAGE_SIZE;
	}

	ctxt->len = len;

	if (!in_interrupt())
		local_irq_restore(flags);

	shca_klog_in(&g_shca_debug.log, ctxt->buff, &ctxt->len);

	wake_up_process(g_shca_debug.task);
}
EXPORT_SYMBOL(shca_log_binary);

void shca_log_sync(void)
{
	shca_file_sync(g_shca_debug.log.file);
}
EXPORT_SYMBOL(shca_log_sync);
S32 shca_debug_init(void)
{
	struct task_struct *task = NULL;
	struct shca_ctxt_s *ctxt = NULL;
	S32 rc = 0;
	S32 i;
	S32 nid;
	U32     log_path_len = 0;
	U32     input_log_file_size = shca_log_file_size_query();
	U32     log_file_size = 0;
	S8 *log_path_p = NULL;
	struct shca_log_s  *log_str = &g_shca_debug.log;

	g_shca_debug.level = LEVEL_DEBUG;

	g_shca_debug.ctxt = alloc_percpu(struct shca_ctxt_s);
	if (!g_shca_debug.ctxt) {
		rc = -ENOMEM;
		shca_print(KERN_ERR, "alloc percpu failed\n");
		goto l_end;
	}

	for_each_possible_cpu(i) {
		ctxt = per_cpu_ptr(g_shca_debug.ctxt, i);
		memset(ctxt, 0, sizeof(*ctxt));
	}

	for_each_possible_cpu(i) {
		ctxt = per_cpu_ptr(g_shca_debug.ctxt, i);
		nid  = cpu_to_node(i);

		ctxt->buff = kmalloc_node(PAGE_SIZE, GFP_ATOMIC, nid);
		if (!ctxt->buff) {
			rc = -ENOMEM;
			shca_print(KERN_ERR, "kmalloc size %lu failed\n", PAGE_SIZE);
			goto l_free_cpu_buff;
		}
	}

	log_path_p = shca_log_path_query();
	log_path_len = strlen(log_path_p);
	if (log_path_p != NULL && log_path_p[0] == '/') {
		if (log_path_p[log_path_len - 1] == '/')
			snprintf(g_log_path_str, DRV_LOG_PATH_LEN, "%s%s_",  log_path_p, DRV_LOG_FILE_PREFIX);
		else
			snprintf(g_log_path_str, DRV_LOG_PATH_LEN, "%s/%s_", log_path_p, DRV_LOG_FILE_PREFIX);
	} else
		snprintf(g_log_path_str, DRV_LOG_PATH_LEN, "%s/%s_", DRV_LOG_FILE_PATH, DRV_LOG_FILE_PREFIX);
	if (input_log_file_size < DRV_LOG_FILE_SIZE_MIN_MB ||
				input_log_file_size > DRV_LOG_FILE_SIZE_MAX_MB) {
		shca_log_file_size_modify(DRV_LOG_FILE_SIZE >> MEGABYTE);
		input_log_file_size = DRV_LOG_FILE_SIZE >> MEGABYTE;
	}
	log_file_size = input_log_file_size << MEGABYTE;

	rc = shca_klog_init(
				log_str,
				DRV_LOG_BUF_SIZE,
				g_log_path_str,
				log_file_size);
	if (rc < 0)
		goto l_free_cpu_buff;

	task = kthread_create(shca_klog_flush, NULL, "shca_klog_flush");
	if (IS_ERR(task)) {
		rc = (S32)PTR_ERR(task);
		shca_print(KERN_ERR, "Create kernel thread, err: %d\n", rc);
		goto l_free_string;
	}
	wake_up_process(task);
	g_shca_debug.task = task;
	rc = 0;
	shca_print(KERN_INFO, "shca debug init logpath[%s] strlogsize[%dM]\n",
		g_log_path_str, (log_file_size >> MEGABYTE));
l_end:
	return rc;

l_free_string:
	shca_klog_exit(&g_shca_debug.log);

l_free_cpu_buff:
	for_each_possible_cpu(i) {
		ctxt = per_cpu_ptr(g_shca_debug.ctxt, i);
		kfree(ctxt->buff);
	}
	free_percpu(g_shca_debug.ctxt);
	goto l_end;
}

void shca_debug_exit(void)
{
	S32 i = 0;
	struct shca_ctxt_s *ctxt;

	if (g_shca_debug.task == NULL)
		return;

	kthread_stop(g_shca_debug.task);

	shca_klog_exit(&g_shca_debug.log);

	if (g_shca_debug.ctxt) {
		for_each_possible_cpu(i) {
			ctxt = per_cpu_ptr(g_shca_debug.ctxt, i);
			kfree(ctxt->buff);
		}

		free_percpu(g_shca_debug.ctxt);
		g_shca_debug.ctxt = NULL;
	}
}

#else
S8 *shca_log_path_query(void)
{
	return NULL;
}

void shca_level_set(S32 level)
{
	g_shca_debug.level = level;
}

S32 shca_level_get(void)
{
	return (S32)g_shca_debug.level;
}
EXPORT_SYMBOL(shca_level_get);

S32 shca_debug_init(void)
{
	g_shca_debug.level = LEVEL_INFO;

	return 0;
}
void shca_debug_exit(void)
{
}
#endif
#else
#include "shca_driver.h"
#define DRV_TEST_LOG_PATH_LEN (100)
enum debug_level_e g_shca_log_level = LEVEL_DEBUG;
S8 g_test_log_path_str[DRV_TEST_LOG_PATH_LEN] = {0};
FILE *g_file_test;

S8 *shca_log_path_query(void)
{
	return NULL;
}

STATIC S32 get_now_ms(S8 *buff, S32 buf_len)
{
	struct timeval tv;
	struct tm td;

	gettimeofday(&tv, NULL);
	(void)localtime_r(&tv.tv_sec, &td);

	return snprintf(buff, buf_len, "[%04d-%02d-%02d;%02d:%02d:%02d.%06ld]",
		td.tm_year + 1900,
		td.tm_mon + 1, td.tm_mday, td.tm_hour,
		td.tm_min, td.tm_sec, tv.tv_usec);
}

STATIC S32 get_now_sec(S8 *buff, S32 buf_len)
{
	struct timeval tv;
	struct tm td;

	gettimeofday(&tv, NULL);
	(void)localtime_r(&tv.tv_sec, &td);

	return snprintf(buff, buf_len, "%04d%02d%02d_%02d%02d%02d",
		td.tm_year + 1900, td.tm_mon + 1, td.tm_mday,
		td.tm_hour, td.tm_min, td.tm_sec);
}

void shca_level_set(int level)
{
	g_shca_log_level = level;
}

S32 shca_level_get(void)
{
	return g_shca_log_level;
}

void shca_log_sync(void)
{
}

void shca_log_string(
						enum debug_level_e level,
						const S8 *file,
						const S8 *func,
						S32 line,
						const S8 *bdf,
						const S8 *fmt, ...)
{
	S32 ret;
	S32 len;
	S8 log_buf[PAGE_SIZE];
	va_list args;

	if (level > g_shca_log_level)
		return;

	len = snprintf(log_buf, PAGE_SIZE, "%s", shca_debug_level_name(level));
	len += get_now_ms(log_buf + len, PAGE_SIZE - len);
	if (bdf != NULL) {
		len += snprintf(log_buf + len, PAGE_SIZE - len, "[%lu][0x%016llx][%s]%s:%s:%d:",
				pthread_self(), drv_trace_id_get(), bdf, filename_printf((S8 *)file), func, line);
	} else {
		len += snprintf(log_buf + len, PAGE_SIZE - len, "[%lu][0x%016llx]%s:%s:%d:",
				pthread_self(), drv_trace_id_get(), filename_printf((S8 *)file), func, line);
	}

	va_start(args, fmt);
	len += vsnprintf(
		log_buf + len,
		PAGE_SIZE - len,
		fmt,
		args);
	va_end(args);

	if (g_file_test == NULL) {
		g_file_test = fopen(g_test_log_path_str, "ab");
		if (g_file_test == NULL) {
			perror("fopen");
			goto out;
		}
	}

	ret = fwrite(log_buf, len, 1, g_file_test);
	if (ret != 1)
		perror("fwrite");

	fflush(g_file_test);

out:
	return;
}

STATIC S32 g_loop_index;
STATIC BOOL g_loop_flag;

void shca_set_log_loop_index(S32 index)
{
	g_loop_index = index;
}

void shca_set_log_loop_flag(BOOL flag)
{
	g_loop_flag = flag;
}

int shca_debug_init(void)
{
	S32 file_name_len = 0;

	g_shca_log_level = LEVEL_DEBUG;

	if (g_file_test == NULL) {
		file_name_len += snprintf(g_test_log_path_str, DRV_TEST_LOG_PATH_LEN, "%s_", SHCA_DRV_TEST_LOG_PATH);
		file_name_len += get_now_sec(g_test_log_path_str + file_name_len, DRV_TEST_LOG_PATH_LEN - file_name_len);
		file_name_len += snprintf(g_test_log_path_str + file_name_len,
							DRV_TEST_LOG_PATH_LEN - file_name_len, ".log");
		if (g_loop_flag) {
			snprintf(g_test_log_path_str + file_name_len, DRV_TEST_LOG_PATH_LEN - file_name_len, "-loop%d", g_loop_index);
		}

		g_file_test = fopen(g_test_log_path_str, "ab");
		if (g_file_test == NULL) {
			perror("fopen");
			return -SHCA_DRV_FAILED;
		}
	}
	return 0;
}

void shca_debug_exit(void)
{
	if (g_file_test != NULL) {
		fclose(g_file_test);
		g_file_test = NULL;
	}
}
#endif

BOOL shca_log_limit(U32 cycle, U32 total_count,
			U32 *start_time, U8 *curr_conut)
{
	BOOL ret = SHCA_TRUE;
	U32 curr_time;

#ifdef __KERNEL__
#if defined(HAVE_TIME64_TO_TM)
		struct timespec64 tv;
	ktime_get_real_ts64(&tv);
#else
	struct timeval tv;

	do_gettimeofday(&tv);
#endif

#else
	struct timeval tv;

	gettimeofday(&tv, NULL);
#endif
	curr_time = tv.tv_sec;

	if (curr_time - *start_time < cycle) {
		if (*curr_conut < total_count) {
			*curr_conut += 1;
			ret = SHCA_FALSE;
		}
	} else {
		*start_time = curr_time;
		*curr_conut = 1;
		ret = SHCA_FALSE;
	}
	return ret;
}
EXPORT_SYMBOL(shca_log_limit);
