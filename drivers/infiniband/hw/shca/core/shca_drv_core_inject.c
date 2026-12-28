// SPDX-License-Identifier: GPL-2.0-only

#ifdef SHCA_SUPPORT_INJECT

#include <linux/delay.h>
#include <linux/bug.h>
#include <linux/vmalloc.h>
#include <linux/bitmap.h>
#include "shca_drv_core_fw_reset_debugfs.h"
#include "shca_drv_inject.h"
#include "shca_define.h"
#include "shca_types.h"
#include "shca_driver.h"

#define INJECT_MAX_ARGC		   16
#define INJECT_CMD_LEN		   200
#define INJECT_HASH_TABLE_SIZE 512
#define INJECT_PARTITION_SIZE  (2 * 1024 * 1024)
#define INJECT_HASH_CODE	   (1315423911)

struct inject_type_proc {
	S8 *string;
	inject_type_e value;
};

struct inject_cmd_param_proc {
	CONST S8 *opt;

	S32(*proc)(CONST S8 *, shca_injection_s *);
};

VOID inject_lock(shca_injection_s *injection)
{
	(VOID) mutex_lock(&injection->lock);
}

VOID inject_unlock(shca_injection_s *injection)
{
	mutex_unlock(&injection->lock);
}

STATIC S32 inject_init_mem(struct shca_core_dev *dev)
{
	S32 ret = 0;

	struct shca_inject_mem_mgr *mm = &dev->priv.inject_mem.inject_mem_mgr;

	mm->base_addr = vzalloc(INJECT_PARTITION_SIZE);
	if (mm->base_addr == NULL) {
		ret = -EFAULT;
	} else {
		mm->end_addr = mm->base_addr + INJECT_PARTITION_SIZE;
		mm->cursor	 = mm->base_addr;
	}

	return ret;
}

STATIC VOID *inject_get_sub_mem(struct shca_core_dev *dev, U32 size)
{
	VOID *ptr					   = NULL;
	struct shca_inject_mem_mgr *mm = &dev->priv.inject_mem.inject_mem_mgr;

	if (mm->cursor + size < mm->end_addr) {
		ptr = mm->cursor;
		mm->cursor += size;
	}
	return ptr;
}

S32 inject_init(struct shca_core_dev *dev)
{
	U32 i	= 0;
	S32 ret = 0;
	struct list_head *g_inject_hash_table;
	struct shca_inject_mem_mgr *mm;
	U64 *usable_mm;
	U32 inject_mm_cnt = 0;

	WARN_ON(dev == NULL);
	if (dev == NULL) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "dev find fail, ret %d\n", ret);
		goto end;
	}

	ret = inject_init_mem(dev);
	WARN_ON(ret != 0);
	if (ret != 0) {
		CMR_LOG_ERROR(DEV_BDF(dev), "inject init mem fail, ret %d\n", ret);
		goto end;
	}

	mm = &dev->priv.inject_mem.inject_mem_mgr;

	g_inject_hash_table = (struct list_head *)inject_get_sub_mem(
		dev, sizeof(struct list_head) * INJECT_HASH_TABLE_SIZE);
	dev->priv.inject_mem.g_inject_hash_table = g_inject_hash_table;
	WARN_ON(g_inject_hash_table == NULL);
	if (g_inject_hash_table == NULL) {
		ret = -ENOMEM;
		CMR_LOG_ERROR(DEV_BDF(dev), "inject get sub mem fail, ret %d\n", ret);
		goto err_hash;
	}

	for (; i < INJECT_HASH_TABLE_SIZE; i++)
		INIT_LIST_HEAD(&g_inject_hash_table[i]);
	INIT_LIST_HEAD(&dev->priv.inject_mem.g_inject_list);
	mutex_init(&dev->priv.inject_mem.list_lock);

	inject_mm_cnt = (U32)DIV_ROUND_UP((mm->end_addr - mm->cursor),
									  sizeof(shca_injection_s));
	usable_mm	  = vzalloc(inject_mm_cnt * sizeof(U64));
	CMR_LOG_DEBUG(DEV_BDF(dev), "inject mm cnt %#x, sizeof(U64) %#x, usable mm %#x\n",
			 (U32)inject_mm_cnt, (U32)sizeof(U64),
			 (U32)inject_mm_cnt * (U32)sizeof(U64));
	if (usable_mm == NULL) {
		ret = -EFAULT;
		CMR_LOG_ERROR(DEV_BDF(dev), "inject init usable mem fail, ret %d\n", ret);
		goto err_hash;
	}
	mm->usable_array.array_addr = usable_mm;

	mutex_init(&mm->usable_array.array_lock);
	mm->usable_array.array_addr[0] = 0;

	CMR_LOG_DEBUG(DEV_BDF(dev), "inject init mem %#x, usable mem %#llx, each injection mem %#x\n",
			 (U32)INJECT_PARTITION_SIZE, (U64)inject_mm_cnt * sizeof(U64),
			 (U32)sizeof(shca_injection_s));

	goto end;

err_hash:
	vfree(mm->base_addr);
	mm->base_addr = NULL;
	mm->end_addr  = NULL;
	mm->cursor	  = NULL;
end:
	return ret;
}

STATIC U32 inject_str_hash_code(CONST S8 *str)
{
	U32 hash = INJECT_HASH_CODE;

	while (*str)
		hash ^= ((hash << 5) + (hash >> 2) + (*str++));

	return hash;
}

STATIC VOID inject_set_name(inject_name_s *injection_name, CONST S8 *name)
{
	injection_name->name	  = name;
	injection_name->hash_code = inject_str_hash_code(name);
}

STATIC INLINE struct list_head *inject_get_hash_head(struct shca_core_dev *dev,
													 U32 hash_code)
{
	struct shca_inject_mem *mm = &dev->priv.inject_mem;

	return &mm->g_inject_hash_table[hash_code % INJECT_HASH_TABLE_SIZE];
}

STATIC shca_injection_s *inject_find_inner(struct shca_core_dev *dev,
										   CONST S8 *name)
{
	struct list_head *pos;
	shca_injection_s *injection;
	BOOL found = SHCA_FALSE;
	struct list_head *head;
	inject_name_s injection_name;

	if (strlen(name) > SHCA_INJECT_NAME_MAX_LEN)
		goto end;

	inject_set_name(&injection_name, name);

	mutex_lock(&dev->priv.inject_mem.list_lock);
	head = inject_get_hash_head(dev, injection_name.hash_code);
	list_for_each(pos, head) {
		injection = list_entry(pos, shca_injection_s, hash_node);
		if (injection->inject_name.hash_code != injection_name.hash_code)
			continue;

		if (strncmp(injection->inject_name.name, injection_name.name,
					strlen(injection_name.name)) == 0) {
			found = SHCA_TRUE;
			break;
		}
	}

end:
	mutex_unlock(&dev->priv.inject_mem.list_lock);
	return found ? injection : NULL;
}

shca_injection_s *inject_find(struct shca_core_dev *dev, CONST S8 *name)
{
	shca_injection_s *ret = NULL;

	if (dev == NULL || name == NULL) {
		CMR_LOG_ERROR(NULL, "dev/name find fail\n");
		goto end;
	}

	ret = inject_find_inner(dev, name);

end:
	return ret;
}
EXPORT_SYMBOL(inject_find);

S32 inject_register(struct shca_core_dev *dev, CONST S8 *name,
					inject_callback callback, S32 mid)
{
	S32 ret = 0;
	shca_injection_s *injection;
	struct list_head *head;
	struct shca_inject_usable_array *usable_arr;
	U64 *usable_mm;
	U64 usable_index;

	if (dev == NULL || name == NULL || callback == NULL) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "Inject reg param dev/name/callback is null, ret %d\n", ret);
		goto end;
	}

	injection = inject_find_inner(dev, name);
	if (injection != NULL) {
		CMR_LOG_WARN(DEV_BDF(dev), "Name=%s exist\n", name);
		goto end;
	}

	usable_arr = &dev->priv.inject_mem.inject_mem_mgr.usable_array;
	usable_mm  = usable_arr->array_addr;
	mutex_lock(&usable_arr->array_lock);
	usable_index = usable_mm[0];

	if (usable_index) {
		injection = (shca_injection_s *)usable_mm[usable_index];
		CMR_LOG_DEBUG(DEV_BDF(dev), "usable index %#llx, usable addr %#llx\n", usable_index,
				 usable_mm[usable_index]);
		usable_mm[usable_index] = 0;
		usable_index--;
		usable_mm[0] = usable_index;
	} else {
		injection = inject_get_sub_mem(dev, sizeof(shca_injection_s));
		if (injection == NULL) {
			mutex_unlock(&usable_arr->array_lock);
			ret = -ENOMEM;
			CMR_LOG_ERROR(DEV_BDF(dev), "inject get sub mem fail, ret %d\n", ret);
			goto end;
		}
	}
	mutex_unlock(&usable_arr->array_lock);

	memset(injection, 0, sizeof(shca_injection_s));
	injection->alive = 0;
	inject_set_name(&injection->inject_name, name);
	injection->callback = callback;
	injection->mid		= mid;
	injection->type		= INJECT_TYPE_BUTT;
	mutex_init(&injection->lock);

	mutex_lock(&dev->priv.inject_mem.list_lock);
	head = inject_get_hash_head(dev, injection->inject_name.hash_code);
	list_add_tail(&injection->hash_node, head);
	list_add_tail(&injection->list_node, &dev->priv.inject_mem.g_inject_list);
	mutex_unlock(&dev->priv.inject_mem.list_lock);

	CMR_LOG_DEBUG(DEV_BDF(dev), "inject %s registered\n", name);

end:
	return ret;
}
EXPORT_SYMBOL(inject_register);

S32 inject_unregister(struct shca_core_dev *dev, CONST S8 *name)
{
	S32 ret = 0;
	shca_injection_s *injection;
	struct shca_inject_usable_array *usable_arr;
	U64 *usable_mm;
	U64 usable_index;

	if (dev == NULL || name == NULL) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "Inject unreg param dev/name is null, ret %d\n", ret);
		goto end;
	}

	injection = inject_find_inner(dev, name);
	if (injection == NULL) {
		ret = -EFAULT;
		CMR_LOG_ERROR(DEV_BDF(dev), "Name=%s is not exist, ret %d\n", name, ret);
		goto end;
	}
	mutex_lock(&injection->lock);

	usable_arr = &dev->priv.inject_mem.inject_mem_mgr.usable_array;
	usable_mm  = usable_arr->array_addr;
	mutex_lock(&usable_arr->array_lock);
	usable_index = usable_mm[0];

	usable_index++;
	usable_mm[usable_index] = (U64)injection;
	usable_mm[0]			= usable_index;
	mutex_unlock(&usable_arr->array_lock);

	mutex_lock(&dev->priv.inject_mem.list_lock);
	list_del(&injection->hash_node);
	list_del(&injection->list_node);
	mutex_unlock(&dev->priv.inject_mem.list_lock);

	mutex_unlock(&injection->lock);
	mutex_destroy(&injection->lock);
	memset(injection, 0, sizeof(shca_injection_s));

	CMR_LOG_DEBUG(DEV_BDF(dev), "inject %s unregistered, usable index %#llx, usable addr %#llx\n",
			 name, usable_index, usable_mm[usable_index]);

	goto end;

end:
	return ret;
}
EXPORT_SYMBOL(inject_unregister);

STATIC VOID inject_split_string(S8 *str, S32 *argc, S8 *argv[], S32 max_argc)
{
	S32 idx		 = 0;
	BOOL is_head = SHCA_FALSE;

	if (*str != ' ' && *str != '\t')
		is_head = SHCA_TRUE;

	while (*str != '\0') {
		if (*str == ' ' || *str == '\t') {
			is_head = SHCA_TRUE;
			*str	= '\0';
			str++;
			continue;
		}

		if (!is_head) {
			str++;
			continue;
		}

		if (idx < max_argc) {
			argv[idx++] = str;
			is_head		= SHCA_FALSE;
		}

		str++;
	}

	if (idx < max_argc)
		argv[idx] = NULL;

	*argc = idx;
}

STATIC INLINE S32 inject_proc_type(CONST S8 *param_val,
								   shca_injection_s *injection)
{
	S32 ret									  = 0;

	STATIC struct inject_type_proc s_inject_type[] = {
		{"pause", INJECT_TYPE_PAUSE},
		{"abort", INJECT_TYPE_ABORT},
		{"reset", INJECT_TYPE_RESET},
		{"callback", INJECT_TYPE_CALLBACK}};

	U32 size = ARRAY_SIZE(s_inject_type);
	U32 i	 = 0;

	for (; i < size; i++) {
		if (strncmp(param_val, s_inject_type[i].string, strlen(param_val)) ==
			0) {
			injection->type = s_inject_type[i].value;
			goto end;
		}
	}

	ret = -EINVAL;
	CMR_LOG_ERROR(NULL, "Invalid type %s, when active inject %s, ret %d\n", param_val,
			  injection->inject_name.name, ret);

end:
	return ret;
}

STATIC INLINE S32 inject_proc_user_data(CONST S8 *param_val,
										shca_injection_s *injection)
{
	S32 ret = 0;

	strncpy(injection->user_data, param_val, sizeof(injection->user_data) - 1);
	if (injection->user_data[0] == '\0') {
		ret = -EINVAL;
		CMR_LOG_ERROR(NULL, "Invalid userdata %s, when active inject %s, ret %d\n",
				  param_val, injection->inject_name.name, ret);
	}
	return ret;
}

STATIC INLINE S32 inject_proc_alive(CONST S8 *param_val,
									shca_injection_s *injection)
{
	S32 val	  = 0;
	S8 *after = NULL;
	S32 ret	  = 0;

	val = (S32)simple_strtol(param_val, &after, 0);
	if (val < 0) {
		ret = -EINVAL;
		CMR_LOG_ERROR(NULL, "Invalid alive %s, when active inject %s, ret %d\n",
				  param_val, injection->inject_name.name, ret);
		goto end;
	}
	injection->alive = val;

end:
	return ret;
}

STATIC struct inject_cmd_param_proc s_inject_proc[] = {{"-t", inject_proc_type},
												  {"-u", inject_proc_user_data},
												  {"-a", inject_proc_alive}};

STATIC struct inject_cmd_param_proc *inject_get_cmd_param_proc(CONST S8 *opt)
{
	struct inject_cmd_param_proc *ret = NULL;

	U32 size = ARRAY_SIZE(s_inject_proc);
	U32 i	 = 0;

	for (; i < size; i++) {
		if (!strncmp(opt, s_inject_proc[i].opt, strlen(opt))) {
			ret = &s_inject_proc[i];
			break;
		}
	}

	return ret;
}

STATIC S32 inject_parse_cmd_param(shca_injection_s *injection, S32 argc,
								  S8 *argv[])
{
	struct inject_cmd_param_proc *param_proc = NULL;
	S32 ret								= 0;
	S32 i								= 0;

	for (; i < argc; i++) {
		param_proc = inject_get_cmd_param_proc(argv[i]);
		if (param_proc == NULL) {
			ret = -EINVAL;
			CMR_LOG_ERROR(NULL, "get active cmd param proc fail, ret %d\n", ret);
			goto end;
		}

		i++;
		if (i >= argc) {
			ret = -ENOMEM;
			CMR_LOG_ERROR(NULL, "active cmd param incomplete, ret %d\n", ret);
			goto end;
		}

		ret = (S32)param_proc->proc(argv[i], injection);
		if (ret != 0) {
			CMR_LOG_ERROR(NULL, "active injection param fail, ret %d\n", ret);
			goto end;
		}
	}

	ret = 0;

end:
	return ret;
}

VOID inject_fill(shca_injection_s *src, shca_injection_s *dst)
{
	memcpy(dst->user_data, src->user_data, sizeof(dst->user_data));

	dst->type =
		src->type == INJECT_TYPE_BUTT ? INJECT_TYPE_CALLBACK : src->type;

	if (src->alive == 0)
		src->alive = 1;

	inject_lock(dst);
	dst->alive = src->alive;
	inject_unlock(dst);

}

VOID inject_active_intf(struct shca_core_dev *dev, CONST S8 *name,
						CONST S8 *cmd)
{
	S32 ret = 0;
	S8 cmd_tmp_buff[INJECT_CMD_LEN];
	S32 argc = 0;
	S8 *argv[INJECT_MAX_ARGC];
	shca_injection_s *injection = NULL;
	shca_injection_s tmp;

	if (dev == NULL || name == NULL) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "inject active param dev/name is null, ret %d\n", ret);
		goto finish;
	}

	injection = inject_find_inner(dev, name);
	if (injection == NULL) {
		ret = -EFAULT;
		CMR_LOG_ERROR(DEV_BDF(dev), "Name=%s is not exist, ret %d\n", name, ret);
		goto finish;
	}

	if (injection->alive) {
		ret = -EINVAL;
		CMR_LOG_ERROR(DEV_BDF(dev), "injection %s is alived, ret %d\n", name, ret);
		goto finish;
	}

	memset(&tmp, 0, sizeof(tmp));
	tmp.inject_name.name = injection->inject_name.name;
	tmp.type			 = INJECT_TYPE_BUTT;

	if (cmd == NULL || *cmd == '\0')
		goto finish;

	(VOID) snprintf(cmd_tmp_buff, INJECT_CMD_LEN, "%s", cmd);

	inject_split_string((S8 *)cmd_tmp_buff, &argc, argv, INJECT_MAX_ARGC);
	ret = (S32)inject_parse_cmd_param(&tmp, argc, argv);

finish:
	if (ret == 0) {
		inject_fill(&tmp, injection);
		CMR_LOG_DEBUG(DEV_BDF(dev), "inject name:%s user_data:%s, alive:%d type:%d mid:%d\n",
				 injection->inject_name.name, injection->user_data,
				 injection->alive, injection->type, injection->mid);
	} else
		CMR_LOG_ERROR(DEV_BDF(dev), "inject %s: active failed, ret :%d!\n", name, ret);
}
EXPORT_SYMBOL(inject_active_intf);

VOID inject_deactive_intf(struct shca_core_dev *dev, CONST S8 *name)
{
	shca_injection_s *injection;

	if (dev == NULL || name == NULL) {
		CMR_LOG_ERROR(NULL, "inject active param dev/name is null\n");
		goto end;
	}

	injection = inject_find_inner(dev, name);
	if (injection != NULL) {
		inject_lock(injection);
		injection->alive = 0;
		inject_unlock(injection);
	}

end:
	return;
}
EXPORT_SYMBOL(inject_deactive_intf);

STATIC S32 inject_read_and_dec_alive(shca_injection_s *injection)
{
	S32 val = 0;

	inject_lock(injection);
	val = injection->alive;
	if (injection->alive != 0 && injection->alive != -1)
		injection->alive--;
	inject_unlock(injection);

	return val;
}

BOOL inject_execute_callback(struct shca_core_dev *dev, CONST S8 *name)
{
	BOOL ret	  = SHCA_FALSE;
	S8 *after	  = NULL;
	S32 micro_sec = 0;

	shca_injection_s *injection = inject_find(dev, name);

	if (dev == NULL || injection == NULL ||
		inject_read_and_dec_alive(injection) == 0) {
		ret = SHCA_FALSE;
		goto end;
	}

	switch (injection->type) {
	case INJECT_TYPE_CALLBACK:
		ret = SHCA_TRUE;
		goto end;

	case INJECT_TYPE_PAUSE:
		micro_sec = (S32)simple_strtol(injection->user_data, &after, 0);
		if (micro_sec >= 0)
			udelay(micro_sec);
		ret = SHCA_TRUE;
		goto end;

	case INJECT_TYPE_ABORT:
		SHCA_INJECT_BUG();
		ret = SHCA_FALSE;
		goto end;

	case INJECT_TYPE_RESET:
		ret = SHCA_TRUE;
		goto end;

	default:
		break;
	}

end:
	return ret;
}
EXPORT_SYMBOL(inject_execute_callback);

S32 inject_count(struct shca_core_dev *dev)
{
	struct list_head *pos = NULL;
	S32 ret				  = 0;

	if (dev == NULL) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "inject count param dev is null, ret %d\n", ret);
		goto end;
	}

	mutex_lock(&dev->priv.inject_mem.list_lock);
	list_for_each(pos, &dev->priv.inject_mem.g_inject_list) {
		ret++;
	}
	mutex_unlock(&dev->priv.inject_mem.list_lock);

end:
	return ret;
}

VOID inject_clear_intf(struct shca_core_dev *dev)
{
	shca_injection_s *pos  = NULL;
	shca_injection_s *next = NULL;

	mutex_lock(&dev->priv.inject_mem.list_lock);
	list_for_each_entry_safe(pos, next, &dev->priv.inject_mem.g_inject_list,
							 list_node) {
		inject_lock(pos);
		pos->alive = 0;
		inject_unlock(pos);
		mutex_destroy(&pos->lock);
	}
	mutex_unlock(&dev->priv.inject_mem.list_lock);
}
EXPORT_SYMBOL(inject_clear_intf);

S32 inject_uninit(struct shca_core_dev *dev)
{
	S32 ret = 0;
	struct shca_inject_mem_mgr *mm;

	if (dev == NULL) {
		ret = -ENXIO;
		CMR_LOG_ERROR(NULL, "inject unint param dev is null, ret %d\n", ret);
		goto end;
	}

	mm = &dev->priv.inject_mem.inject_mem_mgr;
	inject_clear_intf(dev);

	mutex_destroy(&mm->usable_array.array_lock);
	mutex_destroy(&dev->priv.inject_mem.list_lock);

	vfree(mm->usable_array.array_addr);
	mm->usable_array.array_addr = NULL;
	vfree(mm->base_addr);
	mm->base_addr = NULL;
	mm->end_addr  = NULL;
	mm->cursor	  = NULL;

end:
	return ret;
}

#endif
