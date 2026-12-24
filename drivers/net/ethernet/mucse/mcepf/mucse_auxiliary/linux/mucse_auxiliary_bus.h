/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright(c) 2024 - 2026 Mucse Corporation. */

#ifndef _AUXILIARY_BUS_H_
#define _AUXILIARY_BUS_H_

#include <linux/pm_qos.h>
#include <linux/device.h>
#include <linux/mod_devicetable.h>

#define MUCSE_AUXILIARY_NAME_SIZE 38
#define MUCSE_AUXILIARY_MODULE_PREFIX "mucse_auxiliary:"

#define AUX_PREFIX(func) mucse_ ## func

#define auxiliary_device_init AUX_PREFIX(auxiliary_device_init)
#define __auxiliary_device_add AUX_PREFIX(__auxiliary_device_add)
#define auxiliary_find_device AUX_PREFIX(auxiliary_find_device)
#define __auxiliary_driver_register AUX_PREFIX(__auxiliary_driver_register)
#define auxiliary_driver_unregister AUX_PREFIX(auxiliary_driver_unregister)

struct mucse_auxiliary_device_id {
	char name[MUCSE_AUXILIARY_NAME_SIZE];
	kernel_ulong_t driver_data;
};

struct auxiliary_device {
	struct device dev;
	const char *name;
	u32 id;
};

struct auxiliary_driver {
	int (*probe)(struct auxiliary_device *auxdev, const struct mucse_auxiliary_device_id *id);
	void (*remove)(struct auxiliary_device *auxdev);
	void (*shutdown)(struct auxiliary_device *auxdev);
	int (*suspend)(struct auxiliary_device *auxdev, pm_message_t state);
	int (*resume)(struct auxiliary_device *auxdev);
	const char *name;
	struct device_driver driver;
	const struct mucse_auxiliary_device_id *id_table;
};

static inline struct auxiliary_device *to_auxiliary_dev(struct device *dev)
{
	return container_of(dev, struct auxiliary_device, dev);
}

static inline struct auxiliary_driver *to_auxiliary_drv(struct device_driver *drv)
{
	return container_of(drv, struct auxiliary_driver, driver);
}

int auxiliary_device_init(struct auxiliary_device *auxdev);
int __auxiliary_device_add(struct auxiliary_device *auxdev, const char *modname);
#define auxiliary_device_add(auxdev) __auxiliary_device_add(auxdev, KBUILD_MODNAME)

static inline void auxiliary_device_uninit(struct auxiliary_device *auxdev)
{
	put_device(&auxdev->dev);
}

static inline void auxiliary_device_delete(struct auxiliary_device *auxdev)
{
	device_del(&auxdev->dev);
}

int __auxiliary_driver_register(struct auxiliary_driver *auxdrv, struct module *owner,
				const char *modname);
#define auxiliary_driver_register(auxdrv) \
	__auxiliary_driver_register(auxdrv, THIS_MODULE, KBUILD_MODNAME)

void auxiliary_driver_unregister(struct auxiliary_driver *auxdrv);

#define module_auxiliary_driver(__auxiliary_driver) \
	module_driver(__auxiliary_driver, auxiliary_driver_register, auxiliary_driver_unregister)

struct auxiliary_device *auxiliary_find_device(struct device *start,
					       const void *data,
					       int (*match)(struct device *dev, const void *data));

#endif//_AUXILIARY_BUS_H_
