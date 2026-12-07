/* SPDX-License-Identifier: GPL-2.0 */
#ifndef RNS_TRASH_NAME_H
#define RNS_TRASH_NAME_H

#include <linux/string.h>
#include <linux/types.h>

#define RNS_TRASH_NAME_CAPACITY 64

/* Persisted names are fixed-size fields and may not contain a NUL byte. */
static inline bool rns_trash_name_validate(const char *name, size_t *name_len)
{
	size_t len, i;

	len = strnlen(name, RNS_TRASH_NAME_CAPACITY);
	if (!len || len == RNS_TRASH_NAME_CAPACITY)
		return false;
	for (i = 0; i < len; i++) {
		char c = name[i];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '-'))
			return false;
	}
	*name_len = len;
	return true;
}

#endif
