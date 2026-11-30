// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "mountinfo.h"

static char *decode(const char *text)
{
	size_t length = strlen(text), i, written = 0;
	char *out = malloc(length + 1);

	if (!out)
		return NULL;
	for (i = 0; i < length; i++) {
		unsigned int value;

		if (text[i] != '\\') {
			out[written++] = text[i];
			continue;
		}
		if (i + 3 >= length || text[i + 1] < '0' || text[i + 1] > '7' ||
		    text[i + 2] < '0' || text[i + 2] > '7' ||
		    text[i + 3] < '0' || text[i + 3] > '7')
			goto bad;
		value = ((text[i + 1] - '0') << 6) |
			((text[i + 2] - '0') << 3) | (text[i + 3] - '0');
		if (!value || value > UCHAR_MAX)
			goto bad;
		out[written++] = value;
		i += 3;
	}
	out[written] = '\0';
	if (!written || out[0] != '/')
		goto bad;
	if (written > RNS_MOUNT_PATH_MAX) {
		free(out);
		errno = ENAMETOOLONG;
		return NULL;
	}
	return out;
bad:
	free(out);
	errno = EINVAL;
	return NULL;
}

void rns_api_mounts_release(struct rns_api_mounts *mounts)
{
	size_t i;

	for (i = 0; i < mounts->count; i++)
		free((void *)(uintptr_t)mounts->entries[i].path_ptr);
	free(mounts->entries);
	*mounts = (struct rns_api_mounts) { 0 };
}

int rns_api_mounts_prepare(int workspace_fd, struct rns_api_mounts *mounts)
{
	struct statx workspace;
	char *text = NULL, *position, *line, *save;
	size_t used = 0, capacity = 4096, allocated = 0;
	bool found = false;
	int fd, ret = -1, error;

	*mounts = (struct rns_api_mounts) { 0 };
	if (statx(workspace_fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &workspace))
		return -1;
	if (!(workspace.stx_mask & STATX_MNT_ID)) {
		errno = EOPNOTSUPP;
		return -1;
	}
	fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	text = malloc(capacity);
	if (!text)
		goto out;
	for (;;) {
		ssize_t bytes;

		if (capacity - used < 2) {
			char *larger;

			if (capacity > SIZE_MAX / 2) {
				errno = EOVERFLOW;
				goto out;
			}
			larger = realloc(text, capacity * 2);
			if (!larger)
				goto out;
			text = larger;
			capacity *= 2;
		}
		bytes = read(fd, text + used, capacity - used - 1);
		if (bytes < 0 && errno == EINTR)
			continue;
		if (bytes < 0)
			goto out;
		if (!bytes)
			break;
		if (memchr(text + used, '\0', bytes)) {
			errno = EINVAL;
			goto out;
		}
		used += bytes;
	}
	text[used] = '\0';
	position = NULL;
	for (line = strtok_r(text, "\n", &position); line;
	     line = strtok_r(NULL, "\n", &position)) {
		unsigned int major, minor;
		unsigned long long mount, parent;
		char *token, *separator, *path, *end;
		char filesystem[64];
		struct statx visible;
		bool anchor;
		int consumed = 0, lookup_error;

		if (sscanf(line, "%llu %llu %u:%u %n", &mount, &parent,
			   &major, &minor, &consumed) != 4 || !consumed ||
		    !mount || mount > INT_MAX || major > 0xfff || minor > 0xfffff)
			goto bad;
		token = strtok_r(line + consumed, " ", &save);
		if (!token)
			goto bad;
		token = strtok_r(NULL, " ", &save);
		if (!token)
			goto bad;
		separator = strstr(save, " - ");
		if (!separator || sscanf(separator + 3, "%63s", filesystem) != 1)
			goto bad;
		path = decode(token);
		if (!path)
			goto out;
		end = path + strlen(path);
		while (end > path + 1 && end[-1] == '/')
			*--end = '\0';
		/* Match mounts by ID only. mountinfo shows the superblock device, while
		 * statx reports a btrfs subvolume's own device; the kernel checks the
		 * submitted mount ID and superblock device against the real mount.
		 */
		anchor = mount == workspace.stx_mnt_id;
		/* Overlay dentries have no stable native identity in M4. A workspace
		 * there is unsupported; unrelated overlay views are not capture roots.
		 */
		if (!strcmp(filesystem, "overlay")) {
			free(path);
			if (anchor) {
				errno = EOPNOTSUPP;
				goto out;
			}
			continue;
		}
		/* mountinfo also lists covered mounts and bind-mounted files. Never
		 * present those as accessible directory roots to the native mapper.
		 * The required workspace anchor must still match this snapshot.
		 */
		if (statx(AT_FDCWD, path, AT_NO_AUTOMOUNT,
			  STATX_TYPE | STATX_MNT_ID, &visible))
			goto lookup_failed;
		if (!(visible.stx_mask & STATX_MNT_ID)) {
			free(path);
			errno = EOPNOTSUPP;
			goto out;
		}
		if (!S_ISDIR(visible.stx_mode) || visible.stx_mnt_id != mount) {
			free(path);
			if (!anchor)
				continue;
			errno = ESTALE;
			goto out;
		}
		if (faccessat(AT_FDCWD, path, X_OK, AT_EACCESS))
			goto lookup_failed;
		if (mounts->count == allocated) {
			struct rns_mount *rows;
			size_t count = allocated ? allocated * 2 : 32;

			if (count < allocated || count > UINT32_MAX ||
			    count > SIZE_MAX / sizeof(*rows)) {
				free(path);
				errno = EOVERFLOW;
				goto out;
			}
			rows = realloc(mounts->entries, count * sizeof(*rows));
			if (!rows) {
				free(path);
				goto out;
			}
			mounts->entries = rows;
			allocated = count;
		}
		mounts->entries[mounts->count++] = (struct rns_mount) {
			.dev = ((uint64_t)major << 20) | minor,
			.mount_id = mount,
			.path_ptr = (uintptr_t)path,
			.path_len = strlen(path),
		};
		if (anchor)
			found = true;
		continue;
lookup_failed:
		lookup_error = errno;
		free(path);
		if (anchor || (lookup_error != EACCES && lookup_error != ENOENT &&
			       lookup_error != ENOTDIR)) {
			errno = lookup_error;
			goto out;
		}
	}
	if (!found) {
		errno = ESTALE;
		goto out;
	}
	ret = 0;
	goto out;
bad:
	errno = EINVAL;
out:
	error = errno;
	free(text);
	close(fd);
	if (ret)
		rns_api_mounts_release(mounts);
	errno = error;
	return ret;
}
