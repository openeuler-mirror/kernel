// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include "util.h"
#include "config.h"

static bool valid_utf8(const unsigned char *text, size_t bytes)
{
	size_t i = 0;

	while (i < bytes) {
		unsigned int value = text[i++], count, minimum;

		if (value < 0x80) {
			if (!value || value == 127 ||
			    (value < 32 && value != '\t' && value != '\r' && value != '\n'))
				return false;
			continue;
		}
		if (value >= 0xc2 && value <= 0xdf) {
			value &= 31;
			count = 1;
			minimum = 0x80;
		} else if (value >= 0xe0 && value <= 0xef) {
			value &= 15;
			count = 2;
			minimum = 0x800;
		} else if (value >= 0xf0 && value <= 0xf4) {
			value &= 7;
			count = 3;
			minimum = 0x10000;
		} else {
			return false;
		}
		if (count > bytes - i)
			return false;
		while (count--) {
			if ((text[i] & 0xc0) != 0x80)
				return false;
			value = (value << 6) | (text[i++] & 63);
		}
		if (value < minimum || value > 0x10ffff ||
		    (value >= 0xd800 && value <= 0xdfff))
			return false;
	}
	return true;
}

static char *trim(char *text)
{
	char *end;

	while (*text == ' ' || *text == '\t')
		text++;
	end = text + strlen(text);
	while (end > text && (end[-1] == ' ' || end[-1] == '\t'))
		*--end = '\0';
	return text;
}

static int decimal(const char *value, uint64_t *out)
{
	uint64_t number = 0;
	const unsigned char *p = (const unsigned char *)value;

	if (!*p)
		return -1;
	for (; *p; p++) {
		if (*p < '0' || *p > '9' || number > (UINT64_MAX - (*p - '0')) / 10)
			return -1;
		number = number * 10 + *p - '0';
	}
	*out = number;
	return 0;
}

static bool absolute_path(const char *value)
{
	return value[0] == '/' && strlen(value) < PATH_MAX;
}

/**
 * rns_config_parse - prepare one complete, owned kernel configuration
 * @text: borrowed raw input bytes, without an implied terminating NUL
 * @bytes: input size bounded by the existing transport limit
 * @out: owned result on success; always NULL on failure
 * @error_line: one-based source line for errors, or zero on success
 * Return: Zero or -1/errno; no filesystem changes are performed.
 */
int rns_config_parse(const char *text, size_t bytes, struct rns_config **out,
		     size_t *error_line)
{
	static const char * const keys[] = { "config_version", "memory_limit_mb", "storage_root",
		"device_group", "log_level", "exclude_path" };
	char *copy = NULL, *cursor, *line;
	char *storage = "/var/lib/rns", *group = "rns";
	char *exclude[RNS_EXCL_MAX];
	uint32_t excludes = 0, exclude_bytes = 0, level = RNS_LOG_INFO;
	uint64_t memory = 2048, number;
	unsigned int seen = 0;
	size_t index, row = 0, total;
	struct rns_config *config;
	int error = EINVAL;

	*out = NULL;
	*error_line = 1;
	if ((!text && bytes) || !bytes || bytes > RNS_CONFIG_MAX_BYTES ||
	    !valid_utf8((const unsigned char *)text, bytes))
		goto fail;
	copy = malloc(bytes + 1);
	if (!copy) {
		error = ENOMEM;
		goto fail;
	}
	memcpy(copy, text, bytes);
	copy[bytes] = '\0';
	cursor = copy;
	while ((line = strsep(&cursor, "\n"))) {
		char *key, *value;
		size_t length;

		*error_line = ++row;
		length = strlen(line);
		if (length && line[length - 1] == '\r')
			line[--length] = '\0';
		if (strchr(line, '\r'))
			goto fail;
		key = trim(line);
		if (!*key || *key == '#')
			continue;
		value = strchr(key, '=');
		if (!value)
			goto fail;
		*value++ = '\0';
		key = trim(key);
		value = trim(value);
		for (index = 0; index < ARRAY_SIZE(keys); index++)
			if (!strcmp(key, keys[index]))
				break;
		if (index == 6 || (index != 5 && (seen & (1U << index))))
			goto fail;
		seen |= 1U << index;
		switch (index) {
		case 0:
			if (strcmp(value, "1"))
				goto fail;
			break;
		case 1:
			if (decimal(value, &memory) || !memory ||
			    memory > UINT64_MAX / (1024 * 1024))
				goto fail;
			break;
		case 2:
			if (!absolute_path(value))
				goto fail;
			storage = value;
			break;
		case 3:
			if (strlen(value) > NAME_MAX || strchr(value, '/') || strchr(value, ':'))
				goto fail;
			group = value;
			break;
		case 4: {
			static const char * const levels[] = { "error", "warn", "info", "debug" };

			for (level = 0; level < 4; level++)
				if (!strcmp(value, levels[level]))
					break;
			if (level == 4)
				goto fail;
			break;
		}
		case 5:
			if (!absolute_path(value))
				goto fail;
			length = strlen(value);
			while (length > 1 && value[length - 1] == '/')
				value[--length] = '\0';
			for (number = 0; number < excludes; number++)
				if (!strcmp(exclude[number], value))
					break;
			if (number < excludes)
				break;
			if (excludes == RNS_EXCL_MAX ||
			    length >= RNS_EXCL_BYTES_MAX - exclude_bytes) {
				error = E2BIG;
				goto fail;
			}
			exclude[excludes++] = value;
			exclude_bytes += length + 1;
			break;
		}
	}
	if (!(seen & 1))
		goto fail;
	total = sizeof(*config) + strlen(storage) + 1 + strlen(group) + 1 + exclude_bytes;
	if (total > RNS_CONFIG_MAX_BYTES) {
		error = E2BIG;
		goto fail;
	}
	config = calloc(1, total);
	if (!config) {
		error = ENOMEM;
		goto fail;
	}
	*config = (struct rns_config) {
		.version = RNS_ABI_VERSION, .bytes = total, .memory_limit_mb = memory,
		.log_level = level, .storage_bytes = strlen(storage) + 1,
		.group_bytes = strlen(group) + 1, .excl_count = excludes,
		.excl_bytes = exclude_bytes,
	};
	memcpy(config->data, storage, config->storage_bytes);
	memcpy(config->data + config->storage_bytes, group, config->group_bytes);
	total = config->storage_bytes + config->group_bytes;
	for (index = 0; index < excludes; index++) {
		size_t length = strlen(exclude[index]) + 1;

		memcpy(config->data + total, exclude[index], length);
		total += length;
	}
	free(copy);
	*out = config;
	*error_line = 0;
	return 0;
fail:
	free(copy);
	errno = error;
	return -1;
}

/**
 * rns_open_trusted - open a root-owned absolute path without following links
 * @path: borrowed absolute path
 * @flags: final object open flags, including directory mode where required
 * Return: Owned descriptor or -1/errno; does not create or modify anything.
 */
int rns_open_trusted(const char *path, int flags)
{
	struct stat status;
	char *copy, *position, *part;
	int parent, next, error = 0;

	if (!path || path[0] != '/' || strlen(path) >= PATH_MAX) {
		errno = EINVAL;
		return -1;
	}
	copy = strdup(path + 1);
	if (!copy)
		return -1;
	parent = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (parent < 0)
		goto out;
	if (fstat(parent, &status))
		goto fail;
	if (status.st_uid || (status.st_mode & 0022)) {
		error = EPERM;
		goto fail;
	}
	position = copy;
	while ((part = strsep(&position, "/"))) {
		bool last = !position;

		if (!*part) {
			if (last)
				break;
			continue;
		}
		if (!strcmp(part, ".") || !strcmp(part, "..")) {
			error = EINVAL;
			goto fail;
		}
		next = openat(parent, part, (last ? flags : O_RDONLY | O_DIRECTORY) |
			      O_CLOEXEC | O_NOFOLLOW);
		if (next < 0)
			goto fail;
		if (fstat(next, &status)) {
			error = errno;
			close(next);
			goto fail;
		}
		if (status.st_uid || (status.st_mode & 0022)) {
			error = EPERM;
			close(next);
			goto fail;
		}
		/* ACL write grants are bounded by the already checked mode mask. */
		close(parent);
		parent = next;
	}
out:
	error = error ?: errno;
	free(copy);
	errno = error;
	return parent;
fail:
	error = error ?: errno;
	close(parent);
	parent = -1;
	goto out;
}

/**
 * rns_config_read - read one verified version of the sole configuration file
 * @out: owned snapshot on success; NULL on every failure
 * @error_line: parser line, or zero for an object/read failure
 * Return: Zero or -1/errno. Atomic replacement keeps the already opened inode.
 */
int rns_config_read(struct rns_config **out, size_t *error_line)
{
	struct stat before, after;
	char *text = NULL;
	size_t used = 0;
	int fd, ret = -1, error;

	*out = NULL;
	*error_line = 0;
	/* Inspect the object before a FIFO can wait for a writer. */
	fd = rns_open_trusted(RNS_CONFIG_PATH, O_RDONLY | O_NONBLOCK);
	if (fd < 0)
		return -1;
	if (fstat(fd, &before))
		goto out;
	if (!S_ISREG(before.st_mode) || before.st_gid || (before.st_mode & 0777) != 0600) {
		errno = EPERM;
		goto out;
	}
	text = malloc(RNS_CONFIG_MAX_BYTES + 1);
	if (!text)
		goto out;
	for (;;) {
		ssize_t bytes = read(fd, text + used, RNS_CONFIG_MAX_BYTES + 1 - used);

		if (bytes < 0 && errno == EINTR)
			continue;
		if (bytes < 0)
			goto out;
		if (!bytes)
			break;
		used += bytes;
		if (used > RNS_CONFIG_MAX_BYTES) {
			errno = E2BIG;
			goto out;
		}
	}
	if (fstat(fd, &after))
		goto out;
	if (before.st_size != after.st_size ||
	    before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
	    before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
	    before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
	    before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
		errno = EAGAIN;
		goto out;
	}
	ret = rns_config_parse(text, used, out, error_line);
out:
	error = errno;
	free(text);
	close(fd);
	errno = error;
	return ret;
}

/**
 * rns_config_read_start - retain parser location in startup diagnostics
 * @out: owned snapshot on success; NULL on failure
 * Return: Zero or -1 with the original read/parse errno, regardless of output.
 */
int rns_config_read_start(struct rns_config **out)
{
	size_t line;
	int ret = rns_config_read(out, &line);
	int error = errno;

	if (ret && line)
		fprintf(stderr, "start: line %zu: %s\n", line, strerror(error));
	errno = error;
	return ret;
}

/**
 * rns_storage_open - retain the same private storage root required by M1
 * @path: absolute root from the complete configuration
 * Return: Owned descriptor or -1/errno, without changing existing permissions.
 */
int rns_storage_open(const char *path)
{
	struct stat status;
	int fd = rns_open_trusted(path, O_RDONLY | O_DIRECTORY), error;

	if (fd < 0)
		return -1;
	if (fstat(fd, &status))
		error = errno;
	else if (status.st_gid || (status.st_mode & 07777) != 0700)
		error = EACCES;
	else
		return fd;
	close(fd);
	errno = error;
	return -1;
}
