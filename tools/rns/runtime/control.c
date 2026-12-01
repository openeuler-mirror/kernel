// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include "control.h"

static int setup_error(const char *phase)
{
	int error = errno;

	fprintf(stderr, "SETUP %s failed: errno=%d\n", phase, error);
	errno = error;
	return -1;
}

/**
 * rns_admin_setup - send complete configuration, map and readiness in order
 * @fd: caller-owned management descriptor, retained after this call
 * @config: borrowed complete immutable startup snapshot
 * @storage: caller-owned trusted storage directory descriptor
 * @map: caller-owned original seed-map descriptor
 * @links: borrowed complete link descriptor array
 * @count: link count, representable by the transport
 * @generation: confirmed CONFIG generation, retained even if a later phase fails
 * Return: Zero or -1/errno; never retries or releases caller-owned resources.
 */
int rns_admin_setup(int fd, const struct rns_config *config, int storage,
		    int map, const int *links, size_t count, uint64_t *generation)
{
	struct rns_setup request;

	if (!config || !generation || count > UINT32_MAX || (count && !links)) {
		errno = EINVAL;
		return -1;
	}
	request = (struct rns_setup) {
		.action = RNS_SETUP_CONFIG, .storage_root_fd = storage,
		.memory_limit_mb = config->memory_limit_mb,
		.config_ptr = (uintptr_t)config, .config_bytes = config->bytes,
	};
	if (ioctl(fd, RNS_SETUP, &request))
		return setup_error("CONFIG");
	*generation = request.generation_out;
	request = (struct rns_setup) { .action = RNS_SETUP_MAP, .seed_map_fd = map };
	if (ioctl(fd, RNS_SETUP, &request))
		return setup_error("MAP");
	request = (struct rns_setup) {
		.action = RNS_SETUP_READY, .links_ptr = (uintptr_t)links, .links_count = count,
	};
	return ioctl(fd, RNS_SETUP, &request) ? setup_error("READY") : 0;
}

/**
 * rns_admin_adopt - request the original manager generation and resources
 * @fd: caller-owned replacement management descriptor
 * @generation: original nonzero manager generation
 * @map: original pinned seed map descriptor, or -1 if its pin is gone
 * @links: original link descriptors; -1 marks a gone pin, not a replacement
 *	attachment
 * @count: complete link count
 * Return: Zero or -1/errno, preserving the existing stop/admission state.
 */
int rns_admin_adopt(int fd, uint64_t generation, int map, const int *links,
		    size_t count)
{
	struct rns_setup request = {
		.action = RNS_SETUP_ADOPT, .expected_generation = generation,
		.seed_map_fd = map, .links_ptr = (uintptr_t)links, .links_count = count,
	};

	if (!generation || count > UINT32_MAX || (count && !links)) {
		errno = EINVAL;
		return -1;
	}
	return ioctl(fd, RNS_SETUP, &request);
}

/**
 * rns_admin_stop - execute one explicit save-and-stop request
 * @fd: caller-owned current management descriptor
 * @generation: original manager generation
 * @reply: confirmed status on success or a reliable operation failure
 * Return: Zero or -1/errno; unknown replies remain explicitly invalid.
 */
int rns_admin_stop(int fd, uint64_t generation, struct rns_save_and_stop *reply)
{
	struct rns_save_and_stop request = {
		.action = RNS_STOP_REQUEST, .generation = generation,
	};
	int ret, error;

	*reply = (struct rns_save_and_stop) { 0 };
	ret = ioctl(fd, RNS_SAVE_AND_STOP, &request);
	error = errno;
	if ((!ret || error != EFAULT) && request.response_valid == 1) {
		*reply = request;
	} else if (!ret) {
		ret = -1;
		error = EPROTO;
	}
	errno = error;
	return ret;
}

/**
 * rns_admin_query - read actual status and optionally its original configuration
 * @fd: caller-owned read-capable management descriptor
 * @reply: initialized actual status, never inferred from a PID/state file
 * @config: optional owned config output, NULL on any failure or EMPTY state
 * Return: Zero or -1/errno. A generation change fails without hidden retry.
 */
int rns_admin_query(int fd, struct rns_setup *reply, struct rns_config **config)
{
	struct rns_setup query = { .action = RNS_SETUP_QUERY };
	struct rns_config *copy;
	uint32_t bytes;
	int ret;

	*reply = query;
	if (config)
		*config = NULL;
	if (ioctl(fd, RNS_SETUP, &query))
		return -1;
	if (query.response_valid != 1) {
		errno = EPROTO;
		return -1;
	}
	*reply = query;
	if (!config || !query.config_bytes)
		return 0;
	bytes = query.config_bytes;
	if (bytes < sizeof(*copy) || bytes > RNS_CONFIG_MAX_BYTES) {
		errno = EPROTO;
		return -1;
	}
	copy = calloc(1, bytes);
	if (!copy)
		return -1;
	query = (struct rns_setup) {
		.action = RNS_SETUP_QUERY, .expected_generation = query.generation_out,
		.config_ptr = (uintptr_t)copy, .config_bytes = bytes,
	};
	ret = ioctl(fd, RNS_SETUP, &query);

	if (ret || query.response_valid != 1 ||
	    query.config_bytes != bytes || copy->bytes != bytes) {
		int error = ret ? errno : EPROTO;

		free(copy);
		errno = error;
		return -1;
	}
	*reply = query;
	*config = copy;
	return 0;
}
