// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "rns.h"

#define KSFT_PASS 0
#define KSFT_FAIL 1
#define KSFT_SKIP 4

static int expect_e2big(int fd, unsigned long command, void *request,
			const char *name, unsigned int test)
{
	errno = 0;
	if (ioctl(fd, command, request) == -1 && errno == E2BIG) {
		printf("ok %u - %s rejected before allocation\n", test, name);
		return 0;
	}

	printf("not ok %u - %s: expected E2BIG, got errno=%d (%s)\n",
	       test, name, errno, strerror(errno));
	return 1;
}

int main(void)
{
	struct rns_save_and_stop stop = {
		.action = RNS_STOP_QUERY,
		.generation = 1,
		.areas_ptr = (uintptr_t)&stop,
		.areas_cap = 0x10000000U,
	};
	struct rns_restore restore = {
		.request_id = { 1, 0 },
		.killed_buf_ptr = (uintptr_t)&restore,
		.killed_buf_cap = 0x10000000U,
		.action = RNS_RESTORE_QUERY,
	};
	int fd, failed = 0;

	fd = open(RNS_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		printf("1..0 # SKIP cannot open %s: %s\n", RNS_DEV_PATH,
		       strerror(errno));
		return KSFT_SKIP;
	}

	printf("TAP version 13\n1..2\n");
	failed += expect_e2big(fd, RNS_SAVE_AND_STOP, &stop,
			      "oversized stop areas_cap", 1);
	failed += expect_e2big(fd, RNS_RESTORE, &restore,
			      "oversized restore killed_buf_cap", 2);
	close(fd);

	return failed ? KSFT_FAIL : KSFT_PASS;
}
