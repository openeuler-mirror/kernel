// SPDX-License-Identifier: GPL-2.0
#include <argp.h>
#include <bpf/bpf.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdint.h>
#include <inttypes.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t  u8;

#include "cache_ext_simple_fifo.bpf.skel.h"

int main(int argc, char **argv)
{
	struct cache_ext_simple_fifo *skel = NULL;
	struct bpf_link *link = NULL;
	int ret = 1;

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);


	skel = cache_ext_simple_fifo__open();
	if (!skel) {
		perror("Failed to open BPF skeleton");
		goto cleanup;
	}

	if (cache_ext_simple_fifo__load(skel)) {
		perror("Failed to load BPF skeleton");
		goto cleanup;
	}

	link = bpf_map__attach_struct_ops(skel->maps.simple_fifo_ops);
	if (link == NULL) {
		perror("Failed to attach cache_ext_ops to cgroup");
		goto cleanup;
	}

	system("sleep infinity");
	ret = 0;
cleanup:
	bpf_link__destroy(link);
	return ret;
}
