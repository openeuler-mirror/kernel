/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _MAD_INTERNAL_H_
#define _MAD_INTERNAL_H_

#define MAX_CLASS 256

struct ibmad_port {
	int port_id;
	int class_agents[MAX_CLASS];
	int timeout, retries;
	uint64_t smp_mkey;
};

extern struct ibmad_port *ibmp;
extern int madrpc_timeout;
extern int madrpc_retries;

#endif
