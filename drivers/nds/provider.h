/* SPDX-License-Identifier: GPL-2.0 */
#ifndef P2P_PROVIDER_H_
#define P2P_PROVIDER_H_

#include <linux/types.h>

struct dev_pagemap;
struct pci_dev;

/* One provider: the PCI device whose HBM BAR is a PCI P2PDMA provider. */
struct p2p_provider {
	struct pci_dev *pdev;
	/* HBM window [start, end) in CPU physical address space. */
	u64 start;
	u64 end;
	/* Set once the window has struct pages for I/O. */
	bool ready;
	/* XDS-owned BAR mapping. */
	struct dev_pagemap *pgmap;
};

#define P2P_MAX_DEVS 32U

int p2p_providers_init(void);
void p2p_providers_exit(void);

/* Find the provider whose HBM window contains all of [@pa, @pa + @len). */
struct p2p_provider *p2p_provider_find(u64 pa, u64 len);

/* Make the HBM window a P2PDMA provider. Idempotent; may sleep. */
int p2p_provider_prepare(struct p2p_provider *provider);

static inline bool p2p_provider_contains(const struct p2p_provider *provider,
					 u64 pa, u64 len)
{
	return pa >= provider->start && pa < provider->end &&
	       len <= provider->end - pa;
}

#endif
