/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __ASM_REALM_UB_H
#define __ASM_REALM_UB_H

#include <linux/types.h>

struct device;
struct ub_entity;
struct msi_desc;
struct msi_msg;

#ifdef CONFIG_HISI_CCADA_GUEST
void ccada_ub_setup_controller(struct device *dev);
int ccada_ub_share_queue(struct device *dev, void **addr, size_t size,
			 dma_addr_t *dma_addr);
int ccada_ub_unshare_queue(struct device *dev, void *addr, size_t size,
			   dma_addr_t *dma_addr);
#else
static inline void ccada_ub_setup_controller(struct device *dev) {}
static inline int ccada_ub_share_queue(struct device *dev, void **addr,
				       size_t size, dma_addr_t *dma_addr)
{
	return 0;
}
static inline int ccada_ub_unshare_queue(struct device *dev, void *addr,
				       size_t size, dma_addr_t *dma_addr)
{
	return 0;
}
#endif

#ifdef CONFIG_HISI_CCA_UB
void rme_ub_dev_fix_msi_address(struct msi_desc *desc, struct msi_msg *msg);
#else
static inline void rme_ub_dev_fix_msi_address(struct msi_desc *desc,
					    struct msi_msg *msg) {}
#endif

#endif /* __ASM_REALM_UB_H */
