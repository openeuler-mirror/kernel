/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __LINUX_IMA_CCA_H
#define __LINUX_IMA_CCA_H

#define IMA_CCA_DEFAULT_PCR	4

struct ima_rot;
struct ima_digest_data;
struct tpm_digest;

int ima_cca_init(struct ima_rot *rot);
int ima_cca_extend(struct tpm_digest *digests, const void *args);
int ima_calc_cca_boot_aggregate(struct ima_digest_data *hash);

#endif /* __LINUX_IMA_CCA_H */
