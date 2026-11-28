// SPDX-License-Identifier: GPL-2.0-only
/* Arm CCA Realm measurements as an IMA root of trust. */

#include <linux/mm.h>
#include <asm/rsi.h>

#include "ima.h"
#include "ima_cca.h"

static struct tpm_bank_info ima_cca_bank;

int ima_cca_init(struct ima_rot *rot)
{
	struct realm_config *config;
	unsigned long status, algorithm;

	if (!is_realm_world())
		return -ENODEV;

	/* RSI_REALM_CONFIG requires a physically contiguous, 4K-aligned page. */
	config = (struct realm_config *)get_zeroed_page(GFP_KERNEL);
	if (!config)
		return -ENOMEM;

	status = rsi_get_realm_config(config);
	algorithm = config->hash_algo;
	free_page((unsigned long)config);
	if (status != RSI_SUCCESS) {
		pr_err("CCA: failed to read Realm configuration (%lu)\n", status);
		return -EIO;
	}

	switch (algorithm) {
	case RSI_REALM_HASH_SHA256:
		ima_cca_bank.crypto_id = HASH_ALGO_SHA256;
		ima_cca_bank.alg_id = TPM_ALG_SHA256;
		break;
	case RSI_REALM_HASH_SHA512:
		ima_cca_bank.crypto_id = HASH_ALGO_SHA512;
		ima_cca_bank.alg_id = TPM_ALG_SHA512;
		break;
	default:
		pr_err("CCA: unsupported Realm hash algorithm %lu\n", algorithm);
		return -EINVAL;
	}

	ima_cca_bank.digest_size = hash_digest_size[ima_cca_bank.crypto_id];
	rot->nr_allocated_banks = 1;
	rot->allocated_banks = &ima_cca_bank;
	return 0;
}

int ima_calc_cca_boot_aggregate(struct ima_digest_data *hash)
{
	unsigned long status;

	hash->algo = ima_cca_bank.crypto_id;
	hash->length = ima_cca_bank.digest_size;
	status = rsi_measurement_read(0, hash->digest, hash->length);
	if (status != RSI_SUCCESS) {
		pr_err("CCA: failed to read RIM (%lu)\n", status);
		return -EIO;
	}

	return 0;
}

int ima_cca_extend(struct tpm_digest *digests, const void *args)
{
	unsigned long status;
	int pcr;

	if (!digests || !args)
		return -EINVAL;

	pcr = *(const int *)args;
	if (pcr < 1 || pcr > IMA_CCA_DEFAULT_PCR ||
	    digests[0].alg_id != ima_cca_bank.alg_id)
		return -EINVAL;

	/* Bank 0 uses the Realm algorithm, even if ima_hash= differs. */
	status = rsi_measurement_extend(pcr, digests[0].digest,
					ima_cca_bank.digest_size);
	if (status != RSI_SUCCESS) {
		pr_err_ratelimited("CCA: failed to extend measurement %d (%lu)\n",
				   pcr, status);
		return -EIO;
	}

	return 0;
}
