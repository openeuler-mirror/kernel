/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2026.
 * ARM64 extensions for KVM virtual machines and vCPUs.
 */
#ifndef __ASM_KVM_EXTEND_H
#define __ASM_KVM_EXTEND_H

#include <linux/kvm_host.h>

/*
 * Use kvm_to_extend() and vcpu_to_extend() only on live VM and vCPU
 * objects allocated by KVM on the host. Each row is one allocation.
 *
 * VHE, nVHE and pKVM host:
 *
 *   [ struct kvm      ][ pad ][ struct extend_kvm      ]
 *   [ struct kvm_vcpu ][ pad ][ struct extend_kvm_vcpu ]
 *
 * PVM host:
 *
 *   [ struct kvm      ][ PVM state ][ pad ][ struct extend_kvm      ]
 *   [ struct kvm_vcpu ][ PVM state ][ pad ][ struct extend_kvm_vcpu ]
 *   ^                                      ^
 *   kvm or vcpu                            start of the extension
 *
 * On PVM, the first two blocks form struct kvm_pvm or struct kvm_pvm_vcpu.
 * At KVM init, the host sets each offset to skip the complete object and
 * any padding needed to align the extension.
 *
 * When embedding struct kvm or struct kvm_vcpu in a new host type:
 *   - Keep the base member at offset zero and check it with static_assert().
 *   - Use the size of the enclosing type in kvm_arm_init_extend() so that
 *     extension writes cannot overwrite private fields.
 *   - Ensure the VM allocator or vCPU cache provides enough space and
 *     alignment for both the enclosing type and its extension.
 *
 * All host VMs share one extension offset, and all host vCPUs share
 * another. Two VM or two vCPU layouts requiring different offsets cannot
 * coexist on the same host.
 *
 * The accessors are unavailable in nVHE hypervisor code. In particular,
 * pKVM's private EL2 copies (struct pkvm_hyp_vm and struct pkvm_hyp_vcpu)
 * have no extension. Neither do standalone copies of the base structs.
 */

/* ARM64-specific fields in struct extend_kvm */
struct extend_kvm_arch {
};

/* ARM64-specific fields in struct extend_kvm_vcpu */
struct extend_kvm_vcpu_arch {
};

/* Per-VM extension */
struct extend_kvm {
	struct extend_kvm_arch arch;
};

/* Per-vCPU extension */
struct extend_kvm_vcpu {
	struct extend_kvm_vcpu_arch arch;
};

#ifndef __KVM_NVHE_HYPERVISOR__
extern size_t kvm_arm_vm_ext_offset;
extern size_t kvm_arm_vcpu_ext_offset;

static inline struct extend_kvm *kvm_to_extend(struct kvm *kvm)
{
	return (void *)kvm + kvm_arm_vm_ext_offset;
}

static inline struct extend_kvm_vcpu *vcpu_to_extend(struct kvm_vcpu *vcpu)
{
	return (void *)vcpu + kvm_arm_vcpu_ext_offset;
}
#endif /* !__KVM_NVHE_HYPERVISOR__ */

#endif /* __ASM_KVM_EXTEND_H */
