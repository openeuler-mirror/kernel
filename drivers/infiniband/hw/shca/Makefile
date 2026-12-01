# SPDX-License-Identifier: GPL-2.0
obj-$(CONFIG_INFINIBAND_SHCA) += shca_compat.o
obj-$(CONFIG_INFINIBAND_SHCA) += shca_auxiliary.o
obj-$(CONFIG_INFINIBAND_SHCA) += shca_core.o
obj-$(CONFIG_INFINIBAND_SHCA) += shca_ib.o

shca_compat-y    := $(patsubst $(srctree)/$(src)/compat/%.c,compat/%.o,$(wildcard $(srctree)/$(src)/compat/*.c))
shca_auxiliary-y := $(patsubst $(srctree)/$(src)/auxiliary/%.c,auxiliary/%.o,$(wildcard $(srctree)/$(src)/auxiliary/*.c))
shca_core-y      := $(patsubst $(srctree)/$(src)/core/%.c,core/%.o,$(wildcard $(srctree)/$(src)/core/*.c))
shca_ib-y        := $(patsubst $(srctree)/$(src)/ib/%.c,ib/%.o,$(wildcard $(srctree)/$(src)/ib/*.c))

# Generate the private AMD IOMMU header from this kernel source tree.
# Make it a prerequisite of all SHCA objects for parallel builds.
shca_iommu_header := $(obj)/core/amd_iommu_types.h

targets += core/amd_iommu_types.h

quiet_cmd_shca_iommu_header = COPY    $@
cmd_shca_iommu_header = cp $< $@

$(shca_iommu_header): $(srctree)/drivers/iommu/amd/amd_iommu_types.h FORCE
	$(call if_changed,shca_iommu_header)

$(addprefix $(obj)/,$(shca_compat-y) $(shca_auxiliary-y) $(shca_core-y) $(shca_ib-y)): $(shca_iommu_header)

ccflags-y += -I$(obj)/core

ccflags-y += -I$(src)/include
ccflags-y += -I$(src)/include/linux
ccflags-y += -I$(src)/include/rdma
ccflags-y += -I$(src)/include/csv
ccflags-y += -I$(src)/include/ibmad
ccflags-y += -I$(src)/include/uapi
ccflags-y += -I$(src)/core
ccflags-y += -Wall
ccflags-y += -Wno-unused-parameter -Wno-missing-field-initializers
ccflags-y += -Wno-implicit-fallthrough -Wno-missing-prototypes
ccflags-y += -Wno-missing-declarations -Wno-type-limits
ccflags-y += -DSHCA_SUPPORT_IOMMU_DTE
