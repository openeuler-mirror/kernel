# SPDX-License-Identifier: GPL-2.0
obj-$(CONFIG_RNS) += rns.o
rns-y := rns_main.o rns_tcc.o rns_capture.o rns_path.o rns_budget.o
rns-y += rns_cr.o rns_persist.o rns_runtime.o

PYTHON3 ?= python3
ccflags-y += -I$(srctree)/$(src)/include -I$(obj)
CFLAGS_rns_path.o += -I$(srctree)/fs
rns-build-id := $(shell $(PYTHON3) $(srctree)/$(src)/gen_build_id.py $(srctree))
ccflags-y += -DRNS_BUILD_ID=\"$(rns-build-id)\"

targets += rns_runtime_hooks.h
quiet_cmd_rns_hooks = GEN     $@
      cmd_rns_hooks = $(PYTHON3) $(srctree)/$(src)/gen_runtime_hooks.py \
                     $(srctree)/tools/rns/bpf/rns.bpf.c $@

$(obj)/rns_runtime_hooks.h: $(src)/gen_runtime_hooks.py \
        $(srctree)/tools/rns/bpf/rns.bpf.c FORCE
	$(call if_changed,rns_hooks)
$(obj)/rns_runtime.o: $(obj)/rns_runtime_hooks.h
