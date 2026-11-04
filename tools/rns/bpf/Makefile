# SPDX-License-Identifier: GPL-2.0
RNS_HEADERS ?= $(abspath ../../../fs/rns/include)
RNS_KERNEL_HEADERS ?= $(KDIR)/usr/include
BPF_CLANG ?= clang
BPFTOOL ?= bpftool
OUTPUT ?= ../build/bpf
VMLINUX ?= $(KDIR)/vmlinux
BPF_CFLAGS ?= -O2 -g -Wall -Werror -target bpf -mcpu=v3
ifeq ($(shell test -n "$(KDIR)" && grep -c '^CONFIG_ARM64=y' "$(KDIR)/.config"),1)
BPF_ARCH := arm64
else ifeq ($(shell test -n "$(KDIR)" && grep -c '^CONFIG_X86_64=y' "$(KDIR)/.config"),1)
BPF_ARCH := x86
else
$(error A complete x86_64 or ARM64 KDIR is required)
endif
BPF_CFLAGS += -I$(RNS_HEADERS) -I$(RNS_KERNEL_HEADERS)
BPF_CFLAGS += -D__TARGET_ARCH_$(BPF_ARCH)
BPF_MULTIARCH := $(shell $(CC) -print-multiarch 2>/dev/null)
ifneq ($(strip $(BPF_MULTIARCH)),)
BPF_CFLAGS += -I/usr/include/$(BPF_MULTIARCH)
endif

.PHONY: all
all: $(OUTPUT)/rns.bpf.o

$(OUTPUT):
	mkdir -p "$@"

$(OUTPUT)/vmlinux.h: $(VMLINUX) | $(OUTPUT)
	$(BPFTOOL) btf dump file "$<" format c > "$@.tmp"
	mv "$@.tmp" "$@"

$(OUTPUT)/rns.bpf.o: rns.bpf.c rns_attribution.bpf.h $(RNS_HEADERS)/rns_kfuncs.h $(RNS_HEADERS)/rns_bpf.h \
		$(OUTPUT)/vmlinux.h | $(OUTPUT)
	$(BPF_CLANG) $(BPF_CFLAGS) -I"$(OUTPUT)" -I. -c "$<" -o "$@.tmp"
	mv "$@.tmp" "$@"
