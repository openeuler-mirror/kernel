# SPDX-License-Identifier: GPL-2.0
RNS_HEADERS ?= $(abspath ../../../fs/rns/include)
RNS_KERNEL_HEADERS ?= $(KDIR)/usr/include
CC ?= cc
PYTHON ?= python3
PKG_CONFIG ?= pkg-config
OUTPUT ?= ../build/runtime
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11
CPPFLAGS += -I$(RNS_HEADERS) -I$(RNS_KERNEL_HEADERS) -I../lib/include -I$(OUTPUT)
BPF_FLAGS := $(shell $(PKG_CONFIG) --cflags libbpf)
BPF_LIBS := $(shell $(PKG_CONFIG) --libs libbpf)
COMMON := $(OUTPUT)/config.o $(OUTPUT)/control.o $(OUTPUT)/platform.o

.PHONY: all
all: $(OUTPUT)/rnsctl $(OUTPUT)/rnsd $(OUTPUT)/rns-probe

$(OUTPUT):
	mkdir -p "$@"

$(OUTPUT)/rns_runtime_hooks.h: ../bpf/rns.bpf.c \
		../../../fs/rns/gen_runtime_hooks.py | $(OUTPUT)
	$(PYTHON) ../../../fs/rns/gen_runtime_hooks.py $< $@

$(OUTPUT)/%.o: %.c config.h control.h platform.h util.h $(RNS_HEADERS)/rns.h | $(OUTPUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(BPF_FLAGS) -c $< -o $@

$(OUTPUT)/rnsd.o: $(OUTPUT)/rns_runtime_hooks.h
$(OUTPUT)/rnsctl.o $(OUTPUT)/probe.o: ../lib/include/rns_api.h

$(OUTPUT)/rnsctl: $(OUTPUT)/rnsctl.o $(COMMON) $(OUTPUT)/sdk/librns.a
	$(CC) $(CFLAGS) $^ -pthread -o $@

$(OUTPUT)/rnsd: $(OUTPUT)/rnsd.o $(COMMON)
	$(CC) $(CFLAGS) $^ $(BPF_LIBS) -o $@

$(OUTPUT)/sdk/librns.a: ../lib/src/rns_api.c ../lib/src/mountinfo.c \
		../lib/src/mountinfo.h ../lib/include/rns_api.h $(RNS_HEADERS)/rns.h
	$(MAKE) -C ../lib RNS_HEADERS="$(RNS_HEADERS)" OUTPUT="$(abspath $(OUTPUT))/sdk" all

$(OUTPUT)/rns-probe: $(OUTPUT)/probe.o $(OUTPUT)/sdk/librns.a
	$(CC) $(CFLAGS) $^ -pthread -o $@
