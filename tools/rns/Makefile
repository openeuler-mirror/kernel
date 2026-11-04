# SPDX-License-Identifier: GPL-2.0
KSRC := $(abspath ../..)
KDIR ?= $(KSRC)
OUTPUT ?= $(CURDIR)/build
DESTDIR ?=
RNS_HEADERS := $(KSRC)/fs/rns/include
RNS_KERNEL_HEADERS := $(abspath $(OUTPUT))/headers/include
RNS_ARM64 := $(shell grep -c '^CONFIG_ARM64=y' "$(KDIR)/.config")
RNS_ARCH := $(if $(filter 1,$(RNS_ARM64)),arm64,x86)

.PHONY: all headers bpf runtime bundle install
all: bpf runtime
headers:
	$(MAKE) -C "$(abspath $(KDIR))" ARCH=$(RNS_ARCH) headers_install \
		INSTALL_HDR_PATH="$(abspath $(OUTPUT))/headers"
bpf: headers
	$(MAKE) -C bpf KDIR="$(abspath $(KDIR))" \
		OUTPUT="$(abspath $(OUTPUT))/bpf" RNS_HEADERS="$(RNS_HEADERS)" \
		RNS_KERNEL_HEADERS="$(RNS_KERNEL_HEADERS)"
runtime: headers
	$(MAKE) -C runtime KDIR="$(abspath $(KDIR))" \
		OUTPUT="$(abspath $(OUTPUT))/runtime" RNS_HEADERS="$(RNS_HEADERS)" \
		RNS_KERNEL_HEADERS="$(RNS_KERNEL_HEADERS)"
bundle: all
	python3 build_bundle.py "$(KSRC)" "$(abspath $(KDIR))" "$(abspath $(OUTPUT))" \
		"$(abspath $(OUTPUT))/runtime" "$(abspath $(OUTPUT))/bpf"
install: bundle
	sh install.sh "$(abspath $(OUTPUT))/bundle" "$(DESTDIR)"
