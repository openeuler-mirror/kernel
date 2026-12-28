# SPDX-License-Identifier: GPL-2.0
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -g -ggdb -fno-omit-frame-pointer
UAPI_DIR ?= $(abspath ../../../include/uapi)
CPPFLAGS += -I. -I.. -I$(UAPI_DIR)

P2P_UAPI_H := $(UAPI_DIR)/linux/p2p_dev_uapi.h

UAPI_MAJOR := $(shell awk '/^#define P2P_UAPI_VERSION_MAJOR/{print $$3+0}' $(P2P_UAPI_H))
UAPI_MINOR := $(shell awk '/^#define P2P_UAPI_VERSION_MINOR/{print $$3+0}' $(P2P_UAPI_H))
LIB_VERSION := $(UAPI_MAJOR).$(UAPI_MINOR)
NDS_LIB := libnds.so.$(LIB_VERSION)
NDS_SONAME := libnds.so.$(LIB_VERSION)

NDS_SRCS := nds_api.c
NDS_OBJS := $(NDS_SRCS:.c=.o)
NDS_DEPS := $(addprefix .,$(NDS_OBJS:.o=.d))

.PHONY: all binding clean

all: $(NDS_LIB)

binding:
	python3 setup.py build_ext --inplace

$(NDS_LIB): $(NDS_OBJS) $(P2P_UAPI_H)
	$(CC) -shared -Wl,-soname,$(NDS_SONAME) -o $@ $(NDS_OBJS) -lpthread
	ln -sf libnds.so.$(LIB_VERSION) libnds.so

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -MMD -MP -MT $@ -MF .$*.d -c -o $@ $<

-include $(NDS_DEPS)

clean:
	rm -f libnds.so libnds.so.* $(NDS_OBJS) $(NDS_DEPS)
