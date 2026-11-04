# SPDX-License-Identifier: GPL-2.0
RNS_HEADERS ?= $(abspath ../../../fs/rns/include)
RNS_KERNEL_HEADERS ?= $(KDIR)/usr/include
OUTPUT ?= ../build/librns
CC ?= cc
AR ?= ar
prefix ?= /usr/local
libdir ?= $(prefix)/lib
includedir ?= $(prefix)/include
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11
CPPFLAGS += -Iinclude -I$(RNS_HEADERS) -I$(RNS_KERNEL_HEADERS)
OBJECTS := $(OUTPUT)/rns_api.o $(OUTPUT)/mountinfo.o

.PHONY: all install clean
all: $(OUTPUT)/librns.a $(OUTPUT)/librns.so

$(OUTPUT):
	mkdir -p $@

$(OUTPUT)/%.o: src/%.c include/rns_api.h src/mountinfo.h $(RNS_HEADERS)/rns.h | $(OUTPUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -fvisibility=hidden -pthread -c $< -o $@

$(OUTPUT)/librns.a: $(OBJECTS)
	$(AR) rcs $@ $^

$(OUTPUT)/librns.so: $(OBJECTS)
	$(CC) -shared -Wl,-soname,librns.so -Wl,-z,defs $^ -pthread -o $@

install: all
	install -d $(DESTDIR)$(libdir) $(DESTDIR)$(includedir)
	install -m 0644 include/rns_api.h $(DESTDIR)$(includedir)/rns_api.h
	install -m 0644 $(OUTPUT)/librns.a $(DESTDIR)$(libdir)/librns.a
	install -m 0755 $(OUTPUT)/librns.so $(DESTDIR)$(libdir)/librns.so

clean:
	rm -f $(OBJECTS) $(OUTPUT)/librns.a $(OUTPUT)/librns.so
