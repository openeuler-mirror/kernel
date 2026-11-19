# SPDX-License-Identifier: GPL-2.0
RNS_HEADERS ?= ../../../fs/rns/include
CC ?= gcc
CFLAGS += -O2 -Wall -Wextra -Werror -I$(RNS_HEADERS)

.PHONY: all clean
all: rns_report_caps

rns_report_caps: rns_report_caps.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	$(RM) rns_report_caps
