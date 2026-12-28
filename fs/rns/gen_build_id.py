#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Compute the module/bundle identity from their fixed source directories."""
import hashlib
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve()
folders = ('fs/rns', 'fs/rns/include', 'tools/rns',
           'tools/rns/bpf', 'tools/rns/lib', 'tools/rns/lib/include',
           'tools/rns/lib/src', 'tools/rns/runtime', 'tools/rns/deploy')
suffixes = {'.c', '.h', '.py', '.sh', '.conf', '.service'}
build_files = {'Kconfig', 'Makefile', 'rns-shutdown'}
generated = {'rns_runtime_hooks.h', 'vmlinux.h'}
sources = []
for folder in folders:
    for path in (root / folder).iterdir():
        if (not path.is_file() or path.name in generated or
                path.name.endswith('.mod.c')):
            continue
        if path.suffix in suffixes or path.name in build_files:
            sources.append(path.relative_to(root).as_posix())
result = hashlib.sha256()
for name in sorted(sources):
    value = hashlib.sha256((root / name).read_bytes()).hexdigest()
    result.update((value + '  ' + name + '\n').encode())
print(result.hexdigest())
