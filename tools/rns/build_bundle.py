#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Publish a complete bundle after its build succeeds."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

source, kernel, output, runtime, bpf = map(Path, sys.argv[1:])
output.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='.bundle-', dir=output) as temporary:
    staged = Path(temporary) / 'bundle'
    subprocess.run(['sh', str(source / 'tools/rns/package.sh'),
                    str(source), str(kernel), str(staged), str(runtime),
                    str(bpf)], check=True)
    current = output / 'bundle'
    if current.exists():
        shutil.rmtree(current)
    shutil.move(str(staged), str(current))
