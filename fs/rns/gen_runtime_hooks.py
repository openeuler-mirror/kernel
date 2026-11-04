#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate the complete runtime hook contract from the fixed M3 BPF source."""
import json
from pathlib import Path
import re
import sys


def generate(text):
    rows = re.findall(r'SEC\("([^"\n]+)"\)\s*int BPF_PROG\((\w+)', text)
    if len(rows) != len(re.findall(r'^SEC\(', text, re.M)) or not rows:
        raise ValueError('unrecognized mandatory BPF program declaration')
    types = {'fentry': 'BPF_TRACE_FENTRY', 'fexit': 'BPF_TRACE_FEXIT',
             'fmod_ret': 'BPF_MODIFY_RETURN',
             'lsm': 'BPF_LSM_MAC', 'lsm.s': 'BPF_LSM_MAC'}
    output = ['/* SPDX-License-Identifier: GPL-2.0 */',
              '/* Generated from the complete M3 program set. */',
              '#ifndef RNS_RUNTIME_HOOKS_H', '#define RNS_RUNTIME_HOOKS_H',
              '#define RNS_REQUIRED_HOOKS(X) \\']
    for index, (section, name) in enumerate(rows):
        kind, target = section.split('/', 1)
        if kind not in types:
            raise ValueError('unsupported mandatory section: ' + section)
        native = 'bpf_lsm_' + target if kind.startswith('lsm') else target
        suffix = ' \\' if index + 1 < len(rows) else ''
        output.append('\tX(' + ', '.join((json.dumps(name), json.dumps(native),
                      types[kind], '1' if kind == 'lsm.s' else '0')) + ')' + suffix)
    output += ['#endif', '']
    return '\n'.join(output)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: gen_runtime_hooks.py BPF_SOURCE OUTPUT')
    output = generate(Path(sys.argv[1]).read_text())
    destination = Path(sys.argv[2])
    if not destination.exists() or destination.read_text() != output:
        destination.write_text(output)
