#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
# Build-stage operation, never called by rnsctl or rnsd.
set -eu
if [ "$#" -ne 5 ]; then
    echo 'usage: package.sh SOURCE KERNEL OUTPUT RUNTIME_OUTPUT BPF_OUTPUT' >&2
    exit 2
fi
source_dir=$(realpath "$1")
kernel_dir=$(realpath "$2")
output=$3
runtime_dir=$(realpath "$4")
bpf_dir=$(realpath "$5")
test ! -e "$output"
mkdir -m 0755 "$output"
output=$(realpath "$output")
for file in rnsctl rnsd rns-probe; do
    install -m 0755 "$runtime_dir/$file" "$output/$file"
done
install -m 0644 "$kernel_dir/fs/rns/rns.ko" "$output/rns.ko"
install -m 0644 "$bpf_dir/rns.bpf.o" "$output/rns.bpf.o"
for file in librns.a librns.so; do
    install -m 0644 "$runtime_dir/sdk/$file" "$output/$file"
done
install -m 0644 "$source_dir/tools/rns/lib/include/rns_api.h" "$output/rns_api.h"
install -m 0644 "$source_dir/tools/rns/deploy/rns.conf" "$output/rns.conf"
install -m 0644 "$source_dir/tools/rns/deploy/rns.service" "$output/rns.service"
install -m 0755 "$source_dir/tools/rns/deploy/rns-shutdown" "$output/rns-shutdown"
release=$(cat "$kernel_dir/include/config/kernel.release")
if grep -q '^CONFIG_ARM64=y$' "$kernel_dir/.config"; then
    machine=aarch64
    if grep -q '^CONFIG_ARM64_64K_PAGES=y$' "$kernel_dir/.config"; then
        page_size=65536
    elif grep -q '^CONFIG_ARM64_16K_PAGES=y$' "$kernel_dir/.config"; then
        page_size=16384
    else
        page_size=4096
    fi
    object_copy=aarch64-linux-gnu-objcopy
    if ! command -v "$object_copy" >/dev/null 2>&1; then object_copy=objcopy; fi
elif grep -q '^CONFIG_X86_64=y$' "$kernel_dir/.config"; then
    machine=x86_64
    page_size=4096
    object_copy=objcopy
else
    echo 'unsupported target architecture' >&2
    exit 1
fi
# Without an output file objcopy rewrites its input; the kernel tree stays read-only.
"$object_copy" --dump-section ".BTF=$output/kernel.btf" "$kernel_dir/vmlinux" /dev/null
btf_sha=$(sha256sum "$output/kernel.btf" | cut -c1-64)
rm "$output/kernel.btf"
build_id=$(python3 "$source_dir/fs/rns/gen_build_id.py" "$source_dir")
# modinfo queries the actual built ko; metadata cannot manufacture its identity.
test "$(modinfo -F version "$output/rns.ko")" = "$build_id"
{
    printf 'format=1\nrelease=%s\nmachine=%s\npage_size=%s\nbuild_id=%s\nbtf_sha256=%s\n' \
        "$release" "$machine" "$page_size" "$build_id" "$btf_sha"
    for file in rns.ko rns.bpf.o rnsctl rnsd rns-probe librns.a librns.so; do
        printf 'sha256.%s=%s\n' "$file" "$(sha256sum "$output/$file" | cut -c1-64)"
    done
} > "$output/manifest"
chmod 0644 "$output/manifest"
