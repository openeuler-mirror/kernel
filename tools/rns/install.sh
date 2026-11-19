#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
set -eu
test "$#" -eq 2
bundle=$(realpath "$1")
dest=$2
identity=$(sed -n 's/^build_id=//p' "$bundle/manifest")
manifest=$(sha256sum "$bundle/manifest" | cut -c1-64)
version="$identity-$manifest"
base="$dest/usr/lib/rns"
# Provision the default device group on live installs, never when staging.
if { test -z "$dest" || test "$dest" = /; } && ! getent group rns >/dev/null; then
    groupadd --system rns
fi
install -d -m 0755 "$base/versions/$version" "$dest/usr/sbin" \
    "$dest/usr/include" "$dest/usr/lib" "$dest/usr/lib/systemd/system" \
    "$dest/etc/rns"
install_bundle()
{
    for name in rnsctl rnsd rns-probe rns-shutdown; do
        install -m 0755 "$bundle/$name" "$1/$name"
    done
    for name in rns.ko rns.bpf.o librns.a librns.so rns_api.h rns.conf rns.service manifest; do
        install -m 0644 "$bundle/$name" "$1/$name"
    done
}

stage=$(mktemp -d "$base/.install-XXXXXXXX")
cleanup()
{
    if { test -e "$stage/previous" || test -L "$stage/previous"; } &&
       ! { test -e "$base/current" || test -L "$base/current"; }; then
        if ! mv -T -- "$stage/previous" "$base/current"; then
            echo "Could not restore current; previous entry is at $stage/previous" >&2
            return
        fi
    fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

install -d -m 0755 "$stage/current"
install_bundle "$stage/current"
install_bundle "$base/versions/$version"
install -m 0755 "$bundle/rnsctl" "$dest/usr/sbin/rnsctl"
install -m 0755 "$bundle/rns-shutdown" "$dest/usr/sbin/rns-shutdown"
install -m 0644 "$bundle/rns_api.h" "$dest/usr/include/rns_api.h"
install -m 0644 "$bundle/rns_api.h" "$dest/usr/include/agentns.h"
install -m 0644 "$bundle/librns.a" "$dest/usr/lib/librns.a"
install -m 0755 "$bundle/librns.so" "$dest/usr/lib/librns.so"
install -m 0644 "$bundle/rns.service" "$dest/usr/lib/systemd/system/rns.service"
if test ! -e "$dest/etc/rns/rns.conf"; then
    install -m 0600 "$bundle/rns.conf" "$dest/etc/rns/rns.conf"
fi
install -d -m 0700 "$dest/var/lib/rns"

# The runtime opens every component with O_NOFOLLOW. Publish a real directory,
# not a link, and keep the old entry until the prepared directory is in place.
if test -e "$base/current" || test -L "$base/current"; then
    mv -T -- "$base/current" "$stage/previous"
fi
mv -T -- "$stage/current" "$base/current"
