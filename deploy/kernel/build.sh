#!/bin/sh
# Builds the Burrow guest kernel, or resolves its configuration.
#
#   build.sh SOURCE OUT       build the kernel image into OUT
#   build.sh --config SOURCE  write configs/<arch>.config
#
# SOURCE is the cloud-hypervisor/linux release tarball, checksummed by the
# caller. The build uses the resolved configuration in configs/<arch>.config
# as committed, and fails if the source resolves it to anything else, so a
# new Kconfig symbol is reviewed in a refresh rather than defaulted silently.
# A refresh starts from the tree's ch_defconfig, merges the fragments here
# (guest.config, netfilter.config, display.config and the architecture's own,
# <arch>.config) and fails if any option a fragment sets is missing from the
# result.
#
# ARCH (x86_64 or aarch64) defaults to the machine's. Another architecture
# builds with the ${ARCH}-linux-gnu- cross compiler.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mode=build
if [ "$1" = --config ]; then
  mode=config
  shift
fi
src=$1
arch=${ARCH:-$(uname -m)}
unset ARCH
case "$arch" in
  x86_64) karch=x86; image=vmlinux ;;
  aarch64) karch=arm64; image=arch/arm64/boot/Image ;;
  *) echo "unsupported arch: $arch" >&2; exit 1 ;;
esac
if [ "$arch" != "$(uname -m)" ]; then
  export CROSS_COMPILE="$arch-linux-gnu-"
fi
fragments="$here/guest.config $here/netfilter.config $here/display.config $here/$arch.config"
config="$here/configs/$arch.config"
export KBUILD_BUILD_USER=burrow KBUILD_BUILD_HOST=burrow KBUILD_BUILD_TIMESTAMP="1970-01-01 00:00:00 UTC"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/linux"
tar -xzf "$src" -C "$work/linux" --strip-components=1
cd "$work/linux"
kmake() { make ARCH="$karch" "$@"; }
resolved() { grep -v '^CONFIG_CC_VERSION_TEXT=' "$1"; }

if [ "$mode" = config ]; then
  kmake ch_defconfig
  # shellcheck disable=SC2086
  scripts/kconfig/merge_config.sh -m .config $fragments
  kmake olddefconfig
  # shellcheck disable=SC2086
  missing=$(grep -h '^CONFIG_' $fragments | while read -r line; do
    grep -qxF "$line" .config || echo "$line"
  done)
  if [ -n "$missing" ]; then
    echo "options the fragments set that $arch does not resolve to:" >&2
    echo "$missing" >&2
    exit 1
  fi
  mkdir -p "$here/configs"
  cp .config "$config"
  exit 0
fi

out=$2
cp "$config" .config
kmake olddefconfig
resolved "$config" > "$work/committed"
resolved .config > "$work/resolved"
if ! cmp -s "$work/committed" "$work/resolved"; then
  diff -u "$work/committed" "$work/resolved" >&2 || true
  echo "configs/$arch.config does not resolve unchanged; run deploy/kernel/refresh.sh" >&2
  exit 1
fi
kmake -j"$(nproc)" "$(basename "$image")"
cp "$image" "$out"
