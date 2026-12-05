#!/bin/sh
# Builds Cloud Hypervisor with Burrow's display device, a rate limiter of its
# own on each direction of a NIC, shared by all of the NIC's queue pairs, and
# token buckets that keep the part of a token a refill computes, so a disk's
# request limit reaches its rate, API calls that change a running disk's
# limiter and a running NIC's, and CPUID bits a VM config hides from its guest
# (`cpus.features.cpuid_masks`).
#
#   build.sh SOURCE DISPLAY OUT
#
# SOURCE is Cloud Hypervisor's vendored release tarball
# (cloud-hypervisor-<version>.tar.xz, checksummed by the caller), DISPLAY the
# burrow-display crate and OUT where the static binary goes. The patches in
# patches/ are applied in order; the first names burrow-display at
# ../burrow-display beside the source tree. The build is offline and locked
# to the patched Cargo.lock, so it fetches nothing.
#
# The binary reports the release's version followed by
# -burrow.<patches>+<digest>: the number of patches and the first 8 hex digits
# of the SHA-256 of them all in order. Any change to the series changes it,
# and a snapshot restores only under the version that wrote it.
set -eu
src=$1
display=$2
out=$3
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

tar -xJf "$src" -C "$work"
tree=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'cloud-hypervisor-*')
cp -R "$display" "$work/burrow-display"
for patch in "$here"/patches/*.patch; do
  patch -d "$tree" -p1 --quiet --forward < "$patch"
done

count=$(ls "$here"/patches/*.patch | wc -l | tr -d ' ')
digest=$(cat "$here"/patches/*.patch | sha256sum | cut -c1-8)
export CH_EXTRA_VERSION="burrow.$count+$digest"

target=$(uname -m)-unknown-linux-musl
(cd "$tree" && cargo build --release --offline --locked --target "$target" --bin cloud-hypervisor)
install -m 0755 "$tree/target/$target/release/cloud-hypervisor" "$out"

reported=$("$out" --version | head -n 1)
case "$reported" in
  *"-$CH_EXTRA_VERSION") echo "$reported" ;;
  *) echo "built $reported, expected a version ending -$CH_EXTRA_VERSION" >&2; exit 1 ;;
esac
