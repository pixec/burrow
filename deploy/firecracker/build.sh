#!/bin/sh
# Builds Firecracker and its jailer with Burrow's display device.
#
#   build.sh SOURCE DISPLAY OUT
#
# SOURCE is Firecracker's release source tarball (checksummed by the caller),
# DISPLAY the burrow-display crate and OUT the directory the static binaries
# go to. The patches in patches/ are applied in order; the first names
# burrow-display at ../burrow-display beside the source tree. Dependencies are
# fetched as the patched Cargo.lock pins them, then the build runs offline.
#
# Firecracker reports the release's version followed by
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

tar -xzf "$src" -C "$work"
tree=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'firecracker-*')
cp -R "$display" "$work/burrow-display"
for patch in "$here"/patches/*.patch; do
  patch -d "$tree" -p1 --quiet --forward < "$patch"
done

count=$(ls "$here"/patches/*.patch | wc -l | tr -d ' ')
digest=$(cat "$here"/patches/*.patch | sha256sum | cut -c1-8)
export FC_EXTRA_VERSION="burrow.$count+$digest"

target=$(uname -m)-unknown-linux-musl
cd "$tree"
cargo fetch --locked --target "$target"
cargo build --release --offline --locked --target "$target" -p firecracker -p jailer
install -d "$out"
install -m 0755 "build/cargo_target/$target/release/firecracker" "$out/firecracker"
install -m 0755 "build/cargo_target/$target/release/jailer" "$out/jailer"

reported=$("$out/firecracker" --version | head -n 1)
case "$reported" in
  *"-$FC_EXTRA_VERSION") echo "$reported" ;;
  *) echo "built $reported, expected a version ending -$FC_EXTRA_VERSION" >&2; exit 1 ;;
esac
