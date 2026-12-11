#!/bin/sh
# Builds QEMU for Burrow's qemu hypervisor: one static system emulator for
# this machine's architecture, with KVM and TCG, the VNC server, seccomp,
# vhost-net, vhost-vsock and the TPM emulator backend, and none of QEMU's
# optional host libraries beyond those. Static, so the jail burrowd runs it in
# needs no shared libraries.
#
#   build.sh SOURCE OUT
#
# SOURCE is QEMU's release tarball (qemu-<version>.tar.xz, checksummed by the
# caller). OUT receives qemu-system-<arch> and share/, the firmware and
# keymap the machines burrowd builds load: SeaBIOS, qboot and the Linux boot
# option ROMs on x86_64, edk2 for firmware-booted guests, and the en-us
# keymap the VNC server reads. The patches in patches/, if any, are applied in
# order.
#
# The binary reports the release's version followed by
# (burrow.<patches>+<digest>): the number of patches and the first 8 hex
# digits of the SHA-256 of them all in order and of this script, which holds
# the configuration. Any change to either changes it, and a snapshot restores
# only under the version that wrote it.
set -eu
src=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

tar -xJf "$src" -C "$work"
tree=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'qemu-*')
count=0
for patch in "$here"/patches/*.patch; do
  [ -e "$patch" ] || continue
  patch -d "$tree" -p1 --quiet --forward < "$patch"
  count=$((count + 1))
done
digest=$(cat "$here"/patches/*.patch "$here/build.sh" 2>/dev/null | sha256sum | cut -c1-8)
pkgversion="burrow.$count+$digest"

arch=$(uname -m)

cd "$tree"
./configure \
  --prefix=/usr/local \
  --target-list="$arch-softmmu" \
  --static \
  --without-default-features \
  --with-pkgversion="$pkgversion" \
  --enable-kvm \
  --enable-tcg \
  --enable-pixman \
  --enable-vnc \
  --enable-seccomp \
  --enable-vhost-kernel \
  --enable-vhost-net \
  --enable-tpm \
  --enable-fdt=internal \
  --enable-bzip2 \
  --disable-docs \
  --disable-tools \
  --disable-guest-agent \
  --disable-user \
  --disable-debug-info \
  --disable-qom-cast-debug \
  --enable-trace-backends=nop
make -j"$(nproc)"
make install DESTDIR="$work/root" >/dev/null

mkdir -p "$out/share/keymaps"
install -m 0755 "$work/root/usr/local/bin/qemu-system-$arch" "$out/"
strip "$out/qemu-system-$arch"
share=$work/root/usr/local/share/qemu
case "$arch" in
  x86_64) blobs="bios-256k.bin qboot.rom linuxboot_dma.bin pvh.bin kvmvapic.bin edk2-x86_64-code.fd edk2-i386-vars.fd" ;;
  aarch64) blobs="edk2-aarch64-code.fd edk2-arm-vars.fd" ;;
esac
for blob in $blobs; do
  install -m 0644 "$share/$blob" "$out/share/"
done
install -m 0644 "$share/keymaps/en-us" "$out/share/keymaps/"

reported=$("$out/qemu-system-$arch" --version | head -n 1)
case "$reported" in
  *"($pkgversion)") echo "$reported" ;;
  *) echo "built $reported, expected a version ending ($pkgversion)" >&2; exit 1 ;;
esac
