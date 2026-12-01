#!/bin/sh
# Resolves configs/<arch>.config for every architecture from the fragments
# here and the source deploy/node.Dockerfile pins, in the Debian image its
# kernel stage builds in. Run it after changing a fragment or KERNEL_SRC, and
# review the diff: it is every option the kernel changes.
#
#   deploy/kernel/refresh.sh [docker options...]
#
# TARBALL names the source tarball when it is already here, checked against
# the same checksum.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
dockerfile="$root/deploy/node.Dockerfile"
arg() { sed -n "s/^ARG $1=//p" "$dockerfile" | head -1; }
src=$(arg KERNEL_SRC)
sha=$(arg KERNEL_SRC_SHA256)
base=$(sed -n 's/^FROM \(debian:[^ ]*\) AS kernel$/\1/p' "$dockerfile")

mount=""
if [ -n "${TARBALL:-}" ]; then
  mount="-v $(cd "$(dirname "$TARBALL")" && pwd)/$(basename "$TARBALL"):/tmp/src.tar.gz:ro"
fi

# Each architecture resolves on its own platform, emulated where it is not
# the host's: Kconfig probes the compiler, so a config resolved by a cross
# compiler differs from the one the node image's native build checks against.
for pair in x86_64:linux/amd64 aarch64:linux/arm64; do
  arch=${pair%%:*}
  # shellcheck disable=SC2086
  docker "$@" run --rm --platform "${pair#*:}" -v "$root/deploy/kernel:/kernel" $mount "$base" sh -euc "
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends bc bison ca-certificates curl flex \
      gcc libc6-dev libelf-dev libssl-dev make >/dev/null
    [ -e /tmp/src.tar.gz ] || curl -fsSL -o /tmp/src.tar.gz https://github.com/cloud-hypervisor/linux/archive/refs/tags/$src.tar.gz
    echo '$sha  /tmp/src.tar.gz' | sha256sum -c -
    ARCH=$arch sh /kernel/build.sh --config /tmp/src.tar.gz
  "
done
