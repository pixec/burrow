# The burrow node image: firecracker + jailer, cloud-hypervisor, and the
# tooling burrowd shells out to. Not specific to any orchestrator -- the compose harness and the k8s
# manifests both build from this file, as two stages of it.
#
#   dev      binaries bind-mounted from target/ (deploy/dev/compose.yaml)
#   release  binaries baked in from dist/<arch>/ (.github/workflows/release.yml)
#
# The two stages exist so the toolchain is defined once. A dev image that
# installs a different firecracker than the published one is a class of bug
# that only shows up in production.
#
# Build from the repository root:
#
#   docker buildx build --target release -f deploy/node.Dockerfile -t burrow-node .

ARG CH_KERNEL=ch-release-v7.2.8-20261009

# Cloud Hypervisor is built from its vendored release source with Burrow's
# display device patched in (deploy/cloud-hypervisor). The source tarball is
# checksummed like every binary below. Bump CH_VERSION and CH_SRC_SHA256
# together, and rebase the patches onto the new release.
FROM rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS cloud-hypervisor
ARG CH_VERSION=v54.1
ARG CH_SRC_SHA256=7f030190ea1d47c45d1a6eff02b94378987091cf60c2462ee0a6105e5dfdb78a
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl musl-tools patch xz-utils && \
    rm -rf /var/lib/apt/lists/* && \
    rustup target add "$(uname -m)-unknown-linux-musl"
COPY deploy/cloud-hypervisor /build/cloud-hypervisor
COPY crates/burrow-display /build/burrow-display
RUN set -eu; \
    curl -fsSL -o /build/src.tar.xz \
        "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_VERSION}/cloud-hypervisor-${CH_VERSION}.tar.xz"; \
    echo "${CH_SRC_SHA256}  /build/src.tar.xz" | sha256sum -c -; \
    sh /build/cloud-hypervisor/build.sh /build/src.tar.xz /build/burrow-display /build/cloud-hypervisor-bin; \
    rm -f /build/src.tar.xz

# Cloud Hypervisor's kernel again, from the same release's source, with the
# virtio-gpu driver built in (deploy/kernel/display.config) for templates
# with a display. Every other template keeps the release's own build.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS display-kernel
ARG CH_KERNEL
ARG CH_KERNEL_SRC_SHA256=4ff4bab32e96518732866e269e121ace46bd6abd789a5ce0d84d2c7f237928ab
RUN apt-get update && apt-get install -y --no-install-recommends \
        bc bison ca-certificates curl flex gcc libc6-dev libelf-dev libssl-dev make && \
    rm -rf /var/lib/apt/lists/*
COPY deploy/kernel/display.config /build/display.config
RUN set -eu; \
    curl -fsSL -o /build/src.tar.gz \
        "https://github.com/cloud-hypervisor/linux/archive/refs/tags/${CH_KERNEL}.tar.gz"; \
    echo "${CH_KERNEL_SRC_SHA256}  /build/src.tar.gz" | sha256sum -c -; \
    mkdir /build/linux; \
    tar -xzf /build/src.tar.gz -C /build/linux --strip-components=1; \
    rm -f /build/src.tar.gz; \
    cd /build/linux; \
    case "$(uname -m)" in \
        x86_64) image=vmlinux ;; \
        aarch64) image=arch/arm64/boot/Image ;; \
    esac; \
    make ch_defconfig; \
    scripts/kconfig/merge_config.sh -m .config /build/display.config; \
    make olddefconfig; \
    make -j"$(nproc)" "$(basename "$image")"; \
    cp "$image" /build/ch-linux-display; \
    cd /build; \
    rm -rf /build/linux

# Pinned by digest, not by tag: `bookworm-slim` is republished, so the same
# build a month later would otherwise produce a different image. This is the
# multi-arch manifest list, so it still resolves per platform for the
# amd64/arm64 pair the release workflow builds.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS base

ARG FIRECRACKER_VERSION=v1.16.1
# Set by BuildKit as amd64/arm64. Empty on the legacy builder, which is what
# FC_ARCH is for.
ARG TARGETARCH
# Firecracker names its releases by uname arch (x86_64, aarch64), which is not
# what Docker calls the same machine. Normally derived from TARGETARCH; set it
# explicitly to build without BuildKit.
ARG FC_ARCH=""

# Published checksums, from the release's own
# firecracker-<version>-<arch>.tgz.sha256.txt. This is the hypervisor every
# sandbox on the machine runs under, fetched over the network at build time.
# Bump both together with FIRECRACKER_VERSION.
ARG FC_SHA256_X86_64=382a02a869e4d6d5cb14c40577f9545e8458021ea8b0b2d3fc10ec14d9c242e6
ARG FC_SHA256_AARCH64=8d0e69f6d6f9a1724551f607f18504052c16c1828ee3d4d7b6e6c73380871e0e

# UEFI firmware from Cloud Hypervisor's edk2 fork. Linux guests boot their
# kernel directly and never load it; it is here for firmware-booted guests.
ARG CH_EDK2=ch-97eeb7b09
ARG CH_EDK2_SHA256_X86_64=dc2fc8f0e43b96712d9fccc52a3a590769606412b3e1bc911d217addd3bef624
ARG CH_EDK2_SHA256_AARCH64=13cf4eddc44f3fac4e223b54bcf958de99539297fee8b61cca2605ab5b5009fb

# Guest kernels, one per hypervisor's default. An OCI image carries no kernel,
# so a template takes one of these when it is built (`burrow pull --kernel`):
# the Firecracker CI kernel for Firecracker, and Cloud Hypervisor's own build
# (KVM, virtio-mem, vsock, virtio-blk, ext4 and PVH built in, modules off) for
# Cloud Hypervisor. burrowd finds them by these names under
# /usr/local/share/burrow/kernels. Firecracker CI publishes no checksums, so
# these are of the files as fetched; Cloud Hypervisor's match the release's
# own asset digests. Bump each with its version.
ARG FC_KERNEL=v1.15/vmlinux-6.1.155
ARG FC_KERNEL_SHA256_X86_64=e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2
ARG FC_KERNEL_SHA256_AARCH64=e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591
ARG CH_KERNEL
ARG CH_KERNEL_SHA256_X86_64=edfeb8a8a6c04ff2979e9f1c700feaa29b8f564f952261834ef0b7d2e673a853
ARG CH_KERNEL_SHA256_AARCH64=8f8f3d5a983809f87a4e1e9a13053a3361fda47ef04e09c771a41c5e037cb6c2

# e2fsprogs builds the ext4 images that OCI imports and volumes are made of
# without mounting them (mkfs.ext4 -d).
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl iproute2 nftables e2fsprogs \
        wireguard-tools conntrack swtpm && \
    rm -rf /var/lib/apt/lists/*

# The tarball is downloaded to a file rather than piped into tar: a pipe
# extracts as it reads, so a tampered archive would already be unpacked by the
# time any digest could be checked.
RUN set -eu; \
    arch="$FC_ARCH"; \
    if [ -z "$arch" ]; then \
        case "$TARGETARCH" in \
            amd64) arch=x86_64 ;; \
            arm64) arch=aarch64 ;; \
            "") echo "neither FC_ARCH nor TARGETARCH is set: build with buildx," >&2; \
                echo "or pass --build-arg FC_ARCH=x86_64|aarch64." >&2; exit 1 ;; \
            *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
        esac; \
    fi; \
    case "$arch" in \
        x86_64) want="$FC_SHA256_X86_64" ;; \
        aarch64) want="$FC_SHA256_AARCH64" ;; \
    esac; \
    curl -fsSL -o /tmp/firecracker.tgz \
        "https://github.com/firecracker-microvm/firecracker/releases/download/${FIRECRACKER_VERSION}/firecracker-${FIRECRACKER_VERSION}-${arch}.tgz"; \
    echo "${want}  /tmp/firecracker.tgz" | sha256sum -c -; \
    tar -xzf /tmp/firecracker.tgz -C /tmp; \
    rm -f /tmp/firecracker.tgz; \
    mv "/tmp/release-${FIRECRACKER_VERSION}-${arch}/firecracker-${FIRECRACKER_VERSION}-${arch}" /usr/local/bin/firecracker; \
    mv "/tmp/release-${FIRECRACKER_VERSION}-${arch}/jailer-${FIRECRACKER_VERSION}-${arch}" /usr/local/bin/jailer; \
    rm -rf "/tmp/release-${FIRECRACKER_VERSION}-${arch}"; \
    firecracker --version

RUN set -eu; \
    arch="$FC_ARCH"; \
    if [ -z "$arch" ]; then \
        case "$TARGETARCH" in \
            amd64) arch=x86_64 ;; \
            arm64) arch=aarch64 ;; \
        esac; \
    fi; \
    case "$arch" in \
        x86_64) fw=CLOUDHV.fd; fw_want="$CH_EDK2_SHA256_X86_64" ;; \
        aarch64) fw=CLOUDHV_EFI.fd; fw_want="$CH_EDK2_SHA256_AARCH64" ;; \
        *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    mkdir -p /usr/local/share/cloud-hypervisor; \
    curl -fsSL -o "/usr/local/share/cloud-hypervisor/${fw}" \
        "https://github.com/cloud-hypervisor/edk2/releases/download/${CH_EDK2}/${fw}"; \
    echo "${fw_want}  /usr/local/share/cloud-hypervisor/${fw}" | sha256sum -c -

COPY --from=cloud-hypervisor /build/cloud-hypervisor-bin /usr/local/bin/cloud-hypervisor
RUN cloud-hypervisor --version

RUN set -eu; \
    arch="$FC_ARCH"; \
    if [ -z "$arch" ]; then \
        case "$TARGETARCH" in \
            amd64) arch=x86_64 ;; \
            arm64) arch=aarch64 ;; \
        esac; \
    fi; \
    case "$arch" in \
        x86_64) fc_want="$FC_KERNEL_SHA256_X86_64"; \
                ch_asset=vmlinux-x86_64; ch_want="$CH_KERNEL_SHA256_X86_64" ;; \
        aarch64) fc_want="$FC_KERNEL_SHA256_AARCH64"; \
                 ch_asset=Image-arm64; ch_want="$CH_KERNEL_SHA256_AARCH64" ;; \
        *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    dir=/usr/local/share/burrow/kernels; \
    mkdir -p "$dir"; \
    curl -fsSL -o "$dir/firecracker-ci" \
        "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/${FC_KERNEL%%/*}/${arch}/${FC_KERNEL#*/}"; \
    echo "${fc_want}  $dir/firecracker-ci" | sha256sum -c -; \
    curl -fsSL -o "$dir/ch-linux" \
        "https://github.com/cloud-hypervisor/linux/releases/download/${CH_KERNEL}/${ch_asset}"; \
    echo "${ch_want}  $dir/ch-linux" | sha256sum -c -

COPY --from=display-kernel /build/ch-linux-display /usr/local/share/burrow/kernels/ch-linux-display

# Development harness: burrowd, burrow-guest and the rootfs builder are bind-mounted
# from the host build, so a rebuild is zigbuild + restart with no image work.
FROM base AS dev
CMD ["/burrow/bin/burrowd"]

# Published image: a cluster cannot bind-mount target/, so the binaries come
# from dist/<arch>/, staged by the release workflow.
FROM base AS release
ARG TARGETARCH
COPY dist/${TARGETARCH}/burrowd /burrow/bin/burrowd
COPY dist/${TARGETARCH}/burrow-guest /burrow/bin/burrow-guest
COPY dist/${TARGETARCH}/burrow-guest.exe /burrow/bin/burrow-guest.exe
ENTRYPOINT ["/burrow/bin/burrowd"]
