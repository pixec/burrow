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
# together, and rebase the patches onto the new release. The binary reports
# the release's version and the patch series' (deploy/cloud-hypervisor/build.sh),
# which every snapshot records.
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

# Firecracker and its jailer, built the same way from the release's source
# with the same display device (deploy/firecracker). Firecracker publishes no
# vendored source, so the build fetches the crates its patched Cargo.lock pins
# and then compiles offline. The toolchain is the one the release pins in its
# rust-toolchain.toml, which its seccomp filters are written against. Bump
# FIRECRACKER_VERSION and FC_SRC_SHA256 together, and rebase the patches. Its
# version names the series the same way.
FROM rust:1.95.0-slim-bookworm@sha256:d7482085ff5b415f84dba5647ae71606650bdef00db7aeb69f4b3d170c3e4082 AS firecracker
ARG FIRECRACKER_VERSION=v1.16.1
ARG FC_SRC_SHA256=4056d1440f9db53e49aa9fe848954cc8d80cbf202a2454a1a1d93830ff0fb304
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates clang curl git libclang-dev libseccomp-dev make musl-tools patch && \
    rm -rf /var/lib/apt/lists/* && \
    arch="$(uname -m)" && \
    rustup target add "$arch-unknown-linux-musl" && \
    cd "/usr/include/$arch-linux-musl" && \
    ln -s "../$arch-linux-gnu/asm" asm && ln -s ../linux linux && ln -s ../asm-generic asm-generic
COPY deploy/firecracker /build/firecracker
COPY crates/burrow-display /build/burrow-display
RUN set -eu; \
    curl -fsSL -o /build/src.tar.gz \
        "https://github.com/firecracker-microvm/firecracker/archive/refs/tags/${FIRECRACKER_VERSION}.tar.gz"; \
    echo "${FC_SRC_SHA256}  /build/src.tar.gz" | sha256sum -c -; \
    sh /build/firecracker/build.sh /build/src.tar.gz /build/burrow-display /build/firecracker-bin; \
    rm -rf /build/src.tar.gz /usr/local/cargo/registry /usr/local/cargo/git

# Cloud Hypervisor's kernels, built from the release's source with its
# ch_defconfig: `ch-linux` as configured there, and `ch-linux-display` with
# the virtio-gpu driver built in (deploy/kernel/display.config) for templates
# with a display. The second build reuses the first one's tree, so only what
# the display options touch is compiled again.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS ch-kernel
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
    make -j"$(nproc)" "$(basename "$image")"; \
    cp "$image" /build/ch-linux; \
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

# Set by BuildKit as amd64/arm64. Empty on the legacy builder, which is what
# FC_ARCH is for.
ARG TARGETARCH
# Firecracker names its releases by uname arch (x86_64, aarch64), which is not
# what Docker calls the same machine. Normally derived from TARGETARCH; set it
# explicitly to build without BuildKit.
ARG FC_ARCH=""

# UEFI firmware from Cloud Hypervisor's edk2 fork. Linux guests boot their
# kernel directly and never load it; it is here for firmware-booted guests.
ARG CH_EDK2=ch-97eeb7b09
ARG CH_EDK2_SHA256_X86_64=dc2fc8f0e43b96712d9fccc52a3a590769606412b3e1bc911d217addd3bef624
ARG CH_EDK2_SHA256_AARCH64=13cf4eddc44f3fac4e223b54bcf958de99539297fee8b61cca2605ab5b5009fb

# Guest kernels, one per hypervisor's default. An OCI image carries no kernel,
# so a template takes one of these when it is built (`burrow pull --kernel`):
# the Firecracker CI kernel for Firecracker, and Cloud Hypervisor's own
# configuration (KVM, virtio-mem, vsock, virtio-blk, ext4 and PVH built in,
# modules off), built in the ch-kernel stage, for Cloud Hypervisor. burrowd
# finds them by these names under /usr/local/share/burrow/kernels.
# Firecracker CI publishes no checksums, so these are of the files as
# fetched. Bump them with FC_KERNEL.
ARG FC_KERNEL=v1.15/vmlinux-6.1.155
ARG FC_KERNEL_SHA256_X86_64=e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2
ARG FC_KERNEL_SHA256_AARCH64=e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591

# Cisco's prebuilt OpenH264, which burrow-h264 loads to stream displays to
# browsers as H.264. Cisco covers the H.264 patent royalties for this binary
# as Cisco distributes it, and not for OpenH264 built from source, so it is
# fetched from Cisco rather than built or repackaged. The checksums are of
# the decompressed libraries; the openh264 crate checks the same ones before
# loading. Bump them with OPENH264.
ARG OPENH264=2.7.0
ARG OPENH264_SHA256_X86_64=1522f873a482923c5ec018a4415e1866898197528828c50f90fd300c94620df3
ARG OPENH264_SHA256_AARCH64=9ac664b0154fd0868491c2a904397b8a05779874c0603b8b1f16ad15de1ffd82

# e2fsprogs builds the ext4 images that OCI imports and volumes are made of
# without mounting them (mkfs.ext4 -d).
RUN apt-get update && apt-get install -y --no-install-recommends \
        bzip2 ca-certificates curl iproute2 libstdc++6 nftables e2fsprogs \
        wireguard-tools conntrack swtpm && \
    rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    arch="$FC_ARCH"; \
    if [ -z "$arch" ]; then \
        case "$TARGETARCH" in \
            amd64) arch=x86_64 ;; \
            arm64) arch=aarch64 ;; \
        esac; \
    fi; \
    case "$arch" in \
        x86_64) name=linux64; want="$OPENH264_SHA256_X86_64" ;; \
        aarch64) name=linux-arm64; want="$OPENH264_SHA256_AARCH64" ;; \
        *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    mkdir -p /usr/local/lib/burrow; \
    curl -fsSL "https://ciscobinary.openh264.org/libopenh264-${OPENH264}-${name}.8.so.bz2" \
        | bunzip2 > /usr/local/lib/burrow/libopenh264.so; \
    echo "${want}  /usr/local/lib/burrow/libopenh264.so" | sha256sum -c -

# VA-API, which burrow-h264 loads to encode on an Intel or AMD GPU when the
# node is given one (/dev/dri). libva is MIT, and Intel's media driver and
# its gmmlib are MIT and BSD; Intel's driver exists for x86_64 only. AMD
# needs Mesa's VA-API driver as well, which the image leaves out because it
# brings LLVM and an X11 stack; add mesa-va-drivers in an image built on this
# one to encode on AMD. NVENC comes from the host's NVIDIA driver, which the
# NVIDIA container toolkit mounts in.
RUN set -eu; \
    arch="$FC_ARCH"; \
    if [ -z "$arch" ]; then \
        case "$TARGETARCH" in \
            amd64) arch=x86_64 ;; \
            arm64) arch=aarch64 ;; \
        esac; \
    fi; \
    packages="libva2 libva-drm2"; \
    if [ "$arch" = x86_64 ]; then packages="$packages intel-media-va-driver"; fi; \
    apt-get update && apt-get install -y --no-install-recommends $packages && \
    rm -rf /var/lib/apt/lists/*

COPY --from=firecracker /build/firecracker-bin/firecracker /build/firecracker-bin/jailer /usr/local/bin/
RUN firecracker --version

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
        x86_64) fc_want="$FC_KERNEL_SHA256_X86_64" ;; \
        aarch64) fc_want="$FC_KERNEL_SHA256_AARCH64" ;; \
        *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    dir=/usr/local/share/burrow/kernels; \
    mkdir -p "$dir"; \
    curl -fsSL -o "$dir/firecracker-ci" \
        "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/${FC_KERNEL%%/*}/${arch}/${FC_KERNEL#*/}"; \
    echo "${fc_want}  $dir/firecracker-ci" | sha256sum -c -

COPY --from=ch-kernel /build/ch-linux /build/ch-linux-display /usr/local/share/burrow/kernels/

# Development harness: burrowd, burrow-guest and the rootfs builder are bind-mounted
# from the host build, so a rebuild is zigbuild + restart with no image work.
FROM base AS dev
CMD ["/burrow/bin/burrowd"]

# Published image: a cluster cannot bind-mount target/, so the binaries come
# from dist/<arch>/, staged by the release workflow.
FROM base AS release
ARG TARGETARCH
COPY dist/${TARGETARCH}/burrowd /burrow/bin/burrowd
COPY dist/${TARGETARCH}/burrow-h264 /burrow/bin/burrow-h264
COPY dist/${TARGETARCH}/burrow-guest /burrow/bin/burrow-guest
COPY dist/${TARGETARCH}/burrow-guest.exe /burrow/bin/burrow-guest.exe
ENTRYPOINT ["/burrow/bin/burrowd"]
