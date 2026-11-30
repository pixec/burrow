# A systemd guest with Docker as one of its services, for test.sh.
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus docker.io iptables busybox-static \
 && rm -rf /var/lib/apt/lists/*

RUN systemctl enable docker.service
