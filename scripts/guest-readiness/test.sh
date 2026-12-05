#!/usr/bin/env bash
# Live test of a guest's identity across warm restores and of a workload OOM,
# against the dev harness, in a systemd template and an agent-only one.
#
#   scripts/guest-readiness/test.sh
#
# Checks that two sandboxes restored from one warm snapshot, and one made
# from a snapshot, each get their own machine ID and randomness and run the
# template's restore hooks, that a resume keeps the machine ID, and that a
# memory-limited command killed by the OOM killer leaves the VM, the agent,
# other processes and files where they were.
#
# Configuration, all optional:
#   BURROW                  the CLI (default: burrow on PATH)
#   BURROW_API_KEY          passed through to the CLI
#   BURROW_TEST_SYSTEMD     image of the systemd template
#                           (default: docker.io/jrei/systemd-ubuntu:24.04)
#   BURROW_TEST_PLAIN       image of the agent-only template
#                           (default: docker.io/library/ubuntu:24.04)
#   BURROW_TEST_KEEP        set to keep the sandboxes and templates afterwards
set -euo pipefail

burrow="${BURROW:-burrow}"
systemd_image="${BURROW_TEST_SYSTEMD:-docker.io/jrei/systemd-ubuntu:24.04}"
plain_image="${BURROW_TEST_PLAIN:-docker.io/library/ubuntu:24.04}"
templates=()
sandboxes=()
snapshots=()

step() { echo "--- $*"; }
fail() {
	echo "FAIL: $*" >&2
	exit 1
}
guest() {
	local id="$1"
	shift
	"$burrow" exec "$id" -- "$@"
}
create() {
	local id
	id="$("$burrow" create "$@" | head -1 | cut -d' ' -f1)"
	sandboxes+=("$id")
	echo "$id"
}

cleanup() {
	[ -n "${BURROW_TEST_KEEP:-}" ] && return
	for id in "${sandboxes[@]}"; do "$burrow" remove "$id" >/dev/null 2>&1 || true; done
	for id in "${snapshots[@]}"; do "$burrow" snapshot rm "$id" >/dev/null 2>&1 || true; done
	for name in "${templates[@]}"; do "$burrow" templates rm "$name" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT

# A hook that records each identity it was run for.
hook='mkdir -p /etc/burrow/restore.d && printf "#!/bin/sh\necho \"\$BURROW_SANDBOX_ID\" >> /var/lib/restore-hook.log\n" > /etc/burrow/restore.d/10-record && chmod 755 /etc/burrow/restore.d/10-record'

identity() {
	local id="$1"
	guest "$id" sh -c 'cat /etc/machine-id; head -c 16 /dev/urandom | od -An -tx1 | tr -d " \n"; echo; cat /var/lib/restore-hook.log 2>/dev/null | tail -1'
}

wait_warm() {
	for _ in $(seq 120); do
		"$burrow" templates ls | grep -qE "^$1 .* [0-9]+x[0-9]+" && return 0
		sleep 5
	done
	fail "$1 never had a warm snapshot"
}

check_identity() {
	local template="$1" a b c snapshot first second
	step "$template: two warm creates differ"
	wait_warm "$template"
	a="$(create --template "$template")"
	b="$(create --template "$template")"
	first="$(identity "$a")"
	second="$(identity "$b")"
	echo "$a: $(echo "$first" | tr '\n' ' ')"
	echo "$b: $(echo "$second" | tr '\n' ' ')"
	[ "$(sed -n 1p <<<"$first")" != "$(sed -n 1p <<<"$second")" ] || fail "machine IDs match"
	[ "$(sed -n 2p <<<"$first")" != "$(sed -n 2p <<<"$second")" ] || fail "randomness matches"
	[ "$(sed -n 3p <<<"$first")" = "$a" ] || fail "$a's restore hook did not run for it"
	[ "$(sed -n 3p <<<"$second")" = "$b" ] || fail "$b's restore hook did not run for it"

	step "$template: a resume keeps the machine ID"
	"$burrow" stop "$a" >/dev/null
	"$burrow" start "$a" >/dev/null
	[ "$(guest "$a" cat /etc/machine-id)" = "$(sed -n 1p <<<"$first")" ] || fail "a resume changed the machine ID"

	step "$template: a sandbox made from a snapshot differs"
	snapshot="$("$burrow" commit "$a" | head -1 | cut -d' ' -f1)"
	snapshots+=("$snapshot")
	c="$(create --snapshot "$snapshot")"
	[ "$(guest "$c" cat /etc/machine-id)" != "$(sed -n 1p <<<"$first")" ] || fail "the snapshot's machine ID was kept"
	[ "$(guest "$c" tail -1 /var/lib/restore-hook.log)" = "$c" ] || fail "the restore hook did not run for $c"
}

check_oom() {
	local template="$1" limited="$2" id boot machine
	step "$template: a memory-limited command's OOM leaves the rest"
	id="$(create --template "$template")"
	guest "$id" sh -c 'mkdir -p /workspace && echo kept > /workspace/file'
	guest "$id" sh -c 'nohup sleep 3600 >/dev/null 2>&1 & echo $! > /run/sleeper'
	boot="$(guest "$id" cat /proc/sys/kernel/random/boot_id)"
	machine="$(guest "$id" cat /etc/machine-id)"
	# In a systemd guest PID 1 of the namespace exec enters is systemd.
	case "$template" in
	*plain) [ "$(guest "$id" cat /proc/1/oom_score_adj)" = "-1000" ] || fail "the agent is not exempt from the OOM killer" ;;
	esac
	[ "$(guest "$id" cat /proc/self/oom_score_adj)" = "0" ] || fail "a command inherited the agent's OOM exemption"
	guest "$id" sh -c "$limited" && fail "the allocation was not killed"
	[ "$(guest "$id" cat /proc/sys/kernel/random/boot_id)" = "$boot" ] || fail "the VM rebooted or was restored"
	[ "$(guest "$id" cat /etc/machine-id)" = "$machine" ] || fail "the machine ID changed"
	guest "$id" sh -c 'kill -0 "$(cat /run/sleeper)"' || fail "another process was killed"
	[ "$(guest "$id" cat /workspace/file)" = kept ] || fail "/workspace lost its file"
	"$burrow" inspect "$id" | grep -q running || fail "the sandbox is not running"
}

step "importing the templates"
"$burrow" pull --systemd --name readiness-systemd-base "$systemd_image" >/dev/null
templates+=(readiness-systemd-base)
"$burrow" templates build readiness-systemd --from readiness-systemd-base --step "$hook" >/dev/null
templates+=(readiness-systemd)
"$burrow" pull --name readiness-plain-base "$plain_image" >/dev/null
templates+=(readiness-plain-base)
"$burrow" templates build readiness-plain --from readiness-plain-base --step "$hook" >/dev/null
templates+=(readiness-plain)

check_identity readiness-systemd
check_identity readiness-plain

# 200 MiB under a 64 MiB limit.
alloc='head -c 200m /dev/zero | tail > /dev/null'
check_oom readiness-systemd "systemd-run --wait --pipe -p MemoryMax=64M -p MemorySwapMax=0 sh -c '$alloc'"
check_oom readiness-plain "mkdir -p /sys/fs/cgroup/oomtest && echo 64M > /sys/fs/cgroup/oomtest/memory.max && echo 0 > /sys/fs/cgroup/oomtest/memory.swap.max 2>/dev/null; sh -c 'echo \$\$ > /sys/fs/cgroup/oomtest/cgroup.procs && $alloc'"

echo "PASS"
