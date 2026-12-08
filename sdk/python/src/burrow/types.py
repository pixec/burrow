"""The SDK's data shapes: what calls take and return."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Union


@dataclass
class Usage:
    """What a sandbox has consumed, accumulated across every VM it has run."""

    cpu_usage_usec: int = 0
    rx_bytes: int = 0
    tx_bytes: int = 0
    # Times the bandwidth limit held back what the sandbox sent and received.
    # Firecracker and macOS nodes count them; under Cloud Hypervisor they
    # stay 0.
    egress_throttled: int = 0
    ingress_throttled: int = 0
    # Times the disk limit held back the sandbox's drives' requests.
    # Firecracker counts them; under Cloud Hypervisor it stays 0.
    disk_throttled: int = 0


@dataclass
class BandwidthLimit:
    """One direction's token bucket. `None` takes the node's default on a
    create and leaves the current value on an update."""

    # Sustained rate in bytes per second; 0 is unlimited.
    bytes_per_sec: Optional[int] = None
    # Bytes that pass at once after a quiet spell, refilled at the rate; at
    # least a fifth of a second at it and 65536. Left out with a rate given,
    # half a second at it.
    burst_bytes: Optional[int] = None


@dataclass
class BandwidthPolicy:
    """How fast the sandbox's network passes traffic: `egress` is what it
    sends, `ingress` what it receives, replies to its own connections
    included. A value above the node's maximum is refused."""

    egress: BandwidthLimit = field(default_factory=BandwidthLimit)
    ingress: BandwidthLimit = field(default_factory=BandwidthLimit)


@dataclass
class DiskIoPolicy:
    """How fast each of the sandbox's drives serves reads and writes: its root
    disk and every block volume takes these limits on its own, reads and
    writes drawing on the same ones. `None` takes the node's default on a
    create and leaves the current value on an update. A value above the node's
    maximum is refused."""

    # Sustained bytes per second on each drive; 0 is unlimited.
    bytes_per_sec: Optional[int] = None
    # Bytes a drive serves at once after a quiet spell, refilled at the rate;
    # at least a fifth of a second at it and 1310720. Left out with a rate
    # given, half a second at it.
    burst_bytes: Optional[int] = None
    # Sustained requests per second on each drive; 0 is unlimited.
    ops_per_sec: Optional[int] = None
    # Requests a drive serves at once after a quiet spell; at least a fifth
    # of a second at the rate. Left out with a rate given, half a second at it.
    burst_ops: Optional[int] = None


@dataclass
class DiskIoUpdate:
    """What `Sandbox.update_disk_io` did: "live" on a running sandbox,
    "next_boot" on one that is not running, or "unchanged"."""

    change: str


@dataclass
class BandwidthUpdate:
    """What `Sandbox.update_bandwidth` did: "live" on a running sandbox,
    "next_boot" on one that is not running, or "unchanged"."""

    change: str


@dataclass
class ResourcePolicy:
    """The machine a sandbox runs on and its host limits. 0 is the server's
    default, which is what lets a create from a snapshot inherit its shape.

    The host limits are named and measured as `docker run` names them and
    confine the VMM's cgroup; `vcpus` stays the CPUs the guest sees."""

    vcpus: int = 0
    # What the guest has now: what it booted with plus what was plugged since.
    memory_mib: int = 0
    disk_mib: int = 0
    # Host CPU the sandbox may use across its vCPUs, e.g. 0.5, as
    # `docker run --cpus`: a hard cap, and what placement charges a node, so
    # 2 vCPUs at 0.5 take half a CPU of it. At most `vcpus`; 0 is no cap.
    cpus: float = 0.0
    # Host CPU reserved for the sandbox, e.g. 4, as Compose's
    # `deploy.resources.reservations.cpus`: what placement charges a node in
    # place of `cpus`, and what its CPU weight follows. It bursts past it up
    # to `cpus`, or to `vcpus` without a cap. At most `cpus` and `vcpus`; 0
    # is none.
    reserved_cpus: float = 0.0
    # Relative CPU weight under contention, as `--cpu-shares` (2-262144). 0 is
    # 1024 per CPU charged.
    cpu_shares: int = 0
    # Host CPUs to run on, e.g. "0-3,6", as `--cpuset-cpus`. Empty is any.
    cpuset_cpus: str = ""
    # Relative disk IO weight, as `--blkio-weight` (10-1000). 0 is unset.
    blkio_weight: int = 0
    # How far `memory_mib` can grow while the sandbox runs. 0 is the node's
    # default, 16 times `memory_mib` within the node's limit; set to
    # `memory_mib`, the sandbox gets no room to grow.
    max_memory_mib: int = 0
    # How far `vcpus` can go while the sandbox runs. 0 is the node's default,
    # twice `vcpus` within the node's CPUs; set to `vcpus`, the sandbox
    # gets no room to grow.
    max_vcpus: int = 0
    # Give the guest a /dev/kvm of its own (x86_64 only, on a
    # node with nested virtualization). Fixed at create; always boots cold.
    nested_virt: bool = False
    # Set by the node: what the sandbox's VM booted with, which a running
    # guest's memory cannot shrink below. Ignored on a create.
    boot_memory_mib: int = 0


@dataclass
class LifetimePolicy:
    """How long a sandbox stays paid for. Seconds; 0 is unlimited or never."""

    max_lifetime_secs: int = 0
    idle_suspend_secs: int = 0
    suspended_ttl_secs: int = 0
    # Checkpoint the running sandbox into the object store this often, raised
    # to the node's floor (`burrowd --checkpoint-min-secs`); 0 never does.
    checkpoint_secs: int = 0
    # Capture memory in each checkpoint as well, so a recovery resumes the
    # guest's processes rather than booting on its disk.
    checkpoint_memory: bool = False


@dataclass
class SnapshotPolicy:
    """How long the snapshots taken of a sandbox stay paid for."""

    # Seconds from last use; 0 never expires.
    expiration_secs: int = 0
    # Keep the N most recent, 1..=10; 0 is unlimited.
    keep_last: int = 0
    # Let an evicted snapshot live out its expiration instead of deleting it.
    evicted_kept: bool = False


@dataclass
class ExecPolicy:
    allow_exec: bool = True


@dataclass
class FsPolicy:
    allow_upload: bool = True
    allow_download: bool = True
    path_scopes: List[str] = field(default_factory=list)
    max_upload_bytes: int = 0


@dataclass
class RequestRule:
    """A rule the proxy applies to inspected requests to one domain.

    In open mode ``domain`` is an exact host name, since it also names the one
    host whose TLS is inspected. ``expires_at_unix_ms`` is when the rule stops
    applying, 0 for never. ``bound_sandbox_id`` is set by the server on a rule
    whose value came from a scoped secret: a copy of the policy anywhere else
    refuses the requests the rule would have claimed.
    """

    domain: str
    match: Optional[dict] = None
    set_headers: Optional[Dict[str, str]] = None
    forward: Optional[dict] = None
    expires_at_unix_ms: int = 0
    bound_sandbox_id: str = ""


@dataclass
class SecretInfo:
    """A stored secret's name and who may use it: sandbox ids or names, and
    tags as ``key=value``. Both empty is every sandbox. Never a value."""

    name: str
    allowed_sandboxes: List[str] = field(default_factory=list)
    allowed_tags: List[str] = field(default_factory=list)
    # A Windows product key, which a create may hand to a guest.
    product_key: bool = False
    # Registry credentials, which only builds of `lessee` may use.
    registry_credential: bool = False
    lessee: str = ""


@dataclass
class PortRule:
    """Destination ports a sandbox may never connect to, in any mode.

    ``protocol`` is ``"tcp"``, ``"udp"`` or ``"any"`` (both). ``port_end`` is
    the inclusive end of a range, 0 for ``port`` alone. ``cidrs`` narrows the
    denial to destination ranges of either family; empty is every destination.
    """

    port: int
    protocol: str = "any"
    port_end: int = 0
    cidrs: List[str] = field(default_factory=list)


@dataclass
class IngressRule:
    """One door into a sandbox's public addresses, IPv4 and IPv6. Nothing is
    admitted without a rule.

    ``protocol`` is ``"tcp"``, ``"udp"``, ``"icmp"`` (echo, no ports) or
    ``"any"`` (TCP and UDP). ``ports`` holds ports and ``"N-M"`` ranges; empty
    is every port. ``sources`` are CIDRs of either family; empty is anyone.
    """

    protocol: str = "any"
    ports: List[Union[int, str]] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)


@dataclass
class NetworkPolicy:
    mode: str = "none"
    allow_domains: List[str] = field(default_factory=list)
    allow_cidrs: List[str] = field(default_factory=list)
    allow_ports: List[int] = field(default_factory=list)
    deny_cidrs: List[str] = field(default_factory=list)
    # Domain globs refused in every mode, before any allowance is consulted.
    deny_domains: List[str] = field(default_factory=list)
    deny_ports: List[PortRule] = field(default_factory=list)
    # Refuse every IPv6 destination, in every mode.
    deny_ipv6: bool = False
    ingress: List[IngressRule] = field(default_factory=list)
    inspect_tls: bool = False
    rules: List[RequestRule] = field(default_factory=list)


@dataclass
class NetworkMembership:
    network: str
    ingress_ports: List[int] = field(default_factory=list)
    allow_egress: bool = True
    allow_ingress: bool = True
    alias: str = ""


@dataclass
class VolumeMount:
    volume: str
    path: str
    read_only: bool = False
    # Read back only. For a read-only mount of a durable volume another node
    # holds: the uploaded generation this sandbox reads a copy of, as Unix
    # milliseconds of that upload. 0 on the node holding the volume.
    generation: int = 0


@dataclass
class SandboxPolicy:
    resources: ResourcePolicy = field(default_factory=ResourcePolicy)
    lifetime: LifetimePolicy = field(default_factory=LifetimePolicy)
    snapshots: SnapshotPolicy = field(default_factory=SnapshotPolicy)
    exec_policy: Optional[ExecPolicy] = None
    fs: Optional[FsPolicy] = None
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    networks: List[NetworkMembership] = field(default_factory=list)
    volumes: List[VolumeMount] = field(default_factory=list)
    bandwidth: BandwidthPolicy = field(default_factory=BandwidthPolicy)
    disk_io: DiskIoPolicy = field(default_factory=DiskIoPolicy)


@dataclass
class KernelCapabilities:
    """What a guest kernel has built in, read from the image itself."""

    # KVM, which `nested_virt` needs.
    kvm: bool = False
    # virtio-mem, which live memory changes plug and unplug through.
    virtio_mem: bool = False
    vsock: bool = False
    virtio_blk: bool = False
    ext4: bool = False
    # virtio-gpu and virtio-input, which a template with a display needs.
    display: bool = False


@dataclass
class KernelInfo:
    """A guest kernel, named on a node and identified by content."""

    # The node's name for it, e.g. "burrow-linux".
    name: str
    # SHA-256 of the image, in hex.
    digest: str
    # Its "Linux version", e.g. "7.2.8+".
    version: str = ""
    # "x86_64" or "aarch64".
    arch: str = ""
    capabilities: KernelCapabilities = field(default_factory=KernelCapabilities)
    # "ikconfig", "config" or "strings": how the capabilities were read.
    detected_from: str = ""
    # On a node's kernel: the hypervisors it boots under, and those it is the
    # node's default for.
    hypervisors: List[str] = field(default_factory=list)
    default_for: List[str] = field(default_factory=list)


@dataclass
class RemoteDesktopCredential:
    username: str
    password: str
    # The guest port RDP listens on; reach it through an exposed port or a
    # private network.
    port: int


@dataclass
class WindowsActivation:
    # The customer KMS host it activates against; empty for a product key
    # alone.
    kms_host: str
    # A product key was installed at create; the key itself is never kept.
    product_key_installed: bool
    activated: bool
    # The license state Windows reports, and the failure when there was one.
    status: str
    checked_at: Optional[datetime]


@dataclass
class SandboxInfo:
    id: str
    name: str
    node_id: str
    # The template as it was named at create.
    template: str
    state: str
    created_at: datetime
    guest_ip: str
    tags: Dict[str, str]
    policy: SandboxPolicy
    unreachable: bool
    usage: Usage
    # Suspended with its latest suspend in the object store, so it can resume
    # on another node. A durable sandbox with an empty `node_id` is held by no
    # node, and its next resume places it.
    durable: bool = False
    hypervisor: str = ""
    hypervisor_version: str = ""
    # The kernel its guest runs: the one it was created with or last booted
    # on its disk. Saved memory restores only onto this kernel. None for a
    # guest booted from firmware or installed whole.
    kernel: Optional[KernelInfo] = None
    # The node kernel a boot with `kernel` chose, which its later boots run
    # in place of its template's. Empty runs its template's.
    chosen_kernel: str = ""
    # The labels its create asked for, which every later placement of it on
    # another node holds to. A fork carries its source's.
    node_labels: Dict[str, str] = field(default_factory=dict)
    # The lessee it runs for, fixed at its create; empty for none. It is
    # placed only on nodes leased to this lessee.
    lessee: str = ""
    # A start or move of it waits for a slot under its lessee; `state_reason`
    # says which and why. A remove or a stop cancels it.
    placement_pending: bool = False
    # Why it is in its state, when the node or orchestrator says.
    state_reason: str = ""
    arch: str = ""
    guest_os: str = ""
    # The build it was created from, "sha256:<hex>".
    build_digest: str = ""
    # Public addresses of either family attached to it.
    public_ips: List["PublicIp"] = field(default_factory=list)
    # When its latest checkpoint was captured; None for none. Once its node
    # is gone, what it did after this is lost.
    checkpoint_at: Optional[datetime] = None
    # "disk" or "memory": whether a recovery boots on the saved disk or
    # resumes the saved memory. None for no checkpoint.
    checkpoint_kind: Optional[str] = None
    # The Remote Desktop logon a create with `remote_desktop=True` made, on
    # the handle that create returned only.
    remote_desktop: Optional[RemoteDesktopCredential] = None
    # How a Windows guest created with an activation activates, and how the
    # last attempt went.
    activation: Optional[WindowsActivation] = None
    # Its display's resolution as (width, height), for a sandbox of a
    # template with a display.
    display: Optional[Tuple[int, int]] = None
    # The saved memory it was to start from (a snapshot's, a fork source's,
    # a suspend's or a memory checkpoint's) could not be restored, so it was
    # discarded and the guest booted cold on the disk saved with it.
    # `memory_discarded_reason` says why.
    memory_discarded: bool = False
    memory_discarded_reason: str = ""


@dataclass
class PublicIp:
    """A dedicated public address, as the orchestrator records it."""

    address: str
    # 4 or 6.
    family: int
    # The prefix routed to the sandbox: 32, or 128 or a subnet for IPv6.
    prefix_len: int
    pool: str
    # "allocated", or "quarantined" while a released address sits out.
    state: str
    # "" while detached.
    sandbox_id: str
    # The node it reaches. A sandbox holding it stays there.
    node_id: str
    allocated_at: datetime
    # None while detached.
    attached_at: Optional[datetime]
    # Set while a released address sits out its quarantine.
    quarantined_until: Optional[datetime]


@dataclass
class IpPool:
    """Where public addresses come from. Operator configuration.

    One node (``node_id``) or every node carrying all of ``node_labels``.
    IPv4 ``ranges`` as ``"first-last"`` and single ``addresses`` with their
    ``gateway`` and its network's ``prefix_len``; or an IPv6 ``prefix6`` and
    the share each sandbox gets, ``per_sandbox``. ``total`` and
    ``allocated`` are read only.
    """

    name: str
    node_id: str = ""
    node_labels: Dict[str, str] = field(default_factory=dict)
    ranges: List[str] = field(default_factory=list)
    addresses: List[str] = field(default_factory=list)
    gateway: str = ""
    prefix_len: int = 0
    nameservers: List[str] = field(default_factory=list)
    prefix6: str = ""
    per_sandbox: int = 0
    # The upstream looks addresses up on the uplink, so the node answers for
    # them there.
    on_link: bool = False
    allow_smtp: bool = False
    wake_on_traffic: bool = False
    # 0 is the orchestrator's default.
    quarantine_secs: int = 0
    total: int = 0
    allocated: int = 0


@dataclass
class ResourceOutcome:
    """What became of one field of `Sandbox.update_resources`."""

    # "live": applied to the running guest. "partial": applied to the running
    # guest in part, `value` being as far as it got and `reason` saying why it
    # stopped. "next_boot": recorded on a shut-down sandbox for its next boot.
    # "offline": a shut-down sandbox's disk resized now. "pending": a running
    # guest takes it only at its next boot, and keeps `value` until then.
    # "refused": not applied, and `reason` says why. "unchanged": it already
    # had that value.
    change: str
    previous: int
    # What the sandbox has now: the value asked for, `previous` when refused,
    # or as far as a partial change got.
    value: int
    reason: str = ""


@dataclass
class LimitsOutcome:
    """What became of the host limits of `Sandbox.update_resources`, which
    change together: "live" on a running sandbox, "next_boot" when it next
    runs. The values are the sandbox's `policy.resources`."""

    change: str
    reason: str = ""


@dataclass
class ResourcesUpdate:
    """What `Sandbox.update_resources` did, a field per one asked for."""

    vcpus: Optional[ResourceOutcome] = None
    memory_mib: Optional[ResourceOutcome] = None
    disk_mib: Optional[ResourceOutcome] = None
    # Present when any host limit was asked for.
    limits: Optional[LimitsOutcome] = None
    # The root filesystem's size after a disk change, in bytes. 0 when no
    # guest has seen the disk yet: a shut-down sandbox grown, whose guest fills
    # it on its next boot.
    filesystem_bytes: int = 0


@dataclass
class Session:
    """One VM boot inside a sandbox's life."""

    id: str
    sandbox_id: str
    started_at: datetime
    # None while the session is open, and for one the node died during.
    ended_at: Optional[datetime]
    # "boot", "restore" or "resume".
    started_by: str
    # "suspended", "deleted", "stopped", "guest_exited", "crashed", "failed",
    # "unknown", or "" while open. "stopped" is a shutdown through the API,
    # "guest_exited" a guest that powered off, halted, rebooted without
    # systemd or panicked, "crashed" a VMM that was killed or failed.
    ended_by: str


@dataclass
class CommandInfo:
    """One command the sandbox has run."""

    cmd_id: str
    cmd: List[str]
    user: str
    # "running", "exited", or "unknown".
    state: str
    exit_code: int
    started_at: datetime
    ended_at: Optional[datetime]
    # Output held in the sandbox for a later attach.
    buffered_bytes: int
    # The signal that ended the command; 0 if none did.
    exit_signal: int = 0
    # Output produced in all, which is the offset an up-to-date reader
    # resumes from.
    output_bytes: int = 0


@dataclass
class WatchEvent:
    # "created", "modified" or "deleted".
    kind: str
    path: str
    is_dir: bool


@dataclass
class PortMapping:
    guest_port: int
    host_port: int
    url: str
    # Empty unless the holding node's edge is serving, and always empty for a
    # UDP mapping, which the edge cannot route.
    edge_url: str = ""
    udp: bool = False


@dataclass
class Share:
    """A sandbox reachable through a tailcat address.

    The address is the credential: any `tailcat` client holding it can
    connect, unless `allowed_clients` narrows that. Treat it as a secret.
    """

    address: str
    # Guest TCP ports reachable through the share; empty means every port.
    ports: List[int]
    # `nodekey:<hex>` of each admitted client; empty admits anyone.
    allowed_clients: List[str]
    # When the current keys were issued.
    created_at: datetime
    # Guest UDP ports reachable through the share; none unless listed or all_udp.
    udp_ports: List[int] = field(default_factory=list)
    all_udp: bool = False
    # What the share is doing: connections sourced from each client's own
    # public IPv4, or from the gateway when the node cannot carry the reply
    # path whatever was asked for.
    transparent_ip: bool = True


@dataclass
class DisplayAccess:
    """A token for a sandbox's display on the node that holds it.

    The node's Access service serves the display over its `Display` call, with
    the token as a Bearer credential. Send
    `DisplayInput(start=DisplayStart(sandbox_id=...))` and relay RFB (VNC)
    bytes both ways, or set `protocol=DISPLAY_PROTOCOL_H264` and relay each
    message to and from a browser WebSocket as one binary message, for the
    H.264 page `burrow display` serves. Keep the relay on a server: the token
    is a bearer credential; treat it as a secret.
    """

    # Where the Access service is, e.g. "https://node-a.example.com:7073".
    endpoint: str
    token: str
    # The id the Display call names; the node does not resolve names.
    sandbox_id: str
    node_id: str
    expires_at: datetime
    # True when the token carries display:view alone, so the session's
    # keyboard, pointer and resize requests are dropped.
    view_only: bool


@dataclass
class Screenshot:
    """A sandbox's display, or a region of it, as a PNG."""

    png: bytes
    width: int
    height: int


@dataclass
class Recording:
    """A display recording in progress, writing an MP4 file in the sandbox."""

    id: str
    # Where the file is in the sandbox.
    path: str


@dataclass
class RecordingSummary:
    """A finished recording: its file in the sandbox and what it holds."""

    path: str
    bytes: int
    duration_ms: int
    frames: int


@dataclass
class GuestUser:
    username: str
    uid: int
    gid: int
    home: str


@dataclass
class GuestGroup:
    groupname: str
    gid: int
    shared_dir: str


@dataclass
class DeletedUser:
    home: str
    home_removed: bool


@dataclass
class PasswordSet:
    username: str
    # The password generated when none was given, shown only here; empty
    # otherwise.
    password: str
    created: bool


@dataclass
class DeletedGroup:
    shared_dir: str
    shared_dir_removed: bool


@dataclass
class PrunedCommands:
    removed: int
    freed_bytes: int


@dataclass
class DiskCapacity:
    """A node's data filesystem, as its last heartbeat reported it. A total of
    0 is a node that does not report disk."""

    free_bytes: int = 0
    total_bytes: int = 0
    # What the node keeps free and promises to no sandbox.
    reserve_bytes: int = 0
    # How far provisioned disk may exceed the filesystem less its reserve; 1.0
    # never overcommits.
    overcommit: float = 0.0
    # Every sandbox's disk and volume at full size, plus warm snapshots.
    provisioned_bytes: int = 0


@dataclass
class NodeInfo:
    id: str
    address: str
    hostname: str
    total_vcpus: int
    total_memory_mib: int
    free_memory_mib: int
    running_sandboxes: int
    healthy: bool
    draining: bool
    labels: Dict[str, str]
    # Host CPU promised to sandboxes here: each one's `cpus` where set, else
    # its vCPUs.
    committed_cpus: float = 0.0
    # Cpu architecture and each offered hypervisor's version. A durable
    # snapshot only restores on a node where both match what took it.
    arch: str = ""
    hypervisor_versions: Dict[str, str] = field(default_factory=dict)
    # Can give a sandbox its own /dev/kvm (`nested_virt`), with a kernel here
    # whose capabilities have `kvm`.
    nested_virt_supported: bool = False
    # Guest kernels a template can be built with here.
    kernels: List[KernelInfo] = field(default_factory=list)
    disk: DiskCapacity = field(default_factory=DiskCapacity)
    disk_low: bool = False
    last_heartbeat_at: Optional[datetime] = None
    # Takes only sandboxes whose lessee holds its lease; always on a Mac.
    lease_required: bool = False
    # The most sandboxes it holds at once, 0 for no cap, and each
    # hypervisor's cap. A Mac caps "vz" at 2.
    max_sandboxes: int = 0
    max_sandboxes_by_hypervisor: Dict[str, int] = field(default_factory=dict)
    # Healthy and passing every readiness check; only a ready node is given
    # new sandboxes. `not_ready_reasons` names each failing check.
    ready: bool = False
    not_ready_reasons: List[str] = field(default_factory=list)
    # The Burrow release the node runs.
    version: str = ""


@dataclass
class ReadinessCheck:
    name: str
    passing: bool
    # Why it fails; empty when it passes.
    reason: str = ""


@dataclass
class Migration:
    """A one-time pass moving state into this release's format or layout."""

    name: str
    # "node" or "orchestrator".
    scope: str
    remaining: int
    done: bool
    detail: str = ""


@dataclass
class ClusterNode:
    id: str
    version: str
    healthy: bool
    ready: bool
    draining: bool = False
    readiness: List[ReadinessCheck] = field(default_factory=list)
    migrations: List[Migration] = field(default_factory=list)
    last_heartbeat_at: Optional[datetime] = None


@dataclass
class OrchestratorReplica:
    id: str
    address: str
    version: str
    leader: bool = False
    # The replica that answered.
    answering: bool = False
    last_seen_at: Optional[datetime] = None


@dataclass
class ClusterStatus:
    version: str
    nodes: List[ClusterNode] = field(default_factory=list)
    replicas: List[OrchestratorReplica] = field(default_factory=list)
    # The passes the orchestrator runs over the fleet's stored state.
    migrations: List[Migration] = field(default_factory=list)
    # Every pass on every node and on the orchestrator is done.
    migrated: bool = False


@dataclass
class UpgradeBlocker:
    subject: str
    problem: str
    action: str


@dataclass
class UpgradeCheck:
    """Whether the cluster can move to the next release."""

    ready: bool
    version: str
    blockers: List[UpgradeBlocker] = field(default_factory=list)


@dataclass
class DrainResult:
    suspended: int
    # Sandboxes kept on the node by their public IPs.
    pinned_sandbox_ids: List[str] = field(default_factory=list)


@dataclass
class Health:
    version: str


@dataclass
class AuditEvent:
    at: datetime
    sandbox_id: str
    source_ip: str
    destination: str
    host: str
    port: int
    allowed: bool
    reason: str
    bytes_sent: int
    bytes_received: int
    node_id: str


@dataclass
class LifecycleEvent:
    """One thing that happened to a sandbox, from the fleet's lifecycle log.

    Each event carries the sandbox's cpu and network totals at that instant, so
    the interval between two events is time spent in one state at one shape.
    """

    # Position in the fleet-wide log. Pass it as `after` to resume.
    seq: int
    node_id: str
    # Position in the recording node's own log.
    node_seq: int
    at: datetime
    sandbox_id: str
    # "created", "started", "agent_ready", "stopped", "destroyed",
    # "snapshot_created", "recovered" for each sandbox a node found on
    # restart, "ip_attached" and "ip_detached" with the address as detail,
    # "memory_discarded" with why saved memory could not be restored, or
    # "resized" when a running sandbox's vCPUs or memory change.
    kind: str
    state: str
    # How a VM started ("boot", "restore", "resume") or stopped ("suspended",
    # "deleted", "stopped", "guest_exited", "crashed", "failed", or "lost" for
    # a VM a node found gone on restart), what a sandbox was created from ("fork:<id>",
    # "snapshot:<id>"), or the snapshot a commit produced.
    detail: str
    template: str
    tags: Dict[str, str]
    cpu_usage_usec: int
    rx_bytes: int
    tx_bytes: int
    vcpus: int
    memory_mib: int


@dataclass
class TemplateInfo:
    name: str
    size_bytes: int
    # True when it has a ready warm snapshot at some shape: creates asking for
    # that vCPU and memory size restore it instead of booting.
    warm: bool
    # Imported from Sandbox Kits: creates run their lifecycle.
    kit: bool = False
    # Sandboxes from it run systemd under the agent.
    systemd: bool = False
    # "linux", "windows" or "macos".
    guest_os: str = ""
    hypervisor: str = ""
    # The kernel its sandboxes boot. None for a template booted from firmware
    # or installed whole (Windows, macOS).
    kernel: Optional[KernelInfo] = None
    # The tag this row is for; "" for a build no tag points at yet.
    tag: str = ""
    # The build, "sha256:<hex>"; "" for one still building.
    digest: str = ""
    # "building", "ready" or "failed".
    status: str = ""


@dataclass
class BuiltTemplate:
    """What a build reports when it finishes."""

    name: str
    size_bytes: int
    # The build, "sha256:<hex>". Create from exactly this build with
    # f"{name}@{digest}".
    digest: str = ""


@dataclass
class UsageInterval:
    """One stretch a sandbox spent in one state at one shape, from the usage
    ledger. The usage is the difference of the sandbox's totals at the two
    bounds, so it survives the sandbox and its node."""

    # Ledger row id, ascending in write order. 0 for an open interval.
    id: int
    sandbox_id: str
    node_id: str
    template: str
    tags: Dict[str, str]
    # "running", "suspended" or "stopped".
    state: str
    vcpus: int
    memory_mib: int
    started_at: datetime
    ended_at: datetime
    cpu_usage_usec: int
    rx_bytes: int
    tx_bytes: int
    # The event kind that ended the state, "checkpoint" for the hourly split,
    # or "write_off" for a node that went silent. Empty while open.
    closed_by: str
    open: bool
    # The lessee the sandbox ran for, empty for none.
    lessee: str = ""


@dataclass
class SlotUsage:
    """Slots in use against one cap on a node. `cls` is the hypervisor of a
    per-hypervisor cap, and empty for the node's total."""

    cls: str
    used: int
    max: int


@dataclass
class Lease:
    """A node leased to one lessee."""

    node_id: str
    lessee: str
    started_at: datetime
    # The earliest a release is accepted.
    min_release_at: datetime
    # The lessee's slots in use on the node, one per capped class.
    slots: List[SlotUsage] = field(default_factory=list)


@dataclass
class LeaseEvent:
    """A lease granted or released, or a release refused."""

    id: int
    at: datetime
    node_id: str
    lessee: str
    # "granted", "released" or "release_refused".
    kind: str
    # Why a release was refused.
    reason: str
    # A digest of the operator token that asked.
    actor: str


@dataclass
class UsageSum:
    """Intervals summed for one group in one state."""

    group: str
    state: str
    intervals: int
    duration_ms: int
    # Duration weighted by vCPUs, for vCPU-hours.
    vcpu_ms: int
    # Duration weighted by memory, for GiB-hours.
    memory_mib_ms: int
    cpu_usage_usec: int
    rx_bytes: int
    tx_bytes: int


@dataclass
class UsageReport:
    intervals: List[UsageInterval] = field(default_factory=list)
    sums: List[UsageSum] = field(default_factory=list)
    # Pass as `after_id` for the next page; 0 when there is none.
    next_after_id: int = 0


@dataclass
class DriveStats:
    """One drive's I/O since the VM started, as its VMM counts it."""

    # "rootfs" for the root disk; "burrow-volume" and its position for a
    # volume.
    id: str
    read_bytes: int
    write_bytes: int
    reads: int
    writes: int
    read_bytes_per_sec: float
    write_bytes_per_sec: float
    reads_per_sec: float
    writes_per_sec: float


@dataclass
class SandboxStats:
    """A sandbox's usage as its node measures it from the host side.

    Nothing in it comes from inside the guest. The rates and `cpu_percent`
    cover `interval_ms` up to `sampled_at`; a sandbox that is not running
    reads 0 for each.
    """

    sandbox_id: str
    state: str
    sampled_at: Optional[datetime]
    interval_ms: int
    # Of the sandbox's vCPUs: 100 is every vCPU busy throughout.
    cpu_percent: float
    cpu_usage_usec: int
    vcpus: int
    # Thousandths of a host CPU; 0 is none.
    cpu_max_millis: int
    cpu_reserve_millis: int
    # The memory the VM was given: its limit.
    mem_limit_bytes: int
    # Host memory the node spends on the VM. A guest freeing memory does not
    # lower it. 0 where it cannot be read.
    mem_resident_bytes: int
    rx_bytes: int
    tx_bytes: int
    rx_bytes_per_sec: float
    tx_bytes_per_sec: float
    # Empty on a macOS node, whose hypervisor does not count drive I/O.
    drives: List[DriveStats] = field(default_factory=list)
