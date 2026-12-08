// Type-only, so it is erased rather than becoming an import cycle.
import type { Sandbox } from "./sandbox.js";

/** Egress policy for a sandbox. */
export type NetworkMode = "none" | "allowlist" | "open";

export type SandboxState =
  | "creating"
  | "running"
  | "suspended"
  | "stopped"
  | "destroyed"
  | "failed"
  | "unknown";

/** Options accepted by every call, alongside whatever else it takes. */
export interface CallOptions {
  /** Cancels the call. An aborted call rejects with code `"cancelled"`. */
  signal?: AbortSignal;
  /** Deadline for this call, over the client's default. */
  timeoutMs?: number;
}

/**
 * How one string is compared. A bare string is an exact match.
 *
 * The node's regex engine does not backtrack, so no pattern costs unbounded
 * work. A pattern is at most 256 bytes, and one that does not compile is
 * refused when the policy is set rather than when a request would have used it.
 */
export type StringMatch =
  | string
  | { exact: string }
  | { startsWith: string }
  | { regex: string };

/**
 * Which requests a rule applies to.
 *
 * A matcher never blocks: a request matching nothing is still allowed, just
 * unmodified. Every dimension given must match; one left out is not examined.
 * Paths, methods and header *values* are compared case-sensitively, header
 * names are not. At most eight methods, query entries and header entries each.
 */
export interface RequestMatch {
  /** Compared against the path alone, without the query string. */
  path?: StringMatch;
  /** Any one matching is enough. */
  method?: string | string[];
  /** All must match. A repeated key matches if any of its values does. */
  queryString?: Record<string, StringMatch>;
  /** All must match, on the same any-value rule. */
  headers?: Record<string, StringMatch>;
}

/** Sending a request to an endpoint you control instead of to the origin. */
export interface ForwardRequest {
  /**
   * An `http://` or `https://` endpoint, with no query string and no fragment.
   * An `https://` endpoint's certificate is verified against the public roots,
   * which cannot be turned off.
   */
  url: string;
  /**
   * Shared secret sent as `burrow-forwarded-secret`. It proves the request
   * came from a node holding the secret and nothing more. `https://` keeps it
   * off the wire in the clear; with `http://` the endpoint has to be reachable
   * only by the node. Redacted on every read.
   */
  secret?: string;
}

/**
 * One rule the host applies to inspected requests for a domain.
 *
 * Rules are evaluated in order and the first whose domain and matcher both
 * match wins, so a rule with no `match` shadows every rule after it for that
 * domain.
 */
export interface RequestRule {
  /**
   * Domain glob, matched exactly like `allowDomains`. In open mode an exact
   * host name, since it also names the one host whose TLS is inspected.
   */
  domain: string;
  match?: RequestMatch;
  /** Headers set on the request, replacing whatever the guest sent. */
  setHeaders?: Record<string, string>;
  forward?: ForwardRequest;
  /**
   * When the rule stops applying, with no further call. Omitted never
   * expires.
   */
  expiresAt?: Date;
}

/** A rule as the server reports it. Secrets arrive redacted. */
export interface AppliedRule extends RequestRule {
  /**
   * The one sandbox the rule applies in, set by the server on a rule whose
   * value came from a scoped secret. A copy of the policy elsewhere, a fork
   * for instance, refuses the requests the rule would have claimed.
   */
  boundSandboxId?: string;
}

/** Who may use a secret. Both empty, the default, is every sandbox. */
export interface SecretScope {
  /** Sandbox ids or names. */
  sandboxes?: string[];
  /** Tags as `key=value`. */
  tags?: string[];
  /**
   * A Windows product key, which a create may name as its
   * `activation.productKeySecret`. It is handed to the guest, so anyone who
   * can create a sandbox it is scoped to can read it there.
   */
  productKey?: boolean;
  /**
   * Credentials for one container registry, which only builds of `lessee`
   * may name in `registrySecrets`. The value is a Docker config with one
   * `auths` entry, or `{"registry", "username", "password"}`; no sandbox may
   * use it, so it takes no `sandboxes` or `tags`.
   */
  registryCredential?: boolean;
  /** For a registry credential: the lessee whose builds may use it. */
  lessee?: string;
}

/** A stored secret's name and scope. The value is never returned. */
export interface SecretInfo {
  name: string;
  scope: SecretScope;
}

/**
 * Destination ports a sandbox may never connect to, optionally narrowed to
 * destination ranges.
 */
export interface PortRule {
  /** Omitted is both TCP and UDP. */
  protocol?: "tcp" | "udp";
  /** First port, 1 to 65535. */
  port: number;
  /** Inclusive end of a range. Omitted or 0 is `port` alone. */
  portEnd?: number;
  /**
   * IPv4 or IPv6 CIDRs the denial is limited to. Omitted or empty is every
   * destination. At most 16.
   */
  cidrs?: string[];
}

/**
 * One door into a sandbox's public addresses, IPv4 and IPv6. Nothing is
 * admitted without a rule.
 */
export interface IngressRule {
  /** Omitted is both TCP and UDP. `icmp` admits echo and takes no ports. */
  protocol?: "tcp" | "udp" | "icmp";
  /** Ports and ranges, e.g. `[25, 587]` or `["27000-27015"]`. Omitted is every port. */
  ports?: (number | string)[];
  /** Source CIDRs of either family. Omitted is anyone. */
  sources?: string[];
}

/** Egress policy in full. A bare mode, `networkPolicy: "open"`, sets only `mode`. */
export interface NetworkPolicyOptions {
  /** Defaults to `"none"`: no egress at all. */
  mode?: NetworkMode;
  /**
   * Domains reachable in `"allowlist"` mode, e.g. `["pypi.org",
   * "*.pythonhosted.org"]`. A leading `*.` matches subdomains but not the
   * apex.
   */
  allowDomains?: string[];
  /** Extra destinations permitted at the IP layer, e.g. `["10.0.0.0/8"]`. */
  allowCidrs?: string[];
  /** Destination ports permitted. Empty means the mode's defaults. */
  allowPorts?: number[];
  /**
   * Ranges this sandbox may never reach, in any mode. Deny beats every
   * allowance: an allowed domain that resolves into one of these is refused.
   */
  denyCidrs?: string[];
  /** Domain globs refused in every mode, before any allowance is consulted. */
  denyDomains?: string[];
  /**
   * Destination ports this sandbox may never connect to, in every mode,
   * ahead of every allowance, e.g. `[{ protocol: "tcp", port: 25 }]`. At
   * most 64.
   */
  denyPorts?: PortRule[];
  /**
   * Refuse every IPv6 destination, in every mode. Off by default, which keeps
   * each mode's own IPv6 behaviour.
   */
  denyIpv6?: boolean;
  /**
   * What may reach the sandbox's public addresses from outside. Default deny;
   * replies to connections the sandbox opened are always admitted. At most 64.
   */
  ingress?: IngressRule[];
  /**
   * Terminate the sandbox's TLS so the host named inside the session is
   * checked too, not just the SNI. Required by `rules`.
   */
  inspectTls?: boolean;
  /**
   * What the host does to the requests it inspects, in order. Requires
   * `inspectTls`. At most 32.
   */
  rules?: RequestRule[];
}

/** Every accepted spelling of an egress policy. */
export type NetworkInput = NetworkMode | NetworkPolicyOptions;

/** Egress policy as the server reports it. Injected values arrive redacted. */
export type NetworkPolicy = Required<Omit<NetworkPolicyOptions, "rules">> & {
  /** What the host does to inspected requests, in order. Secrets are redacted. */
  rules: AppliedRule[];
};

/**
 * Machine shape and host limits. Every `0` means "the server's default". The
 * host limits are named and measured as `docker run` names them and confine
 * the VMM's cgroup; `vcpus` stays the CPUs the guest sees.
 */
export interface ResourceOptions {
  vcpus?: number;
  /** What the guest has now: what it booted with plus what was plugged since. */
  memoryMib?: number;
  /** Root disk, at least the template's image. 0 is the image plus 1024. */
  diskMib?: number;
  /**
   * Host CPU the sandbox may use across its vCPUs, e.g. 0.5, as
   * `docker run --cpus`: a hard cap, and what placement charges a node, so
   * 2 vCPUs at 0.5 take half a CPU of it. At most `vcpus`; 0 is no cap.
   */
  cpus?: number;
  /**
   * Host CPU reserved for the sandbox, e.g. 4, as Compose's
   * `deploy.resources.reservations.cpus`: what placement charges a node in
   * place of `cpus`, and what its CPU weight follows. It bursts past it up to
   * `cpus`, or to `vcpus` without a cap. At most `cpus` and `vcpus`; 0 is
   * none.
   */
  reservedCpus?: number;
  /** Relative CPU weight under contention, as `--cpu-shares` (2-262144). 0 is 1024 per CPU charged. */
  cpuShares?: number;
  /** Host CPUs to run on, e.g. "0-3,6", as `--cpuset-cpus`. Empty is any. */
  cpusetCpus?: string;
  /** Relative disk IO weight, as `--blkio-weight` (10-1000). 0 is unset. */
  blkioWeight?: number;
  /**
   * How far `memoryMib` can grow while the sandbox runs. 0 is the node's
   * default, 16 times `memoryMib` within the node's limit; set to
   * `memoryMib`, the sandbox gets no room to grow.
   */
  maxMemoryMib?: number;
  /**
   * How far `vcpus` can go while the sandbox runs. 0 is the node's default,
   * twice `vcpus` within the node's CPUs; set to `vcpus`, the sandbox gets
   * no room to grow.
   */
  maxVcpus?: number;
  /**
   * Give the guest a /dev/kvm of its own (x86_64 only, on a
   * node with nested virtualization). Fixed at create; always boots cold.
   */
  nestedVirt?: boolean;
}

export type ResourcePolicy = Required<ResourceOptions> & {
  /**
   * Set by the node: what the sandbox's VM booted with, which a running
   * guest's memory cannot shrink below.
   */
  bootMemoryMib: number;
};

/** How long the sandbox stays paid for. Every `0` means "unlimited". */
export interface LifetimeOptions {
  /** Hard cap on how long the sandbox may live. 0 is unlimited. */
  maxLifetimeSecs?: number;
  /** Suspend after this many idle seconds. 0 never suspends. */
  idleSuspendSecs?: number;
  /**
   * Delete a sandbox that has been suspended this long, releasing its disk and
   * its address lease. 0 keeps it forever. Measured from the moment it entered
   * `suspended`, so it composes with `idleSuspendSecs`.
   */
  suspendedTtlSecs?: number;
  /**
   * Checkpoint the running sandbox into the object store this often, so a
   * node that dies takes only what changed since. Raised to the node's floor
   * (`burrowd --checkpoint-min-secs`). 0 never checkpoints. Needs an object
   * store.
   */
  checkpointSecs?: number;
  /**
   * Capture memory in each checkpoint as well, so a recovery resumes the
   * guest's processes rather than booting on its disk. Pauses the guest for
   * the memory write.
   */
  checkpointMemory?: boolean;
}

export type LifetimePolicy = Required<LifetimeOptions>;

/** What a checkpoint holds: the disks, or memory too. */
export type CheckpointKind = "disk" | "memory";

/** How long snapshots taken of the sandbox stay paid for. */
export interface SnapshotPolicyOptions {
  /**
   * Sweep snapshots of this sandbox this many seconds after they were last
   * used, where a use is a sandbox created from one. 0 keeps them until
   * something deletes them.
   */
  expirationSecs?: number;
  /**
   * Keep only this many snapshots of the sandbox, evicting the oldest as a new
   * one is taken. 1 to 10; 0 is unlimited.
   */
  keepLast?: number;
  /**
   * Let a snapshot that `keepLast` evicts live out its expiration instead of
   * being deleted at once. Needs both `keepLast` and `expirationSecs`;
   * without an expiry the server refuses it, since nothing would ever reclaim
   * what was kept.
   */
  keepEvicted?: boolean;
}

export type SnapshotPolicy = Required<SnapshotPolicyOptions>;

/** One volume attached to one sandbox at one path. */
export interface VolumeMount {
  /** Name of an existing volume. */
  volume: string;
  /**
   * Absolute path in the guest. Mount paths may not overlap each other, and
   * may not sit inside `/proc`, `/sys`, `/dev`, `/tmp`, `/run`, `/etc`, `/usr`
   * or `/bin`.
   */
  path: string;
  /**
   * Read-only mounts of one volume can be held by any number of sandboxes at
   * once. A writable mount, the default, is exclusive to one running sandbox.
   */
  readOnly?: boolean;
  /**
   * Read back only. For a read-only mount of a durable volume another node
   * holds: the uploaded generation this sandbox reads a copy of, as Unix
   * milliseconds of that upload. It sees the volume as of then, and newer data
   * only on its next mount. 0 on the node holding the volume.
   */
  generation?: number;
}

/** Membership in a named private inter-sandbox network. */
export interface NetworkMembership {
  network: string;
  /** Ports this member accepts from peers. Empty means all of them. */
  ingressPorts?: number[];
  allowEgress?: boolean;
  allowIngress?: boolean;
  /**
   * Name this sandbox answers to, as `<alias>.<network>.internal`. Defaults to
   * the sandbox id, which always resolves.
   */
  alias?: string;
}

/**
 * Whether callers may run commands in the sandbox.
 *
 * Enforced on the node, before an exec reaches the guest. A sandbox created
 * without this option allows exec.
 */
export interface ExecOptions {
  /** Defaults to true. `false` refuses commands, terminals and signals. */
  allowExec?: boolean;
}

/**
 * What callers may do to the sandbox's filesystem.
 *
 * Enforced on the node, before a path or a byte reaches the guest. A sandbox
 * created without this option allows everything.
 */
export interface FsOptions {
  /** Defaults to true. */
  allowUpload?: boolean;
  /** Defaults to true. */
  allowDownload?: boolean;
  /**
   * Absolute paths uploads, downloads and listings are confined to, matched on
   * whole components so `/data` does not admit `/database`. At most 16; empty
   * is the whole filesystem.
   */
  pathScopes?: string[];
  /** Ceiling on a single upload, in bytes. 0 is unlimited. */
  maxUploadBytes?: number;
}

export type ExecPolicy = Required<ExecOptions>;

export type FsPolicy = Required<FsOptions>;

export interface SandboxPolicy {
  resources: ResourcePolicy;
  lifetime: LifetimePolicy;
  snapshots: SnapshotPolicy;
  /** Absent when the sandbox places no limit on exec. */
  exec?: ExecPolicy;
  /** Absent when the sandbox places no limit on file access. */
  fs?: FsPolicy;
  network: NetworkPolicy;
  networks: Required<NetworkMembership>[];
  /** Volumes the sandbox has mounted. */
  volumes: Required<VolumeMount>[];
  bandwidth: BandwidthPolicy;
  diskIo: DiskIoPolicy;
}

/**
 * How fast each of the sandbox's drives serves reads and writes: its root
 * disk and every block volume takes these limits on its own, reads and writes
 * drawing on the same ones. An omitted field takes the node's default on a
 * create and is left as it is on an update. A value above the node's maximum
 * is refused.
 */
export interface DiskIoPolicy {
  /** Sustained bytes per second on each drive; 0 is unlimited. */
  bytesPerSec?: number;
  /**
   * Bytes a drive serves at once after a quiet spell, refilled at the rate;
   * at least a fifth of a second at it and 1310720. Omitted with a rate given,
   * half a second at it.
   */
  burstBytes?: number;
  /** Sustained requests per second on each drive; 0 is unlimited. */
  opsPerSec?: number;
  /**
   * Requests a drive serves at once after a quiet spell; at least a fifth of
   * a second at the rate. Omitted with a rate given, half a second at it.
   */
  burstOps?: number;
}

/** Options for {@link Sandbox.updateDiskIo}. */
export interface UpdateDiskIoOptions extends CallOptions, DiskIoPolicy {}

/**
 * What {@link Sandbox.updateDiskIo} did: `live` on a running sandbox,
 * `next_boot` on one that is not running, or `unchanged`.
 */
export interface DiskIoUpdate {
  change: ResourceChange;
}

/**
 * One direction's token bucket. An omitted field takes the node's default on
 * a create and is left as it is on an update.
 */
export interface BandwidthLimit {
  /** Sustained rate in bytes per second; 0 is unlimited. */
  bytesPerSec?: number;
  /**
   * Bytes that pass at once after a quiet spell, refilled at the rate; at
   * least a fifth of a second at it and 65536. Omitted with a rate given,
   * half a second at it.
   */
  burstBytes?: number;
}

/**
 * How fast the sandbox's network passes traffic: `egress` is what it sends,
 * `ingress` what it receives, replies to its own connections included. A
 * value above the node's maximum is refused.
 */
export interface BandwidthOptions {
  egress?: BandwidthLimit;
  ingress?: BandwidthLimit;
}

/** The limits a sandbox runs with, as its node resolved them. */
export interface BandwidthPolicy {
  egress: BandwidthLimit;
  ingress: BandwidthLimit;
}

/** Options for {@link Sandbox.updateNetworks}. */
export interface UpdateNetworksOptions extends CallOptions {
  /** Name the sandbox answers to on networks that set no alias. */
  alias?: string;
}

/** Options for {@link Sandbox.updateBandwidth}. */
export interface UpdateBandwidthOptions extends CallOptions, BandwidthOptions {}

/**
 * What {@link Sandbox.updateBandwidth} did: `live` on a running sandbox,
 * `next_boot` on one that is not running, or `unchanged`.
 */
export interface BandwidthUpdate {
  change: ResourceChange;
}

/**
 * What a sandbox has actually consumed.
 *
 * Accumulated across every VM it has run, so a pause and a resume do not
 * reset it. A sandbox that has not run anything reports zeroes.
 */
export interface Usage {
  /**
   * Host CPU in microseconds, read from the sandbox's cgroup. That covers the
   * whole VMM: the guest's vCPU threads and the hypervisor's own work for them.
   */
  cpuUsageUsec: number;
  /** Bytes delivered to the guest, counted at its tap. */
  rxBytes: number;
  /** Bytes the guest sent, counted at the same place. */
  txBytes: number;
  /**
   * Times the bandwidth limit held back what the sandbox sent and received.
   * Firecracker and macOS nodes count them; under Cloud Hypervisor they stay
   * 0.
   */
  egressThrottled: number;
  ingressThrottled: number;
  /**
   * Times the disk limit held back the sandbox's drives' requests.
   * Firecracker counts them; under Cloud Hypervisor it stays 0.
   */
  diskThrottled: number;
}

/**
 * The machine {@link Sandbox.updateResources} changes. The host limits move
 * together; 0, or an empty `cpusetCpus`, clears one.
 */
export interface ResourceUpdateOptions extends CallOptions {
  vcpus?: number;
  memoryMib?: number;
  diskMib?: number;
  cpus?: number;
  reservedCpus?: number;
  cpuShares?: number;
  cpusetCpus?: string;
  blkioWeight?: number;
  /**
   * Resize a sandbox that is not running and start it in the same call. A
   * suspended one is resumed and stopped cleanly first, once the new shape
   * is known to fit its node.
   */
  boot?: boolean;
}

/**
 * What became of one field. `live`: applied to the running guest. `partial`:
 * applied to the running guest in part, `value` being as far as it got and
 * `reason` saying why it stopped. `next_boot`: recorded on a shut-down sandbox
 * for its next boot. `offline`: a shut-down sandbox's disk resized now.
 * `pending`: a running guest takes it only at its next boot, and keeps
 * `value` until then. `refused`: not applied, and `reason` says why. `unchanged`: it already had
 * that value.
 */
export type ResourceChange =
  | "unchanged"
  | "live"
  | "partial"
  | "next_boot"
  | "offline"
  | "pending"
  | "refused"
  | "unknown";

/** What became of one field of {@link Sandbox.updateResources}. */
export interface ResourceOutcome {
  change: ResourceChange;
  previous: number;
  /**
   * What the sandbox has now: the value asked for, `previous` when refused,
   * or as far as a partial change got.
   */
  value: number;
  reason: string;
}

/**
 * What became of the host limits, which change together: `live` on a running
 * sandbox, `next_boot` when it next runs. The values are the sandbox's
 * `policy.resources`.
 */
export interface LimitsOutcome {
  change: ResourceChange;
  reason: string;
}

/** What {@link Sandbox.updateResources} did, a field per one asked for. */
export interface ResourcesUpdate {
  vcpus?: ResourceOutcome;
  memoryMib?: ResourceOutcome;
  diskMib?: ResourceOutcome;
  /** Present when any host limit was asked for. */
  limits?: LimitsOutcome;
  /**
   * The root filesystem's size after a disk change, in bytes. 0 when no guest
   * has seen the disk yet: a shut-down sandbox grown, whose guest fills it on
   * its next boot.
   */
  filesystemBytes: number;
}

/**
 * One VM boot inside a sandbox's life.
 *
 * A sandbox outlives its VMs: a pause ends one and a resume starts the next,
 * and a fork or a create from a snapshot starts one from state written
 * elsewhere.
 */
export interface Session {
  id: string;
  sandboxId: string;
  startedAt: Date;
  /**
   * `null` while the session is open, and for one the node died during:
   * nothing recorded when that VM stopped.
   */
  endedAt: Date | null;
  startedBy: SessionStart;
  /** `null` while the session is open. */
  endedBy: SessionEnd | null;
}

/**
 * How a VM started. `boot` is from a template, `restore` from a fork or a
 * snapshot, `resume` from the sandbox's own suspend state.
 */
export type SessionStart = "boot" | "restore" | "resume" | "unknown";

/**
 * How a VM stopped. `stopped` is a shutdown through the API; `guest_exited` a
 * guest that powered off, halted, rebooted without systemd or panicked;
 * `crashed` a VMM that was killed or failed. `unknown` is a session that was
 * open when the node died.
 */
export type SessionEnd =
  | "suspended"
  | "deleted"
  | "failed"
  | "stopped"
  | "guest_exited"
  | "crashed"
  | "unknown";

export interface SandboxInfo {
  id: string;
  /** The name it was created with, or `""` when it was created without one. */
  name: string;
  nodeId: string;
  /** The template as it was named at create. */
  template: string;
  /** The build it was created from, `sha256:<hex>`. */
  buildDigest: string;
  state: SandboxState;
  createdAt: Date;
  /** Address the sandbox holds on the networks it joined. */
  guestIp: string;
  tags: Record<string, string>;
  policy: SandboxPolicy;
  /**
   * Whether the node hosting the sandbox has missed its heartbeats. When true,
   * `state` is a stale reading and calls fail until the node returns.
   */
  unreachable: boolean;
  /** What the sandbox has consumed, as of this reading. */
  usage: Usage;
  /**
   * Suspended with its latest suspend in the object store, so it can resume
   * on another node. A durable sandbox with an empty `nodeId` is held by no
   * node, and its next resume places it.
   */
  durable: boolean;
  /** The hypervisor it runs under, and the version its saved state needs. */
  hypervisor: string;
  hypervisorVersion: string;
  /**
   * The kernel its guest runs: the one it was created with or last booted
   * on its disk. Saved memory restores only onto this kernel. `null` for a
   * guest booted from firmware or installed whole.
   */
  kernel: KernelInfo | null;
  /**
   * The node kernel a boot with `kernel` chose, which its later boots run in
   * place of its template's. Empty runs its template's.
   */
  chosenKernel: string;
  /**
   * The labels its create asked for, which every later placement of it on
   * another node holds to. A fork carries its source's.
   */
  nodeLabels: Record<string, string>;
  /** The lessee it runs for, fixed at its create; empty for none. */
  lessee: string;
  /**
   * A start or move of it waits for a slot under its lessee; `stateReason`
   * says which and why. A remove or a stop cancels it.
   */
  placementPending: boolean;
  /** Why it is in its state, when the node or orchestrator says. */
  stateReason: string;
  /** `linux`, `windows` or `macos`, from its template. */
  guestOs: string;
  /**
   * The Remote Desktop logon a create with `remoteDesktop` made, on the
   * handle that create returned only; `null` everywhere else.
   */
  remoteDesktop: RemoteDesktopCredential | null;
  /**
   * How a Windows guest created with an activation activates, and how the
   * last attempt went; `null` for none.
   */
  activation: WindowsActivation | null;
  /**
   * Its display's resolution, for a sandbox of a template with a display;
   * `null` for a headless one.
   */
  display: DisplayResolution | null;
  /** Public addresses of either family attached to it. */
  publicIps: PublicIp[];
  /**
   * When its latest checkpoint was captured; `null` for none. Once its node
   * is gone, what it did after this is lost.
   */
  checkpointAt: Date | null;
  /**
   * What that checkpoint holds, and so what a recovery does: boot on the
   * saved disk, or resume the saved memory. `null` for none.
   */
  checkpointKind: CheckpointKind | null;
  /**
   * The saved memory it was to start from (a snapshot's, a fork source's, a
   * suspend's or a memory checkpoint's) could not be restored, so it was
   * discarded and the guest booted cold on the disk saved with it.
   * `memoryDiscardedReason` says why.
   */
  memoryDiscarded: boolean;
  memoryDiscardedReason: string;
}

/** A dedicated public address, as the orchestrator records it. */
export interface PublicIp {
  address: string;
  /** 4 or 6. */
  family: number;
  /** The prefix routed to the sandbox: 32, or 128 or a subnet for IPv6. */
  prefixLen: number;
  pool: string;
  /** `allocated`, or `quarantined` while a released address sits out. */
  state: "allocated" | "quarantined" | "unknown";
  /** `""` while detached. */
  sandboxId: string;
  /** The node it reaches. A sandbox holding it stays there. */
  nodeId: string;
  allocatedAt: Date;
  /** `null` while detached. */
  attachedAt: Date | null;
  /** Set while a released address sits out its quarantine. */
  quarantinedUntil: Date | null;
}

/** Where public addresses come from. Operator configuration. */
export interface IpPool {
  name: string;
  /** One node, or every node carrying all of `nodeLabels`. */
  nodeId?: string;
  nodeLabels?: Record<string, string>;
  /** IPv4 ranges as `"first-last"`, and single addresses. */
  ranges?: string[];
  addresses?: string[];
  gateway?: string;
  /** The prefix of the gateway's network, e.g. 24. */
  prefixLen?: number;
  nameservers?: string[];
  /** An IPv6 prefix, and the size each sandbox gets from it. */
  prefix6?: string;
  perSandbox?: number;
  /** The upstream looks addresses up on the uplink, so the node answers for them. */
  onLink?: boolean;
  allowSmtp?: boolean;
  wakeOnTraffic?: boolean;
  quarantineSecs?: number;
  /** Read only. */
  total?: number;
  allocated?: number;
}

/** Options for {@link Ips.allocate}. */
export interface AllocateIpOptions extends CallOptions {
  pool?: string;
  /** 4 (the default) or 6. */
  family?: 4 | 6;
  /** Take one reaching this sandbox's node and attach it there, by id or name. */
  sandboxId?: string;
}

/** Options for {@link Ips.list}. */
export interface ListIpsOptions extends CallOptions {
  pool?: string;
  /** Only those attached to this sandbox, by id or name. */
  sandboxId?: string;
  /** Quarantined addresses too. Operators only. */
  quarantined?: boolean;
}

/** Inputs for a template pulled from a Sandbox Kit. */
export interface KitOptions {
  /** Create-phase arg values by name, applied to every Kit declaring the arg. */
  args?: Record<string, string>;
  /** Environment overrides for the Kit's processes, applied after image defaults. */
  env?: Record<string, string>;
  /**
   * Capability types to decline, by full name. A Kit requiring one is refused;
   * one asking optionally does without.
   */
  rejectCapabilities?: string[];
}

/** Options for {@link Sandbox.recreate}. */
export interface RecreateOptions extends CallOptions {
  /** Template for the new root disk. Omitted keeps the current one. */
  template?: string;
  /**
   * Kit inputs replacing the recorded ones: `args` and `env` by name,
   * `rejectCapabilities` wholesale, so an empty list clears it.
   */
  kit?: KitOptions;
  /**
   * Absolute paths, directories or files, copied from the old root disk to
   * the same place on the new one, with their owners, modes, times, links
   * and extended attributes. Linux guests only.
   */
  keep?: string[];
}

/** What a handle keeps for itself, beside what the server holds. */
export interface HandleOptions {
  /**
   * Environment for every command this handle runs, under whatever a single
   * command passes.
   *
   * Held by the handle, not by the sandbox: there is nowhere on the server to
   * put it, so a handle obtained in another process does not have it. Bake
   * anything that has to survive into the template.
   */
  env?: Record<string, string>;
  /**
   * Resume a suspended sandbox and retry once when a call needs it running.
   * Defaults to true.
   */
  autoResume?: boolean;
  /** Called with the sandbox whenever this handle resumes it. */
  onResume?: (sandbox: Sandbox) => void | Promise<void>;
}

export interface CreateOptions extends CallOptions, HandleOptions {
  /**
   * Name for the sandbox, usable anywhere its id is, and the only identity a
   * caller chooses: ids are generated by the server. 1 to 63 characters of
   * lowercase letters, digits and `-`, not starting or ending with `-`.
   *
   * Unique across the fleet, so a name already in use fails with
   * `already_exists`, and fixed once the sandbox exists.
   */
  name?: string;
  /**
   * Makes the create safe to retry. A create naming the request id of one
   * that already made a sandbox returns that sandbox instead of making
   * another, and one naming a create still running waits for it. Up to 128
   * characters of `[A-Za-z0-9._:-]`, such as a UUID.
   */
  requestId?: string;
  /** Guest image to boot. */
  template?: string;
  /**
   * Boot with a verbose kernel console, for debugging a template that does
   * not come up; read it with {@link Sandbox.console}. Boots cold, never
   * from a warm snapshot.
   */
  verboseConsole?: boolean;
  /**
   * Windows guests: turn Remote Desktop on and give Administrator a fresh
   * password, on the returned handle's {@link Sandbox.remoteDesktop} only.
   */
  remoteDesktop?: boolean;
  /**
   * Windows guests: activate with your own license, at create and at every
   * boot. `productKeySecret` names a stored secret holding the key.
   */
  activation?: { productKeySecret?: string; kmsHost?: string };
  /**
   * A resolution for the sandbox's display in place of its template's. Only
   * for a template with a display.
   */
  displayResolution?: DisplayResolution;
  /**
   * Snapshot id to start from. The sandbox **restores** that state instead of
   * booting, so it arrives with the snapshot's processes and memory, and
   * `template` and `resources` may not disagree with what the snapshot
   * holds. Placed on the node holding it, or on a compatible node when it is
   * durable and no node holds it. Memory that cannot be restored (saved under
   * another build of its hypervisor, or on a CPU no node can show) is
   * discarded and the snapshot's disk boots cold, which `memoryDiscarded`
   * records.
   */
  snapshot?: string;
  /**
   * With `snapshot`: fail with `failed_precondition` when the snapshot's
   * memory cannot be restored, rather than booting its disk cold.
   */
  requireMemory?: boolean;
  /** Machine shape. */
  resources?: ResourceOptions;
  /** The clocks the sandbox is measured against. */
  lifetime?: LifetimeOptions;
  /** Retention of the snapshots taken of it. */
  snapshots?: SnapshotPolicyOptions;
  /** Network bandwidth limits; what is omitted takes the node's default. */
  bandwidth?: BandwidthOptions;
  /** Disk I/O limits on each drive; what is omitted takes the node's default. */
  diskIo?: DiskIoPolicy;
  /**
   * Egress policy. Defaults to `"none"`: a sandbox with no network at all.
   * Network access is opt-in, not opt-out. Pass a mode for the common case, or
   * an object for the full policy.
   */
  networkPolicy?: NetworkInput;
  /**
   * Private networks to join. Sandboxes sharing a network name can address
   * each other regardless of their egress policy: a member is reachable at
   * `<alias>.<network>.internal`, and at `<sandboxId>.<network>.internal`
   * whether or not an alias was set.
   */
  networks?: ReadonlyArray<string | NetworkMembership>;
  /**
   * Volumes to mount. A sandbox that mounts one is placed on the node holding
   * it, and boots cold rather than restoring a warm snapshot.
   */
  volumes?: ReadonlyArray<VolumeMount>;
  /**
   * Inputs for a template pulled from a Sandbox Kit. A Kit template is
   * provisioned the way its descriptors ask whether or not this is set; on
   * any other template it is ignored.
   */
  kit?: KitOptions;
  /**
   * Name this sandbox answers to on the networks it joins. Defaults to the
   * sandbox id, which always resolves.
   */
  alias?: string;
  /**
   * Only place this sandbox on a node carrying every one of these labels,
   * e.g. `{ rack: "b7" }`. Burrow has no regions: operators label nodes with
   * `burrowd serve --label`, and this is how a caller says which hardware its
   * workload belongs on. No node carrying all of them fails with
   * `failed_precondition` rather than landing somewhere else.
   */
  nodeLabels?: Record<string, string>;
  /**
   * The lessee the sandbox runs for. It is placed only on a node leased to
   * this lessee, and never on the shared pool; a macOS template requires
   * one. Fixed once the sandbox exists.
   */
  lessee?: string;
  /**
   * Seconds to wait for a slot on one of the lessee's nodes when every one
   * is full. Omitted fails at once with `resource_exhausted`.
   */
  waitForSlotSecs?: number;
  /**
   * Allocated public IPs to attach once it is up. A static address places the
   * sandbox on the node it reaches.
   */
  publicIps?: string[];
  /**
   * Whether callers may run commands in this sandbox. Omitted allows exec,
   * which is the default for every sandbox.
   */
  exec?: ExecOptions;
  /**
   * What callers may do to this sandbox's filesystem. Omitted allows
   * everything; passing it at all is what turns the limits on.
   */
  fs?: FsOptions;
  /** Tags, at most 16. Keys are 1..64 bytes, values up to 256. */
  tags?: Record<string, string>;
}

/** Options for {@link Sandbox.get}. */
export interface GetOptions extends CallOptions, HandleOptions {
  /** Id or name. Every reference the API takes accepts either. */
  id: string;
}

/**
 * Options for {@link Sandbox.getOrCreate}.
 *
 * Everything {@link CreateOptions} takes, plus the hooks. The create options
 * apply only when the sandbox turns out not to exist; a sandbox that is already
 * there is returned as it is, rather than being reconfigured.
 */
export interface GetOrCreateOptions extends CreateOptions {
  /** Called with the sandbox when this call is the one that created it. */
  onCreate?: (sandbox: Sandbox) => void | Promise<void>;
  /**
   * Resume the sandbox if it is suspended. Defaults to false: a suspended
   * sandbox is handed back as it is, and the first call that needs a running
   * VM resumes it anyway unless `autoResume` is off.
   */
  resume?: boolean;
}

/** Options for {@link Sandbox.list}. */
export interface ListOptions extends CallOptions, HandleOptions {
  /** One tag as `"key=value"`, matched exactly. Omitted lists everything. */
  tag?: string;
  /** Only sandboxes run for this lessee. */
  lessee?: string;
}

/**
 * Options for {@link Sandbox.updateLifetime}. An omitted field is left where
 * it is, so `0` keeps meaning "unlimited" here as it does on create.
 */
export interface UpdateLifetimeOptions extends CallOptions, LifetimeOptions {
  /** How long the sandbox's snapshots are kept, held to a create's rules. */
  snapshots?: SnapshotPolicyOptions;
}

/** Options for {@link Sandbox.updateAccessPolicy}. */
export interface UpdateAccessOptions extends CallOptions {
  /**
   * Replaces the exec policy wholesale. Omitted leaves it exactly as it is.
   *
   * Unlike create, where an omitted section means "no restriction", omitting
   * one here means "do not touch it", so tightening `fs` cannot silently
   * re-open exec.
   */
  exec?: ExecOptions;
  /**
   * Replaces the file policy wholesale: every field is replaced together, so
   * restate the ones you want kept. Omitted leaves the policy as it is.
   */
  fs?: FsOptions;
}

/** Options for {@link Sandbox.move}. */
export interface MoveOptions extends CallOptions {
  /** The node to move to. Omitted places it like a create. */
  nodeId?: string;
  /** Labels the destination must carry, when no node is named. */
  nodeLabels?: Record<string, string>;
  /**
   * Clear the sandbox's `cpusetCpus` for the move. Without it, a destination
   * missing a pinned CPU is passed over, and a named one is refused before
   * anything is suspended.
   */
  dropCpuset?: boolean;
}

/** Options for {@link Sandbox.fork}. */
export interface ForkOptions extends CallOptions {
  /**
   * Name for the child. A fork never inherits its source's name, because a
   * name belongs to one sandbox.
   */
  name?: string;
  /**
   * Replaces the source's egress policy on the child. Omitted inherits it,
   * which is the usual case: a fork is meant to be the same sandbox again.
   */
  networkPolicy?: NetworkInput;
  /** Private networks the child joins instead of the source's. */
  networks?: ReadonlyArray<string | NetworkMembership>;
  /** Name the child answers to on those networks. */
  alias?: string;
  /** Replaces the source's exec policy on the child. Omitted inherits it. */
  exec?: ExecOptions;
  /** Replaces the source's fs policy on the child. Omitted inherits it. */
  fs?: FsOptions;
  /**
   * The child's vCPUs, memory and root disk; omitted keeps the source's. The
   * child restores at the source's shape and is resized live before it is
   * returned: memory within the source's `maxMemoryMib` and not below what it
   * booted with, a disk only bigger, vCPUs only under Cloud Hypervisor on
   * x86_64. What cannot be done live fails with `failed_precondition` before
   * the source is touched, as does any change for a Windows or macOS guest.
   */
  vcpus?: number;
  memoryMib?: number;
  diskMib?: number;
  /** The child's bandwidth limits; a direction omitted inherits the source's. */
  bandwidth?: BandwidthOptions;
  /**
   * The child's disk I/O limits; the byte rate and burst, or the request rate
   * and burst, omitted together inherit the source's.
   */
  diskIo?: DiskIoPolicy;
  /**
   * Require the source's node to carry every one of these labels. A fork is
   * built where its source's state already is, so this cannot move the child:
   * a source on a node without them fails with `failed_precondition`.
   */
  nodeLabels?: Record<string, string>;
  /**
   * Fail with `failed_precondition` when a suspended source's memory cannot
   * be restored on its node, rather than booting the child cold on its disk.
   */
  requireMemory?: boolean;
}

/** Options for {@link Sandbox.getCommand}. */
export interface GetCommandOptions extends CallOptions {
  /** Output offset to replay from, stdout and stderr counted together. */
  fromOffset?: number;
}

/** Options for {@link Sandbox.exposePort}. */
export interface ExposePortOptions extends CallOptions {
  /** Host port to publish on. Omitted lets the node pick one. */
  hostPort?: number;
  /** Forward UDP rather than TCP. */
  udp?: boolean;
}

/**
 * What the sandbox knows about a command it has run.
 *
 * Every byte a command prints is kept on the node until
 * {@link Sandbox.pruneCommands} removes it, unless the command asked for its
 * log to rotate.
 */
export interface CommandInfo {
  cmdId: string;
  /** argv, as the guest ran it. */
  cmd: string[];
  /** The user it ran as. Empty means root. */
  user: string;
  state: CommandState;
  /** Meaningful only once `state` is `"exited"`. */
  exitCode: number;
  startedAt: Date;
  /** `null` while the command is still running. */
  endedAt: Date | null;
  /** Output held on the node for a later {@link Sandbox.getCommand} to replay. */
  bufferedBytes: number;
  /** The signal that ended the command; 0 if none did. */
  exitSignal: number;
  /**
   * Output produced in all, stdout and stderr together: the offset a reader
   * that is up to date resumes from.
   */
  outputBytes: number;
}

export type CommandState = "running" | "exited" | "unknown";

/** A user created inside the guest. */
export interface GuestUser {
  username: string;
  uid: number;
  gid: number;
  /** The user's home, created 0700 so other sandbox users cannot read it. */
  home: string;
}

/** A Remote Desktop logon, shown once. */
export interface RemoteDesktopCredential {
  username: string;
  password: string;
  /** The guest port RDP listens on. */
  port: number;
}

/** How a Windows guest activates with the caller's own license. */
export interface WindowsActivation {
  /** The customer KMS host; empty for a product key alone. */
  kmsHost: string;
  /** A product key was installed at create; the key is never kept. */
  productKeyInstalled: boolean;
  activated: boolean;
  /** The license state Windows reports, and the failure when there was one. */
  status: string;
  checkedAt: Date | null;
}

/** A guest account whose password was set. */
export interface PasswordSet {
  username: string;
  /** The password generated when none was given, shown only here. */
  password: string;
  created: boolean;
}

/** A group created inside the guest. */
export interface GuestGroup {
  groupname: string;
  gid: number;
  /**
   * A directory the group's members share, group-owned and 2770 setgid so a
   * file created inside it stays readable by the rest of the group.
   */
  sharedDir: string;
}

export interface PortMapping {
  guestPort: number;
  hostPort: number;
  /** Whether the mapping forwards UDP rather than TCP. */
  udp: boolean;
  /** Address to reach the published port from outside the sandbox. */
  url: string;
  /**
   * Stable per-sandbox URL through the edge router on the node holding the
   * sandbox, `http://<port>-<sandbox-id>.<edge-domain>/`. Traffic arriving on it
   * for a suspended sandbox wakes it. Absent when that node runs no edge, which
   * means it has no hostname routing and {@link url} is the whole answer, and
   * always absent for a UDP mapping, which the edge cannot route.
   */
  edgeUrl?: string;
}

/**
 * A sandbox reachable through a tailcat address.
 *
 * The address is the credential: any `tailcat` client holding it can connect,
 * unless `allowedClients` narrows that. Treat it as a secret.
 */
export interface Share {
  address: string;
  /** Guest TCP ports reachable through the share; empty means every port. */
  ports: number[];
  /** `nodekey:<hex>` of each admitted client; empty admits anyone. */
  allowedClients: string[];
  /** When the current keys were issued. */
  createdAt: Date;
  /** Guest UDP ports reachable through the share; none unless listed or `allUdp`. */
  udpPorts: number[];
  allUdp: boolean;
  /**
   * Whether the guest really sees each client's own public IPv4 as the
   * packet source. A node that cannot carry the reply path serves from the
   * gateway whatever was asked for.
   */
  transparentIp: boolean;
}

/**
 * A token for a sandbox's display on the node that holds it.
 *
 * The node's Access service serves the display over its `Display` call, with
 * the token as a Bearer credential. Send `{ start: { sandboxId } }` and relay
 * RFB (VNC) bytes both ways, or send `{ start: { sandboxId, protocol:
 * "DISPLAY_PROTOCOL_H264" } }` and relay each message to and from a browser
 * WebSocket as one binary message, for the H.264 page `burrow display`
 * serves. Keep the relay on a server: the token is a bearer credential;
 * treat it as a secret.
 */
export interface DisplayAccess {
  /** Where the Access service is, e.g. `https://node-a.example.com:7073`. */
  endpoint: string;
  token: string;
  /** The id the Display call names; the node does not resolve names. */
  sandboxId: string;
  nodeId: string;
  expiresAt: Date;
  /** The token carries `display:view` alone: keyboard, pointer and resize are dropped. */
  viewOnly: boolean;
}

export interface DisplayAccessOptions extends CallOptions {
  /** Frames only. Omitted, the token carries `display:control`. */
  viewOnly?: boolean;
  /** Seconds the token lasts, at most 3600. Omitted or 0 is five minutes. */
  ttlSecs?: number;
}

export interface DisplayRegion {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** A sandbox's display, or a region of it, as a PNG. */
export interface Screenshot {
  png: Buffer;
  width: number;
  height: number;
}

export interface ScreenshotOptions extends CallOptions {
  /** Only this part of the display. Omitted, the whole display. */
  region?: DisplayRegion;
}

export interface WaitForSettleOptions extends CallOptions {
  /** How long the display has to go without a change. Omitted is 500. */
  quietMs?: number;
  /** How long to wait in all, at most 600000. Omitted is 30000. */
  settleTimeoutMs?: number;
  /** Resolve with the settled display as a PNG. */
  screenshot?: boolean;
  /** With `screenshot`, only this part of the display. */
  region?: DisplayRegion;
}

/** A pointer button. */
export type PointerButton = "left" | "middle" | "right";

export interface ClickOptions extends CallOptions {
  /** Omitted is the left button. */
  button?: PointerButton;
  /** Clicks in a row: 2 for a double click, at most 3. Omitted is 1. */
  count?: number;
}

export interface ButtonOptions extends CallOptions {
  /** Omitted is the left button. */
  button?: PointerButton;
}

export interface ScrollOptions extends CallOptions {
  /** Wheel steps right, or left when negative; at most 100. */
  dx?: number;
  /** Wheel steps down, or up when negative; at most 100. */
  dy?: number;
}

export interface TypeTextOptions extends CallOptions {
  /** Pause after each character, at most 1000. Omitted is none. */
  delayMs?: number;
}

export interface PressKeysOptions extends CallOptions {
  /** How long the keys are held before release, at most 10000. Omitted is none. */
  holdMs?: number;
}

export interface RecordingOptions extends CallOptions {
  /** Where the MP4 goes in the sandbox. Omitted is /tmp/burrow-recording-<id>.mp4. */
  path?: string;
  /** Frames a second at most, up to 60. Omitted is 30. */
  maxFps?: number;
  /** Target bitrate. Omitted is one by the display's size. */
  bitrateKbps?: number;
}

/** A display recording in progress, writing an MP4 file in the sandbox. */
export interface Recording {
  id: string;
  /** Where the file is in the sandbox. */
  path: string;
}

/** A finished recording: its file in the sandbox and what it holds. */
export interface RecordingSummary {
  path: string;
  bytes: number;
  durationMs: number;
  frames: number;
}

export interface ShareOptions extends CallOptions {
  /** Guest TCP ports reachable through the share. Omitted shares every port. */
  ports?: number[];
  /** Client node keys admitted, as `nodekey:<hex>`. Omitted admits anyone. */
  allowedClients?: string[];
  /** Issue new keys, and so a new address, to an existing share. */
  rotate?: boolean;
  /** Guest UDP ports reachable through the share. Omitted shares no UDP. */
  udpPorts?: number[];
  /** Share every UDP port. */
  allUdp?: boolean;
  /**
   * Source connections from the client's own public IPv4, which is what the
   * guest sees by default. `false` sources them from the gateway.
   */
  transparentIp?: boolean;
}

/** A node's disk, as its last heartbeat reported it. */
export interface DiskCapacity {
  freeBytes: number;
  totalBytes: number;
  /** What the node keeps free and promises to no sandbox. */
  reserveBytes: number;
  /** Disk promised to sandboxes, counted against free space. */
  provisionedBytes: number;
  /** How far promises may exceed free space; 1 means never. */
  overcommit: number;
}

/** What a guest kernel has built in, read from the image itself. */
export interface KernelCapabilities {
  /** KVM, which {@link ResourceOptions.nestedVirt} needs. */
  kvm: boolean;
  /** virtio-mem, which live memory changes plug and unplug through. */
  virtioMem: boolean;
  vsock: boolean;
  virtioBlk: boolean;
  ext4: boolean;
  /** virtio-gpu and virtio-input, which a template with a display needs. */
  display: boolean;
}

/** A guest kernel, named on a node and identified by content. */
export interface KernelInfo {
  /** The node's name for it, e.g. `"ch-linux"`. */
  name: string;
  /** SHA-256 of the image, in hex. */
  digest: string;
  /** Its `Linux version`, e.g. `"7.2.8+"`. */
  version: string;
  /** `x86_64` or `aarch64`. */
  arch: string;
  capabilities: KernelCapabilities;
  /** `ikconfig`, `config` or `strings`: how the capabilities were read. */
  detectedFrom: string;
}

/** A kernel a node offers templates. */
export interface NodeKernel extends KernelInfo {
  /** Hypervisors it boots under. */
  hypervisors: string[];
  /** Hypervisors it is the node's default for. */
  defaultFor: string[];
}

export interface NodeInfo {
  id: string;
  address: string;
  hostname: string;
  totalVcpus: number;
  /** Host CPU promised to sandboxes here: each one's `cpus` where set, else its vCPUs. */
  committedCpus: number;
  totalMemoryMib: number;
  freeMemoryMib: number;
  runningSandboxes: number;
  healthy: boolean;
  draining: boolean;
  lastHeartbeatAt: Date;
  /**
   * What the operator labelled this node with. Constrain a create to hardware
   * carrying particular labels with {@link CreateOptions.nodeLabels}.
   */
  labels: Record<string, string>;
  /** Cpu architecture. Durable snapshots only restore on a matching node. */
  arch: string;
  /** Each offered hypervisor's version. Saved state needs an exact match. */
  hypervisorVersions: Record<string, string>;
  /**
   * Can give a sandbox its own /dev/kvm ({@link ResourceOptions.nestedVirt}),
   * with a kernel here whose capabilities have `kvm`.
   */
  nestedVirtSupported: boolean;
  /** Guest kernels a template can be built with here. */
  kernels: NodeKernel[];
  /** Absent for a node that does not report disk. */
  disk?: DiskCapacity;
  /** Free disk is below the reserve; the node refuses creates until it is not. */
  diskLow: boolean;
  /** Takes only sandboxes whose lessee holds its lease; always on a Mac. */
  leaseRequired: boolean;
  /** The most sandboxes it holds at once, 0 for no cap. */
  maxSandboxes: number;
  /** Each hypervisor's cap. A Mac caps `vz` at 2. */
  maxSandboxesByHypervisor: Record<string, number>;
  /** Healthy and passing every readiness check; only a ready node is given new sandboxes. */
  ready: boolean;
  /** Each failing readiness check, as `name: reason`. */
  notReadyReasons: string[];
  /** The Burrow release the node runs. */
  version: string;
}

/** One check of whether a process can take new work. */
export interface ReadinessCheck {
  name: string;
  passing: boolean;
  /** Why it fails; empty when it passes. */
  reason: string;
}

/** A one-time pass moving state into this release's format or layout. */
export interface Migration {
  name: string;
  /** `node` or `orchestrator`. */
  scope: string;
  remaining: number;
  done: boolean;
  detail: string;
}

export interface ClusterNode {
  id: string;
  version: string;
  healthy: boolean;
  ready: boolean;
  draining: boolean;
  readiness: ReadinessCheck[];
  migrations: Migration[];
  lastHeartbeatAt: Date | null;
}

export interface OrchestratorReplica {
  id: string;
  address: string;
  version: string;
  leader: boolean;
  /** The replica that answered. */
  answering: boolean;
  lastSeenAt: Date | null;
}

export interface ClusterStatus {
  version: string;
  nodes: ClusterNode[];
  replicas: OrchestratorReplica[];
  /** The passes the orchestrator runs over the fleet's stored state. */
  migrations: Migration[];
  /** Every pass on every node and on the orchestrator is done. */
  migrated: boolean;
}

export interface UpgradeBlocker {
  subject: string;
  problem: string;
  action: string;
}

/** Whether the cluster can move to the next release. */
export interface UpgradeCheck {
  ready: boolean;
  version: string;
  blockers: UpgradeBlocker[];
}

/** Slots in use against one cap on a node. */
export interface SlotUsage {
  /** The hypervisor of a per-hypervisor cap; empty for the node's total. */
  class: string;
  used: number;
  max: number;
}

/** A node leased to one lessee. */
export interface Lease {
  nodeId: string;
  lessee: string;
  startedAt: Date;
  /** The earliest a release is accepted. */
  minReleaseAt: Date;
  /** The lessee's slots in use on the node, one per capped class. */
  slots: SlotUsage[];
}

/** A lease granted or released, or a release refused. */
export interface LeaseEvent {
  id: number;
  at: Date;
  nodeId: string;
  lessee: string;
  kind: "granted" | "released" | "release_refused" | "unknown";
  /** Why a release was refused. */
  reason: string;
  /** A digest of the operator token that asked. */
  actor: string;
}

/** Options for {@link Burrow.leaseNode}. */
export interface LeaseNodeOptions extends CallOptions {
  /** The shortest the lease runs, in seconds. A release before then is refused. */
  minDurationSecs?: number;
}

/** Options for {@link Burrow.leases}. */
export interface LeasesQuery extends CallOptions {
  lessee?: string;
  nodeId?: string;
}

/** Options for {@link Burrow.leaseEvents}. */
export interface LeaseEventsQuery extends CallOptions {
  lessee?: string;
  nodeId?: string;
  from?: Date | number;
  to?: Date | number;
  limit?: number;
}

/** Options for {@link Sandbox.start}. */
export interface StartOptions extends CallOptions {
  /** Boot the kernel the sandbox last ran. */
  keepKernel?: boolean;
  /**
   * Boot this kernel of the sandbox's node instead, by the name
   * {@link NodeInfo.kernels} lists, keeping its disks. It becomes the
   * sandbox's chosen kernel, which every later boot runs. Only a stopped
   * sandbox changes kernel: a suspended one is refused with
   * FAILED_PRECONDITION.
   */
  kernel?: string;
  /**
   * Boot its template's current kernel and clear its chosen kernel, so that
   * later boots run its template's again. At most one of `keepKernel`,
   * `kernel` and `buildKernel` is given.
   */
  buildKernel?: boolean;
}

/** Options for {@link Burrow.drainNode}. */
export interface DrainOptions extends CallOptions {
  /** Also suspend every sandbox the node runs, so the drain leaves nothing live. */
  suspend?: boolean;
  /** Drain although sandboxes here hold public IPs; they stay on this node. */
  keepPinned?: boolean;
}

/** One recorded egress attempt or DNS lookup. */
export interface AuditEvent {
  at: Date;
  sandboxId: string;
  sourceIp: string;
  destination: string;
  /** Hostname when burrow could identify one, otherwise empty. */
  host: string;
  port: number;
  allowed: boolean;
  reason: string;
  bytesSent: number;
  bytesReceived: number;
  nodeId: string;
}

export interface AuditQuery extends CallOptions {
  sandboxId?: string;
  /** Only attempts that were refused. */
  deniedOnly?: boolean;
  /** Lower bound. */
  since?: Date | number;
  limit?: number;
}

/**
 * What happened to a sandbox. `recovered` is one a node found on restart;
 * `ip_attached` and `ip_detached` carry the address as their detail, and
 * `memory_discarded` why saved memory could not be restored. `resized` is a
 * running sandbox's vCPUs or memory changing, with the new shape.
 */
export type EventKind =
  | "created"
  | "started"
  | "agent_ready"
  | "stopped"
  | "destroyed"
  | "snapshot_created"
  | "recovered"
  | "ip_attached"
  | "ip_detached"
  | "memory_discarded"
  | "resized"
  | "unknown";

/**
 * One thing that happened to a sandbox, from the fleet's lifecycle log.
 *
 * Each event carries the sandbox's cpu and network totals at that instant, so
 * the interval between two events is time spent in one state at one shape.
 */
export interface LifecycleEvent {
  /** Position in the fleet-wide log. Pass it as `after` to resume. */
  seq: number;
  nodeId: string;
  /** Position in the recording node's own log. */
  nodeSeq: number;
  at: Date;
  sandboxId: string;
  kind: EventKind;
  state: SandboxState;
  /**
   * How a VM started (`boot`, `restore`, `resume`) or stopped (`suspended`,
   * `deleted`, `stopped`, `guest_exited`, `crashed`, `failed`, or `lost` for a
   * VM a node found gone on restart), what a sandbox was created from (`fork:<id>`,
   * `snapshot:<id>`), or the snapshot a commit produced.
   */
  detail: string;
  template: string;
  tags: Record<string, string>;
  cpuUsageUsec: number;
  rxBytes: number;
  txBytes: number;
  vcpus: number;
  memoryMib: number;
}

/** Options for {@link Burrow.events}. */
export interface EventsOptions extends CallOptions {
  /** Start after this `seq`. Omitted replays from the oldest event kept. */
  after?: number;
  /** Only events for this sandbox, by id or name. */
  sandboxId?: string;
  /** Keep yielding new events after the replay instead of ending. */
  follow?: boolean;
  /** Cap on replayed events. Omitted lets the server choose. */
  limit?: number;
}

/**
 * What a sandbox was doing over an interval. Coarser than its state: paused
 * and suspended both hold memory and no cpu, failed and stopped both hold a
 * disk and nothing else.
 */
export type UsageState = "running" | "suspended" | "stopped" | "unknown";

/** What {@link Burrow.usage} sums by. `tag:<key>` groups by that tag's value. */
export type UsageGroup = "sandbox" | "template" | "node" | "state" | "lessee" | `tag:${string}`;

/** Options for {@link Burrow.usage}. */
export interface UsageQuery extends CallOptions {
  /** Intervals that start at or after this. Omitted leaves the window open. */
  from?: Date | number;
  /** Intervals that start before this. */
  to?: Date | number;
  /** One sandbox, by id or by the name of one that still exists. */
  sandboxId?: string;
  /** Only sandboxes that carried every one of these tags. */
  tags?: Record<string, string>;
  /** Only sandboxes run for this lessee. */
  lessee?: string;
  /** Given, the report holds sums per group and state instead of intervals. */
  groupBy?: UsageGroup;
  /** Continue an export after this interval id, from `nextAfterId`. */
  afterId?: number;
  /** Intervals per page. Omitted lets the server choose; sums are never paged. */
  limit?: number;
  /**
   * Count the stretch since each open interval began, up to the last
   * heartbeat. Defaults to true; never applies with `afterId`.
   */
  includeOpen?: boolean;
}

/**
 * One stretch a sandbox spent in one state at one shape, from the usage
 * ledger. The usage is the difference of the sandbox's totals at the two
 * bounds, so it survives the sandbox and its node.
 */
export interface UsageInterval {
  /** Ledger row id, ascending in write order. 0 for an open interval. */
  id: number;
  sandboxId: string;
  nodeId: string;
  template: string;
  tags: Record<string, string>;
  state: UsageState;
  vcpus: number;
  memoryMib: number;
  startedAt: Date;
  /** `null` while the interval is open. */
  endedAt: Date | null;
  cpuUsageUsec: number;
  rxBytes: number;
  txBytes: number;
  /**
   * The event kind that ended the state, `checkpoint` for the hourly split,
   * or `write_off` for a node that went silent. Empty while open.
   */
  closedBy: string;
  open: boolean;
  /** The lessee the sandbox ran for, empty for none. */
  lessee: string;
}

/** Intervals summed for one group in one state. */
export interface UsageSum {
  group: string;
  state: UsageState;
  intervals: number;
  durationMs: number;
  /** Duration weighted by vCPUs, for vCPU-hours. */
  vcpuMs: number;
  /** Duration weighted by memory, for GiB-hours. */
  memoryMibMs: number;
  cpuUsageUsec: number;
  rxBytes: number;
  txBytes: number;
}

export interface UsageReport {
  intervals: UsageInterval[];
  sums: UsageSum[];
  /** Pass as `afterId` for the next page; 0 when there is none. */
  nextAfterId: number;
}

/** One drive's I/O since the VM started, as its VMM counts it. */
export interface DriveStats {
  /** `rootfs` for the root disk; `burrow-volume` and its position for a volume. */
  id: string;
  readBytes: number;
  writeBytes: number;
  reads: number;
  writes: number;
  readBytesPerSec: number;
  writeBytesPerSec: number;
  readsPerSec: number;
  writesPerSec: number;
}

/**
 * A sandbox's usage as its node measures it from the host side. Nothing in it
 * comes from inside the guest. The rates and `cpuPercent` cover `intervalMs`
 * up to `sampledAt`; a sandbox that is not running reads 0 for each.
 */
export interface SandboxStats {
  sandboxId: string;
  state: SandboxState;
  sampledAt: Date | null;
  intervalMs: number;
  /** Of the sandbox's vCPUs: 100 is every vCPU busy throughout. */
  cpuPercent: number;
  cpuUsageUsec: number;
  vcpus: number;
  /** Thousandths of a host CPU; 0 is none. */
  cpuMaxMillis: number;
  cpuReserveMillis: number;
  /** The memory the VM was given: its limit. */
  memLimitBytes: number;
  /**
   * Host memory the node spends on the VM. A guest freeing memory does not
   * lower it. 0 where it cannot be read.
   */
  memResidentBytes: number;
  rxBytes: number;
  txBytes: number;
  rxBytesPerSec: number;
  txBytesPerSec: number;
  /** Empty on a macOS node, whose hypervisor does not count drive I/O. */
  drives: DriveStats[];
}

/** A display's resolution in pixels, from 640x480 to 3840x2160. */
export interface DisplayResolution {
  width: number;
  height: number;
}
