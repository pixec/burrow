use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Args;
use tonic::transport::Server;

use burrow_proto::common::v1::{NodeInfo, NodeStatus};
use burrow_proto::node::v1 as nodepb;
use burrow_proto::node::v1::node_registry_client::NodeRegistryClient;
use burrow_proto::node::v1::node_service_server::NodeServiceServer;

use crate::nodeapi::NodeApi;
use crate::sandbox::{NodeConfig, SandboxManager};

#[derive(Args, Clone)]
pub struct ServeArgs {
    /// Orchestrator gRPC endpoint.
    #[arg(
        long,
        default_value = "http://127.0.0.1:7070",
        env = "BURROW_ORCHESTRATOR"
    )]
    pub orchestrator: String,
    /// Address to serve the node gRPC API on.
    #[arg(long, default_value = "127.0.0.1:7071", env = "BURROWD_LISTEN")]
    pub listen: std::net::SocketAddr,
    /// Address the orchestrator should dial us at; defaults to --listen.
    #[arg(long, env = "BURROWD_ADVERTISE")]
    pub advertise: Option<String>,
    /// Address to serve the /livez and /readyz probes on, over plain HTTP.
    /// They carry check names and failure reasons, nothing else.
    #[arg(long, default_value = "127.0.0.1:7079", env = "BURROWD_HEALTH_LISTEN")]
    pub health_listen: std::net::SocketAddr,
    /// TLS certificate for the node gRPC API, PEM, with --tls-key. It is
    /// also the client certificate this node presents to the orchestrator.
    /// Without it the API is plaintext.
    #[arg(long, env = "BURROWD_TLS_CERT", requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    #[arg(long, env = "BURROWD_TLS_KEY", requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// CA, PEM, that a caller's client certificate must chain to before the
    /// node gRPC API answers it: the orchestrator's --tls-cert.
    #[arg(long, env = "BURROWD_TLS_CLIENT_CA", requires = "tls_cert")]
    pub tls_client_ca: Option<PathBuf>,
    /// CA, PEM, that an https:// --orchestrator's certificate must chain to.
    #[arg(long, env = "BURROWD_ORCHESTRATOR_CA")]
    pub orchestrator_ca: Option<PathBuf>,
    /// Stable node id; keep this fixed per machine so re-registration
    /// preserves identity. Empty = orchestrator assigns one.
    #[arg(long, default_value = "", env = "BURROWD_NODE_ID")]
    pub node_id: String,
    /// Root of node state: images/, sandboxes/.
    #[arg(long, default_value = "/var/lib/burrow", env = "BURROW_DATA_DIR")]
    pub data_dir: PathBuf,
    #[arg(long, default_value = "/usr/local/bin/firecracker")]
    pub firecracker: PathBuf,
    /// Firecracker's block I/O engine for VMs booted from now on: `sync`, one
    /// request at a time on the VMM thread, or `async`, io_uring, which
    /// Firecracker calls a developer preview. On the test server `async`
    /// served 4k random reads at queue depth 32 about 6 times faster and
    /// random writes about a third slower. A snapshot, warm ones included,
    /// restores with the engine it was taken with.
    #[arg(
        long,
        default_value = "sync",
        value_parser = parse_io_engine,
        env = "BURROWD_FIRECRACKER_IO_ENGINE"
    )]
    pub firecracker_io_engine: burrow_vmm::IoEngine,
    /// Answer a fault on lazily served Firecracker memory with the 2 MiB
    /// block around it, collapsed into a transparent huge page, rather than
    /// with the one 4 KiB page asked for. On the test server first touch of
    /// 1 GiB went from 17 s to 1.1 s and buffered writes 4 times faster, but
    /// an idle 512 MiB sandbox cost 135 MiB rather than 58 and suspends write
    /// whole blocks. Off keeps 4 KiB filling, for density. Applies to VMs
    /// restored from now on.
    #[arg(
        long = "firecracker-huge-pages",
        default_value_t = true,
        action = clap::ArgAction::Set,
        env = "BURROWD_FIRECRACKER_HUGE_PAGES"
    )]
    pub is_firecracker_huge_page_fill_enabled: bool,
    /// Attach Firecracker's virtio devices over MMIO rather than PCI. A guest
    /// boots about 30 ms sooner without the PCI bus to enumerate, but no
    /// drive can be attached to a running guest: a volume is attached at
    /// boot, a create with volumes boots cold rather than from a warm
    /// snapshot, and a fork or snapshot is restored without new volumes.
    /// Saved state follows the transport, so state saved under the other
    /// setting does not restore.
    #[arg(long = "firecracker-mmio", env = "BURROWD_FIRECRACKER_MMIO")]
    pub is_firecracker_mmio: bool,
    /// Hypervisors this node offers, comma-separated: `firecracker`,
    /// `cloud-hypervisor`, `qemu`, and `vz` on a Mac. A template records one when it
    /// is built, and its
    /// sandboxes are only placed on nodes offering it. One whose binary is
    /// missing is left out of what the node advertises, with a warning.
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "firecracker",
        env = "BURROWD_HYPERVISORS"
    )]
    pub hypervisors: Vec<burrow_vmm::Hypervisor>,
    #[arg(long, default_value = "/usr/local/bin/cloud-hypervisor")]
    pub cloud_hypervisor: PathBuf,
    /// The edk2 build Cloud Hypervisor boots a guest without a kernel from.
    #[arg(long, default_value = burrow_vmm::cloud_hypervisor::DEFAULT_FIRMWARE)]
    pub cloud_hypervisor_firmware: PathBuf,
    /// QEMU's system emulator for this machine's architecture.
    #[arg(long, default_value = default_qemu())]
    pub qemu: PathBuf,
    /// Where QEMU's firmware and keymaps are, which QEMU is pointed at with
    /// `-L`.
    #[arg(long, default_value = burrow_vmm::qemu::DEFAULT_DATA_DIR)]
    pub qemu_data_dir: PathBuf,
    /// How QEMU runs guest code: `kvm`, or `tcg` on a host without KVM,
    /// which translates every guest instruction and runs guests many times
    /// slower, with no nested virtualization. Saved state follows the
    /// accelerator, so state saved under the other does not restore.
    #[arg(long, default_value = "kvm", env = "BURROWD_QEMU_ACCEL")]
    pub qemu_accel: burrow_vmm::qemu::Accel,
    /// swtpm, which gives each sandbox of a template asking for a TPM one of
    /// its own.
    #[arg(long, default_value = "/usr/bin/swtpm")]
    pub swtpm: PathBuf,
    /// Where each sandbox's TPM state is kept, in a directory named for it.
    /// Unset is `tpm/` under the data directory. Ubuntu's AppArmor profile
    /// for swtpm lets it write only under a few paths, among them
    /// `/var/lib/swtpm`; elsewhere it needs a local rule.
    #[arg(long)]
    pub tpm_state_dir: Option<PathBuf>,
    /// The first of the uids sandboxes' TPM emulators run as, each its
    /// sandbox's own: this plus its address block, up to 2^20 more. The range
    /// must hold no other user, the VMMs' from `--jail-uid-base` among them.
    #[arg(long, default_value_t = 300_000)]
    pub tpm_uid_base: u32,
    /// Suspend every running sandbox once the orchestrator has not confirmed
    /// what this node holds for this many seconds, and resume none until it
    /// does. A sandbox deleted or placed elsewhere during a partition then
    /// stops serving within the lease, rather than running until this node
    /// is heard from again. 0, the default, keeps sandboxes running.
    #[arg(long, default_value_t = 0, env = "BURROWD_CONFIRM_LEASE_SECS")]
    pub confirm_lease_secs: u64,
    /// Run Cloud Hypervisor unconfined even with `--jailer`: as root, in the
    /// host's namespaces, with the host's filesystem in view. For a dev box
    /// whose kernel cannot build the jail; nowhere a guest is untrusted.
    #[arg(
        long = "unjailed-cloud-hypervisor",
        env = "BURROWD_UNJAILED_CLOUD_HYPERVISOR"
    )]
    pub is_cloud_hypervisor_unjailed: bool,
    /// Run QEMU unconfined even with `--jailer`, as
    /// `--unjailed-cloud-hypervisor` does Cloud Hypervisor. QEMU's own
    /// seccomp filter still applies.
    #[arg(long = "unjailed-qemu", env = "BURROWD_UNJAILED_QEMU")]
    pub is_qemu_unjailed: bool,
    /// The fleet's bucket, as `s3://bucket[/prefix]`: every template build,
    /// and the snapshots, suspended sandboxes and volumes that outlive this
    /// node. Required. This node writes only under `nodes/<node id>/` there
    /// and reads builds from `shared/`. Credentials come from
    /// --object-store-credentials-file, or else AWS_ACCESS_KEY_ID and
    /// AWS_SECRET_ACCESS_KEY.
    #[arg(long, env = "BURROW_OBJECT_STORE")]
    pub object_store: Option<String>,
    /// A file holding this node's own object-store key: its access key id on
    /// the first line and its secret on the second. The key need reach only
    /// `nodes/<node id>/` and read `shared/`.
    #[arg(long, env = "BURROWD_OBJECT_STORE_CREDENTIALS_FILE")]
    pub object_store_credentials_file: Option<PathBuf>,
    /// The store's S3 endpoint, e.g. `https://s3.eu-west-1.amazonaws.com` or
    /// a self-hosted one. Required with --object-store.
    #[arg(long, env = "BURROW_OBJECT_STORE_ENDPOINT")]
    pub object_store_endpoint: Option<String>,
    /// Region the endpoint signs for, and the region a missing bucket is
    /// created in. Self-hosted stores accept anything.
    #[arg(long, default_value = "us-east-1", env = "BURROW_OBJECT_STORE_REGION")]
    pub object_store_region: String,
    /// A 32-byte key every node shares, sealing the brokered credentials a
    /// suspended sandbox carries into the object store. Without it a sandbox
    /// holding any stays on its node. Never generated: a key each node made
    /// for itself would seal what no other node can open.
    #[arg(long, env = "BURROW_OBJECT_STORE_KEY_FILE")]
    pub object_store_key_file: Option<PathBuf>,
    /// Use an object store that ignores conditional writes (`If-Match`,
    /// `If-None-Match`). A node takes a stored sandbox by a conditional write
    /// on its manifest, so on such a store two nodes adopting one sandbox at
    /// once can both run it. Without this flag a node refuses to start on one.
    #[arg(
        long = "allow-unconditional-object-store",
        env = "BURROW_ALLOW_UNCONDITIONAL_OBJECT_STORE"
    )]
    pub is_unconditional_object_store_allowed: bool,
    /// Seconds between uploads of a volume a running sandbox writes, each
    /// taken with the guest's filesystem frozen for the instant a reflink
    /// clone takes. A volume is also uploaded when its writer lets go or
    /// suspends. 0 uploads only then. Needs --object-store.
    #[arg(long, default_value_t = 300, env = "BURROWD_VOLUME_UPLOAD_SECS")]
    pub volume_upload_secs: u64,
    /// The shortest interval a running sandbox is checkpointed at: a policy
    /// asking for less is checkpointed this often instead, so no tenant can
    /// hammer the object store.
    #[arg(long, default_value_t = 60, env = "BURROWD_CHECKPOINT_MIN_SECS")]
    pub checkpoint_min_secs: u64,
    /// Tries per object-store request. Throttling (`503 SlowDown`) and
    /// transient failures are retried with exponential backoff and jitter.
    #[arg(long, default_value_t = 10, env = "BURROW_OBJECT_STORE_ATTEMPTS")]
    pub object_store_attempts: u32,
    /// Chunk uploads in flight to the object store on this node, across
    /// every sandbox.
    #[arg(long, default_value_t = 32, env = "BURROW_OBJECT_STORE_UPLOADS")]
    pub object_store_uploads: usize,
    /// Chunk uploads in flight to the object store per sandbox.
    #[arg(
        long,
        default_value_t = 8,
        env = "BURROW_OBJECT_STORE_UPLOADS_PER_SANDBOX"
    )]
    pub object_store_uploads_per_sandbox: usize,
    /// Appended to every guest kernel command line.
    #[arg(
        long,
        default_value = "quiet loglevel=0",
        env = "BURROW_GUEST_BOOT_ARGS"
    )]
    pub guest_boot_args: String,
    /// Boot every guest with a verbose console: `quiet` and `loglevel` are
    /// dropped from --guest-boot-args for `loglevel=7`. A create can ask for
    /// this for one sandbox.
    #[arg(long, env = "BURROW_GUEST_CONSOLE_VERBOSE")]
    pub guest_console_verbose: bool,
    /// Seconds a sandbox's agent gets to become reachable, at least. Each guest
    /// OS has its own timeout (30 s for Linux, 120 s for Windows, 240 s for
    /// macOS); this only raises it, never lowers it.
    #[arg(long, default_value_t = 0)]
    pub agent_timeout: u64,
    /// Default size a command's output log rotates at, as Docker's
    /// `max-size`; unset keeps every byte. An exec may ask for its own.
    #[arg(long, value_parser = burrow_common::cmdlog::parse_size, env = "BURROW_COMMAND_LOG_MAX_SIZE")]
    pub command_log_max_size: Option<u64>,
    /// Log files kept once rotating, as Docker's `max-file`.
    #[arg(
        long,
        default_value_t = 1,
        requires = "command_log_max_size",
        env = "BURROW_COMMAND_LOG_MAX_FILES"
    )]
    pub command_log_max_files: u32,
    /// Where the node's resolver listens. Must cover every sandbox's gateway
    /// address, which is why it binds all interfaces.
    #[arg(long, default_value = "0.0.0.0:53")]
    pub dns_listen: std::net::SocketAddr,
    /// Where guest lookups are forwarded.
    #[arg(long, default_value = "1.1.1.1:53")]
    pub dns_upstream: std::net::SocketAddr,
    /// Address the transparent egress proxy listens on. Must match the port
    /// the firewall redirects allowlist-mode traffic to.
    #[arg(long, default_value = "0.0.0.0:3128")]
    pub proxy_listen: std::net::SocketAddr,
    /// cgroup2 mount point used to cap sandbox CPU and memory.
    #[arg(long, default_value = "/sys/fs/cgroup")]
    pub cgroup_root: PathBuf,
    /// Address other nodes dial for the WireGuard mesh, e.g. `node-b:51820`.
    /// Without it this node still runs, but its sandboxes are only reachable
    /// by sandboxes on the same node.
    #[arg(long, env = "BURROW_MESH_ENDPOINT")]
    pub mesh_endpoint: Option<String>,
    /// Port the mesh listens on.
    #[arg(long, default_value_t = burrow_net::mesh::DEFAULT_PORT)]
    pub mesh_port: u16,
    /// Address the userspace mesh binds on a node without kernel WireGuard
    /// (macOS). A Linux node's `burrow-wg` listens on every address.
    #[arg(long, default_value = "0.0.0.0")]
    pub mesh_listen_address: std::net::IpAddr,
    /// Address a macOS node's published ports listen on. Defaults to the
    /// address the node is advertised at when it is one of this host's, and
    /// otherwise to --listen's: the address callers already reach the node
    /// by, never every interface unless that is what --listen names.
    #[arg(long)]
    pub publish_address: Option<std::net::IpAddr>,
    /// Days of egress audit to keep. 0 disables pruning, which lets audit
    /// rows grow without bound.
    #[arg(long, default_value_t = 7)]
    pub audit_retention_days: u32,
    /// Days a cached build layer and an unreferenced content-addressed blob
    /// are kept. 0 disables collection, which lets `blobs/` and `layers/` grow
    /// for the life of the node.
    #[arg(long, default_value_t = 7)]
    pub artifact_retention_days: u32,
    /// The join token, matching the orchestrator's --node-token.
    ///
    /// Presented only to register while this node holds no credential of its
    /// own. Orchestrator calls to this node are verified with a key derived
    /// from that credential, never with this token.
    #[arg(long, env = "BURROW_NODE_TOKEN", hide_env_values = true)]
    pub node_token: Option<String>,
    #[arg(long, env = "BURROW_NODE_TOKEN_FILE")]
    pub node_token_file: Option<PathBuf>,
    /// Start a sandbox whose resource limits cannot be applied, uncapped,
    /// instead of refusing it. Only for a host where cgroup2 is not writable
    /// and nothing else shares the machine: such a sandbox can take every CPU
    /// and all the memory the host has.
    #[arg(
        long = "allow-unlimited-resources",
        env = "BURROWD_ALLOW_UNLIMITED_RESOURCES"
    )]
    pub is_unlimited_resources_allowed: bool,
    /// Host memory a VMM is allowed beyond its guest and the page tables over
    /// it, as HYPERVISOR=MIB, e.g. `firecracker=48`. Repeatable. Adds to every
    /// sandbox's cgroup memory ceiling and to what placement charges this
    /// node. Defaults: firecracker FC_DEFAULT, cloud-hypervisor CH_DEFAULT,
    /// qemu QEMU_DEFAULT.
    #[arg(long = "vmm-memory-overhead-mib", value_parser = parse_vmm_overhead)]
    pub vmm_memory_overheads: Vec<(burrow_vmm::Hypervisor, u32)>,
    /// Serve restored guest memory from burrow's own page-fault handler.
    ///
    /// Off by default: firecracker's `File` backend already maps the snapshot
    /// demand-paged and shares one page cache across sandboxes restored from
    /// the same warm template, so this wins no density and costs a little, each
    /// served page becoming a private copy even when only read. Six sandboxes
    /// touching 768 MiB cost 857-876 MiB with it and 792-860 MiB without.
    ///
    /// Kept wired up because it is the only way to serve pages from something
    /// that is not a local file: a lazily fetched remote chunk, or a prefetch
    /// plan.
    #[arg(long = "lazy-memory", default_value_t = false, action = clap::ArgAction::Set)]
    pub is_memory_lazy: bool,
    /// How far the disk provisioned to sandboxes may exceed the filesystem
    /// their disks are on, less its reserve. Each sandbox is charged its whole
    /// disk and each volume its size, however many blocks they share with
    /// images or each other: at 1.0, the default, every provisioned byte has a
    /// byte of the filesystem behind it. Above 1.0 the node provisions more
    /// disk than it has, and a full filesystem fails every guest on it at once.
    #[arg(
        long,
        default_value_t = 1.0,
        value_parser = crate::diskcap::parse_overcommit,
        env = "BURROWD_DISK_OVERCOMMIT"
    )]
    pub disk_overcommit: f64,
    /// How far the CPU committed to sandboxes may exceed this node's cores.
    /// Each sandbox is charged its reservation, else its cap, else every
    /// vCPU. At 1.0, the default, every charged CPU has a core behind it. At
    /// 4.0 a 4-core node admits 16 one-vCPU sandboxes, which share the cores
    /// by their cgroup weight when all are busy. One sandbox still gets no
    /// more vCPUs than the node has cores.
    #[arg(
        long,
        default_value_t = 1.0,
        value_parser = burrow_common::cpu::parse_overcommit,
        env = "BURROWD_CPU_OVERCOMMIT"
    )]
    pub cpu_overcommit: f64,
    /// Release a suspended or stopped sandbox's CPU charge while it has no
    /// VM, and re-admit it before it resumes or boots. Off by default: a
    /// suspended sandbox keeps its charge, so a resume never finds the node
    /// oversubscribed. On, a resume or boot can fail with RESOURCE_EXHAUSTED
    /// while the sandbox stays suspended or stopped and its state is kept.
    #[arg(long, default_value_t = false, env = "BURROWD_CPU_SUSPEND_RELEASE")]
    pub cpu_suspend_release: bool,
    /// Take only sandboxes whose lessee holds this node's lease. A node
    /// offering vz requires a lease whether or not this is given.
    #[arg(
        long = "require-lease",
        default_value_t = false,
        env = "BURROWD_REQUIRE_LEASE"
    )]
    pub is_lease_required: bool,
    /// The most sandboxes the node holds at once, in any state: a total
    /// (`10`), or a hypervisor's cap (`vz=2`), repeatable or comma-separated.
    /// Builds and warm builds hold a slot while their VM runs. A node offering
    /// vz caps vz at 2, Apple's licence, and refuses a higher value.
    #[arg(long, value_delimiter = ',', env = "BURROWD_MAX_SANDBOXES")]
    pub max_sandboxes: Vec<String>,
    /// Sandboxes that may boot cold at once; more wait their turn. Booting
    /// keeps a guest's vCPUs busy until its agent accepts, so under
    /// `--cpu-overcommit` a burst of boots can take every host CPU. Creates,
    /// starts and warm snapshot builds are counted until the guest's agent
    /// accepts a connection. Restores from a warm snapshot, the helper VM a
    /// disk shrink boots and a macOS template's first boot are not. Unset is
    /// one per host CPU, and 0 is unlimited.
    #[arg(long, env = "BURROWD_COLD_BOOTS")]
    pub cold_boots: Option<usize>,
    /// Seconds a boot waits for a `--cold-boots` slot before its create is
    /// refused with UNAVAILABLE, for the caller to retry or place elsewhere.
    /// 0 waits for as long as it takes.
    #[arg(long, default_value_t = 300, env = "BURROWD_COLD_BOOT_WAIT_SECS")]
    pub cold_boot_wait_secs: u64,
    /// Disk to keep free on the filesystem sandboxes' disks are on (the
    /// jailer's chroot base under `--jailer`, else the data directory), in
    /// MiB. It is left out of what may be provisioned, and while free disk is
    /// below it creates, resumes and adopts are refused with ResourceExhausted
    /// and the node says so in its log and in `burrow node ls`. Unset keeps 5%
    /// of the filesystem.
    #[arg(long, env = "BURROWD_DISK_RESERVE_MIB")]
    pub disk_reserve_mib: Option<u64>,
    /// The interface public addresses arrive on. Unset uses the interface the
    /// node reaches each pool's gateway through.
    #[arg(long, env = "BURROWD_PUBLIC_INTERFACE")]
    pub public_interface: Option<String>,
    /// New inbound connections per second one sandbox's public addresses
    /// accept before the rest are dropped; 0 is unlimited.
    #[arg(long, default_value_t = 200, env = "BURROWD_INGRESS_NEW_PER_SEC")]
    pub ingress_new_per_sec: u32,
    /// Inbound kilobytes per second to one sandbox's public addresses before
    /// packets are dropped; 0 is unlimited.
    #[arg(long, default_value_t = 12_500, env = "BURROWD_INGRESS_KBYTES_PER_SEC")]
    pub ingress_kbytes_per_sec: u32,
    /// What each sandbox sends per second when its create names no egress
    /// rate: bytes, or a number with k, m or g for thousands, millions or
    /// billions of bytes, or with kbit, mbit or gbit for bits (`100mbit`). 0 is
    /// unlimited.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_EGRESS_RATE")]
    pub sandbox_egress_rate: u64,
    /// The egress burst that goes with that rate, in bytes; 0 is half a
    /// second at the rate.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_EGRESS_BURST")]
    pub sandbox_egress_burst: u64,
    /// The highest egress rate a sandbox may have. A create or update asking for
    /// more, or for no limit, is refused. 0 is no maximum.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_EGRESS_MAX_RATE")]
    pub sandbox_egress_max_rate: u64,
    /// The largest egress burst a sandbox may have; 0 is no maximum.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_EGRESS_MAX_BURST")]
    pub sandbox_egress_max_burst: u64,
    /// What each sandbox receives per second when its create names no ingress
    /// rate: bytes, or a number with k, m or g for thousands, millions or
    /// billions of bytes, or with kbit, mbit or gbit for bits (`100mbit`). 0 is
    /// unlimited.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_INGRESS_RATE")]
    pub sandbox_ingress_rate: u64,
    /// The ingress burst that goes with that rate, in bytes; 0 is half a
    /// second at the rate.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_INGRESS_BURST")]
    pub sandbox_ingress_burst: u64,
    /// The highest ingress rate a sandbox may have. A create or update asking for
    /// more, or for no limit, is refused. 0 is no maximum.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_INGRESS_MAX_RATE")]
    pub sandbox_ingress_max_rate: u64,
    /// The largest ingress burst a sandbox may have; 0 is no maximum.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_INGRESS_MAX_BURST")]
    pub sandbox_ingress_max_burst: u64,
    /// What each drive of a sandbox reads and writes per second when its
    /// create names no disk rate: bytes, or a number with k, m or g for
    /// thousands, millions or billions of bytes (`200m`). 0 is unlimited.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_DISK_RATE")]
    pub sandbox_disk_rate: u64,
    /// The disk burst that goes with that rate, in bytes; 0 is half a second
    /// at the rate.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_DISK_BURST")]
    pub sandbox_disk_burst: u64,
    /// The highest disk rate a sandbox may have. A create or update asking for
    /// more, or for no limit, is refused. 0 is no maximum.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_DISK_MAX_RATE")]
    pub sandbox_disk_max_rate: u64,
    /// The largest disk burst a sandbox may have, in bytes; 0 is no maximum.
    #[arg(long, default_value = "0", value_parser = burrow_common::bandwidth::parse_bytes, env = "BURROWD_SANDBOX_DISK_MAX_BURST")]
    pub sandbox_disk_max_burst: u64,
    /// The requests per second each drive of a sandbox serves when its create
    /// names no disk operation rate; 0 is unlimited.
    #[arg(long, default_value_t = 0, env = "BURROWD_SANDBOX_DISK_IOPS")]
    pub sandbox_disk_iops: u64,
    /// The requests that go with that rate at once; 0 is half a second at
    /// the rate.
    #[arg(long, default_value_t = 0, env = "BURROWD_SANDBOX_DISK_IOPS_BURST")]
    pub sandbox_disk_iops_burst: u64,
    /// The highest disk operation rate a sandbox may have. A create or update
    /// asking for more, or for no limit, is refused. 0 is no maximum.
    #[arg(long, default_value_t = 0, env = "BURROWD_SANDBOX_DISK_MAX_IOPS")]
    pub sandbox_disk_max_iops: u64,
    /// The largest disk operation burst a sandbox may have; 0 is no maximum.
    #[arg(long, default_value_t = 0, env = "BURROWD_SANDBOX_DISK_MAX_IOPS_BURST")]
    pub sandbox_disk_max_iops_burst: u64,
    #[command(flatten)]
    pub telemetry: burrow_common::telemetry::TelemetryArgs,
    /// What lifecycle calls do while the orchestrator cannot acknowledge this
    /// node's events. Either way the events queue in the node's store and are
    /// delivered in order once it answers; `proceed` lets calls return
    /// meanwhile, `fail` refuses them.
    #[arg(long, value_enum, default_value_t = crate::delivery::Policy::Proceed, env = "BURROW_EVENT_DELIVERY")]
    pub event_delivery: crate::delivery::Policy,
    /// Shapes, as `VCPUSxMEM_MIB` or `VCPUSxMEM_MIBxDISK_MIB`, every template
    /// here keeps warm whatever is asked for, e.g. `2x2048,4x4096x30720`.
    /// Built as each template lands and at startup, and never evicted. The
    /// default shape, 1x512, always is; naming it here with a disk size
    /// pre-sizes its root disk so creates asking for that size restore without
    /// growing the filesystem.
    #[arg(long, value_delimiter = ',', value_parser = crate::warm::parse_shape, env = "BURROWD_WARM_SHAPES")]
    pub warm_shapes: Vec<crate::warm::Shape>,
    /// The most a sandbox's memory grows to while it runs, in MiB. A Linux
    /// guest under Firecracker or Cloud Hypervisor boots with room to be
    /// plugged up to its policy's `max_mem_mib`, by default 16 times its
    /// memory and never more than this. The room is address space: it costs
    /// the host nothing until memory is plugged into it. 0 gives no sandbox
    /// room it did not ask for.
    #[arg(long, default_value_t = crate::sandbox::DEFAULT_MEMORY_HOTPLUG_MAX_MIB, env = "BURROWD_MEMORY_HOTPLUG_MAX_MIB")]
    pub memory_hotplug_max_mib: u32,
    /// Seconds between a Linux guest's trims of its mounted filesystems, run
    /// at idle I/O priority. A trim discards the blocks the guest has freed,
    /// and a hypervisor that passes discards on punches them out of the
    /// disk's file, returning the space to the node. 0 turns the trims off.
    #[arg(long, default_value_t = crate::guestconn::DEFAULT_TRIM_INTERVAL_SECS, env = "BURROWD_GUEST_TRIM_INTERVAL_SECS")]
    pub guest_trim_interval_secs: u32,
    /// Creates of a shape with no warm snapshot before the node builds one
    /// for it, in the background. 1 warms every shape on its first use.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..), env = "BURROWD_WARM_DEMAND")]
    pub warm_demand: u32,
    /// Warm snapshots one template keeps, pinned shapes included. Past it the
    /// least recently restored unpinned one is evicted.
    #[arg(long, default_value_t = 4, env = "BURROWD_WARM_SHAPES_PER_TEMPLATE")]
    pub warm_shapes_per_template: usize,
    /// Warm snapshots the node keeps across every template.
    #[arg(long, default_value_t = 16, env = "BURROWD_WARM_SHAPES_PER_NODE")]
    pub warm_shapes_per_node: usize,
    /// Disk one template's warm snapshots may take, in MiB.
    #[arg(
        long,
        default_value_t = 8192,
        env = "BURROWD_WARM_DISK_PER_TEMPLATE_MIB"
    )]
    pub warm_disk_per_template_mib: u64,
    /// Disk every warm snapshot on the node may take, in MiB. It counts
    /// against disk admission like a sandbox's disk.
    #[arg(long, default_value_t = 32768, env = "BURROWD_WARM_DISK_PER_NODE_MIB")]
    pub warm_disk_per_node_mib: u64,
    /// Run each firecracker under the jailer, chrooted into its own sandbox
    /// directory and dropped to a uid and gid of its own from
    /// `--jail-uid-base`. Turns on Cloud Hypervisor's confinement too, which
    /// burrowd builds itself, the same way. Each VM's tap, standbys' and warm
    /// builds' included, is owned by that uid and gid, so the jailed VMM can
    /// open it without root.
    ///
    /// Off by default only because it needs a writable chroot base; it is
    /// what should be on wherever sandboxes share a host with anything that
    /// matters.
    #[arg(long)]
    pub jailer: Option<PathBuf>,
    /// The first of the uids jailed VMMs run as under `--jailer`, each VM's
    /// its own: this plus its address block. Each VMM's gid is its uid. The
    /// range must hold no other user or group, the TPM emulators' among them.
    #[arg(long, default_value_t = 1_400_000)]
    pub jail_uid_base: u32,
    /// How many uids from `--jail-uid-base` are reserved for VMMs. At least
    /// as many as the fleet's address pool has blocks.
    #[arg(long, default_value_t = 1 << 20)]
    pub jail_uid_count: u32,
    /// Base directory jailed VMs run under, each in
    /// `<base>/<hypervisor>/<id>/root`.
    #[arg(long, default_value = "/var/lib/burrow/jail")]
    pub chroot_base: PathBuf,
    /// Docker-format credentials file for registries that need authentication.
    ///
    /// The same shape as `~/.docker/config.json`, so an existing one can be
    /// used as is rather than maintaining a second copy of the same secrets.
    #[arg(long, default_value = "/etc/burrow/registry-auth.json")]
    pub registry_auth: PathBuf,
    /// Registry host that may be reached over plain HTTP, e.g.
    /// `registry.internal:5000`. Repeatable.
    ///
    /// Opt-in per host rather than a global switch: downgrading a pull means
    /// image bytes and registry credentials crossing the network in the clear,
    /// which should be a decision about one registry, not all of them.
    #[arg(long = "insecure-registry")]
    pub insecure_registry: Vec<String>,
    /// Guest agent binary to install into images imported from OCI.
    ///
    /// An OCI image has no init of its own, and a microVM booted without one
    /// panics, so the agent is copied in as part of the conversion.
    #[arg(long, default_value = "/usr/local/bin/burrow-guest")]
    pub guest_binary: PathBuf,
    /// The Windows build of the guest agent (`burrow-guest.exe`). A Windows
    /// guest found running another build on handshake is upgraded to it in
    /// place; without it, Windows guests keep the agent their image holds.
    #[arg(long)]
    pub guest_binary_windows: Option<PathBuf>,
    /// A guest kernel templates can be built with, as
    /// `NAME[@HYPERVISOR+HYPERVISOR]=PATH`, e.g.
    /// `custom@cloud-hypervisor=/srv/kernels/vmlinux`. Repeatable.
    ///
    /// An OCI image carries a userland and no kernel, so the node supplies
    /// one, and a template records the one it was built with. Without a
    /// hypervisor list the kernel is offered to every hypervisor it can boot
    /// under. What it has built in is read from the image, and a `.config`
    /// beside it is used when the image embeds none. Added to every kernel in
    /// /usr/local/share/burrow/kernels, each named by its file name, where
    /// the node image ships `burrow-linux` and `firecracker-ci`, and replaces
    /// one of the same name.
    #[arg(long = "kernel", value_parser = crate::kernels::parse_kernel_arg)]
    pub kernels: Vec<crate::kernels::KernelArg>,
    /// The kernel a template gets when its build names none, as
    /// `HYPERVISOR=NAME`. Repeatable. Defaults to burrow-linux, else a
    /// hypervisor's only kernel.
    #[arg(long = "default-kernel", value_parser = crate::kernels::parse_default_kernel)]
    pub default_kernels: Vec<(burrow_vmm::Hypervisor, String)>,
    /// File of `<node-id> <wireguard-public-key>` lines that this node treats
    /// as authoritative, overriding anything the orchestrator reports.
    ///
    /// Keys are otherwise pinned on first sight, which closes silent
    /// substitution after first contact but takes that first key on faith.
    #[arg(long, default_value = "/etc/burrow/mesh-pins")]
    pub mesh_pins: PathBuf,
    /// Serve an edge router on this node, so published ports on sandboxes
    /// *here* are reachable at `<port>-<sandbox-id>.<edge-domain>`. Unset
    /// disables it, which is the default, and a node without one has no
    /// hostname routing at all: a published port on it is reachable only at
    /// the node address the caller is handed.
    ///
    /// A hostname here names this node's edge, so a sandbox that moves to
    /// another node is reachable under that node's edge domain instead.
    #[arg(long, env = "BURROWD_EDGE_LISTEN")]
    pub edge_listen: Option<std::net::SocketAddr>,
    /// Domain this node's edge serves under, e.g. `node-a.sandbox.example.com`.
    ///
    /// Must be a name only this node answers for: the router serves the
    /// sandboxes this node holds and 404s everything else, so the wildcard
    /// record has to point at this node.
    #[arg(long, default_value = "", env = "BURROWD_EDGE_DOMAIN")]
    pub edge_domain: String,
    /// Address or CIDR of a reverse proxy in front of this node's edge,
    /// repeatable.
    ///
    /// A connection from one of these keeps its `X-Forwarded-For` and has the
    /// edge's own hop appended, because the peer is the proxy rather than the
    /// client. Anything else has its forwarding headers replaced outright.
    ///
    /// Only set it when the edge is reachable through that proxy and nothing
    /// else: a client that can also reach the edge directly from a trusted
    /// address can put whatever it likes in the header a guest then believes.
    #[arg(long = "edge-trusted-proxy", value_name = "CIDR")]
    pub edge_trusted_proxy: Vec<String>,
    /// Where the Access service listens: exec, attach and files for this
    /// node's sandboxes, called by clients directly with a token from the
    /// orchestrator's IssueAccess. It is the only way that traffic reaches a
    /// sandbox, so clients have to be able to reach it.
    #[arg(long, default_value = "0.0.0.0:7073", env = "BURROWD_ACCESS_LISTEN")]
    pub access_listen: std::net::SocketAddr,
    /// The H.264 encoder helper that streams displays to browsers. Defaults
    /// to `burrow-h264` beside burrowd.
    #[arg(long)]
    pub h264_encoder: Option<PathBuf>,
    /// Cisco's prebuilt OpenH264 binary, which the encoder loads. Without
    /// it, or a GPU encoder, a display is served as RFB only.
    #[arg(long, default_value = burrow_h264::LIBRARY)]
    pub openh264: PathBuf,
    /// The H.264 encoder: `auto` takes NVENC, else VA-API, on a GPU the
    /// node can use, and OpenH264 otherwise; `openh264`, `vaapi` or `nvenc`
    /// names one. OpenH264 takes over from a GPU encoder that fails.
    #[arg(long, default_value = "auto", env = "BURROWD_H264_BACKEND")]
    pub h264_backend: burrow_h264::Choice,
    /// URL clients reach --access-listen at, scheme included, e.g.
    /// `https://node-a.example.com:7073`. Handed out with every token for
    /// this node. Defaults to --advertise's host on --access-listen's port,
    /// over https when a certificate is given and plain http otherwise.
    #[arg(long, env = "BURROWD_ACCESS_ADVERTISE")]
    pub access_advertise: Option<String>,
    /// Certificate chain, PEM, the Access service presents. With
    /// --access-tls-key. Without both it is plaintext, which is for a test
    /// harness only: the tokens it carries are bearer credentials.
    #[arg(long, env = "BURROWD_ACCESS_TLS_CERT")]
    pub access_tls_cert: Option<PathBuf>,
    #[arg(long, env = "BURROWD_ACCESS_TLS_KEY")]
    pub access_tls_key: Option<PathBuf>,
    /// This node's TLS inspection CA, PEM, issued under --inspect-root-cert
    /// (`burrowd ca issue`). With --inspect-ca-key and --inspect-root-cert,
    /// guests are told to trust the fleet root, and an inspected sandbox
    /// moves between nodes under the same root. Without them the node
    /// generates its own authority in --data-dir, and its inspected
    /// sandboxes cannot move to another node.
    #[arg(
        long,
        env = "BURROWD_INSPECT_CA_CERT",
        requires_all = ["inspect_ca_key", "inspect_root_cert"]
    )]
    pub inspect_ca_cert: Option<PathBuf>,
    /// The private key of --inspect-ca-cert.
    #[arg(long, env = "BURROWD_INSPECT_CA_KEY", requires = "inspect_ca_cert")]
    pub inspect_ca_key: Option<PathBuf>,
    /// The fleet's inspection root, PEM (`burrowd ca init`). Only its
    /// certificate: its key stays off the nodes.
    #[arg(long, env = "BURROWD_INSPECT_ROOT_CERT", requires = "inspect_ca_cert")]
    pub inspect_root_cert: Option<PathBuf>,
    /// Fact about this node, as key=value, e.g. `--label rack=b7`. Repeatable,
    /// and comma-separated in BURROW_NODE_LABELS.
    ///
    /// Callers constrain placement by naming labels a node must carry, which is
    /// what burrow has instead of regions. At most 16, keys 1-64 bytes and
    /// values up to 256, neither carrying control characters.
    #[arg(long = "label", value_delimiter = ',', env = "BURROW_NODE_LABELS")]
    pub labels: Vec<String>,
    /// Refuse to share sandboxes through tailcat addresses.
    ///
    /// A share is a WireGuard tunnel bootstrapped over a DERP relay, so a
    /// node that can reach a relay can serve them without any port of its own
    /// being reachable. Off means `burrow share` fails on this node.
    #[arg(long = "no-tailcat", env = "BURROWD_NO_TAILCAT")]
    pub is_tailcat_disabled: bool,
    /// DERP region shares listen through. Unset picks the nearest region of
    /// the DERP map by latency, once, and remembers it: the region is part of
    /// every share's address.
    #[arg(long, env = "BURROWD_TAILCAT_REGION")]
    pub tailcat_region: Option<i64>,
    /// Where to fetch the DERP map from. The default is tailcat's public map,
    /// whose relays are free and rate limited; a fleet with real traffic runs
    /// its own `derper` and points this at a map naming it.
    #[arg(long, env = "BURROWD_TAILCAT_DERP_MAP_URL")]
    pub tailcat_derp_map_url: Option<String>,
    /// Make every share on this node source guest connections from the
    /// gateway instead of the client's own address.
    ///
    /// Sourcing from the client needs a policy route and an nftables chain,
    /// which this node installs the first time a share wants them. Set this
    /// on a node where that state is unwelcome.
    #[arg(long = "no-transparent-ip", env = "BURROWD_NO_TRANSPARENT_IP")]
    pub is_transparent_ip_disabled: bool,
}

impl ServeArgs {
    /// How firecracker should be confined, if at all.
    fn jail(&self) -> Option<crate::sandbox::JailConfig> {
        self.jailer
            .as_ref()
            .map(|jailer| crate::sandbox::JailConfig {
                jailer: jailer.clone(),
                layout: burrow_vmm::JailLayout {
                    chroot_base: self.chroot_base.clone(),
                },
                uids: self.jail_uids(),
            })
    }

    fn jail_uids(&self) -> burrow_vmm::UidRange {
        burrow_vmm::UidRange {
            base: self.jail_uid_base,
            count: self.jail_uid_count,
        }
    }

    /// How Cloud Hypervisor should be confined: whenever Firecracker is, so
    /// `--jailer` never leaves one VMM running unconfined beside the other
    /// unless `--unjailed-cloud-hypervisor` says so.
    fn cloud_hypervisor_jail(&self) -> anyhow::Result<Option<burrow_vmm::ChJail>> {
        if self.jailer.is_none() {
            return Ok(None);
        }
        if self.is_cloud_hypervisor_unjailed {
            tracing::warn!(
                "--unjailed-cloud-hypervisor: Cloud Hypervisor runs as root with the host's \
                 filesystem in view"
            );
            return Ok(None);
        }
        // Each VM is given its own uid and gid as it starts.
        let jail = burrow_vmm::ChJail::new(self.jail_uid_base, self.jail_uid_base);
        Ok(Some(anyhow::Context::context(
            jail,
            "pinning the cloud hypervisor jail helper",
        )?))
    }

    /// How QEMU should be confined: in the jail Cloud Hypervisor gets,
    /// whenever Firecracker is jailed, unless `--unjailed-qemu` says not.
    fn qemu_jail(&self) -> anyhow::Result<Option<burrow_vmm::ChJail>> {
        if self.jailer.is_none() {
            return Ok(None);
        }
        if self.is_qemu_unjailed {
            tracing::warn!("--unjailed-qemu: QEMU runs as root with the host's filesystem in view");
            return Ok(None);
        }
        let jail = burrow_vmm::ChJail::new(self.jail_uid_base, self.jail_uid_base);
        Ok(Some(anyhow::Context::context(
            jail,
            "pinning the qemu jail helper",
        )?))
    }

    /// `--tpm-uid-base`, once its range is known to be clear of root and of
    /// the VMMs' uids.
    fn tpm_uid_base(&self) -> anyhow::Result<u32> {
        let base = self.tpm_uid_base;
        let Some(end) = base.checked_add(1 << 20).filter(|end| *end < u32::MAX) else {
            anyhow::bail!("--tpm-uid-base {base} leaves no room for 2^20 uids");
        };
        let jail = self.jail_uids();
        if jail.count == 0 || jail.end() >= u64::from(u32::MAX) || jail.base == 0 {
            anyhow::bail!(
                "--jail-uid-base {} with --jail-uid-count {} is not a range of uids above root",
                jail.base,
                jail.count
            );
        }
        if base == 0 || (u64::from(base) < jail.end() && u64::from(jail.base) < u64::from(end)) {
            anyhow::bail!(
                "--tpm-uid-base {base} puts TPM emulators' uids, {base} to {end}, over root or \
                 the VMMs' uids, {} to {}",
                jail.base,
                jail.end()
            );
        }
        Ok(base)
    }

    /// What this node tells the orchestrator to send sandbox traffic to.
    fn access_advertisement(&self) -> String {
        if let Some(explicit) = &self.access_advertise {
            return explicit.clone();
        }
        let scheme = if self.access_tls_cert.is_some() {
            "https"
        } else {
            "http"
        };
        let port = self.access_listen.port();
        let host = match &self.advertise {
            Some(advertised) => advertised
                .rsplit_once(':')
                .map_or(advertised.as_str(), |(host, _)| host)
                .to_string(),
            None if !self.access_listen.ip().is_unspecified() => {
                self.access_listen.ip().to_string()
            }
            None => sysinfo::System::host_name().unwrap_or_else(|_| "localhost".into()),
        };
        format!("{scheme}://{host}:{port}")
    }
}

/// The last word of what `<vmm> --version` prints on its first line, e.g.
/// `v1.16.2-burrow.1+8d6e0c16` from Burrow's Firecracker and
/// `v54.1.0-burrow.6+8d04b7e1` from its Cloud Hypervisor: the upstream release,
/// the number of patches in Burrow's series and a digest of them.
///
/// Recorded on snapshots and reported to the orchestrator, because a snapshot
/// only restores under the VMM that wrote it, and placement of one fetched
/// from the object store has to know that before it sends the create.
async fn vmm_version(bin: &std::path::Path) -> String {
    let output = tokio::process::Command::new(bin)
        .arg("--version")
        .output()
        .await;
    let Ok(output) = output else {
        return String::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().last())
        .unwrap_or_default()
        .to_string()
}

/// QEMU's system emulator for this machine, where the node image installs
/// it.
const fn default_qemu() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "/usr/local/bin/qemu-system-aarch64"
    } else {
        "/usr/local/bin/qemu-system-x86_64"
    }
}

/// What QEMU reports itself as, with the machine burrowd builds for it
/// ([`burrow_vmm::qemu::version`]).
async fn qemu_version(bin: &std::path::Path, accel: burrow_vmm::qemu::Accel) -> String {
    match tokio::process::Command::new(bin)
        .arg("--version")
        .output()
        .await
    {
        Ok(output) => burrow_vmm::qemu::version(&String::from_utf8_lossy(&output.stdout), accel),
        Err(_) => String::new(),
    }
}

/// The hypervisors asked for whose binaries are here. One that is missing is
/// left out rather than advertised: placement would send this node sandboxes
/// it could only fail to start. A node offering none is refused: it could run
/// nothing.
fn offered_hypervisors(args: &ServeArgs) -> anyhow::Result<Vec<burrow_vmm::Hypervisor>> {
    let mut offered = Vec::new();
    for hypervisor in &args.hypervisors {
        let bin = match hypervisor {
            burrow_vmm::Hypervisor::Firecracker => &args.firecracker,
            burrow_vmm::Hypervisor::CloudHypervisor => &args.cloud_hypervisor,
            burrow_vmm::Hypervisor::Qemu => &args.qemu,
            // Part of the OS rather than a binary; offered where the host
            // supports it and this process carries the entitlement, which
            // the first configuration checks.
            #[cfg(target_os = "macos")]
            burrow_vmm::Hypervisor::Vz => {
                if !burrow_vmm::vz::is_supported() {
                    tracing::warn!(%hypervisor, "Virtualization.framework unsupported here; not offering it");
                } else if !offered.contains(hypervisor) {
                    offered.push(*hypervisor);
                }
                continue;
            }
            #[cfg(not(target_os = "macos"))]
            burrow_vmm::Hypervisor::Vz => {
                tracing::warn!(%hypervisor, "Virtualization.framework is macOS only; not offering it");
                continue;
            }
        };
        if !bin.exists() {
            tracing::warn!(%hypervisor, bin = %bin.display(), "hypervisor binary missing; not offering it");
        } else if !offered.contains(hypervisor) {
            offered.push(*hypervisor);
        }
    }
    if offered.is_empty() {
        anyhow::bail!(
            "no hypervisor to offer: none of --hypervisors {} has its binary here",
            args.hypervisors
                .iter()
                .map(|h| h.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    Ok(offered)
}

fn node_bandwidth(args: &ServeArgs) -> crate::bandwidth::NodeBandwidth {
    use burrow_common::bandwidth::{Limit, NodeLimit};
    let node = |rate, burst, max_rate, max_burst| NodeLimit {
        default: Limit {
            bytes_per_sec: rate,
            burst_bytes: burst,
        },
        max: Limit {
            bytes_per_sec: max_rate,
            burst_bytes: max_burst,
        },
    };
    crate::bandwidth::NodeBandwidth {
        egress: node(
            args.sandbox_egress_rate,
            args.sandbox_egress_burst,
            args.sandbox_egress_max_rate,
            args.sandbox_egress_max_burst,
        ),
        ingress: node(
            args.sandbox_ingress_rate,
            args.sandbox_ingress_burst,
            args.sandbox_ingress_max_rate,
            args.sandbox_ingress_max_burst,
        ),
    }
}

fn node_disk_io(args: &ServeArgs) -> crate::diskio::NodeDiskIo {
    use burrow_common::diskio::{Limit, NodeLimit};
    let node = |per_sec, burst, max_per_sec, max_burst| NodeLimit {
        default: Limit { per_sec, burst },
        max: Limit {
            per_sec: max_per_sec,
            burst: max_burst,
        },
    };
    crate::diskio::NodeDiskIo {
        bytes: node(
            args.sandbox_disk_rate,
            args.sandbox_disk_burst,
            args.sandbox_disk_max_rate,
            args.sandbox_disk_max_burst,
        ),
        ops: node(
            args.sandbox_disk_iops,
            args.sandbox_disk_iops_burst,
            args.sandbox_disk_max_iops,
            args.sandbox_disk_max_iops_burst,
        ),
    }
}

fn public_config(args: &ServeArgs) -> crate::publicip::PublicConfig {
    crate::publicip::PublicConfig {
        interface: args.public_interface.clone(),
        new_per_sec: args.ingress_new_per_sec,
        kbytes_per_sec: args.ingress_kbytes_per_sec,
        ..Default::default()
    }
}

fn parse_io_engine(value: &str) -> Result<burrow_vmm::IoEngine, String> {
    match value {
        "sync" => Ok(burrow_vmm::IoEngine::Sync),
        "async" => Ok(burrow_vmm::IoEngine::Async),
        _ => Err(format!("{value:?}: expected sync or async")),
    }
}

fn parse_vmm_overhead(value: &str) -> Result<(burrow_vmm::Hypervisor, u32), String> {
    let (hypervisor, mib) = value
        .split_once('=')
        .ok_or_else(|| format!("{value:?}: expected HYPERVISOR=MIB"))?;
    let mib = mib.parse().map_err(|err| format!("{value:?}: {err}"))?;
    Ok((hypervisor.parse()?, mib))
}

fn local_node_info(args: &ServeArgs) -> anyhow::Result<NodeInfo> {
    let mut sys = sysinfo::System::new()?;
    sys.refresh_memory();
    // Refused at startup rather than at registration: a node that came up and
    // then quietly registered without the labels it was given would be placed
    // on by nobody, and the operator would have no line saying why.
    let labels = burrow_common::tags::parse_labels(&args.labels)
        .map_err(|err| anyhow::anyhow!("--label: {err}"))?;
    Ok(NodeInfo {
        id: args.node_id.clone(),
        address: args
            .advertise
            .clone()
            .unwrap_or_else(|| args.listen.to_string()),
        total_vcpus: std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1),
        cpu_overcommit: args.cpu_overcommit,
        // Filled in once the hypervisors are known, as their caps depend on
        // them.
        is_lease_required: false,
        max_sandboxes: 0,
        max_sandboxes_by_hypervisor: Default::default(),
        total_mem_mib: sys.total_memory() / (1024 * 1024),
        hostname: sysinfo::System::host_name().unwrap_or_default(),
        labels,
        // Filled in once the edge listener is actually serving: a URL naming a
        // router that never bound resolves nowhere.
        edge_domain: String::new(),
        edge_port: 0,
        arch: std::env::consts::ARCH.to_string(),
        // Filled in once the Access listener is serving, like the edge.
        access_endpoint: String::new(),
        // Filled in once the binaries have been looked for.
        hypervisors: Vec::new(),
        hypervisor_versions: Default::default(),
        vmm_memory_overhead_mib: Default::default(),
        cpu: None,
        // Filled in once the inspection authority is loaded.
        inspection_root_fingerprint: String::new(),
        inspection_ca_expires_at_unix_ms: 0,
        policy_features: burrow_common::features::enforced()
            .iter()
            .map(|feature| feature.to_string())
            .collect(),
        // Filled in once the data directory has been probed.
        hole_probe: None,
        is_io_weight_supported: burrow_vmm::is_io_weight_supported(&args.cgroup_root),
        // Filled in once the binaries have been looked for.
        is_nested_virt_supported: false,
        // Filled in once the kernels have been read.
        kernels: Vec::new(),
        version: burrow_common::VERSION.to_string(),
    })
}

/// Probes whether sparse files in `dir`, where sandboxes' memory lives, report
/// their holes per page. Only an optimisation depends on it, so a failure is
/// a warning.
fn probe_holes(dir: &std::path::Path) -> burrow_proto::common::v1::HoleProbe {
    let probe = burrow_vmm::memfile::probe(dir);
    burrow_vmm::memfile::set_holes_exact(probe.is_exact());
    if probe.is_exact() {
        tracing::info!(dir = %dir.display(), "the data directory reports holes per page");
    } else {
        tracing::warn!(
            dir = %dir.display(),
            is_page_granular = probe.is_page_granular,
            is_zero_page_kept = probe.is_zero_page_kept,
            error = probe.error.as_deref().unwrap_or(""),
            "the data directory does not report holes per 4 KiB page (on ZFS: recordsize=4K, \
             compression=off). Diffs are taken only through the page-fault handler, and other \
             suspends write guest memory in full"
        );
    }
    burrow_proto::common::v1::HoleProbe {
        is_page_granular: probe.is_page_granular,
        is_zero_page_kept: probe.is_zero_page_kept,
        error: probe.error.unwrap_or_default(),
    }
}

/// Warns when `dir` is on a loop device without direct I/O. Every block a
/// guest reads or writes then passes through the page cache twice, once as
/// the filesystem's and once as the loop file's, and the second copy is
/// charged to whichever VMM touched it.
/// Warns when a file in the data directory cannot be hard-linked into the
/// jail's base: two filesystems, or two mounts of one, as two volumes of a
/// container are. Every file a sandbox would link from a template, a warm
/// snapshot or a snapshot is then copied in instead, and a volume, which is
/// one inode its sandboxes share, cannot be mounted at all.
fn warn_if_unlinkable(data_dir: &std::path::Path, chroot_base: &std::path::Path) {
    let name = format!(".burrow-link-probe-{}", std::process::id());
    let (probe, link) = (data_dir.join(&name), chroot_base.join(&name));
    let linked = std::fs::write(&probe, b"").and_then(|()| std::fs::hard_link(&probe, &link));
    let _ = std::fs::remove_file(&probe);
    let _ = std::fs::remove_file(&link);
    if linked.is_err_and(|err| err.raw_os_error() == Some(libc::EXDEV)) {
        tracing::warn!(
            data_dir = %data_dir.display(),
            chroot_base = %chroot_base.display(),
            "the jail's base is on another mount than the data directory, so warm creates, \
             snapshots and forks copy their shared files into it rather than link them, which \
             is slower and takes more disk, and no volume can be mounted; put both on one mount"
        );
    }
}

fn warn_if_buffered_loop(dir: &std::path::Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(dir) else {
        return;
    };
    if loop_direct_io(std::path::Path::new("/sys"), meta.dev()) == Some(false) {
        tracing::warn!(
            dir = %dir.display(),
            "the data directory is on a loop device without direct I/O, so guest disk I/O is \
             cached twice; run `losetup --direct-io=on` on it, or put it on a block device"
        );
    }
}

/// Warns when Firecracker is offered and transparent huge pages are not
/// `always`. Firecracker never asks for huge pages on guest memory, so under
/// `madvise` a cold-booted guest runs on 4 KiB host pages: on the test server
/// its first touch of 1 GiB took 10.5 s against 0.27 s under `always`, and its
/// memory latency was 12% worse. Cloud Hypervisor asks for them itself.
fn warn_if_firecracker_lacks_huge_pages(hypervisors: &[burrow_vmm::Hypervisor]) {
    if !hypervisors.contains(&burrow_vmm::Hypervisor::Firecracker) {
        return;
    }
    let Ok(enabled) = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled") else {
        return;
    };
    if let Some(mode) = selected(&enabled)
        && mode != "always"
    {
        tracing::warn!(
            transparent_hugepage = mode,
            "transparent huge pages are not `always`, so Firecracker guests booted cold run on \
             4 KiB host pages; write `always` to /sys/kernel/mm/transparent_hugepage/enabled"
        );
    }
}

/// Warns when the data directory is not on dm-crypt, where it can be told,
/// and when the node swaps: guest memory, disks and the TPMs' state are kept
/// there, and swap writes out whatever memory the kernel likes, guests' and
/// keys included.
fn warn_unless_encrypted_at_rest(data_dir: &std::path::Path) {
    use std::os::unix::fs::MetadataExt as _;
    let sys = std::path::Path::new("/sys");
    if let Ok(meta) = std::fs::metadata(data_dir)
        && is_dm_crypt(sys, meta.dev()) == Some(false)
    {
        tracing::warn!(
            data_dir = %data_dir.display(),
            "the data directory is not on dm-crypt: put it on a LUKS volume so the guest data \
             kept there is encrypted at rest"
        );
    }
    if let Ok(swaps) = std::fs::read_to_string("/proc/swaps")
        && swaps.lines().skip(1).any(|line| !line.trim().is_empty())
    {
        tracing::warn!(
            "swap is on: guest memory and the keys sealing it can be written to the swap \
             device; turn swap off on a node"
        );
    }
}

/// Whether the block device `dev` (Linux's encoding) is dm-crypt or sits on
/// it, read from `sys`; `None` when `dev` is no block device, as an overlay or
/// a network filesystem is not.
fn is_dm_crypt(sys: &std::path::Path, dev: u64) -> Option<bool> {
    fn crypt(dir: &std::path::Path, depth: u32) -> bool {
        let uuid = std::fs::read_to_string(dir.join("dm/uuid")).unwrap_or_default();
        if uuid.starts_with("CRYPT-") {
            return true;
        }
        depth < 8
            && std::fs::read_dir(dir.join("slaves"))
                .into_iter()
                .flatten()
                .flatten()
                .any(|slave| {
                    std::fs::canonicalize(slave.path()).is_ok_and(|dir| crypt(&dir, depth + 1))
                })
    }
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    let dir = std::fs::canonicalize(sys.join(format!("dev/block/{major}:{minor}"))).ok()?;
    Some(crypt(&dir, 0))
}

/// The bracketed choice in a sysfs setting such as `always [madvise] never`.
fn selected(setting: &str) -> Option<&str> {
    let (_, rest) = setting.split_once('[')?;
    rest.split_once(']').map(|(mode, _)| mode)
}

/// Whether the loop device `dev` (Linux's encoding) does direct I/O to its
/// backing file, read from `sys`; `None` when `dev` is not a loop device.
fn loop_direct_io(sys: &std::path::Path, dev: u64) -> Option<bool> {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    let dio =
        std::fs::read_to_string(sys.join(format!("dev/block/{major}:{minor}/loop/dio"))).ok()?;
    Some(dio.trim() == "1")
}

/// How often idle and lifetime policies are checked.
///
/// Both are expressed in seconds but neither is a deadline anyone measures
/// precisely, so a coarse sweep costs nothing and keeps the node quiet.
pub(crate) const REAP_INTERVAL_SECS: u64 = 10;

fn warm_policy(args: &ServeArgs) -> crate::warm::WarmPolicy {
    let mut policy = crate::warm::WarmPolicy {
        per_template: args.warm_shapes_per_template,
        per_node: args.warm_shapes_per_node,
        per_template_bytes: args.warm_disk_per_template_mib * burrow_common::disk::MIB,
        per_node_bytes: args.warm_disk_per_node_mib * burrow_common::disk::MIB,
        demand: args.warm_demand,
        ..Default::default()
    };
    for shape in &args.warm_shapes {
        let shape = shape.resolved();
        if let Some(existing) = policy
            .pinned
            .iter_mut()
            .find(|pinned| pinned.is_machine(shape))
        {
            *existing = shape;
        } else {
            policy.pinned.push(shape);
        }
    }
    policy
}

async fn current_status(sandboxes: &SandboxManager, data_dir: &std::path::Path) -> NodeStatus {
    let sys = sysinfo::System::new().map(|mut sys| {
        sys.refresh_memory();
        sys
    });
    let available = || sys.as_ref().map_or(0, sysinfo::System::available_memory);

    let mut builds = Vec::new();
    let mut kit_builds = Vec::new();
    let mut build_hypervisors = std::collections::HashMap::new();
    let mut build_kernels = std::collections::HashMap::new();
    for build in crate::template::bootable(data_dir).await {
        if build.is_kit {
            kit_builds.push(build.digest.clone());
        }
        build_hypervisors.insert(build.digest.clone(), build.hypervisor);
        if let Some(kernel) = build.kernel {
            build_kernels.insert(build.digest.clone(), kernel);
        }
        builds.push(build.digest);
    }
    // sysinfo undercounts on macOS; see `macnode::available_memory`.
    #[cfg(target_os = "macos")]
    let avail = crate::macnode::available_memory().unwrap_or_else(available);
    #[cfg(not(target_os = "macos"))]
    let avail = match available() {
        0 => sys.as_ref().map_or(0, sysinfo::System::free_memory),
        n => n,
    };
    let (committed_cpu_millis, sleeping_cpu_millis) = sandboxes.cpu_ledger().await;
    NodeStatus {
        running_sandboxes: sandboxes.count().await as u32,
        free_mem_mib: avail / (1024 * 1024),
        warm_shapes: sandboxes.warm_shapes().await,
        builds,
        kit_builds,
        build_hypervisors,
        build_kernels,
        is_draining: sandboxes.is_draining(),
        // Suspended sandboxes count unless --cpu-suspend-release released
        // them; either way a resume re-admits before the VM starts.
        committed_cpu_millis,
        sleeping_cpu_millis,
        unrecorded_slots: sandboxes.unrecorded_slots(),
        volumes: sandboxes.volumes().list().await,
        gc_succeeded_at_unix_ms: sandboxes.metrics().collector.succeeded_at() * 1000,
        gc_error: sandboxes.metrics().collector.error().unwrap_or_default(),
        ..disk_status(sandboxes.disk_status().await)
    }
}

/// The heartbeat's disk fields. A node that cannot measure its data
/// directory reports none, which placement reads as unchecked.
fn disk_status(disk: Option<(burrow_common::disk::DiskCapacity, bool)>) -> NodeStatus {
    let Some((capacity, is_low)) = disk else {
        return NodeStatus::default();
    };
    NodeStatus {
        disk: Some(burrow_proto::common::v1::DiskCapacity {
            free_bytes: capacity.free_bytes,
            total_bytes: capacity.total_bytes,
            reserve_bytes: capacity.reserve_bytes,
            provisioned_bytes: capacity.provisioned_bytes,
            overcommit: capacity.overcommit,
        }),
        is_disk_low: is_low,
        ..Default::default()
    }
}

/// Sets up the Access service, refusing a configuration that would advertise
/// an endpoint clients cannot use, and saying so when bearer tokens would
/// cross the wire in plaintext.
fn serve_access(
    args: &ServeArgs,
    listen: std::net::SocketAddr,
    access: crate::access::AccessApi,
) -> anyhow::Result<impl std::future::Future<Output = Result<(), tonic::transport::Error>> + use<>>
{
    use anyhow::Context as _;
    let advertised = args.access_advertisement();
    let advertised = advertised.as_str();
    let is_https = advertised.starts_with("https://");
    if !is_https && !advertised.starts_with("http://") {
        anyhow::bail!("--access-advertise must start with https:// or http://");
    }
    let mut builder = Server::builder();
    match (&args.access_tls_cert, &args.access_tls_key) {
        (Some(cert), Some(key)) => {
            if !is_https {
                anyhow::bail!(
                    "the Access service serves TLS, so --access-advertise must be https://"
                );
            }
            let identity = tonic::transport::Identity::from_pem(
                std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?,
                std::fs::read(key).with_context(|| format!("reading {}", key.display()))?,
            );
            builder = builder
                .tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))
                .context("--access-tls-cert/--access-tls-key")?;
        }
        (None, None) if is_https => anyhow::bail!(
            "--access-advertise is https:// but no --access-tls-cert/--access-tls-key is set"
        ),
        (None, None) => tracing::warn!(
            "the Access service is PLAINTEXT: anyone on the path can read the access tokens \
             and the exec and file traffic they carry. Set --access-tls-cert and \
             --access-tls-key outside a test harness."
        ),
        _ => anyhow::bail!("--access-tls-cert and --access-tls-key go together"),
    }
    tracing::info!(listen = %listen, advertised, "Access service listening");
    Ok(builder
        .layer(burrow_common::telemetry::propagation::TraceContextLayer)
        .add_service(crate::access::service(access))
        .serve(listen))
}

/// How long before the inspection CA expires the node starts saying so.
const CA_EXPIRY_WARNING: Duration = Duration::from_secs(30 * 24 * 3600);

/// Warns when the inspection CA expires within [`CA_EXPIRY_WARNING`], and
/// says whether it did. Once it has, every inspected connection fails.
fn warn_if_ca_expiring(expires_at_ms: i64) -> bool {
    let left = (expires_at_ms - burrow_common::unix_now_ms()) / 1000;
    if left > CA_EXPIRY_WARNING.as_secs() as i64 {
        return false;
    }
    tracing::warn!(
        days_left = left / 86400,
        expires_at_ms,
        "the TLS inspection CA expires soon, and inspected sandboxes will then reject every \
         connection; issue a new one with `burrowd ca issue` and restart with it"
    );
    true
}

/// Registers with the orchestrator and heartbeats forever, reconnecting and
/// re-registering as needed (e.g. across orchestrator restarts).
async fn registration_loop(
    args: &ServeArgs,
    mut info: NodeInfo,
    sandboxes: SandboxManager,
    node_id: Arc<Mutex<String>>,
    credentials: Arc<crate::credential::Credentials>,
    identity: Option<Arc<burrow_net::mesh::Identity>>,
    access_keys: crate::access::SharedKeys,
) {
    // Claimed rather than requested: sandboxes here already hold addresses
    // from this slice.
    let mut applied_peers: Vec<burrow_net::Peer> = Vec::new();
    let mut denied_edges: Vec<std::net::IpAddr> = Vec::new();
    let mut pins =
        burrow_net::pinning::PinnedKeys::load(&args.data_dir.join("mesh-pins"), &args.mesh_pins)
            .await;
    let mut report_seq = ReportSeq::open(&args.data_dir).await;
    loop {
        let mut client = match connect_orchestrator(&args.orchestrator, Arc::clone(&credentials))
            .await
        {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(%err, orchestrator = args.orchestrator, "orchestrator unreachable; retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };

        // Claimed only while sandboxes here hold addresses from the slice: a
        // node with none takes whichever it is given, so a pool that has
        // since shrunk past its old index does not lock it out.
        let claimed_index = match sandboxes.sandbox_count().await {
            0 => None,
            _ => load_node_index(&args.data_dir).await,
        };
        let resp = match client
            .register(nodepb::RegisterRequest {
                info: Some(info.clone()),
                wireguard_public_key: identity
                    .as_ref()
                    .map(|id| id.public_key.clone())
                    .unwrap_or_default(),
                wireguard_endpoint: args.mesh_endpoint.clone().unwrap_or_default(),
                claimed_node_index: claimed_index,
            })
            .await
        {
            Ok(resp) => resp.into_inner(),
            Err(err) if err.code() == tonic::Code::Unauthenticated && credentials.is_own() => {
                tracing::warn!(
                    err = err.message(),
                    "the orchestrator no longer accepts this node's credential; joining again \
                     with the join token"
                );
                credentials.forget().await;
                continue;
            }
            Err(err) if err.code() == tonic::Code::PermissionDenied => {
                tracing::error!(err = err.message(), "the orchestrator refused this node");
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
            Err(err) => {
                tracing::warn!(%err, "registration failed; retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        credentials.replace(&resp.credential).await;
        // Confines address allocation to this node's slice before any sandbox
        // is created, so no address can collide with another node's.
        let assigned = match &resp.address_pool {
            Some(pool) => {
                burrow_net::ipam::AddressPool::new(&pool.v4, &pool.v6, pool.blocks_per_node)
            }
            None => Err("the orchestrator gave no address pool".to_string()),
        };
        let assigned = match assigned {
            Ok(pool) => sandboxes
                .set_address_slice(pool, resp.node_index)
                .await
                .map(|()| pool),
            Err(err) => Err(err),
        };
        match assigned {
            Ok(pool) => store_address_slice(&args.data_dir, pool, resp.node_index).await,
            Err(err) => {
                tracing::error!(
                    %err,
                    "refusing the address slice the orchestrator assigned; not serving the fleet \
                     until it assigns one this node can take"
                );
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
        }
        info.id = resp.node_id.clone();
        *node_id.lock().unwrap() = resp.node_id.clone();
        sandboxes.data_keys().set_node_id(&resp.node_id);
        crate::migrate_0_3::reseal::after_registration(sandboxes.snapshots().clone());
        report_seq.at_least(resp.report_seq);
        crate::access::apply_keys(&access_keys, &resp.access_keys);
        if crate::cpuid::set_baseline(resp.cpu_baseline.as_ref(), resp.is_cpu_baseline_pending) {
            sandboxes.rewarm_for_cpu();
        }
        let interval = Duration::from_secs(resp.heartbeat_interval_secs.max(1) as u64);
        crate::health::heard_from_orchestrator(interval);
        let heartbeat_timeout = heartbeat_timeout(interval);
        tracing::info!(
            node_id = info.id,
            node_index = resp.node_index,
            ?interval,
            "registered with orchestrator"
        );
        // Placement needs the node's free resources, which only a heartbeat
        // carries, so the first goes at once: waiting out the interval
        // refused every create for 5 s after the node started.
        sandboxes.announce_now();
        let mut ca_warned: Option<std::time::Instant> = None;
        loop {
            sandboxes.wait_to_report(interval).await;
            if ca_warned.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600))
                && warn_if_ca_expiring(info.inspection_ca_expires_at_unix_ms)
            {
                ca_warned = Some(std::time::Instant::now());
            }
            let reports = sandboxes.state_reports().await;
            let swept = sandboxes.snapshots().take_swept();
            let reported: Vec<String> = reports.iter().map(|r| r.sandbox_id.clone()).collect();
            let status = NodeStatus {
                readiness: crate::health::readiness(&credentials),
                migrations: crate::migrate_0_3::migrations(),
                ..current_status(&sandboxes, &args.data_dir).await
            };
            let beat = client.heartbeat(nodepb::HeartbeatRequest {
                node_id: info.id.clone(),
                status: Some(status),
                sandboxes: reports,
                report_seq: report_seq.next().await,
                swept_snapshots: swept.clone(),
                // The node's reaper sweeps expired snapshots and retention
                // evicts old ones, neither of which the orchestrator asked
                // for; this is how it learns they are gone.
                snapshots: sandboxes.snapshots().ids().await,
                durable_snapshots: sandboxes.snapshots().durable_ids().await,
                // Restated so a relabelled node converges on its next beat
                // rather than on its next registration.
                info: Some(info.clone()),
            });
            match tokio::time::timeout(heartbeat_timeout, beat).await {
                Err(_) => {
                    sandboxes.snapshots().return_swept(swept);
                    tracing::warn!(
                        timeout = ?heartbeat_timeout,
                        "heartbeat timed out; reconnecting and re-registering"
                    );
                    break;
                }
                Ok(Ok(resp)) => {
                    let resp = resp.into_inner();
                    credentials.replace(&resp.credential).await;
                    if resp.is_reregistration_required {
                        sandboxes.snapshots().return_swept(swept);
                        tracing::warn!("orchestrator asked us to re-register");
                        break;
                    }
                    if !resp.is_report_applied {
                        sandboxes.snapshots().return_swept(swept);
                    } else {
                        crate::health::heard_from_orchestrator(interval);
                        sandboxes.renew_lease(resp.sandbox_lease_secs);
                        let unlisted: std::collections::HashSet<&str> = resp
                            .destroyed_sandboxes
                            .iter()
                            .map(|d| d.sandbox_id.as_str())
                            .collect();
                        let confirmed: Vec<String> = reported
                            .into_iter()
                            .filter(|id| !unlisted.contains(id.as_str()))
                            .collect();
                        sandboxes.confirm(&confirmed);
                        sandboxes.destroy_unlisted(&resp.destroyed_sandboxes);
                        sandboxes
                            .destroy_unnamed(&resp.destroyed_snapshots, &resp.destroyed_volumes);
                        if !resp.lost_volumes.is_empty() {
                            let volumes = sandboxes.volumes().clone();
                            let lost = resp.lost_volumes.clone();
                            tokio::spawn(async move { volumes.drop_lost(&lost).await });
                        }
                    }
                    crate::access::apply_keys(&access_keys, &resp.access_keys);
                    if crate::cpuid::set_baseline(
                        resp.cpu_baseline.as_ref(),
                        resp.is_cpu_baseline_pending,
                    ) {
                        sandboxes.rewarm_for_cpu();
                    }
                    sandboxes.set_warm_wanted(&resp.warm_builds);
                    apply_edge_denial(
                        &sandboxes,
                        &[
                            resp.edge_hosts.as_slice(),
                            resp.control_plane_hosts.as_slice(),
                            resp.node_hosts.as_slice(),
                        ]
                        .concat(),
                        &mut denied_edges,
                    )
                    .await;
                    apply_mesh(
                        &sandboxes,
                        identity.as_deref(),
                        args,
                        resp,
                        &mut applied_peers,
                        &mut pins,
                    )
                    .await;
                }
                Ok(Err(err)) => {
                    sandboxes.snapshots().return_swept(swept);
                    tracing::warn!(%err, "heartbeat failed; re-registering");
                    break;
                }
            }
        }
    }
}

/// How long one heartbeat may take before the connection is presumed gone.
/// Three beats, and never under ten seconds, so a slow orchestrator is not
/// mistaken for a dead one.
fn heartbeat_timeout(interval: Duration) -> Duration {
    (interval * 3).max(Duration::from_secs(10))
}

/// Where a macOS node's published ports listen; see
/// [`ServeArgs::publish_address`].
#[cfg(target_os = "macos")]
async fn publish_address(args: &ServeArgs) -> std::net::IpAddr {
    if let Some(address) = args.publish_address {
        return address;
    }
    if let Some(advertised) = &args.advertise {
        let host = endpoint_host(advertised)
            .trim_start_matches('[')
            .trim_end_matches(']');
        let resolved =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host, 0))).await;
        if let Ok(Ok(addresses)) = resolved {
            for address in addresses {
                // Bindable is what makes it one of this host's.
                if std::net::UdpSocket::bind((address.ip(), 0)).is_ok() {
                    return address.ip();
                }
            }
        }
    }
    args.listen.ip()
}

/// Numbers this node's heartbeats above every number it sent before, across
/// restarts, so the orchestrator can ignore one that arrives late. Numbers are
/// reserved in blocks in a file, and a restart starts past the last block.
struct ReportSeq {
    path: std::path::PathBuf,
    next: u64,
    reserved: u64,
}

/// How many heartbeat numbers one write of the file reserves.
const REPORT_SEQ_BLOCK: u64 = 10_000;

impl ReportSeq {
    async fn open(data_dir: &std::path::Path) -> Self {
        let path = data_dir.join("report-seq");
        let reserved = tokio::fs::read_to_string(&path)
            .await
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0);
        Self {
            path,
            next: reserved + 1,
            reserved,
        }
    }

    /// Moves past the last number the orchestrator applied, which a node
    /// whose file was lost could otherwise fall behind.
    fn at_least(&mut self, applied: u64) {
        self.next = self.next.max(applied + 1);
    }

    async fn next(&mut self) -> u64 {
        if self.next > self.reserved {
            let reserved = self.next + REPORT_SEQ_BLOCK;
            let temp = self.path.with_extension("tmp");
            let bytes = reserved.to_string().into_bytes();
            match crate::fsync::replace(&self.path, &temp, bytes).await {
                Ok(()) => self.reserved = reserved,
                Err(err) => {
                    tracing::warn!(%err, path = %self.path.display(), "could not record heartbeat numbers")
                }
            }
        }
        let seq = self.next;
        self.next += 1;
        seq
    }
}

/// The slice of the pool this node used last time it ran, if any.
async fn load_node_index(data_dir: &std::path::Path) -> Option<u32> {
    tokio::fs::read_to_string(data_dir.join("node-index"))
        .await
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The pool this node used last time it ran. A node that recorded none used
/// the default one; one whose record does not parse has none.
async fn load_pool(data_dir: &std::path::Path) -> Option<burrow_net::ipam::AddressPool> {
    match tokio::fs::read_to_string(data_dir.join("address-pool")).await {
        Ok(text) => match text.parse() {
            Ok(pool) => Some(pool),
            Err(err) => {
                tracing::error!(%err, "the recorded address pool does not parse");
                None
            }
        },
        Err(_) => Some(burrow_net::ipam::AddressPool::default()),
    }
}

/// Records the pool and slice, writing a file only when it changes, and
/// whole: a crash mid-write must not leave a node unable to read its slice.
async fn store_address_slice(
    data_dir: &std::path::Path,
    pool: burrow_net::ipam::AddressPool,
    index: u32,
) {
    for (file, value) in [
        ("address-pool", pool.to_string()),
        ("node-index", index.to_string()),
    ] {
        let path = data_dir.join(file);
        if tokio::fs::read_to_string(&path).await.ok().as_deref() == Some(value.as_str()) {
            continue;
        }
        let staged = data_dir.join(format!("{file}.new"));
        let written = async {
            tokio::fs::write(&staged, &value).await?;
            tokio::fs::rename(&staged, &path).await
        };
        if let Err(err) = written.await {
            tracing::warn!(path = %path.display(), %err, "could not record the address slice");
        }
    }
}

/// Denies every edge router in the fleet to this node's sandboxes.
///
/// An edge proxies into a published port addressed by sandbox id alone, so a
/// sandbox that can reach one has reached every sandbox that edge serves. Edges
/// are opt-in per node, so this node's own flags cannot say which peers run
/// one. Every orchestrator replica's own address rides in the same list: the
/// address this node was configured with is denied at startup, but with
/// several replicas that is only the balancer in front of them.
///
/// Applied only when it changes, because a render rewrites the whole ruleset.
/// An empty result for a non-empty list is a resolver failure rather than a
/// fleet without edges, and keeps the denial already in place.
async fn apply_edge_denial(
    sandboxes: &SandboxManager,
    hosts: &[String],
    applied: &mut Vec<std::net::IpAddr>,
) {
    let mut addresses = Vec::new();
    for host in hosts {
        // Tolerant of a host:port, since an operator's advertisement may carry
        // one; every port on the address is denied either way.
        addresses.extend(resolve_denied(endpoint_host(host)).await);
    }
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() && !hosts.is_empty() {
        tracing::warn!(
            ?hosts,
            "no edge router resolved to an address; keeping the denial already applied"
        );
        return;
    }
    if addresses == *applied {
        return;
    }
    match sandboxes.set_edge_addresses(addresses.clone()).await {
        Ok(()) => {
            tracing::info!(
                ?addresses,
                "denying the fleet's nodes, edge routers and control plane to sandboxes"
            );
            *applied = addresses;
        }
        // Left unrecorded so the next beat tries again: a sandbox that can
        // reach an edge is a sandbox that can reach its neighbours.
        Err(err) => tracing::error!(%err, "could not deny the fleet's edge routers"),
    }
}

/// Brings the mesh in line with what the orchestrator last reported.
///
/// Peers and cross-node membership arrive on every heartbeat, so a node
/// converges on the fleet without any separate coordination; both are applied
/// only when they change.
async fn apply_mesh(
    sandboxes: &SandboxManager,
    identity: Option<&burrow_net::mesh::Identity>,
    args: &ServeArgs,
    resp: nodepb::HeartbeatResponse,
    applied_peers: &mut Vec<burrow_net::Peer>,
    pins: &mut burrow_net::pinning::PinnedKeys,
) {
    use burrow_net::Peer;
    use burrow_net::pinning::Verdict;

    let members = resp
        .network_members
        .into_iter()
        .map(|entry| (entry.network, entry.members))
        .collect();
    sandboxes.set_remote_members(members).await;

    let Some(identity) = identity else {
        return;
    };
    // A peer's key is what makes its tunnel unforgeable, and the orchestrator
    // is the one telling us what it is. Pinning means it can introduce new
    // nodes but cannot change the identity of an existing one.
    let mut refused = 0;
    let peers: Vec<Peer> = resp
        .peers
        .into_iter()
        .filter(|p| match pins.check(&p.node_id, &p.public_key) {
            Verdict::Known => true,
            Verdict::Learned => {
                tracing::info!(
                    node_id = p.node_id,
                    public_key = p.public_key,
                    "pinned a mesh peer's key"
                );
                true
            }
            // Loud, and dropped: a peer whose key changed is either a
            // reprovisioned node or an orchestrator trying to put itself in
            // the middle, and this node cannot tell which.
            Verdict::Conflict { pinned } => {
                tracing::error!(
                    node_id = p.node_id,
                    pinned,
                    offered = p.public_key,
                    "REFUSING a mesh peer: its key does not match the pinned one. \
                     If this node was legitimately reprovisioned, remove it from \
                     the pin file; otherwise the orchestrator is lying about it."
                );
                refused += 1;
                false
            }
            // Nothing can be pinned against an id the pin file cannot hold, so
            // there is no key here to trust or to contradict.
            Verdict::InvalidNodeId => {
                tracing::error!(
                    node_id = p.node_id,
                    "REFUSING a mesh peer: the orchestrator gave it a node id that \
                     cannot be pinned"
                );
                refused += 1;
                false
            }
        })
        .map(|p| Peer {
            node_id: p.node_id,
            public_key: p.public_key,
            endpoint: p.endpoint,
            subnet: p.subnet,
        })
        .collect();

    if refused == 0
        && let Err(err) = pins.save().await
    {
        tracing::warn!(%err, "could not persist mesh key pins");
    }

    // Heartbeats arrive every few seconds; reapplying an unchanged peer set
    // would churn the interface and flood the log for no benefit.
    if peers == *applied_peers {
        return;
    }
    let Some((pool, index)) = sandboxes.address_slice().await else {
        return;
    };
    let configured = if cfg!(target_os = "macos") {
        sandboxes.configure_usernet_mesh(&peers).await;
        Ok(())
    } else {
        burrow_net::mesh::configure(
            identity,
            args.mesh_port,
            &pool,
            &pool.node_subnet(index),
            &peers,
        )
        .await
    };
    match configured {
        Ok(()) => *applied_peers = peers,
        Err(err) => {
            tracing::error!(%err, "could not configure the mesh; cross-node traffic will not flow")
        }
    }
}

/// Drops audit records past their retention window, hourly.
///
/// A busy sandbox can produce thousands of egress records a minute and nothing
/// else ever removes them, so without this the node's database grows until the
/// disk does.
fn spawn_audit_pruner(store: Arc<burrow_store::Store>, retention_days: u32) {
    if retention_days == 0 {
        tracing::warn!("audit retention disabled; records will accumulate without bound");
        return;
    }
    tokio::spawn(async move {
        // Hourly rather than on a timer tied to the window: pruning is cheap
        // and a node that runs for weeks should not accumulate a huge backlog
        // to delete in one go.
        let mut ticker = tokio::time::interval(Duration::from_secs(3600));
        loop {
            ticker.tick().await;
            let cutoff_ms = burrow_common::unix_now_ms() - retention_days as i64 * 86_400_000;
            match store.prune_egress(cutoff_ms).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, cutoff_ms, "pruned audit records"),
                Err(err) => tracing::error!(%err, "audit pruning failed"),
            }
        }
    });
}

/// Addresses the orchestrator answers on, to be denied to every sandbox.
///
/// Its API creates and destroys sandboxes and routes exec and logs, and an
/// open-mode sandbox has NAT'd egress to anywhere this node can route.
///
/// Resolved once at startup, since the endpoint is operator configuration that
/// does not change under a running node. Best effort: a name that does not
/// resolve yet leaves the node no worse off than before there was a rule, and
/// is why the orchestrator should not share an address with anything a sandbox
/// is meant to reach.
async fn control_plane_addresses(endpoint: &str) -> Vec<std::net::IpAddr> {
    let addresses = resolve_denied(endpoint_host(endpoint)).await;
    if addresses.is_empty() {
        tracing::warn!(
            orchestrator = endpoint,
            "the orchestrator resolves to no address; sandboxes will not be denied it by address"
        );
    } else {
        tracing::info!(
            orchestrator = endpoint,
            ?addresses,
            "denying the control plane to sandboxes"
        );
    }
    addresses
}

/// What the node reaches beyond the control plane: its object store, its
/// registries and the resolver guests' lookups go to. Best effort, like
/// [`control_plane_addresses`].
async fn depended_addresses(args: &ServeArgs) -> Vec<std::net::IpAddr> {
    let mut addresses = vec![args.dns_upstream.ip()];
    let hosts = args
        .object_store_endpoint
        .iter()
        .chain(&args.insecure_registry);
    for host in hosts {
        addresses.extend(resolve_denied(endpoint_host(host)).await);
    }
    addresses
}

/// The IPv4 addresses a host resolves to, for denying it to sandboxes.
///
/// Port 0 because every port on the address is denied, not just the one burrow
/// dials. A v6 address is dropped: the ruleset matches on `ip daddr` and cannot
/// render one.
/// Binds a listener that serves both families where the host allows it.
///
/// An IPv6 wildcard socket accepts IPv4 too, as v4-mapped addresses, which is
/// why the proxy unmaps every source it sees. A host with IPv6 unavailable
/// falls back to the address as configured rather than leaving allowlist
/// sandboxes with nowhere to be redirected.
async fn bind_dual_stack(
    configured: std::net::SocketAddr,
) -> std::io::Result<(tokio::net::TcpListener, std::net::SocketAddr)> {
    if configured.ip().is_unspecified() {
        let dual = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, configured.port()));
        match tokio::net::TcpListener::bind(dual).await {
            Ok(listener) => return Ok((listener, dual)),
            Err(err) => tracing::warn!(%dual, %err, "no dual-stack listener; IPv4 only"),
        }
    }
    let listener = tokio::net::TcpListener::bind(configured).await?;
    Ok((listener, configured))
}

async fn resolve_denied(host: &str) -> Vec<std::net::IpAddr> {
    match tokio::net::lookup_host((host, 0u16)).await {
        // Both families. The ruleset renders a matcher per family, so a host
        // reachable only over IPv6 is denied like any other; dropping those
        // here is what used to leave one undenied.
        Ok(addresses) => addresses.map(|address| address.ip()).collect(),
        Err(err) => {
            tracing::warn!(host, %err, "could not resolve a host that must be denied to sandboxes");
            Vec::new()
        }
    }
}

/// The host part of a `scheme://host:port/path` endpoint.
fn endpoint_host(endpoint: &str) -> &str {
    let rest = endpoint
        .split_once("://")
        .map_or(endpoint, |(_, rest)| rest);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // A bracketed v6 literal keeps its colons; a `host:port` loses the port.
    if let Some(end) = rest.starts_with('[').then(|| rest.find(']')).flatten() {
        return &rest[..=end];
    }
    match rest.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            host
        }
        _ => rest,
    }
}

/// The join token this node presents until it holds a credential: its
/// first node token.
fn join_token(args: &ServeArgs) -> Option<String> {
    burrow_common::auth::load_tokens(args.node_token.as_deref(), args.node_token_file.as_deref())
        .into_iter()
        .next()
}

/// How this node reaches an https:// orchestrator, set once at startup.
static ORCHESTRATOR_TLS: std::sync::OnceLock<tonic::transport::ClientTlsConfig> =
    std::sync::OnceLock::new();

fn read_pem(path: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).map_err(|err| anyhow::anyhow!("reading {}: {err}", path.display()))
}

fn tls_identity(args: &ServeArgs) -> anyhow::Result<Option<tonic::transport::Identity>> {
    Ok(match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(tonic::transport::Identity::from_pem(
            read_pem(cert)?,
            read_pem(key)?,
        )),
        _ => None,
    })
}

/// TLS for the node gRPC API, and for its calls to the orchestrator.
fn configure_tls(args: &ServeArgs) -> anyhow::Result<Option<tonic::transport::ServerTlsConfig>> {
    let identity = tls_identity(args)?;
    let is_https = args.orchestrator.starts_with("https://");
    match (&args.orchestrator_ca, is_https) {
        (Some(ca), true) => {
            let mut tls = tonic::transport::ClientTlsConfig::new()
                .ca_certificate(tonic::transport::Certificate::from_pem(read_pem(ca)?));
            if let Some(identity) = identity.clone() {
                tls = tls.identity(identity);
            }
            let _ = ORCHESTRATOR_TLS.set(tls);
        }
        (None, true) => anyhow::bail!(
            "--orchestrator is https://, so --orchestrator-ca must name the CA its certificate \
             chains to"
        ),
        (Some(_), false) => {
            anyhow::bail!("--orchestrator-ca is set, so --orchestrator must be https://")
        }
        (None, false) => {}
    }
    let Some(identity) = identity else {
        tracing::warn!(
            "the node gRPC API is PLAINTEXT: anyone on the path between it and the \
             orchestrator can read sandbox traffic it carries. Set --tls-cert and --tls-key \
             outside a trusted network."
        );
        return Ok(None);
    };
    let mut tls = tonic::transport::ServerTlsConfig::new().identity(identity);
    if let Some(ca) = &args.tls_client_ca {
        tls = tls.client_ca_root(tonic::transport::Certificate::from_pem(read_pem(ca)?));
    }
    Ok(Some(tls))
}

/// Dials the orchestrator's node registry, presenting this node's credential,
/// or the join token until it has one.
pub(crate) async fn connect_orchestrator(
    endpoint: &str,
    credentials: Arc<crate::credential::Credentials>,
) -> Result<
    NodeRegistryClient<
        tonic::service::interceptor::InterceptedService<
            tonic::transport::Channel,
            OrchestratorAuth,
        >,
    >,
    tonic::transport::Error,
> {
    let mut endpoint = tonic::transport::Endpoint::try_from(endpoint.to_string())?;
    if let Some(tls) = ORCHESTRATOR_TLS.get() {
        endpoint = endpoint.tls_config(tls.clone())?;
    }
    let channel = endpoint.connect().await?;
    Ok(NodeRegistryClient::with_interceptor(
        channel,
        OrchestratorAuth(credentials),
    ))
}

#[derive(Clone)]
pub struct OrchestratorAuth(Arc<crate::credential::Credentials>);

impl tonic::service::Interceptor for OrchestratorAuth {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        if let Some(token) = self.0.bearer() {
            let value = format!("Bearer {token}")
                .parse()
                .map_err(|_| tonic::Status::internal("malformed cluster token"))?;
            req.metadata_mut().insert("authorization", value);
        }
        Ok(req)
    }
}

/// Admits a NodeService call only with a token the orchestrator signed for
/// this node under the key of this node's own credential. A node that holds
/// no credential yet admits none.
#[derive(Clone)]
struct NodeCallAuth {
    credentials: Arc<crate::credential::Credentials>,
    node_id: Arc<Mutex<String>>,
}

impl tonic::service::Interceptor for NodeCallAuth {
    fn call(&mut self, req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        let keys = self.credentials.call_keys();
        if keys.is_empty() {
            return Err(tonic::Status::unavailable(
                "this node holds no credential yet; it accepts calls once it has registered",
            ));
        }
        let token = req
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(|| tonic::Status::unauthenticated("expected a Bearer node call token"))?;
        let node_id = self.node_id.lock().unwrap().clone();
        burrow_common::nodecall::verify(&keys, &node_id, token, burrow_common::unix_now_ms())
            .map_err(|refused| {
                tracing::warn!(%refused, "refused a node call");
                tonic::Status::unauthenticated(refused.to_string())
            })?;
        Ok(req)
    }
}

/// Resolves when the process is asked to stop.
async fn shutdown_signal() -> &'static str {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(sig) => sig,
        Err(err) => {
            tracing::error!(%err, "cannot watch SIGTERM; sandboxes will not be suspended on stop");
            std::future::pending::<()>().await;
            unreachable!()
        }
    };
    let mut interrupt = match signal(SignalKind::interrupt()) {
        Ok(sig) => sig,
        Err(_) => {
            term.recv().await;
            return "SIGTERM";
        }
    };
    tokio::select! {
        _ = term.recv() => "SIGTERM",
        _ = interrupt.recv() => "SIGINT",
    }
}

/// Denies every other local user access to a directory holding guest state:
/// snapshot memory images, scratch and rootfs disks, and (jailed) a chroot a
/// dropped-privilege VMM runs in. Best effort, like [`burrow_store`]'s own
/// version of this: a node that cannot be made private is still a working
/// node, and refusing to start over it would take the whole daemon down for
/// what is defence in depth against another account on the same host, not the
/// primary guest/host boundary.
#[cfg(unix)]
fn restrict_to_owner(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_to_owner(_path: &std::path::Path) {}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    raise_open_files_limit();
    // Before the warm policy, whose shapes are sized by it.
    crate::sandbox::set_memory_hotplug_max(args.memory_hotplug_max_mib);
    crate::guestconn::set_trim_interval(args.guest_trim_interval_secs);
    // Before anything is opened: a malformed label is a startup error, not a
    // node that comes up unplaceable.
    let node_tls = configure_tls(&args)?;
    let mut node_info = local_node_info(&args)?;
    let credentials =
        crate::credential::Credentials::load(&args.data_dir, join_token(&args), &args.node_id);
    if credentials.bearer().is_none() {
        anyhow::bail!(
            "this node holds no credential and has no join token: pass --node-token (or \
             BURROW_NODE_TOKEN, or BURROW_NODE_TOKEN_FILE) with the orchestrator's node token"
        );
    }
    let health_listener = tokio::net::TcpListener::bind(args.health_listen)
        .await
        .map_err(|err| anyhow::anyhow!("--health-listen {}: {err}", args.health_listen))?;
    tracing::info!(listen = %args.health_listen, "health probes listening on /livez and /readyz");
    {
        let credentials = Arc::clone(&credentials);
        tokio::spawn(burrow_common::health::serve_on(
            health_listener,
            move || std::future::ready(crate::health::report(&credentials)),
        ));
    }
    // The id the orchestrator assigned, kept with the credential it issued.
    if node_info.id.is_empty()
        && let Some(id) = credentials.node_id()
    {
        node_info.id = id;
    }
    // Same, and for a sharper reason: a mistyped CIDR would otherwise mean an
    // edge that silently trusts nobody, or trusts the wrong network.
    let trusted_proxies = args
        .edge_trusted_proxy
        .iter()
        .map(|entry| {
            burrow_common::edge::parse_trusted_proxy(entry).ok_or_else(|| {
                anyhow::anyhow!("--edge-trusted-proxy {entry:?} is not an address or a CIDR")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    tracing::info!(
        listen = %args.listen,
        orchestrator = args.orchestrator,
        labels = ?node_info.labels,
        "burrowd starting"
    );
    refuse_0_1_state(&args.data_dir)?;

    // Guest memory, disk images and the jail chroot base all live here; every
    // one of them is created lazily by whatever first needs it, so this is
    // the one place that runs before any of them exist. Restricting the
    // parent is what actually matters: a subdirectory's own mode is moot if
    // another local user cannot traverse into it to begin with.
    for dir in [
        args.data_dir.join("sandboxes"),
        args.data_dir.join("snapshots"),
    ]
    .into_iter()
    .chain(args.jailer.as_ref().map(|_| args.chroot_base.clone()))
    {
        let _ = tokio::fs::create_dir_all(&dir).await;
        restrict_to_owner(&dir);
    }

    node_info.hole_probe = Some(probe_holes(match &args.jailer {
        Some(_) => &args.chroot_base,
        None => &args.data_dir,
    }));
    warn_if_buffered_loop(&args.data_dir);
    if args.jailer.is_some() {
        warn_if_unlinkable(&args.data_dir, &args.chroot_base);
    }

    let store = Arc::new(
        burrow_store::Store::open(&args.data_dir.join("node.db"))
            .await
            .map_err(|err| anyhow::anyhow!("cannot open node store: {err}"))?,
    );

    let firecracker_version = burrow_vmm::firecracker::transport_version(
        &vmm_version(&args.firecracker).await,
        !args.is_firecracker_mmio,
    );
    let cloud_hypervisor_version = vmm_version(&args.cloud_hypervisor).await;
    let qemu_version = qemu_version(&args.qemu, args.qemu_accel).await;
    crate::warm::set_vmm_versions(
        [
            (
                burrow_vmm::Hypervisor::Firecracker,
                firecracker_version.clone(),
            ),
            (
                burrow_vmm::Hypervisor::CloudHypervisor,
                cloud_hypervisor_version.clone(),
            ),
            (burrow_vmm::Hypervisor::Qemu, qemu_version.clone()),
        ]
        .into(),
    );
    let hypervisors = offered_hypervisors(&args)?;
    #[cfg(target_os = "macos")]
    let vz_version = burrow_vmm::vz::host_version();
    // Hashed once: every handshake compares the guest's agent against its
    // OS's, and a guest running another build is upgraded in place.
    let native_guest = if cfg!(target_os = "macos") {
        burrow_vmm::GuestOs::MacOs
    } else {
        burrow_vmm::GuestOs::Linux
    };
    let mut guest_upgrades = Vec::new();
    for (flag, path, guest_os) in [("--guest-binary", Some(&args.guest_binary), native_guest)]
        .into_iter()
        .chain([(
            "--guest-binary-windows",
            args.guest_binary_windows.as_ref(),
            burrow_vmm::GuestOs::Windows,
        )])
    {
        let Some(path) = path else { continue };
        let digest = crate::blobs::hash_file(path)
            .await
            .map_err(|err| anyhow::anyhow!("{flag} {}: {err}", path.display()))?
            .to_string();
        guest_upgrades.push(Arc::new(crate::guestconn::GuestUpgrade {
            path: path.clone(),
            guest_os,
            digest,
        }));
    }
    crate::warm::set_agents(
        guest_upgrades
            .iter()
            .map(|upgrade| (upgrade.guest_os, upgrade.digest.clone()))
            .collect(),
    );
    crate::template::refuse_legacy(&args.data_dir)
        .await
        .map_err(|err| anyhow::anyhow!(err))?;
    let vmm_memory_overhead_mib: std::collections::HashMap<_, _> =
        args.vmm_memory_overheads.iter().copied().collect();
    node_info.vmm_memory_overhead_mib = hypervisors
        .iter()
        .map(|h| {
            let mib = vmm_memory_overhead_mib
                .get(h)
                .copied()
                .unwrap_or_else(|| h.default_vmm_overhead_mib());
            (h.to_string(), mib)
        })
        .collect();
    node_info.hypervisors = hypervisors.iter().map(|h| h.to_string()).collect();
    let slot_caps = crate::slots::SlotCaps::parse(&args.max_sandboxes)
        .map_err(|err| anyhow::anyhow!("--max-sandboxes: {err}"))?
        .offering(&hypervisors);
    node_info.max_sandboxes = slot_caps.total;
    node_info.max_sandboxes_by_hypervisor = slot_caps
        .by_hypervisor
        .iter()
        .map(|(class, max)| (class.clone(), *max))
        .collect();
    node_info.is_lease_required =
        args.is_lease_required || hypervisors.contains(&burrow_vmm::Hypervisor::Vz);
    warn_if_firecracker_lacks_huge_pages(&hypervisors);
    warn_unless_encrypted_at_rest(&args.data_dir);
    node_info.is_nested_virt_supported = hypervisors
        .iter()
        .filter(|h| {
            **h != burrow_vmm::Hypervisor::Qemu || args.qemu_accel == burrow_vmm::qemu::Accel::Kvm
        })
        .any(|h| burrow_vmm::HypervisorExt::capabilities(*h).is_nested_virt_supported)
        && burrow_vmm::is_nested_virt_supported();
    let kernels = Arc::new(
        crate::kernels::Kernels::load(&args.kernels, &args.default_kernels, &hypervisors).await?,
    );
    node_info.kernels = kernels.to_proto();
    node_info.cpu = crate::cpuid::host().fingerprint();
    node_info.hypervisor_versions = hypervisors
        .iter()
        .map(|h| {
            let version = match h {
                burrow_vmm::Hypervisor::Firecracker => &firecracker_version,
                burrow_vmm::Hypervisor::CloudHypervisor => &cloud_hypervisor_version,
                burrow_vmm::Hypervisor::Qemu => &qemu_version,
                #[cfg(target_os = "macos")]
                burrow_vmm::Hypervisor::Vz => &vz_version,
                #[cfg(not(target_os = "macos"))]
                burrow_vmm::Hypervisor::Vz => unreachable!("vz is offered on macOS only"),
            };
            (h.to_string(), version.clone())
        })
        .collect();
    let object_store = match (&args.object_store, &args.object_store_endpoint) {
        (Some(url), Some(endpoint)) => {
            let store = crate::objstore::ObjectStore::open(
                &crate::objstore::Options {
                    url: url.clone(),
                    endpoint: endpoint.clone(),
                    region: args.object_store_region.clone(),
                    attempts: args.object_store_attempts,
                    uploads: args.object_store_uploads,
                    uploads_per_sandbox: args.object_store_uploads_per_sandbox,
                    credentials_file: args.object_store_credentials_file.clone(),
                },
                &node_info.id,
            )?;
            store
                .ensure_bucket()
                .await
                .map_err(|err| anyhow::anyhow!("--object-store: {}", err.message()))?;
            if store.is_versioned().await != Some(true) {
                tracing::warn!(
                    store = store.describe(),
                    "the object store bucket does not keep object versions, so whatever a \
                     node's key overwrites or deletes there is gone; enable versioning on it"
                );
            }
            let is_conditional = store
                .probe_conditional_writes()
                .await
                .map_err(|err| anyhow::anyhow!("--object-store: {}", err.message()))?;
            match (is_conditional, args.is_unconditional_object_store_allowed) {
                (true, _) => {}
                (false, false) => anyhow::bail!(
                    "--object-store {} ignores conditional writes, which the lease on a stored \
                     sandbox depends on: two nodes could run one sandbox. Use a store that \
                     honours If-Match and If-None-Match (AWS S3 does, as does versitygw 1.10; \
                     1.0.14 does not), or pass --allow-unconditional-object-store to accept the race",
                    store.describe()
                ),
                (false, true) => tracing::error!(
                    store = store.describe(),
                    "the object store ignores conditional writes; two nodes adopting one sandbox \
                     at once can both run it"
                ),
            }
            tracing::info!(store = store.describe(), "using the object store");
            crate::chunks::refuse_old_format(&store)
                .await
                .map_err(|err| anyhow::anyhow!("--object-store: {}", err.message()))?;
            Some(store)
        }
        (Some(_), None) => anyhow::bail!("--object-store needs --object-store-endpoint"),
        (None, _) => anyhow::bail!(
            "burrowd needs an object store: every node takes its template builds from it. \
             Pass --object-store and --object-store-endpoint"
        ),
    };
    if let Some(store) = &object_store {
        let mut binaries = Vec::new();
        for hypervisor in &hypervisors {
            match hypervisor {
                burrow_vmm::Hypervisor::Firecracker => {
                    binaries.push(("firecracker".to_string(), args.firecracker.clone()));
                    if let Some(jailer) = &args.jailer {
                        binaries.push(("jailer".to_string(), jailer.clone()));
                    }
                }
                burrow_vmm::Hypervisor::CloudHypervisor => binaries.push((
                    "cloud-hypervisor".to_string(),
                    args.cloud_hypervisor.clone(),
                )),
                burrow_vmm::Hypervisor::Vz => {}
            }
        }
        crate::health::Prober {
            data_dir: args.data_dir.clone(),
            is_kvm_needed: cfg!(target_os = "linux")
                && hypervisors.iter().any(|h| *h != burrow_vmm::Hypervisor::Vz),
            binaries,
            object_store: store.clone(),
        }
        .spawn();
    }
    let store_vault = match &args.object_store_key_file {
        Some(path) => {
            if !path.exists() {
                anyhow::bail!(
                    "--object-store-key-file {} does not exist; create one key for the whole \
                     fleet, e.g. `head -c 32 /dev/urandom > {}`, and give every node the same file",
                    path.display(),
                    path.display()
                );
            }
            Some(Arc::new(burrow_common::vault::Vault::open(path).map_err(
                |err| anyhow::anyhow!("--object-store-key-file: {err}"),
            )?))
        }
        None => None,
    };

    // The proxy and the sandbox manager share one policy table: the manager
    // writes it whenever sandboxes change, the proxy reads it per connection.
    let proxy_policies = Arc::new(burrow_proxy::PolicyTable::default());
    let resolutions = Arc::new(burrow_proxy::Resolutions::default());
    // Shared the same way: the manager renders the denied set on every firewall
    // sync, the proxy consults it per connection.
    let denied = Arc::new(burrow_proxy::DeniedAddresses::default());
    let directory = Arc::new(burrow_proxy::directory::Directory::default());
    #[cfg(target_os = "linux")]
    if !args.is_unlimited_resources_allowed {
        burrow_vmm::Cgroup::check(&args.cgroup_root).map_err(|err| {
            anyhow::anyhow!(
                "sandboxes cannot be capped under {}: {err}. Make the cgroup2 tree writable, or \
                 start burrowd with --allow-unlimited-resources to run them uncapped",
                args.cgroup_root.display()
            )
        })?;
    }
    #[cfg(target_os = "linux")]
    let drop_log = crate::droplog::open().await;
    #[cfg(not(target_os = "linux"))]
    let drop_log: Option<()> = None;
    let bandwidth = node_bandwidth(&args);
    bandwidth
        .validate()
        .map_err(|reason| anyhow::anyhow!("--sandbox-egress-* or --sandbox-ingress-*: {reason}"))?;
    let disk_io = node_disk_io(&args);
    disk_io
        .validate()
        .map_err(|reason| anyhow::anyhow!("--sandbox-disk-*: {reason}"))?;
    let sandboxes = SandboxManager::new(
        NodeConfig {
            data_dir: args.data_dir.clone(),
            firecracker_bin: args.firecracker.clone(),
            firecracker_io_engine: args.firecracker_io_engine,
            is_firecracker_huge_page_fill_enabled: args.is_firecracker_huge_page_fill_enabled,
            is_firecracker_mmio: args.is_firecracker_mmio,
            extra_boot_args: args.guest_boot_args.clone(),
            is_console_verbose: args.guest_console_verbose,
            min_agent_timeout: Duration::from_secs(args.agent_timeout),
            command_log_rotation: burrow_common::cmdlog::Rotation {
                max_bytes: args.command_log_max_size.unwrap_or(0),
                max_files: args.command_log_max_files,
            },
            cgroup_root: Some(args.cgroup_root.clone()),
            is_resource_limits_required: !args.is_unlimited_resources_allowed,
            is_memory_lazy: args.is_memory_lazy,
            jail: args.jail(),
            cloud_hypervisor: burrow_vmm::CloudHypervisorConfig {
                bin: args.cloud_hypervisor.clone(),
                firmware: args.cloud_hypervisor_firmware.clone(),
                jail: args.cloud_hypervisor_jail()?,
            },
            qemu: burrow_vmm::QemuConfig {
                bin: args.qemu.clone(),
                data_dir: args.qemu_data_dir.clone(),
                accel: args.qemu_accel,
                jail: args.qemu_jail()?,
            },
            swtpm: args.swtpm.clone(),
            tpm_state_dir: args.tpm_state_dir.clone(),
            tpm_uid_base: args.tpm_uid_base()?,
            hypervisors,
            kernels,
            is_nested_virt_supported: node_info.is_nested_virt_supported,
            vmm_memory_overhead_mib,
            artifact_retention: Duration::from_secs(
                u64::from(args.artifact_retention_days) * 24 * 60 * 60,
            ),
            control_plane: control_plane_addresses(&args.orchestrator).await,
            drop_log: match &drop_log {
                Some(_) => burrow_net::firewall::DropLog::Nflog,
                None => burrow_net::firewall::DropLog::Off,
            },
            depends_on: depended_addresses(&args).await,
            share: crate::share::ShareOptions {
                is_enabled: !args.is_tailcat_disabled,
                is_transparent: !args.is_transparent_ip_disabled,
                region: args.tailcat_region,
                derp_map_url: args.tailcat_derp_map_url.clone(),
            },
            data_keys: Arc::new(anyhow::Context::context(
                crate::keys::DataKeys::from_orchestrator(
                    &args.orchestrator,
                    Arc::clone(&credentials),
                    &node_info.id,
                ),
                "making the key build sandboxes seal memory under",
            )?),
            object_store,
            store_vault,
            firecracker_version,
            cloud_hypervisor_version,
            qemu_version,
            guest_upgrades,
            event_delivery: args.event_delivery,
            disk: crate::diskcap::DiskPolicy {
                overcommit: args.disk_overcommit,
                reserve_mib: args.disk_reserve_mib,
            },
            cpu_overcommit: args.cpu_overcommit,
            cpu_suspend_release: args.cpu_suspend_release,
            slot_caps,
            is_lease_required: node_info.is_lease_required,
            cold_boots: args
                .cold_boots
                .unwrap_or_else(crate::coldboot::default_limit),
            cold_boot_wait: std::time::Duration::from_secs(args.cold_boot_wait_secs),
            public: public_config(&args),
            warm: warm_policy(&args),
            checkpoint_min_secs: args.checkpoint_min_secs,
            bandwidth,
            disk_io,
        },
        Arc::clone(&proxy_policies),
        Arc::clone(&resolutions),
        Arc::clone(&denied),
        Arc::clone(&directory),
        Arc::clone(&store),
        burrow_common::vault::Vault::open(&args.data_dir.join("secrets.key"))
            .map_err(|err| anyhow::anyhow!("secrets key: {err}"))?,
    );
    sandboxes.set_confirm_lease(Duration::from_secs(args.confirm_lease_secs));
    crate::migrate_0_3::manifests::at_start(sandboxes.snapshots()).await;

    // Policy fields are only real if something acts on them; this is what
    // makes idle_suspend_secs and max_lifetime_secs mean anything.
    {
        let sandboxes = sandboxes.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(REAP_INTERVAL_SECS));
            // A missed tick must not cause a burst of catch-up passes.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                sandboxes.reap().await;
            }
        });
    }
    {
        let sandboxes = sandboxes.clone();
        tokio::spawn(async move { sandboxes.collect_stored_garbage().await });
    }
    {
        let sandboxes = sandboxes.clone();
        let every = Duration::from_secs(args.volume_upload_secs);
        tokio::spawn(async move { sandboxes.upload_volumes(every).await });
    }
    {
        let sandboxes = sandboxes.clone();
        tokio::spawn(async move { sandboxes.checkpoint_running().await });
    }
    {
        let sandboxes = sandboxes.clone();
        tokio::spawn(async move { sandboxes.keep_clocks().await });
    }

    let audit = burrow_proxy::AuditLog::new(
        args.data_dir.join("logs/egress.jsonl"),
        Some(Arc::clone(&store)),
    );
    // Fatal when it cannot be loaded. A node that carried on without one would
    // accept sandboxes asking for inspection and hand them an unchecked,
    // SNI-only session instead, silently downgrading the control they asked
    // for; refusing to start is the only answer that fails closed.
    let authority = Arc::new(
        match (
            &args.inspect_ca_cert,
            &args.inspect_ca_key,
            &args.inspect_root_cert,
        ) {
            (Some(cert), Some(key), Some(root)) => burrow_proxy::inspect::Authority::load(
                cert, key, root,
            )
            .map_err(|err| {
                anyhow::anyhow!(
                    "cannot use the TLS inspection CA: {err}. Inspection must not fail open, so \
                     burrowd will not start"
                )
            })?,
            // Generated once and kept, because guests are told to trust it: a new
            // authority each boot would break every sandbox that survived a
            // restart.
            _ => {
                burrow_proxy::inspect::Authority::load_or_create(&args.data_dir).map_err(|err| {
                    anyhow::anyhow!(
                        "cannot load the TLS inspection authority from {}: {err}. \
                 Inspection must not fail open, so burrowd will not start; fix the \
                 directory's permissions, or remove the broken CA files to have a \
                 new authority generated",
                        args.data_dir.display()
                    )
                })?
            }
        },
    );
    tracing::info!(
        root = authority.root_fingerprint(),
        is_fleet_root = args.inspect_root_cert.is_some(),
        is_scoped = authority.is_scoped(),
        "TLS inspection authority loaded"
    );
    if !authority.is_scoped() {
        tracing::warn!(
            "the inspection CA's path length leaves no room for an authority per sandbox, so \
             it signs every inspected leaf itself, for any name; issue the fleet root and this \
             node's CA again with `burrowd ca init` and `burrowd ca issue`"
        );
    }
    let ca_expires_at_ms = authority
        .expires_at()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    warn_if_ca_expiring(ca_expires_at_ms);
    node_info.inspection_root_fingerprint = authority.root_fingerprint().to_string();
    node_info.inspection_ca_expires_at_unix_ms = ca_expires_at_ms;
    // Handed to guests that opt in, so they trust the certificates the proxy
    // presents for the hosts they asked for.
    sandboxes.set_inspection_ca(
        authority.certificate_pem().to_string(),
        authority.root_fingerprint().to_string(),
    );
    sandboxes.set_audit(audit.clone());
    #[cfg(target_os = "linux")]
    if let Some(socket) = drop_log {
        crate::droplog::spawn(sandboxes.clone(), socket);
    }
    sandboxes.start_public().await;

    let proxy = Arc::new(burrow_proxy::Proxy {
        policies: Arc::clone(&proxy_policies),
        audit: audit.clone(),
        resolutions: Arc::clone(&resolutions),
        authority: Some(Arc::clone(&authority)),
        denied: Arc::clone(&denied),
    });
    match bind_dual_stack(args.proxy_listen).await {
        Ok((listener, listen)) => {
            tracing::info!(%listen, "egress proxy listening");
            tokio::spawn(proxy.serve(listener));
        }
        // Without the proxy, allowlist-mode sandboxes have their traffic
        // redirected nowhere, which fails closed. Worth shouting about.
        Err(err) => tracing::error!(
            listen = %args.proxy_listen, %err,
            "egress proxy failed to bind; allowlist sandboxes will have no egress"
        ),
    }
    spawn_audit_pruner(Arc::clone(&store), args.audit_retention_days);
    // A macOS guest's flows never reach the proxy or the resolver over a
    // tap; its stack hands them over in process, with the same pieces.
    #[cfg(target_os = "macos")]
    sandboxes.set_usernet_node(
        burrow_net::usernet::Node {
            audit: audit.clone(),
            resolutions: Arc::clone(&resolutions),
            denied: Arc::clone(&denied),
            authority: Some(Arc::clone(&authority)),
            directory: Arc::clone(&directory),
            dns_upstream: args.dns_upstream,
            router: Arc::default(),
        },
        publish_address(&args).await,
    );

    // Guests resolve through burrow so lookups are recorded; the firewall
    // permits this one host service, and the resolver forwards upstream.
    let resolver = Arc::new(burrow_proxy::Resolver {
        policies: proxy_policies,
        audit,
        upstream: args.dns_upstream,
        resolutions,
        directory: Arc::clone(&directory),
        // nftables is what the redirect is written into; a node without it
        // inspects open-mode traffic through its userspace stacks instead.
        redirect: cfg!(target_os = "linux").then(|| sandboxes.inspection_redirect()),
    });
    match tokio::net::UdpSocket::bind(args.dns_listen).await {
        Ok(socket) => {
            tracing::info!(listen = %args.dns_listen, upstream = %args.dns_upstream, "dns resolver listening");
            tokio::spawn(resolver.serve(socket));
        }
        Err(err) => tracing::error!(
            listen = %args.dns_listen, %err,
            "dns resolver failed to bind; sandboxes will not resolve names"
        ),
    }

    // Filled in by registration; sandbox records carry it so the orchestrator can
    // tell which node owns what even when reading a node's own listing.
    let node_id = Arc::new(Mutex::new(node_info.id.clone()));

    // A node without WireGuard still works; its sandboxes are simply not
    // reachable from other nodes.
    let identity = match burrow_net::mesh::Identity::load_or_create(&args.data_dir).await {
        Ok(identity) => Some(Arc::new(identity)),
        Err(err) => {
            tracing::warn!(%err, "no mesh identity; cross-node private networks unavailable");
            None
        }
    };
    if let Some(identity) = &identity {
        tracing::info!(public_key = identity.public_key, "mesh identity ready");
        // A Mac has no kernel WireGuard: its sandboxes' stacks reach other
        // nodes through one socket here instead.
        #[cfg(target_os = "macos")]
        if let Err(err) = sandboxes
            .start_usernet_mesh(
                std::net::SocketAddr::new(args.mesh_listen_address, args.mesh_port),
                &identity.private_key,
            )
            .await
        {
            tracing::error!(%err, "the mesh failed to bind; cross-node private networks unavailable");
        }
    }

    // Before recovery, so recovered sandboxes reload into the range they were
    // created in. A node that never registered has none.
    if let (Some(pool), Some(index)) = (
        load_pool(&args.data_dir).await,
        load_node_index(&args.data_dir).await,
    ) && let Err(err) = sandboxes.set_address_slice(pool, index).await
    {
        tracing::error!(%err, "could not take the address slice this node recorded");
    }

    // Pick up anything the previous run left behind before serving, so a
    // client never sees a window where recovered sandboxes appear missing.
    sandboxes.recover().await;
    {
        let sandboxes = sandboxes.clone();
        tokio::spawn(async move { sandboxes.sweep_warm().await });
    }
    {
        let path = args.data_dir.join(crate::display::CONTROL_SOCKET);
        let sandboxes = sandboxes.clone();
        tokio::spawn(async move {
            if let Err(err) = crate::display::serve_control(path, sandboxes).await {
                tracing::warn!(%err, "serving the display control socket");
            }
        });
    }

    // A node has no client-facing surface: everything on it is reached over the
    // node-facing hop from the orchestrator, which signs each call with a key
    // derived from this node's own credential. The join token only joins.
    let api = NodeApi {
        sandboxes: sandboxes.clone(),
        node_id: node_id.clone(),
        data_dir: args.data_dir.clone(),
        store: Arc::clone(&store),
        guest_binary: args.guest_binary.clone(),
        registry_credentials: crate::oci::auth::Store::load(&args.registry_auth).await,
        insecure_registries: args.insecure_registry.clone(),
        access_sessions: Arc::default(),
    };
    let auth = NodeCallAuth {
        credentials: Arc::clone(&credentials),
        node_id: Arc::clone(&node_id),
    };
    let grpc_health = {
        let credentials = Arc::clone(&credentials);
        burrow_common::health::grpc(move || std::future::ready(crate::health::report(&credentials)))
    };
    sandboxes
        .metrics()
        .register(Arc::clone(&node_id), sandboxes.cold_boots());
    sandboxes.volumes().bind_node_id(Arc::clone(&node_id));
    tokio::spawn(crate::delivery::run(
        sandboxes.delivery(),
        Arc::clone(&store),
        args.orchestrator.clone(),
        Arc::clone(&credentials),
        Arc::clone(&node_id),
    ));

    // The node's own edge, when the operator asked for one. Advertised to the
    // orchestrator only once it is serving, so a published port's URL never
    // names a router that is not there.
    if let Some(edge_listen) = args.edge_listen {
        if args.edge_domain.is_empty() {
            tracing::warn!(
                "--edge-listen without --edge-domain: this node's edge will answer for any \
                 hostname, and no edge URL can be advertised for its sandboxes"
            );
        }
        if !trusted_proxies.is_empty() {
            tracing::warn!(
                "--edge-trusted-proxy is set: the client address a guest sees comes from a \
                 header when the peer matches, so this node's edge must not be reachable \
                 except through that proxy"
            );
        }
        match tokio::net::TcpListener::bind(edge_listen).await {
            Ok(listener) => {
                tracing::info!(
                    listen = %edge_listen,
                    domain = args.edge_domain,
                    "node edge listening; this node's sandbox ports are reachable at \
                     <port>-<sandbox-id>.<domain>"
                );
                node_info.edge_domain = args.edge_domain.clone();
                node_info.edge_port = u32::from(edge_listen.port());
                tokio::spawn(
                    Arc::new(crate::edge::NodeEdge {
                        sandboxes: sandboxes.clone(),
                        domain: args.edge_domain.clone(),
                        trusted_proxies,
                    })
                    .serve(listener),
                );
            }
            // The node is still useful without an edge: its published ports
            // stay reachable at the node address, which is what a caller is
            // handed when no edge is serving.
            Err(err) => tracing::error!(
                listen = %edge_listen, %err,
                "node edge could not bind; this node's published ports are reachable only \
                 at the node address"
            ),
        }
    }

    let api = Arc::new(api);
    let access_keys = crate::access::SharedKeys::default();
    let access = crate::access::AccessApi {
        sessions: Arc::clone(&api.access_sessions),
        api: Arc::clone(&api),
        keys: Arc::clone(&access_keys),
        encoders: Arc::new(crate::h264::Encoders::new(
            args.h264_encoder.clone().unwrap_or_else(|| {
                std::env::current_exe()
                    .unwrap_or_default()
                    .with_file_name("burrow-h264")
            }),
            args.openh264.clone(),
            args.h264_backend,
        )),
        recordings: Arc::default(),
    };
    let access_server = serve_access(&args, args.access_listen, access)?;
    node_info.access_endpoint = args.access_advertisement();

    let mut server = Server::builder();
    if let Some(tls) = node_tls {
        server = server
            .tls_config(tls)
            .map_err(|err| anyhow::anyhow!("--tls-cert/--tls-key: {err}"))?;
    }
    let server = server
        .layer(burrow_common::telemetry::propagation::TraceContextLayer)
        .add_service(tonic::service::interceptor::InterceptedService::new(
            NodeServiceServer::from_arc(api)
                .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
                .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES),
            auth,
        ))
        .add_service(grpc_health)
        .serve(args.listen);

    tokio::select! {
        result = server => result?,
        // Without it no exec or file call reaches this node's sandboxes, so
        // its stopping stops the node rather than leaving it half there.
        result = access_server => anyhow::Context::context(result, "the Access service stopped")?,
        _ = registration_loop(&args, node_info, sandboxes.clone(), node_id, credentials, identity, access_keys) => {
            unreachable!("registration loop never returns")
        }
        // A stop signal would otherwise destroy every sandbox on the node.
        // Snapshotting them turns a restart into a pause and a resume.
        signal = shutdown_signal() => {
            tracing::info!(signal, "shutting down; suspending sandboxes");
            sandboxes.delivery().close();
            sandboxes.suspend_all().await;
        }
    }
    Ok(())
}

/// Refuses a data directory holding snapshots or volumes recorded in format
/// 1, as Burrow 0.1 kept them, which this build would otherwise sweep or
/// store again from scratch.
fn refuse_0_1_state(data_dir: &std::path::Path) -> anyhow::Result<()> {
    let records = [
        ("snapshots", "manifest.json", "/format"),
        ("volumes", crate::volstore::LOCAL, "/manifest/format"),
    ];
    for (dir, file, pointer) in records {
        let Ok(entries) = std::fs::read_dir(data_dir.join(dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path().join(file);
            let is_0_1 = std::fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .is_some_and(|record| record.pointer(pointer) == Some(&1.into()));
            if is_0_1 {
                anyhow::bail!(
                    "{} was written by Burrow 0.1, which this release does not upgrade: \
                     upgrade the node through 0.2 first",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

/// Raises the soft open-files limit to the hard one. Each sandbox holds about
/// a dozen descriptors (tap, vsock, memory, sockets), and systemd's default
/// soft limit of 1024 would stop a node near 90 sandboxes.
fn raise_open_files_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit only read and write the struct passed.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    if limit.rlim_cur < limit.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: limit.rlim_max,
            rlim_max: limit.rlim_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } != 0 {
            tracing::warn!(
                soft = limit.rlim_cur,
                hard = limit.rlim_max,
                "could not raise the open-files limit"
            );
            return;
        }
        limit = raised;
    }
    tracing::info!(open_files = limit.rlim_cur, "open-files limit");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_directory_burrow_0_1_wrote_is_refused() {
        let dir = std::env::temp_dir().join(format!("burrow-0-1-{}", uuid::Uuid::new_v4()));
        let snapshot = dir.join("snapshots/snap_1");
        let volume = dir.join("volumes/data");
        std::fs::create_dir_all(&snapshot).unwrap();
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(snapshot.join("manifest.json"), r#"{"format":2}"#).unwrap();
        std::fs::write(
            volume.join(crate::volstore::LOCAL),
            r#"{"manifest":{"format":2}}"#,
        )
        .unwrap();
        assert!(refuse_0_1_state(&dir).is_ok());
        std::fs::write(
            volume.join(crate::volstore::LOCAL),
            r#"{"manifest":{"format":1}}"#,
        )
        .unwrap();
        let err = refuse_0_1_state(&dir).unwrap_err().to_string();
        assert!(err.contains("through 0.2 first"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The slice is recorded whole and read back, and a pool record that
    /// does not parse costs the node its pool but not the index it claims.
    #[tokio::test]
    async fn the_address_slice_is_recorded_and_read_back() {
        let dir = std::env::temp_dir().join(format!("burrow-slice-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        assert_eq!(load_node_index(&dir).await, None);
        assert_eq!(load_pool(&dir).await, Some(Default::default()));

        let pool =
            burrow_net::ipam::AddressPool::new("100.64.0.0/16", "fd00:b070::/48", 1024).unwrap();
        store_address_slice(&dir, pool, 3).await;
        store_address_slice(&dir, pool, 3).await;
        assert_eq!(load_pool(&dir).await, Some(pool));
        assert_eq!(load_node_index(&dir).await, Some(3));
        assert!(!dir.join("node-index.new").exists());

        tokio::fs::write(dir.join("address-pool"), "garbage")
            .await
            .unwrap();
        assert_eq!(load_pool(&dir).await, None);
        assert_eq!(load_node_index(&dir).await, Some(3));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn the_firecracker_io_engine_is_named_in_lower_case() {
        assert_eq!(parse_io_engine("sync"), Ok(burrow_vmm::IoEngine::Sync));
        assert_eq!(parse_io_engine("async"), Ok(burrow_vmm::IoEngine::Async));
        assert!(parse_io_engine("Async").is_err());
    }

    #[test]
    fn a_sysfs_setting_reads_as_its_bracketed_choice() {
        assert_eq!(selected("always [madvise] never\n"), Some("madvise"));
        assert_eq!(selected("[always] madvise never\n"), Some("always"));
        assert_eq!(selected("always madvise never"), None);
    }

    #[test]
    fn a_loop_device_is_read_for_direct_io() {
        let sys = std::env::temp_dir().join(format!("burrow-sys-{}", std::process::id()));
        let loop0 = sys.join("dev/block/7:0/loop");
        std::fs::create_dir_all(&loop0).unwrap();
        std::fs::create_dir_all(sys.join("dev/block/259:3")).unwrap();
        std::fs::write(loop0.join("dio"), "0\n").unwrap();
        assert_eq!(loop_direct_io(&sys, 0x700), Some(false));
        std::fs::write(loop0.join("dio"), "1\n").unwrap();
        assert_eq!(loop_direct_io(&sys, 0x700), Some(true));
        assert_eq!(loop_direct_io(&sys, (259 << 8) | 3), None);
        std::fs::remove_dir_all(&sys).unwrap();
    }

    /// A filesystem on dm-crypt, or on LVM over it, is encrypted; one on a
    /// plain disk is not; one on no block device cannot be told.
    #[test]
    fn dm_crypt_is_found_under_the_data_directory() {
        let sys = std::env::temp_dir().join(format!("burrow-crypt-{}", std::process::id()));
        let crypt = sys.join("devices/virtual/block/dm-0");
        let lvm = sys.join("devices/virtual/block/dm-1");
        let disk = sys.join("devices/pci/block/vdb");
        for dir in [&crypt, &lvm, &disk] {
            std::fs::create_dir_all(dir.join("dm")).unwrap();
            std::fs::create_dir_all(dir.join("slaves")).unwrap();
        }
        std::fs::write(crypt.join("dm/uuid"), "CRYPT-LUKS2-abc-data\n").unwrap();
        std::fs::write(lvm.join("dm/uuid"), "LVM-xyz\n").unwrap();
        std::os::unix::fs::symlink(&crypt, lvm.join("slaves/dm-0")).unwrap();
        std::fs::create_dir_all(sys.join("dev/block")).unwrap();
        std::os::unix::fs::symlink(&crypt, sys.join("dev/block/253:0")).unwrap();
        std::os::unix::fs::symlink(&lvm, sys.join("dev/block/253:1")).unwrap();
        std::os::unix::fs::symlink(&disk, sys.join("dev/block/252:16")).unwrap();
        assert_eq!(is_dm_crypt(&sys, 253 << 8), Some(true));
        assert_eq!(is_dm_crypt(&sys, (253 << 8) | 1), Some(true));
        assert_eq!(is_dm_crypt(&sys, (252 << 8) | 16), Some(false));
        assert_eq!(is_dm_crypt(&sys, 0x2c), None);
        std::fs::remove_dir_all(&sys).unwrap();
    }

    /// The heartbeat carries the disk filesystem's free and total bytes, the
    /// reserve, what is provisioned, the overcommit, and whether the node is
    /// short, as admission measured them.
    #[test]
    fn the_heartbeat_reports_disk_as_admission_sees_it() {
        let capacity = burrow_common::disk::DiskCapacity {
            free_bytes: 40 << 30,
            total_bytes: 100 << 30,
            reserve_bytes: 5 << 30,
            provisioned_bytes: 12 << 30,
            overcommit: 1.5,
        };
        let status = disk_status(Some((capacity, true)));
        let disk = status.disk.unwrap();
        assert_eq!(disk.free_bytes, 40 << 30);
        assert_eq!(disk.total_bytes, 100 << 30);
        assert_eq!(disk.reserve_bytes, 5 << 30);
        assert_eq!(disk.provisioned_bytes, 12 << 30);
        assert_eq!(disk.overcommit, 1.5);
        assert!(status.is_disk_low);

        // Unmeasured is unreported, which placement does not check.
        let none = disk_status(None);
        assert!(none.disk.is_none());
        assert!(!none.is_disk_low);
    }

    /// The flags' defaults: never overcommit disk or CPU, and the reserve left
    /// to 5%.
    #[test]
    fn capacity_flags_default_to_no_overcommit_and_a_proportional_reserve() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            serve: ServeArgs,
        }
        let cli = Cli::try_parse_from(["burrowd"]).unwrap();
        assert_eq!(cli.serve.disk_overcommit, 1.0);
        assert_eq!(cli.serve.disk_reserve_mib, None);
        let cli = Cli::try_parse_from([
            "burrowd",
            "--disk-overcommit",
            "2",
            "--disk-reserve-mib",
            "10240",
        ])
        .unwrap();
        assert_eq!(cli.serve.disk_overcommit, 2.0);
        assert_eq!(cli.serve.disk_reserve_mib, Some(10240));
        assert!(Cli::try_parse_from(["burrowd", "--disk-overcommit", "0"]).is_err());
        assert_eq!(cli.serve.cpu_overcommit, 1.0);
        let cli = Cli::try_parse_from(["burrowd", "--cpu-overcommit", "4"]).unwrap();
        assert_eq!(cli.serve.cpu_overcommit, 4.0);
        assert!(Cli::try_parse_from(["burrowd", "--cpu-overcommit", "0"]).is_err());
        assert!(Cli::try_parse_from(["burrowd", "--cpu-overcommit", "1e300"]).is_err());
    }

    #[test]
    fn firecracker_huge_pages_default_on_and_turn_off() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            serve: ServeArgs,
        }
        let huge = |args: &[&str]| {
            Cli::try_parse_from(["burrowd"].iter().chain(args))
                .unwrap()
                .serve
                .is_firecracker_huge_page_fill_enabled
        };
        assert!(huge(&[]));
        assert!(!huge(&["--firecracker-huge-pages", "false"]));
        assert!(huge(&["--firecracker-huge-pages", "true"]));
    }

    #[test]
    fn firecracker_mmio_is_opted_into() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            serve: ServeArgs,
        }
        let mmio = |args: &[&str]| {
            Cli::try_parse_from(["burrowd"].iter().chain(args))
                .unwrap()
                .serve
                .is_firecracker_mmio
        };
        assert!(!mmio(&[]));
        assert!(mmio(&["--firecracker-mmio"]));
    }

    /// Each VMM's uid is its own, from a range clear of the TPM emulators'.
    #[test]
    fn vmm_uids_are_a_range_clear_of_the_tpms() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            serve: ServeArgs,
        }
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["burrowd"].iter().chain(args))
                .unwrap()
                .serve
        };
        let defaults = parse(&[]);
        assert_eq!(
            defaults.jail_uids(),
            burrow_vmm::UidRange {
                base: 1_400_000,
                count: 1 << 20
            }
        );
        assert_eq!(defaults.tpm_uid_base().unwrap(), 300_000);
        assert!(
            parse(&["--jail-uid-base", "1000000"])
                .tpm_uid_base()
                .is_err()
        );
        assert!(parse(&["--jail-uid-base", "0"]).tpm_uid_base().is_err());
        assert!(parse(&["--jail-uid-count", "0"]).tpm_uid_base().is_err());
        assert!(
            parse(&["--jail-uid-base", "200000", "--jail-uid-count", "100000"])
                .tpm_uid_base()
                .is_ok()
        );
    }

    #[test]
    fn resource_limits_are_required_unless_unlimited_is_allowed() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            serve: ServeArgs,
        }
        let allowed = |args: &[&str]| {
            Cli::try_parse_from(["burrowd"].iter().chain(args))
                .unwrap()
                .serve
                .is_unlimited_resources_allowed
        };
        assert!(!allowed(&[]));
        assert!(allowed(&["--allow-unlimited-resources"]));
    }

    /// The orchestrator's address is what a sandbox is denied, so the host has
    /// to come out of the endpoint whatever shape the operator wrote it in.
    #[test]
    fn an_endpoint_yields_its_host() {
        for (endpoint, host) in [
            ("http://orchestrator:7070", "orchestrator"),
            ("https://orch.example.com:443/", "orch.example.com"),
            ("http://10.0.0.5:7070", "10.0.0.5"),
            ("orchestrator:7070", "orchestrator"),
            ("http://orchestrator", "orchestrator"),
            // A bracketed v6 literal keeps its colons; only a port is stripped.
            ("http://[::1]:7070", "[::1]"),
        ] {
            assert_eq!(endpoint_host(endpoint), host, "{endpoint}");
        }
    }

    /// A node whose every hypervisor binary is missing could run nothing, so
    /// it refuses to start.
    #[test]
    fn a_node_with_no_hypervisor_binary_refuses_to_start() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            serve: ServeArgs,
        }
        let serve = |bin: &str| {
            <Cli as clap::Parser>::parse_from([
                "burrowd",
                "--hypervisors",
                "firecracker,cloud-hypervisor",
                "--firecracker",
                bin,
                "--cloud-hypervisor",
                "/nonexistent/cloud-hypervisor",
            ])
            .serve
        };
        assert!(offered_hypervisors(&serve("/nonexistent/firecracker")).is_err());
        let here = std::env::current_exe().unwrap();
        assert_eq!(
            offered_hypervisors(&serve(here.to_str().unwrap())).unwrap(),
            vec![burrow_vmm::Hypervisor::Firecracker]
        );
    }

    /// Guest memory and disk images are not for every local user to read,
    /// same as the node's own sqlite store.
    #[test]
    fn a_restricted_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("burrow-restrict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        restrict_to_owner(&dir);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "directory is {mode:o}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn warm_policy_keeps_explicit_disk_sizes_including_for_the_default_shape() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            serve: ServeArgs,
        }
        let args = <Cli as clap::Parser>::parse_from([
            "burrowd",
            "--warm-shapes",
            "1x512x30720,3x3072x30720,4x8192",
        ])
        .serve;
        let policy = warm_policy(&args);
        assert_eq!(policy.pinned.len(), 3);
        assert_eq!(
            policy.pinned_disk_mib(crate::warm::Shape::wanted(&Default::default())),
            Some(30720)
        );
        assert_eq!(
            policy.pinned_disk_mib(crate::warm::parse_shape("3x3072").unwrap().resolved()),
            Some(30720)
        );
        assert_eq!(
            policy.pinned_disk_mib(crate::warm::parse_shape("4x8192").unwrap().resolved()),
            Some(0)
        );
    }
}
