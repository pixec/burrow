// The node API's handlers nest lifecycle calls deep enough to pass the
// default when their futures are laid out.
#![recursion_limit = "256"]

mod access;
mod bandwidth;
mod blobs;
mod boot;
mod buildstore;
mod ca;
use burrow_common::caibx;
mod chunks;
mod cmdlogs;
mod coldboot;
mod cpuid;
mod credential;
mod delivery;
mod devvm;
mod diskcap;
mod diskio;
mod display;
mod droplog;
mod durable;
mod edge;
mod fsync;
mod guestconn;
mod h264;
mod input;
mod ipsw;
mod journal;
mod keep;
mod kernels;
mod keys;
mod kit;
mod macnode;
mod metrics;
mod migrate_0_2;
mod migrate_0_3;
mod mp4;
mod nodeapi;
mod objstore;
mod oci;
mod publicip;
mod record;
mod resizer;
mod rfb;
mod rootdisk;
mod sandbox;
mod serve;
mod share;
mod slots;
mod snapshot;
mod spec;
mod staged;
mod standby;
mod template;
mod tpm;
mod volstore;
mod volume;
#[cfg(target_os = "macos")]
mod vtenc;
mod warm;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "burrowd", about = "Burrow node daemon")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Run the node daemon: serve the node API and register with the orchestrator.
    Serve(serve::ServeArgs),
    /// Make the fleet's TLS inspection root and node CAs, offline.
    #[command(subcommand)]
    Ca(ca::CaCommand),
    /// Development commands for the microVM layer.
    #[command(subcommand)]
    Vm(VmCommand),
    /// Look at a sandbox's display from its node.
    #[command(subcommand)]
    Display(display::DisplayCommand),
}

#[derive(Subcommand)]
enum VmCommand {
    /// Boot a microVM from local images and report boot latency.
    Boot(devvm::VmBootArgs),
    /// Boot, snapshot, restore, and verify the guest kept its state.
    Snapshot(devvm::VmBootArgs),
    /// Measure time to usable userspace with no distro init in the way.
    Floor(devvm::VmBootArgs),
    /// Boot the agent rootfs and talk to the guest agent over vsock.
    Agent(devvm::VmBootArgs),
    /// Restore two sandboxes from one snapshot and check RNG divergence.
    Clones(devvm::VmBootArgs),
    /// Boot an agent sandbox and run a command in it.
    Exec {
        #[command(flatten)]
        boot: devvm::VmBootArgs,
        /// Command and arguments, after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}

fn main() -> anyhow::Result<()> {
    // Before the runtime starts a thread: the helper that jails Cloud
    // Hypervisor unshares its mount namespace, which a threaded process
    // cannot.
    burrow_vmm::cloud_hypervisor::jail::run_if_helper();
    burrow_diskread::run_if_reader();
    tokio::runtime::Runtime::new()?.block_on(daemon())
}

async fn daemon() -> anyhow::Result<()> {
    let args = Args::parse();
    if matches!(args.command, Command::Serve(_)) {
        burrow_common::banner::print(env!("CARGO_PKG_VERSION"));
    }
    let (node_id, telemetry) = match &args.command {
        Command::Serve(serve) => (
            Some(serve.node_id.clone())
                .filter(|id| !id.is_empty())
                .or_else(|| credential::stored_node_id(&serve.data_dir)),
            serve.telemetry.clone(),
        ),
        _ => (None, Default::default()),
    };
    let telemetry = burrow_common::telemetry::init(
        "burrowd",
        node_id.as_deref(),
        &telemetry,
        // The reaper's period, which is how often the totals move.
        std::time::Duration::from_secs(serve::REAP_INTERVAL_SECS),
    );

    let result = run(args).await;
    // Records from the shutdown path are the ones worth not losing.
    telemetry.shutdown().await;
    result
}

async fn run(args: Args) -> anyhow::Result<()> {
    match args.command {
        Command::Serve(args) => serve::run(args).await,
        Command::Ca(command) => ca::run(command),
        Command::Vm(VmCommand::Boot(args)) => devvm::run(args).await,
        Command::Vm(VmCommand::Snapshot(args)) => devvm::snapshot_roundtrip(args).await,
        Command::Vm(VmCommand::Floor(args)) => devvm::boot_floor(args).await,
        Command::Vm(VmCommand::Agent(args)) => devvm::agent_boot(args).await,
        Command::Vm(VmCommand::Exec { boot, cmd }) => devvm::agent_exec(boot, cmd).await,
        Command::Vm(VmCommand::Clones(args)) => devvm::clone_divergence(args).await,
        Command::Display(command) => display::run(command).await,
    }
}
