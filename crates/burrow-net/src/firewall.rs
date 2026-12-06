//! nftables policy for sandbox traffic.
//!
//! The whole ruleset is regenerated and applied atomically on every change
//! (`nft -f -` with a leading flush), so it cannot drift from the sandbox
//! registry the way incremental edits would.
//!
//! Base chains use `policy accept` and jump sandbox traffic into burrow-owned
//! chains that end in `drop`. `policy drop` on a base hook would filter *all*
//! of the host's forwarded traffic, not just burrow's.
//!
//! Anything not selected therefore falls through to `accept`, so selection is
//! by input interface, never by source address: a guest can forge its source
//! but cannot choose which tap a packet arrives on. Every burrow tap is
//! anti-spoofed (see [`render_antispoof`]) before the address-based rules run.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{NetError, Result};
#[cfg(test)]
use crate::policy::parse_cidr;
use crate::policy::{
    Cidr, Denials, IngressProtocol, IngressRule, METADATA_CIDR, Peering, PortDenial, Reach,
    Transport,
};
/// Prefix shared by every burrow tap, used for interface wildcard matches.
pub const TAP_PREFIX: &str = "bt";

/// Mesh interface, mirrored from [`crate::mesh`] so rules can name it.
pub const MESH_INTERFACE: &str = crate::mesh::MESH_INTERFACE;

const FILTER_TABLE: &str = "burrow";
/// The filter chain every sandbox's accepts are in, reached from `sandbox`
/// once every drop that precedes them has had its turn.
const ALLOW_CHAIN: &str = "allow";
const NAT_TABLE: &str = "burrow_nat";
const NAT6_TABLE: &str = "burrow_nat6";
/// Holds nothing but per-sandbox byte counters, in a table of its own so that
/// reading usage never has to walk the policy rules.
const METER_TABLE: &str = "burrow_meter";

/// A sandbox's egress mode, as the policy names it. None and Unspecified are
/// the same thing here: no traffic in or out. Allowlist is egress only to the
/// host services (proxy, DNS), everything else denied. Open is full NAT'd
/// egress.
pub use burrow_proto::common::v1::NetworkMode as Mode;

/// Transport a published port forwards. A mapping is one or the other, and a
/// host port belongs to one mapping whichever it is, so `tcp/20000` and
/// `udp/20000` are never two different sandboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

impl Protocol {
    /// The nftables keyword, which is also how the CLI and the API spell it.
    pub fn keyword(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PortMap {
    pub host_port: u16,
    pub guest_port: u16,
    pub protocol: Protocol,
}

#[derive(Debug, Clone)]
pub struct SandboxRules {
    pub sandbox_id: String,
    /// Host tap carrying this sandbox's traffic. Burrow creates it, so unlike
    /// the source address it cannot be forged from inside the guest, which is
    /// why every policy decision keys off it.
    pub tap: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    /// The same link's IPv6 addresses. A guest may talk to its gateway over
    /// them and nothing else: v6 is not forwarded, because the egress proxy
    /// and the resolver are still IPv4-only, and letting it route before they
    /// understand it would be egress nothing inspects.
    pub host_ip6: Ipv6Addr,
    pub guest_ip6: Ipv6Addr,
    /// The fleet's pool the lease came from: the range a rule names when it
    /// means any sandbox anywhere rather than one on this node.
    pub pool: crate::ipam::AddressPool,
    pub mode: Mode,
    /// Extra destinations permitted at L3 regardless of mode.
    pub allow_cidrs: Vec<String>,
    /// Destinations this sandbox may never reach, whatever the mode says, of
    /// either family. Rendered before every allowance, so a denied range stays
    /// unreachable even when `allow_cidrs` or `open` would grant it.
    pub deny_cidrs: Vec<String>,
    /// Destination ports refused the same way, ahead of every allowance.
    pub deny_ports: Vec<PortDenial>,
    /// Refuse every v6 destination beyond the gateway, whatever the mode.
    pub is_ipv6_denied: bool,
    /// Ports the CIDR allowance is limited to. Empty means every port.
    pub allow_ports: Vec<u32>,
    /// Sandboxes sharing a private network with this one, local and remote
    /// alike, and what their memberships admit each way. Remote ones arrive
    /// over the mesh rather than a tap, but the policy is the same.
    pub peers: Vec<Peering>,
    pub ports: Vec<PortMap>,
    /// Open mode's selective TLS inspection, `None` for every other sandbox.
    ///
    /// `Some` for an open sandbox whose policy inspects some hosts: TCP 443 to
    /// each address listed is redirected to the egress proxy for the seconds
    /// given, and nothing else of its traffic is. The addresses are the ones
    /// the resolver gave this sandbox for an inspected host and the seconds
    /// what is left of that pin, so a redirect never outlives the answer that
    /// justified it. The resolver adds more as it answers; see
    /// [`redirect_inspected`].
    pub inspected: Option<Vec<(Ipv4Addr, u64)>>,
    /// The sandbox's public addresses and what may reach them.
    pub public: Public,
    /// Whether the sandbox's own policy is in force. A standby's is not: it
    /// is rendered with only the rules every policy shares, each of which
    /// drops, returns, translates or counts, so nothing it sends is accepted
    /// until a create binds a policy to it ([`binding`]).
    pub is_bound: bool,
}

/// A sandbox's public side: the addresses routed to its tap and the ingress
/// rules that guard them. Empty for a sandbox with none, which renders
/// exactly what it always did.
#[derive(Debug, Clone, Default)]
pub struct Public {
    /// Dedicated IPv4 addresses, each a /32 routed down the tap.
    pub v4: Vec<Ipv4Addr>,
    /// Global IPv6 addresses with the prefix routed around each.
    pub v6: Vec<(Ipv6Addr, u8)>,
    pub ingress: Vec<IngressRule>,
    pub state: IngressState,
    /// Outbound TCP 25 from the addresses of each family.
    pub is_smtp4_allowed: bool,
    pub is_smtp6_allowed: bool,
    /// The mark the egress proxy puts on its upstream sockets for this
    /// sandbox, so they leave from its address. 0 for none.
    pub mark: u32,
    /// New inbound connections per second, and inbound kilobytes per second,
    /// past which packets are dropped. 0 is unlimited.
    pub new_per_sec: u32,
    pub kbytes_per_sec: u32,
}

impl Public {
    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// The v6 prefixes, as networks.
    fn networks6(&self) -> Vec<String> {
        self.v6
            .iter()
            .map(|(address, prefix)| network6(*address, *prefix))
            .collect()
    }
}

/// What happens to a packet the ingress rules admit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IngressState {
    /// Delivered: the sandbox is running.
    #[default]
    Admit,
    /// Held in [`WAKE_QUEUE`] for the node to resume the sandbox.
    Wake,
    /// Dropped: the sandbox is suspended and does not wake on traffic.
    Closed,
}

/// The NFQUEUE a suspended sandbox's first admitted packet waits in.
pub const WAKE_QUEUE: u16 = 7100;

/// The mark the proxy's upstream sockets carry for the sandbox on `block`.
pub fn egress_mark(block: u32) -> u32 {
    0x0b70_0000 | block
}

/// `address/prefix` with the host bits cleared, which nft insists on.
fn network6(address: Ipv6Addr, prefix: u8) -> String {
    let mask = match prefix {
        0 => 0,
        bits => u128::MAX << (128 - u32::from(bits.min(128))),
    };
    format!("{}/{prefix}", Ipv6Addr::from(u128::from(address) & mask))
}

/// One value or an anonymous set of several.
fn set_of(items: &[String]) -> String {
    match items {
        [one] => one.clone(),
        many => format!("{{ {} }}", many.join(", ")),
    }
}

/// Every v4 source this sandbox's packets may carry: its lease and its
/// dedicated addresses.
fn src4(sandbox: &SandboxRules) -> String {
    let mut all = vec![sandbox.guest_ip.to_string()];
    all.extend(sandbox.public.v4.iter().map(Ipv4Addr::to_string));
    set_of(&all)
}

/// The v6 equivalent of [`src4`].
fn src6(sandbox: &SandboxRules) -> String {
    let mut all = vec![sandbox.guest_ip6.to_string()];
    all.extend(sandbox.public.networks6());
    set_of(&all)
}

/// The set of (sandbox, destination) pairs open mode redirects to the proxy.
const INSPECTED_SET: &str = "inspected";

/// The sets a sandbox ruled ahead as a standby is bound to its policy
/// through, when its policy is a mode alone: the rules naming them grant
/// each element what a sandbox's own rules of that mode would.
const OPEN4_SET: &str = "open4";
const OPEN6_SET: &str = "open6";
const IPV6_DENIED_SET: &str = "ipv6_denied";
/// Guest and gateway address pairs, so each sandbox reaches only its own
/// gateway's resolver and proxy.
const DNS4_SET: &str = "dns4";
const PROXY4_SET: &str = "proxy4";
const PROXY6_SET: &str = "proxy6";
const REDIRECT4_SET: &str = "redirect4";
const REDIRECT6_SET: &str = "redirect6";

/// Ports on the host that sandboxes may always reach: the egress proxy and the
/// logging DNS resolver. Both are burrow's own services.
pub const PROXY_PORT: u16 = 3128;
pub const DNS_PORT: u16 = 53;

/// [`crate::policy::validated_allowance`] for one sandbox's record.
fn validated_allowance(sandbox: &SandboxRules) -> Option<(Vec<Cidr>, Vec<u16>)> {
    crate::policy::validated_allowance(
        &sandbox.sandbox_id,
        &sandbox.allow_cidrs,
        &sandbox.allow_ports,
    )
}

/// [`crate::policy::validated_denials`] for one sandbox's record.
fn validated_denials(sandbox: &SandboxRules) -> Option<Denials> {
    crate::policy::validated_denials(
        &sandbox.sandbox_id,
        &sandbox.deny_cidrs,
        &sandbox.deny_ports,
    )
}

/// Whether the sandbox chains' drops are logged to NFLOG for the audit log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DropLog {
    #[default]
    Off,
    Nflog,
}

/// The NFLOG group every audited drop is logged to.
pub const DROP_LOG_GROUP: u16 = 7101;
/// Prefixes the NFLOG prefix of an audited drop, ahead of its [`Refusal`].
const DROP_LOG_PREFIX: &str = "burrow:";
/// Holds the rate state of audited drops per sandbox tap: one sandbox's flood
/// cannot use up another's records, and each sandbox has one bucket however
/// many destinations it is refused.
pub const DROP_RATE_SET: &str = "audit_rate";
/// Counts, per sandbox tap, the drops past the rate that were not logged.
pub const DROP_SUPPRESSED_SET: &str = "audit_suppressed";
/// Room for every tap a node can hold. A full set fails the update, and the
/// packet goes on to the log rule, which still drops it.
const DROP_SET_SIZE: u32 = 65536;
/// Audited drops logged per sandbox tap each second, and the burst.
const DROP_LOG_RATE: u32 = 10;
const DROP_LOG_BURST: u32 = 20;

/// Why a sandbox chain dropped a packet, carried in its NFLOG prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    ControlPlane,
    Internal,
    Ipv6,
    Range,
    Port,
    Malformed,
    Smtp,
    PublicAddress,
    Neighbour,
    Unmatched,
    Host,
    Forged,
}

impl Refusal {
    const ALL: [Refusal; 12] = [
        Refusal::ControlPlane,
        Refusal::Internal,
        Refusal::Ipv6,
        Refusal::Range,
        Refusal::Port,
        Refusal::Malformed,
        Refusal::Smtp,
        Refusal::PublicAddress,
        Refusal::Neighbour,
        Refusal::Unmatched,
        Refusal::Host,
        Refusal::Forged,
    ];

    fn code(self) -> &'static str {
        match self {
            Refusal::ControlPlane => "control-plane",
            Refusal::Internal => "internal",
            Refusal::Ipv6 => "ipv6",
            Refusal::Range => "range",
            Refusal::Port => "port",
            Refusal::Malformed => "malformed",
            Refusal::Smtp => "smtp",
            Refusal::PublicAddress => "public-address",
            Refusal::Neighbour => "neighbour",
            Refusal::Unmatched => "unmatched",
            Refusal::Host => "host",
            Refusal::Forged => "forged",
        }
    }

    fn prefix(self) -> String {
        format!("{DROP_LOG_PREFIX}{}", self.code())
    }

    /// The refusal an NFLOG prefix names, or `None` for a prefix this
    /// renderer did not write.
    pub fn from_prefix(prefix: &str) -> Option<Self> {
        let code = prefix.trim_end().strip_prefix(DROP_LOG_PREFIX)?;
        Self::ALL.into_iter().find(|refusal| refusal.code() == code)
    }

    /// The audit reason, worded as the proxy and a macOS node word theirs.
    /// `is_inbound` is a packet to the sandbox rather than from it.
    pub fn reason(self, mode: Mode, is_v6: bool, is_inbound: bool) -> &'static str {
        match self {
            Refusal::ControlPlane => "destination is a control-plane address",
            Refusal::Internal => "destination is an internal or metadata address",
            Refusal::Ipv6 => "ipv6 egress is denied",
            Refusal::Range => "destination is in a denied range",
            Refusal::Port => "destination port is denied",
            Refusal::Malformed => "policy has a malformed denial",
            Refusal::Smtp => "outbound smtp from a public address is denied",
            Refusal::PublicAddress => "destination is another sandbox's public address",
            Refusal::Neighbour => "destination is another sandbox",
            Refusal::Host => "destination is this node",
            Refusal::Forged => "source address is not the sandbox's own",
            Refusal::Unmatched if is_inbound => "no rule admits this inbound traffic",
            Refusal::Unmatched => match (mode, is_v6) {
                (Mode::None | Mode::Unspecified, _) => "sandbox has no egress",
                (Mode::Allowlist, true) => "ipv6 egress is open mode only",
                (Mode::Allowlist, false) => "destination not in allowlist",
                (Mode::Open, _) => "no rule admits this traffic",
            },
        }
    }
}

/// The sets [`binding`] fills, emptied on every full render: a sandbox
/// rendered in full is held to its own rules alone, so a policy bound
/// through them never outlives a change to it.
fn declare_bound_sets(out: &mut String) {
    for (family, table, set, kind) in [
        ("inet", FILTER_TABLE, OPEN4_SET, "ipv4_addr"),
        ("inet", FILTER_TABLE, OPEN6_SET, "ipv6_addr"),
        ("inet", FILTER_TABLE, IPV6_DENIED_SET, "ipv6_addr"),
        ("inet", FILTER_TABLE, DNS4_SET, "ipv4_addr . ipv4_addr"),
        ("inet", FILTER_TABLE, PROXY4_SET, "ipv4_addr . ipv4_addr"),
        ("inet", FILTER_TABLE, PROXY6_SET, "ipv6_addr . ipv6_addr"),
        ("ip", NAT_TABLE, REDIRECT4_SET, "ipv4_addr"),
        ("ip6", NAT6_TABLE, REDIRECT6_SET, "ipv6_addr"),
    ] {
        let _ = writeln!(out, "add set {family} {table} {set} {{ type {kind}; }}");
        let _ = writeln!(out, "flush set {family} {table} {set}");
    }
}

/// The sets audited drops keep their rate and their suppressed count in.
/// Declared with `add`, so a table that has them keeps them and what they
/// hold across a flush.
fn declare_drop_log(out: &mut String, table: &str) {
    let _ = writeln!(
        out,
        "add set inet {table} {DROP_RATE_SET} {{ type ifname; size {DROP_SET_SIZE}; flags dynamic,timeout; timeout 1m; }}"
    );
    let _ = writeln!(
        out,
        "add set inet {table} {DROP_SUPPRESSED_SET} {{ type ifname; size {DROP_SET_SIZE}; flags dynamic,timeout; timeout 1h; counter; }}"
    );
}

/// Which interface names the sandbox a drop is charged to: the tap a packet
/// came in on, or the tap it was going out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tap {
    In,
    Out,
}

impl Tap {
    fn key(self) -> &'static str {
        match self {
            Tap::In => "iifname",
            Tap::Out => "oifname",
        }
    }
}

/// A drop of packets from a sandbox's tap, logged to NFLOG under its
/// refusal when `log` says so.
///
/// The log is rate limited per tap: past the rate a drop is counted in
/// [`DROP_SUPPRESSED_SET`] instead, so a flood costs the node a counter
/// increment and not a netlink message.
fn refuse(
    out: &mut String,
    log: DropLog,
    verb: &str,
    chain: &str,
    matcher: &str,
    refusal: Refusal,
) {
    refuse_keyed(out, log, verb, chain, matcher, refusal, Tap::In);
}

fn refuse_keyed(
    out: &mut String,
    log: DropLog,
    verb: &str,
    chain: &str,
    matcher: &str,
    refusal: Refusal,
    tap: Tap,
) {
    let rule = match matcher {
        "" => format!("{verb} rule inet {FILTER_TABLE} {chain}"),
        matcher => format!("{verb} rule inet {FILTER_TABLE} {chain} {matcher}"),
    };
    if log == DropLog::Off {
        let _ = writeln!(out, "{rule} drop");
        return;
    }
    let key = tap.key();
    let limited = format!(
        "{rule} update @{DROP_RATE_SET} {{ {key} limit rate over \
         {DROP_LOG_RATE}/second burst {DROP_LOG_BURST} packets }} \
         update @{DROP_SUPPRESSED_SET} {{ {key} }} drop"
    );
    let logged = format!(
        "{rule} log group {DROP_LOG_GROUP} prefix \"{}\" drop",
        refusal.prefix()
    );
    // `insert` puts each rule at the head of the chain, so the limit goes in
    // last to end up first.
    let pair = match verb {
        "insert" => [logged, limited],
        _ => [limited, logged],
    };
    for line in pair {
        let _ = writeln!(out, "{line}");
    }
}

/// A drop of a rule that matches more than one sandbox's traffic: logged for
/// packets from a tap, and for `inbound` packets to one, each charged to its
/// own tap, then dropped unlogged for whatever else reaches it.
fn refuse_shared(
    out: &mut String,
    log: DropLog,
    chain: &str,
    matcher: &str,
    refusal: Refusal,
    is_inbound: bool,
) {
    if log == DropLog::Nflog {
        let scoped = |side: &str| match matcher {
            "" => format!("{side} \"{TAP_PREFIX}*\""),
            matcher => format!("{side} \"{TAP_PREFIX}*\" {matcher}"),
        };
        refuse_keyed(out, log, "add", chain, &scoped("iifname"), refusal, Tap::In);
        if is_inbound {
            refuse_keyed(
                out,
                log,
                "add",
                chain,
                &scoped("oifname"),
                refusal,
                Tap::Out,
            );
        }
    }
    refuse_keyed(out, DropLog::Off, "add", chain, matcher, refusal, Tap::In);
}

/// A throwaway table using everything [`DropLog::Nflog`] renders, which
/// applies only where the kernel and nft have all of it.
pub fn drop_log_probe() -> String {
    const PROBE: &str = "burrow_probe";
    let mut out = String::new();
    let _ = writeln!(out, "add table inet {PROBE}");
    declare_drop_log(&mut out, PROBE);
    let _ = writeln!(out, "add chain inet {PROBE} probe");
    let mut rules = String::new();
    refuse(
        &mut rules,
        DropLog::Nflog,
        "add",
        "probe",
        "ip daddr 192.0.2.1",
        Refusal::Range,
    );
    out.push_str(&rules.replace(&format!("inet {FILTER_TABLE} "), &format!("inet {PROBE} ")));
    out
}

/// Removes what [`drop_log_probe`] made.
pub const DROP_LOG_PROBE_CLEANUP: &str = "delete table inet burrow_probe";

/// Renders the complete ruleset for the given sandboxes.
///
/// Equivalent to [`render_with`] with no control-plane addresses.
pub fn render(sandboxes: &[SandboxRules]) -> String {
    render_with(sandboxes, &[], DropLog::Off)
}

/// Renders the complete ruleset, with `control_plane` denied to every sandbox.
///
/// `control_plane` is this node's orchestrator and every node's edge router.
/// The orchestrator's API creates and deletes sandboxes and routes exec and
/// logs into them; an edge router proxies into any sandbox's published port,
/// addressed by sandbox id, on nothing more than the hostname. A sandbox that
/// reaches either reaches a sandbox it shares no private network with, whatever
/// the rules below say, because the packets never come near them.
///
/// Open mode is what makes them reachable at all: it has NAT'd egress to
/// anywhere the node can route.
pub fn render_with(sandboxes: &[SandboxRules], control_plane: &[IpAddr], log: DropLog) -> String {
    let mut out = render_policy(sandboxes, control_plane, log);
    render_meter(&mut out, sandboxes);
    out
}

/// [`render_with`] for a ruleset that already has every sandbox but `added`
/// counted, as one this node rendered and applied has.
///
/// The counter table is added to rather than rebuilt, so what it has counted
/// for the others is kept: nothing has to be read back first, and the cost of
/// the meter does not grow with the sandboxes already on the node.
///
/// `added` is `None` for a sandbox already counted, as one that took over a
/// standby's counters is.
pub fn render_adding(
    sandboxes: &[SandboxRules],
    control_plane: &[IpAddr],
    added: Option<&SandboxRules>,
    log: DropLog,
) -> String {
    let mut out = render_policy(sandboxes, control_plane, log);
    let _ = writeln!(out, "add table inet {METER_TABLE}");
    render_meter_chains(&mut out);
    if let Some(added) = added {
        render_counted(&mut out, added);
    }
    out
}

/// The rules `added` brings and nothing else, for a ruleset this node
/// rendered and applied that holds every other sandbox: no table is flushed,
/// so no rule is deleted, and a deletion is what makes the kernel wait out a
/// grace period on every apply.
///
/// Where nftables takes the first verdict, each rule goes where order cannot
/// matter: a drop or a sandbox's own accept at the head of a chain that ends
/// in a drop, its accepts and their exceptions appended to the chain of
/// accepts, each matching this sandbox's tap or address alone.
///
/// `None` when adding it changes rules beyond its own: a peer, a public
/// address, a published port or a selectively inspected host. Those take a
/// full render.
pub fn render_added(added: &SandboxRules, log: DropLog) -> Option<String> {
    if !is_alone(added) {
        return None;
    }
    let mut out = String::new();
    antispoof_rules(&mut out, added, "insert");
    render_sandbox_denials(&mut out, "insert", added, log);
    render_sandbox_allowances(&mut out, added, log);
    tohost_rules(&mut out, added, "insert");
    nat_rules(&mut out, added, true);
    nat6_rules(&mut out, added, true);
    render_counted(&mut out, added);
    Some(out)
}

/// The rules a standby (`is_bound` false) brings, for a ruleset this node
/// rendered and applied: those every policy shares and nothing that
/// accepts. Its drops go at the head of their chains, ahead of whatever
/// accept a policy bound to it later adds.
pub fn render_premade(standby: &SandboxRules, log: DropLog) -> String {
    let mut out = String::new();
    antispoof_rules(&mut out, standby, "insert");
    render_sandbox_denials(&mut out, "insert", standby, log);
    pool_drops(&mut out, "insert", standby, log);
    nat_rules(&mut out, standby, true);
    nat6_rules(&mut out, standby, true);
    render_counted(&mut out, standby);
    out
}

/// The rest of the rules of a sandbox that took over a standby's, for a
/// ruleset that holds the standby's [`render_premade`]: its own denials,
/// accepts and redirects. `None` where [`render_added`] would be.
pub fn render_binding(sandbox: &SandboxRules, log: DropLog) -> Option<String> {
    if !is_alone(sandbox) {
        return None;
    }
    let mut out = String::new();
    policy_denials(&mut out, "insert", sandbox, log);
    allowances(&mut out, sandbox, log, false);
    tohost_rules(&mut out, sandbox, "insert");
    nat_rules(&mut out, sandbox, false);
    nat6_rules(&mut out, sandbox, false);
    Some(out)
}

/// The set elements that bind a sandbox which took over a standby's rules to
/// its policy, applied with no nft process and no rule added: `None` unless
/// that policy is a mode alone, with neither ranges nor ports of its own.
pub fn binding(sandbox: &SandboxRules) -> Option<Binding> {
    if !is_alone(sandbox)
        || !sandbox.allow_cidrs.is_empty()
        || !sandbox.deny_cidrs.is_empty()
        || !sandbox.deny_ports.is_empty()
    {
        return None;
    }
    use crate::nfset::{Element, Family};
    let v4 = |address: Ipv4Addr| address.octets().to_vec();
    let v6 = |address: Ipv6Addr| address.octets().to_vec();
    let pair4 = [v4(sandbox.guest_ip), v4(sandbox.host_ip)].concat();
    let pair6 = [v6(sandbox.guest_ip6), v6(sandbox.host_ip6)].concat();
    let filter = |set, key| Element {
        family: Family::Inet,
        table: FILTER_TABLE,
        set,
        key,
    };
    let mut elements = vec![filter(DNS4_SET, pair4.clone())];
    if sandbox.is_ipv6_denied {
        elements.push(filter(IPV6_DENIED_SET, v6(sandbox.guest_ip6)));
    }
    match sandbox.mode {
        Mode::None | Mode::Unspecified => {}
        Mode::Allowlist => {
            elements.push(filter(PROXY4_SET, pair4));
            elements.push(Element {
                family: Family::Ip,
                table: NAT_TABLE,
                set: REDIRECT4_SET,
                key: v4(sandbox.guest_ip),
            });
            if !sandbox.is_ipv6_denied {
                elements.push(filter(PROXY6_SET, pair6));
                elements.push(Element {
                    family: Family::Ip6,
                    table: NAT6_TABLE,
                    set: REDIRECT6_SET,
                    key: v6(sandbox.guest_ip6),
                });
            }
        }
        Mode::Open => {
            elements.push(filter(OPEN4_SET, v4(sandbox.guest_ip)));
            if !sandbox.is_ipv6_denied {
                elements.push(filter(OPEN6_SET, v6(sandbox.guest_ip6)));
            }
        }
    }
    Some(Binding(elements))
}

/// What [`binding`] adds, as set elements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding(Vec<crate::nfset::Element>);

/// Adds a [`binding`]'s elements in one transaction.
pub async fn bind(binding: &Binding) -> Result<()> {
    Ok(crate::nfset::add(&binding.0).await?)
}

/// Whether adding `sandbox` changes no rule but its own: it has no peer,
/// public address, published port or selectively inspected host.
fn is_alone(sandbox: &SandboxRules) -> bool {
    sandbox.peers.is_empty()
        && sandbox.public.is_empty()
        && sandbox.ports.is_empty()
        && !is_selectively_inspected(sandbox)
}

/// Everything but the counter table.
fn render_policy(sandboxes: &[SandboxRules], control_plane: &[IpAddr], log: DropLog) -> String {
    let mut out = String::new();

    // Declaring before flushing makes this work on a fresh host too: `flush`
    // on a missing table is an error, `add` on an existing one is a no-op.
    let _ = writeln!(out, "add table inet {FILTER_TABLE}");
    let _ = writeln!(out, "flush table inet {FILTER_TABLE}");
    let _ = writeln!(out, "add table ip {NAT_TABLE}");
    let _ = writeln!(out, "flush table ip {NAT_TABLE}");
    // Its own table: nftables has no `inet` nat family, so v6 translation
    // cannot share the one above and the two are rendered in step instead.
    let _ = writeln!(out, "add table ip6 {NAT6_TABLE}");
    let _ = writeln!(out, "flush table ip6 {NAT6_TABLE}");
    if log == DropLog::Nflog {
        declare_drop_log(&mut out, FILTER_TABLE);
    }
    declare_bound_sets(&mut out);

    render_antispoof(&mut out, sandboxes, log);

    // Traffic routed *through* the host: sandbox to internet, or peer to peer.
    let _ = writeln!(
        out,
        "add chain inet {FILTER_TABLE} forward {{ type filter hook forward priority 0; policy accept; }}"
    );
    let _ = writeln!(out, "add chain inet {FILTER_TABLE} sandbox");
    // Anti-spoofing runs first: after it, a packet arriving on a burrow tap is
    // guaranteed to carry that sandbox's own address, which is what makes the
    // address-based rules below trustworthy.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} forward iifname \"{TAP_PREFIX}*\" jump antispoof"
    );
    // Selection is by interface, not by address: a guest can forge its source
    // address, but it cannot choose which tap its packets arrive on.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} forward iifname \"{TAP_PREFIX}*\" jump sandbox"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} forward oifname \"{TAP_PREFIX}*\" jump sandbox"
    );
    // Mesh traffic is already constrained by WireGuard's AllowedIPs, which
    // drops anything sourced outside the sending node's range. That is a
    // cryptographic check the anti-spoof chain cannot improve on, so mesh
    // traffic skips it.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} forward iifname \"{MESH_INTERFACE}\" jump sandbox"
    );
    // Ahead of everything, the established accept included, or a conntrack
    // entry would outlive the denial that replaced its policy.
    //
    // On the destination only: traffic *from* one of these addresses is how a
    // node's edge reaches a guest port.
    for address in control_plane {
        // Per family, because the matcher is. Only the v4 one used to be
        // emitted, and a v6 control-plane address was dropped from the list
        // rather than denied, so a sandbox that ever gained a v6 route would
        // have reached it.
        let matcher = match address {
            IpAddr::V4(_) => "ip daddr",
            IpAddr::V6(_) => "ip6 daddr",
        };
        refuse_shared(
            &mut out,
            log,
            "sandbox",
            &format!("{matcher} {address}"),
            Refusal::ControlPlane,
            false,
        );
    }

    // Every unconditional denial, for the same reason as the control plane
    // above: the established accept below is a hole a conntrack entry keeps
    // open, so a denial rendered after it never sees the packets of a
    // connection opened under the looser policy. Entries already in the table
    // are cleared separately; see [`flush_conntrack`].
    for sandbox in sandboxes {
        render_sandbox_denials(&mut out, "add", sandbox, log);
    }
    refuse(
        &mut out,
        log,
        "add",
        "sandbox",
        &format!("ip6 saddr @{IPV6_DENIED_SET}"),
        Refusal::Ipv6,
    );

    // A peer flow the memberships no longer admit keeps its entry, marked,
    // so neither end can take it up again as a flow opened the other way.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} sandbox ct mark & {CUT_FLOW_MARK:#x} == {CUT_FLOW_MARK:#x} drop"
    );

    // Return traffic for connections burrow already allowed.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} sandbox ct state established,related accept"
    );

    // A sandbox's public address is a door from outside, as a published port
    // is, so a neighbour on this node does not walk through it.
    let local4: Vec<String> = sandboxes
        .iter()
        .flat_map(|sandbox| sandbox.public.v4.iter().map(Ipv4Addr::to_string))
        .collect();
    if !local4.is_empty() {
        refuse(
            &mut out,
            log,
            "add",
            "sandbox",
            &format!("iifname \"{TAP_PREFIX}*\" ip daddr {}", set_of(&local4)),
            Refusal::PublicAddress,
        );
    }
    let local6: Vec<String> = sandboxes
        .iter()
        .flat_map(|sandbox| sandbox.public.networks6())
        .collect();
    if !local6.is_empty() {
        refuse(
            &mut out,
            log,
            "add",
            "sandbox",
            &format!("iifname \"{TAP_PREFIX}*\" ip6 daddr {}", set_of(&local6)),
            Refusal::PublicAddress,
        );
    }

    // Every accept a sandbox's own policy makes, in a chain of their own so
    // a new sandbox's can be appended without rewriting the rest: see
    // [`render_added`].
    let _ = writeln!(out, "add chain inet {FILTER_TABLE} {ALLOW_CHAIN}");
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} sandbox jump {ALLOW_CHAIN}"
    );
    for sandbox in sandboxes {
        render_sandbox_allowances(&mut out, sandbox, log);
        render_ingress(&mut out, sandbox);
    }
    // After every sandbox's own rules, and so after the pool drops of the
    // sandboxes these sets bind.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} ip saddr @{OPEN4_SET} accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} ip6 saddr @{OPEN6_SET} accept"
    );

    // Anything in the sandbox range that no rule above accepted.
    refuse_shared(&mut out, log, "sandbox", "", Refusal::Unmatched, true);

    render_host_input(&mut out, sandboxes, log);
    render_nat(&mut out, sandboxes);
    render_nat6(&mut out, sandboxes);
    out
}

/// Bytes each sandbox has moved in either direction, keyed by guest address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Delivered to the guest.
    pub rx_bytes: u64,
    /// Sent by the guest.
    pub tx_bytes: u64,
}

/// The counter names for one sandbox.
///
/// Derived from the assigned address, never from a caller's string: `nft -f -`
/// reads one command per line, and an `Ipv4Addr` can only render as four dotted
/// numbers. The address also identifies the sandbox on the wire, so mapping a
/// counter back to a sandbox is exact.
pub fn counter_names(guest_ip: Ipv4Addr) -> (String, String) {
    let key = guest_ip.octets();
    let key = format!("{}_{}_{}_{}", key[0], key[1], key[2], key[3]);
    (format!("rx_{key}"), format!("tx_{key}"))
}

/// Counts each sandbox's own traffic, in both directions.
///
/// Hooked at prerouting and postrouting rather than `forward`, because
/// allowlist-mode egress terminates at the proxy on the host and never crosses
/// the forward hook. Both see every packet on the tap whatever its destination.
///
/// Counting is by interface, like every policy decision here: a guest chooses
/// its source address and cannot choose its tap.
fn render_meter(out: &mut String, sandboxes: &[SandboxRules]) {
    let _ = writeln!(out, "add table inet {METER_TABLE}");
    let _ = writeln!(out, "flush table inet {METER_TABLE}");
    render_meter_chains(out);
    for sandbox in sandboxes {
        render_counted(out, sandbox);
    }
}

/// The counter table's chains. Declared with `add`, so declaring them in a
/// table that has them changes nothing.
fn render_meter_chains(out: &mut String) {
    // Far ahead of the policy tables' priority 0, so a packet is counted
    // whether or not the policy goes on to drop it.
    let _ = writeln!(
        out,
        "add chain inet {METER_TABLE} rx {{ type filter hook postrouting priority -300; policy accept; }}"
    );
    let _ = writeln!(
        out,
        "add chain inet {METER_TABLE} tx {{ type filter hook prerouting priority -300; policy accept; }}"
    );
}

/// One sandbox's two counters, and the rules feeding them.
fn render_counted(out: &mut String, sandbox: &SandboxRules) {
    let (rx, tx) = counter_names(sandbox.guest_ip);
    let _ = writeln!(out, "add counter inet {METER_TABLE} {rx}");
    let _ = writeln!(out, "add counter inet {METER_TABLE} {tx}");
    let _ = writeln!(
        out,
        "add rule inet {METER_TABLE} rx oifname \"{}\" counter name \"{rx}\"",
        sandbox.tap
    );
    let _ = writeln!(
        out,
        "add rule inet {METER_TABLE} tx iifname \"{}\" counter name \"{tx}\"",
        sandbox.tap
    );
}

/// Reads the byte counters back.
///
/// Every render begins with a flush, so these are the bytes since the last
/// render, not since the sandbox was created. Accumulating them into a lasting
/// total is the caller's job, which is what lets one total span a sandbox's
/// several VMs. A counter this node did not create says nothing about a
/// sandbox and is skipped.
pub async fn counters() -> Result<std::collections::HashMap<Ipv4Addr, Traffic>> {
    counters_in(METER_TABLE).await
}

async fn counters_in(table: &str) -> Result<std::collections::HashMap<Ipv4Addr, Traffic>> {
    let mut out: std::collections::HashMap<Ipv4Addr, Traffic> = std::collections::HashMap::new();
    for (name, bytes) in crate::nfcounter::counters(table).await? {
        let Some((address, is_rx)) = parse_counter_name(&name) else {
            continue;
        };
        let entry = out.entry(address).or_default();
        if is_rx {
            entry.rx_bytes = bytes;
        } else {
            entry.tx_bytes = bytes;
        }
    }
    Ok(out)
}

/// The inverse of [`counter_names`]: the address a counter belongs to, and
/// whether it is the receive side.
fn parse_counter_name(name: &str) -> Option<(Ipv4Addr, bool)> {
    let (is_rx, rest) = match (name.strip_prefix("rx_"), name.strip_prefix("tx_")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return None,
    };
    let mut octets = [0u8; 4];
    let mut parts = rest.split('_');
    for octet in &mut octets {
        *octet = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((Ipv4Addr::from(octets), is_rx))
}

/// Drops packets arriving on a burrow tap that do not carry the address burrow
/// assigned to that tap's sandbox.
///
/// Without this every other rule here is advisory: a guest can put any source
/// address it likes on a packet, and so impersonate a peer to cross a private
/// network it does not belong to, borrow a more permissive sandbox's egress
/// policy, or fall through unmatched to the base hook's `accept`. Interface
/// identity is the only thing the guest cannot forge.
fn render_antispoof(out: &mut String, sandboxes: &[SandboxRules], log: DropLog) {
    let _ = writeln!(out, "add chain inet {FILTER_TABLE} antispoof");
    for sandbox in sandboxes {
        antispoof_rules(out, sandbox, "add");
    }
    // Reached only by a packet on a burrow tap whose source is not that
    // sandbox's own address. Counted and logged rather than dropped in silence:
    // forging addresses is a deliberate act the operator should be able to see.
    match log {
        DropLog::Off => {
            let _ = writeln!(
                out,
                "add rule inet {FILTER_TABLE} antispoof iifname \"{TAP_PREFIX}*\" \
                 counter log prefix \"burrow-spoof \" level warn drop"
            );
        }
        DropLog::Nflog => refuse(
            out,
            log,
            "add",
            "antispoof",
            &format!("iifname \"{TAP_PREFIX}*\""),
            Refusal::Forged,
        ),
    }
}

fn antispoof_rules(out: &mut String, sandbox: &SandboxRules, verb: &str) {
    let _ = writeln!(
        out,
        "{verb} rule inet {FILTER_TABLE} antispoof iifname \"{}\" ip saddr {} return",
        sandbox.tap, sandbox.guest_ip
    );
    // Per tap and per address, exactly as the v4 rule above. A blanket
    // `ip6 saddr` return would pass every forged v6 source and make every
    // address-based rule below decorative.
    let _ = writeln!(
        out,
        "{verb} rule inet {FILTER_TABLE} antispoof iifname \"{}\" ip6 saddr {} return",
        sandbox.tap, sandbox.guest_ip6
    );
    if !sandbox.public.v4.is_empty() {
        let v4: Vec<String> = sandbox.public.v4.iter().map(Ipv4Addr::to_string).collect();
        let _ = writeln!(
            out,
            "{verb} rule inet {FILTER_TABLE} antispoof iifname \"{}\" ip saddr {} return",
            sandbox.tap,
            set_of(&v4)
        );
    }
    if !sandbox.public.v6.is_empty() {
        let _ = writeln!(
            out,
            "{verb} rule inet {FILTER_TABLE} antispoof iifname \"{}\" ip6 saddr {} return",
            sandbox.tap,
            set_of(&sandbox.public.networks6())
        );
    }
    // Neighbour discovery is sourced from a link-local address the guest
    // picks itself, so it can never match the rule above, and a v6 link
    // does not come up without it. Narrowed to the discovery types: this
    // is not a general link-local allowance.
    let _ = writeln!(
        out,
        "{verb} rule inet {FILTER_TABLE} antispoof iifname \"{}\" ip6 saddr fe80::/10 \
         icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} return",
        sandbox.tap
    );
}

/// Policy for traffic addressed to the host itself.
///
/// This is a separate hook from `forward`, and forgetting it is a privilege
/// escalation: the host runs burrowd's own gRPC API, and a sandbox that can
/// reach it can create, delete, and exec into its neighbours. Sandboxes get
/// nothing on the host except burrow's own proxy and resolver, and only when
/// their policy calls for them.
fn render_host_input(out: &mut String, sandboxes: &[SandboxRules], log: DropLog) {
    let _ = writeln!(
        out,
        "add chain inet {FILTER_TABLE} input {{ type filter hook input priority 0; policy accept; }}"
    );
    let _ = writeln!(out, "add chain inet {FILTER_TABLE} tohost");
    // By interface, and anti-spoofed first, for the same reason as `forward`:
    // an address-only match is bypassable by forging the source.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} input iifname \"{TAP_PREFIX}*\" jump antispoof"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} input iifname \"{TAP_PREFIX}*\" jump tohost"
    );
    // The resolver and the proxy bind every interface, so that each tap's
    // gateway address reaches them. They answer sandboxes alone: from any
    // other interface they take only loopback, from a loopback address, so a
    // process beside the node cannot reach them, nor reach them under a
    // sandbox's forged address.
    let _ = writeln!(out, "add chain inet {FILTER_TABLE} fenced");
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} input udp dport {DNS_PORT} jump fenced"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} input tcp dport {{ {DNS_PORT}, {PROXY_PORT} }} jump fenced"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} fenced iifname \"lo\" ip saddr 127.0.0.0/8 return"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} fenced iifname \"lo\" ip6 saddr ::1 return"
    );
    let _ = writeln!(out, "add rule inet {FILTER_TABLE} fenced counter drop");
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} tohost ct state established,related accept"
    );
    // ICMP to the gateway is how anything inside a sandbox checks whether its
    // network works at all; it carries no payload worth restricting.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} tohost icmp type echo-request accept"
    );
    // The v6 equivalents. Neighbour discovery is not optional the way ICMP
    // echo is: without it the guest cannot resolve its gateway's address and
    // the link never works at all.
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} tohost icmpv6 type {{ nd-neighbor-solicit, \
         nd-neighbor-advert, nd-router-solicit, echo-request }} accept"
    );

    for sandbox in sandboxes.iter().filter(|sandbox| sandbox.is_bound) {
        tohost_rules(out, sandbox, "add");
    }
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} tohost ip saddr . ip daddr @{DNS4_SET} udp dport {DNS_PORT} accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} tohost ip saddr . ip daddr @{PROXY4_SET} tcp dport {PROXY_PORT} accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {FILTER_TABLE} tohost ip6 saddr . ip6 daddr @{PROXY6_SET} tcp dport {PROXY_PORT} accept"
    );

    refuse(out, log, "add", "tohost", "", Refusal::Host);
}

fn tohost_rules(out: &mut String, sandbox: &SandboxRules, verb: &str) {
    let (guest, host) = (sandbox.guest_ip, sandbox.host_ip);

    // The resolver is burrow's own and records every lookup, so every mode
    // reaches it. Without egress it answers private network names and
    // forwards nothing, so no name leaves the node.
    //
    // UDP only: the resolver binds a UDP socket and nothing else, so a
    // TCP/53 accept is a hole pointed at whatever might later listen on
    // the gateway's port 53. Nothing needs the TCP fallback, because the
    // resolver never truncates (see `burrow-proxy`'s `dns` module).
    let _ = writeln!(
        out,
        "{verb} rule inet {FILTER_TABLE} tohost ip saddr {guest} ip daddr {host} udp dport {DNS_PORT} accept"
    );

    // The proxy only serves sandboxes whose policy routes through it.
    //
    // Both families: the v6 redirect in `burrow_nat6` rewrites the
    // destination to this address and port, and the packet then arrives
    // here on the input hook. Without the v6 accept the redirect would
    // deliver every allowlisted v6 connection straight into the closing
    // drop, which looks like the proxy being down rather than a missing
    // rule.
    let sources = src4(sandbox);
    if is_selectively_inspected(sandbox) {
        // IPv4 only: the resolver hands out no AAAA records, so there is
        // no v6 address an inspected host could have been redirected at.
        let _ = writeln!(
            out,
            "{verb} rule inet {FILTER_TABLE} tohost ip saddr {sources} ip daddr {host} tcp dport {PROXY_PORT} accept"
        );
    }
    if sandbox.mode == Mode::Allowlist {
        let _ = writeln!(
            out,
            "{verb} rule inet {FILTER_TABLE} tohost ip saddr {sources} ip daddr {host} tcp dport {PROXY_PORT} accept"
        );
        // Not for a sandbox denied v6, which gets no v6 redirect.
        if !sandbox.is_ipv6_denied {
            let _ = writeln!(
                out,
                "{verb} rule inet {FILTER_TABLE} tohost ip6 saddr {} ip6 daddr {} tcp dport {PROXY_PORT} accept",
                src6(sandbox),
                sandbox.host_ip6
            );
        }
    }
}

/// Matches only traffic that came from neither a sandbox tap nor the mesh,
/// that is, traffic originating outside the fleet.
fn external_only() -> String {
    format!("iifname != \"{TAP_PREFIX}*\" iifname != \"{MESH_INTERFACE}\"")
}

/// A sandbox id reduced to what may appear in the script.
///
/// Only the comment above each sandbox's rules is written from an id, and ids
/// are validated where they are chosen, but a comment is still a line of an
/// `nft -f -` script. Anything outside the id charset becomes `?`, so no record
/// can end a comment early and start a rule of its own.
fn label(sandbox_id: &str) -> String {
    sandbox_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// A sandbox's unconditional drops.
///
/// Rendered before the chain's `ct state established,related accept`, and so
/// before anything at all that accepts: nftables takes the first terminating
/// verdict, so a range named here is unreachable whatever the mode is,
/// whatever else the policy allows, and whatever conntrack remembers of a
/// connection opened under an earlier policy.
fn render_sandbox_denials(out: &mut String, verb: &str, sandbox: &SandboxRules, log: DropLog) {
    let guest = src4(sandbox);
    let _ = writeln!(out, "# sandbox {} denials", label(&sandbox.sandbox_id));

    // Link-local, in every mode and ahead of everything, the v6 counterpart
    // of the metadata denial below: `fe80::/10` is where a v6 metadata
    // service lives, and no sandbox has a reason to reach one.
    refuse(
        out,
        log,
        verb,
        "sandbox",
        &format!("ip6 saddr {} ip6 daddr fe80::/10", src6(sandbox)),
        Refusal::Internal,
    );

    // The cloud metadata address, ahead of everything else including the
    // operator's own deny_cidrs: unlike those, this is not something an
    // operator opts into, and it applies in every mode, peers included, since
    // no sandbox has a legitimate reason to have this in a private network.
    refuse(
        out,
        log,
        verb,
        "sandbox",
        &format!("ip saddr {guest} ip daddr {METADATA_CIDR}"),
        Refusal::Internal,
    );
    if sandbox.is_bound {
        policy_denials(out, verb, sandbox, log);
    }
}

/// The denials a sandbox's policy makes, beyond those every sandbox has.
fn policy_denials(out: &mut String, verb: &str, sandbox: &SandboxRules, log: DropLog) {
    let guest = src4(sandbox);
    let guest6 = src6(sandbox);
    render_public_denials(out, verb, sandbox, log);
    // Every v6 destination, when the policy says so. Nothing but the forward
    // path is affected: the gateway's own services are on the input hook.
    if sandbox.is_ipv6_denied {
        refuse(
            out,
            log,
            verb,
            "sandbox",
            &format!("ip6 saddr {guest6}"),
            Refusal::Ipv6,
        );
    }

    match validated_denials(sandbox) {
        Some(denied) => {
            for cidr in &denied.cidrs {
                let source = source_match(sandbox, cidr.is_v4());
                refuse(
                    out,
                    log,
                    verb,
                    "sandbox",
                    &format!("{source} {} {cidr}", cidr.daddr()),
                    Refusal::Range,
                );
            }
            render_port_denials(out, verb, sandbox, &denied, log);
        }
        None => {
            // An unparseable denial is not ignorable: rather than render the
            // allowances it was meant to override, this sandbox gets nothing,
            // in either family.
            refuse(
                out,
                log,
                verb,
                "sandbox",
                &format!("ip saddr {guest}"),
                Refusal::Malformed,
            );
            refuse(
                out,
                log,
                verb,
                "sandbox",
                &format!("ip6 saddr {guest6}"),
                Refusal::Malformed,
            );
        }
    }
}

/// `cidrs` without the ranges another one already covers, duplicates
/// included.
///
/// An anonymous nftables set is an interval set, and some nft releases refuse
/// one whose elements overlap rather than merging them. One refused set fails
/// the whole node's transactional render, so the overlap is removed here. Two
/// prefixes either nest or are disjoint, so what is left never overlaps.
fn disjoint(cidrs: &[Cidr]) -> Vec<Cidr> {
    let covers = |outer: &Cidr, inner: &Cidr| {
        outer.prefix <= inner.prefix && outer.contains(inner.addr) && outer.is_v4() == inner.is_v4()
    };
    cidrs
        .iter()
        .enumerate()
        .filter(|(i, cidr)| {
            !cidrs.iter().enumerate().any(|(j, other)| {
                j != *i
                    && covers(other, cidr)
                    // Of two ranges covering each other, the same range
                    // written twice, the first is kept.
                    && (!covers(cidr, other) || j < *i)
            })
        })
        .map(|(_, cidr)| *cidr)
        .collect()
}

/// The source match for a sandbox's own traffic in one family, from every
/// address it holds.
fn source_match(sandbox: &SandboxRules, is_v4: bool) -> String {
    if is_v4 {
        format!("ip saddr {}", src4(sandbox))
    } else {
        format!("ip6 saddr {}", src6(sandbox))
    }
}

/// What a public address costs its sandbox ahead of the established accept:
/// outbound SMTP, and inbound bandwidth past the node's limit.
///
/// SMTP is refused for every source of a family the sandbox holds a public
/// address in, since its private address leaves translated to that one.
fn render_public_denials(out: &mut String, verb: &str, sandbox: &SandboxRules, log: DropLog) {
    let public = &sandbox.public;
    for (is_present, is_allowed, source) in [
        (
            !public.v4.is_empty(),
            public.is_smtp4_allowed,
            source_match(sandbox, true),
        ),
        (
            !public.v6.is_empty(),
            public.is_smtp6_allowed,
            source_match(sandbox, false),
        ),
    ] {
        if is_present && !is_allowed {
            refuse(
                out,
                log,
                verb,
                "sandbox",
                &format!("{source} ct direction original tcp dport 25"),
                Refusal::Smtp,
            );
        }
    }
    if public.kbytes_per_sec > 0 {
        for destination in public_destinations(sandbox) {
            let _ = writeln!(
                out,
                "{verb} rule inet {FILTER_TABLE} sandbox oifname \"{}\" {destination} \
                 limit rate over {} kbytes/second drop",
                sandbox.tap, public.kbytes_per_sec
            );
        }
    }
}

/// The destination match for each family the sandbox holds public addresses
/// in, as `(is_v4, match)`.
fn public_families(sandbox: &SandboxRules) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    if !sandbox.public.v4.is_empty() {
        let v4: Vec<String> = sandbox.public.v4.iter().map(Ipv4Addr::to_string).collect();
        out.push((true, format!("ip daddr {}", set_of(&v4))));
    }
    if !sandbox.public.v6.is_empty() {
        out.push((
            false,
            format!("ip6 daddr {}", set_of(&sandbox.public.networks6())),
        ));
    }
    out
}

fn public_destinations(sandbox: &SandboxRules) -> Vec<String> {
    public_families(sandbox)
        .into_iter()
        .map(|(_, destination)| destination)
        .collect()
}

/// The doors into a sandbox's public addresses, after the established
/// accept: only traffic from outside the fleet, only to this sandbox's tap,
/// and only what a rule admits. The chain's closing drop refuses the rest.
fn render_ingress(out: &mut String, sandbox: &SandboxRules) {
    let public = &sandbox.public;
    if public.is_empty() {
        return;
    }
    let verdict = match public.state {
        IngressState::Admit => "accept".to_string(),
        // Bypass, so a node with nobody reading the queue delivers rather than
        // black-holes: the sandbox is no worse off than without waking.
        IngressState::Wake => format!("queue num {WAKE_QUEUE} bypass"),
        IngressState::Closed => return,
    };
    let tap = &sandbox.tap;
    let external = external_only();
    let _ = writeln!(out, "# sandbox {} ingress", label(&sandbox.sandbox_id));
    if public.new_per_sec > 0 {
        for destination in public_destinations(sandbox) {
            let _ = writeln!(
                out,
                "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} oifname \"{tap}\" {external} {destination} \
                 ct state new limit rate over {}/second burst {} packets drop",
                public.new_per_sec, public.new_per_sec
            );
        }
    }
    let Some(doors) = crate::policy::validated_ingress(&sandbox.sandbox_id, &public.ingress) else {
        return;
    };
    for door in &doors {
        for (is_v4, destination) in public_families(sandbox) {
            let sources = match door.sources_of(is_v4) {
                None => String::new(),
                Some(list) if list.is_empty() => continue,
                Some(list) => {
                    let list: Vec<String> = disjoint(&list).iter().map(Cidr::to_string).collect();
                    let keyword = if is_v4 { "ip saddr" } else { "ip6 saddr" };
                    format!(" {keyword} {}", set_of(&list))
                }
            };
            let prefix = format!(
                "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} oifname \"{tap}\" {external} {destination}{sources}"
            );
            match door.protocol {
                IngressProtocol::Icmp => {
                    let echo = if is_v4 {
                        "icmp type echo-request"
                    } else {
                        "icmpv6 type echo-request"
                    };
                    let _ = writeln!(out, "{prefix} {echo} {verdict}");
                }
                protocol => {
                    let protocols: &[&str] = match protocol {
                        IngressProtocol::Tcp => &["tcp"],
                        IngressProtocol::Udp => &["udp"],
                        _ => &["tcp", "udp"],
                    };
                    let ports = door
                        .port_set()
                        .map(|ports| format!(" dport {ports}"))
                        .unwrap_or_default();
                    for keyword in protocols {
                        let ports = match ports.is_empty() {
                            true => format!(" meta l4proto {keyword}"),
                            false => format!(" {keyword}{ports}"),
                        };
                        let _ = writeln!(out, "{prefix}{ports} {verdict}");
                    }
                }
            }
        }
    }
}

/// A sandbox's denied ports, in both families unless a rule names ranges of
/// only one.
///
/// Matched on the connection's original direction only. A port denial is
/// about where the sandbox connects, and without the direction a reply to an
/// inbound connection, to a published port or from a peer, would be dropped
/// whenever the remote side's ephemeral port fell in a denied range. Packets
/// conntrack holds no direction for, invalid or untracked ones, are dropped by
/// a second rule rather than let through to the accepts below.
fn render_port_denials(
    out: &mut String,
    verb: &str,
    sandbox: &SandboxRules,
    denials: &Denials,
    log: DropLog,
) {
    for block in &denials.ports {
        let mut targets: Vec<(bool, Option<String>)> = Vec::new();
        if block.cidrs.is_empty() {
            targets.push((true, None));
            targets.push((false, None));
        } else {
            for is_v4 in [true, false] {
                let family: Vec<Cidr> = block
                    .cidrs
                    .iter()
                    .copied()
                    .filter(|cidr| cidr.is_v4() == is_v4)
                    .collect();
                let set: Vec<String> = disjoint(&family).iter().map(Cidr::to_string).collect();
                if set.is_empty() {
                    continue;
                }
                let keyword = if is_v4 { "ip daddr" } else { "ip6 daddr" };
                targets.push((is_v4, Some(format!("{keyword} {{ {} }}", set.join(", ")))));
            }
        }
        let ports = block.ports();
        for (is_v4, destination) in &targets {
            let source = source_match(sandbox, *is_v4);
            let destination = destination
                .as_deref()
                .map(|d| format!(" {d}"))
                .unwrap_or_default();
            for protocol in block.protocols() {
                for state in ["ct direction original", "ct state invalid,untracked"] {
                    refuse(
                        out,
                        log,
                        verb,
                        "sandbox",
                        &format!("{source}{destination} {state} {protocol} dport {ports}"),
                        Refusal::Port,
                    );
                }
            }
        }
    }
}

/// A TCP connection's first packet. A peer accept admits nothing else of TCP,
/// so a flow whose conntrack entry was cut is not taken up again mid-stream,
/// from whichever end sends next.
const OPENS_TCP: &str = "tcp flags & (syn | ack) == syn";

/// The conntrack mark of a flow a peer accept admitted.
const PEER_FLOW_MARK: u32 = 0x4000_0000;

/// The conntrack mark of a peer flow the memberships no longer admit, which
/// the sandbox chain drops ahead of the established accept.
const CUT_FLOW_MARK: u32 = 0x2000_0000;

/// The accepts for new flows from `from` to `to` that `reach` admits.
fn peer_accepts(out: &mut String, from: Ipv4Addr, to: Ipv4Addr, reach: &Reach) {
    let rule = format!("add rule inet {FILTER_TABLE} {ALLOW_CHAIN} ip saddr {from} ip daddr {to}");
    let accept = format!("ct mark set {PEER_FLOW_MARK:#x} accept");
    match reach {
        Reach::Closed => {}
        Reach::Open => {
            let _ = writeln!(out, "{rule} {OPENS_TCP} {accept}");
            let _ = writeln!(out, "{rule} meta l4proto != tcp {accept}");
        }
        Reach::Ports(ports) => {
            let ports = ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "{rule} tcp dport {{ {ports} }} {OPENS_TCP} {accept}");
            let _ = writeln!(out, "{rule} udp dport {{ {ports} }} {accept}");
        }
    }
}

/// A sandbox's accepts, and the pool drop that scopes them.
///
/// Rendered after the established accept, unlike [`render_sandbox_denials`]:
/// nothing here needs to outrank a conntrack entry, since an entry only exists
/// for a connection one of these accepts already permitted.
fn render_sandbox_allowances(out: &mut String, sandbox: &SandboxRules, log: DropLog) {
    match sandbox.is_bound {
        true => allowances(out, sandbox, log, true),
        false => pool_drops(out, "add", sandbox, log),
    }
}

/// A standby's pool drops in both families, which every policy has ahead of
/// its accepts.
fn pool_drops(out: &mut String, verb: &str, sandbox: &SandboxRules, log: DropLog) {
    let _ = writeln!(out, "# standby {}", label(&sandbox.sandbox_id));
    refuse(
        out,
        log,
        verb,
        ALLOW_CHAIN,
        &format!(
            "ip saddr {} ip daddr {}",
            src4(sandbox),
            sandbox.pool.cidr()
        ),
        Refusal::Neighbour,
    );
    refuse(
        out,
        log,
        verb,
        ALLOW_CHAIN,
        &format!(
            "ip6 saddr {} ip6 daddr {}",
            src6(sandbox),
            sandbox.pool.cidr6()
        ),
        Refusal::Neighbour,
    );
}

/// A bound sandbox's accepts, after its pool drops unless a standby's are
/// in place for it.
fn allowances(out: &mut String, sandbox: &SandboxRules, log: DropLog, with_pool_drops: bool) {
    // A sandbox whose denials did not parse was blanket-dropped, and renders
    // no policy at all.
    if validated_denials(sandbox).is_none() {
        return;
    }

    let guest = sandbox.guest_ip;
    let external = external_only();
    let _ = writeln!(out, "# sandbox {}", label(&sandbox.sandbox_id));

    // Peers first: private-network membership is granted regardless of the
    // egress mode, since it is a separate axis of the policy.
    //
    // Both directions, because a node only renders rules for the sandboxes it
    // hosts. When a peer lives on another node the first packet of an inbound
    // connection arrives over the mesh with no conntrack entry yet, and an
    // outbound-only rule would drop it. Each node knows both memberships, so
    // a pair on one node renders the same accepts from either side.
    for peer in &sandbox.peers {
        let address = peer.address;
        peer_accepts(out, guest, address, &peer.outbound);
        peer_accepts(out, address, guest, &peer.inbound);
    }

    // Membership is the only way to another sandbox, so the pool is denied
    // after the peer accepts and before anything that could grant it: open
    // mode and an allowance alike. The gateway is in the pool too, but that
    // traffic is delivered locally and policed by `tohost` on the input
    // hook, which this forward-path rule never sees.
    let sources = src4(sandbox);
    if with_pool_drops {
        refuse(
            out,
            log,
            "add",
            ALLOW_CHAIN,
            &format!("ip saddr {sources} ip daddr {}", sandbox.pool.cidr()),
            Refusal::Neighbour,
        );
    }

    match sandbox.mode {
        Mode::None | Mode::Unspecified => {}
        // Allowlist web traffic never traverses the forward hook: it is
        // redirected to the proxy, which opens its own connection outward, and
        // name resolution is answered by burrow's resolver on the host rather
        // than leaving the node. So there is nothing to allow here.
        Mode::Allowlist => {}
        Mode::Open => {
            let _ = writeln!(
                out,
                "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} ip saddr {sources} accept"
            );
            // The same two rules in the other family. Private networks are
            // addressed in v4, so there are no v6 peer accepts above this and
            // the pool drop is the whole of the neighbour policy: an open
            // sandbox reaches the internet over v6 and no sandbox at all.
            if with_pool_drops {
                refuse(
                    out,
                    log,
                    "add",
                    ALLOW_CHAIN,
                    &format!(
                        "ip6 saddr {} ip6 daddr {}",
                        src6(sandbox),
                        sandbox.pool.cidr6()
                    ),
                    Refusal::Neighbour,
                );
            }
            let _ = writeln!(
                out,
                "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} ip6 saddr {} accept",
                src6(sandbox)
            );
        }
    }

    // A CIDR allowance is a hole punched at the IP layer, bypassing the proxy.
    // Naming ports narrows it to the ones actually needed.
    //
    // Addresses and ports are rendered from parsed values, never from what the
    // caller sent, which could carry nft commands of its own.
    if let Some((cidrs, ports)) = validated_allowance(sandbox) {
        let ports = (!ports.is_empty()).then(|| {
            ports
                .iter()
                .map(|port| port.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        });
        let sources = src4(sandbox);
        for cidr in &cidrs {
            match &ports {
                None => {
                    let _ = writeln!(
                        out,
                        "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} ip saddr {sources} ip daddr {cidr} accept"
                    );
                }
                Some(list) => {
                    for protocol in ["tcp", "udp"] {
                        let _ = writeln!(
                            out,
                            "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} ip saddr {sources} ip daddr {cidr} {protocol} dport {{ {list} }} accept"
                        );
                    }
                }
            }
        }
    }

    // Inbound to published ports, which the NAT table has already rewritten.
    // Only for traffic that genuinely arrived from outside: matching on the
    // guest address alone would also let a neighbouring sandbox, or a mesh
    // peer, through this external door.
    for port in &sandbox.ports {
        let _ = writeln!(
            out,
            "add rule inet {FILTER_TABLE} {ALLOW_CHAIN} {external} ip daddr {guest} {} dport {} accept",
            port.protocol.keyword(),
            port.guest_port
        );
    }
}

/// The v6 half of [`render_nat`]: the same redirect and the same masquerade,
/// in the family that needs its own table for them.
fn render_nat6(out: &mut String, sandboxes: &[SandboxRules]) {
    let _ = writeln!(
        out,
        "add chain ip6 {NAT6_TABLE} postrouting {{ type nat hook postrouting priority 100; policy accept; }}"
    );
    let _ = writeln!(
        out,
        "add chain ip6 {NAT6_TABLE} prerouting {{ type nat hook prerouting priority -100; policy accept; }}"
    );

    for sandbox in sandboxes {
        nat6_rules(out, sandbox, true);
    }
    let _ = writeln!(
        out,
        "add rule ip6 {NAT6_TABLE} prerouting ip6 saddr @{REDIRECT6_SET} tcp dport {{ 80, 443 }} redirect to :{PROXY_PORT}"
    );
}

/// A sandbox's v6 redirects and translations, its masquerade only when
/// `with_masquerade`. A standby is translated as an open sandbox is, which
/// changes nothing for a policy that forwards nothing.
fn nat6_rules(out: &mut String, sandbox: &SandboxRules, with_masquerade: bool) {
    let guest = sandbox.guest_ip6;
    if !sandbox.is_bound {
        let _ = writeln!(
            out,
            "add rule ip6 {NAT6_TABLE} postrouting ip6 saddr {guest} ip6 daddr != {} masquerade",
            sandbox.pool.cidr6()
        );
        return;
    }
    // A sandbox denied v6 is neither redirected nor translated: its v6
    // packets meet the drop in the sandbox chain and nothing else.
    if sandbox.is_ipv6_denied {
        return;
    }
    if sandbox.mode == Mode::Allowlist {
        let _ = writeln!(
            out,
            "add rule ip6 {NAT6_TABLE} prerouting ip6 saddr {} tcp dport {{ 80, 443 }} redirect to :{PROXY_PORT}",
            src6(sandbox)
        );
    }
    // The proxy's upstream sockets for this sandbox leave from its own
    // address, which is routed to the tap rather than held by the host,
    // so they are bound to the node's and translated on the way out.
    if let (Some((address, _)), true) = (sandbox.public.v6.first(), sandbox.public.mark != 0) {
        let _ = writeln!(
            out,
            "add rule ip6 {NAT6_TABLE} postrouting meta mark {:#x} ip6 daddr != {} snat to {address}",
            sandbox.public.mark,
            sandbox.pool.cidr6()
        );
    }
    if sandbox.mode == Mode::Open && with_masquerade {
        let translation = match sandbox.public.v6.first() {
            Some((address, _)) => format!("snat to {address}"),
            None => "masquerade".to_string(),
        };
        let _ = writeln!(
            out,
            "add rule ip6 {NAT6_TABLE} postrouting ip6 saddr {guest} ip6 daddr != {} {translation}",
            sandbox.pool.cidr6()
        );
    }
}

fn render_nat(out: &mut String, sandboxes: &[SandboxRules]) {
    let _ = writeln!(
        out,
        "add chain ip {NAT_TABLE} postrouting {{ type nat hook postrouting priority 100; policy accept; }}"
    );
    let _ = writeln!(
        out,
        "add chain ip {NAT_TABLE} prerouting {{ type nat hook prerouting priority -100; policy accept; }}"
    );

    // Open mode's selective inspection: one set of (sandbox, destination)
    // pairs, each with a timeout, and one rule sending HTTPS for a pair in it
    // to the proxy. Rendered only when some sandbox uses it, so a node that
    // inspects nothing in open mode renders exactly what it always did.
    //
    // Flushed and refilled on every render from the pins the daemon holds,
    // since the resolver adds elements between renders and a render must
    // neither lose the live ones nor keep any for a sandbox no longer
    // inspecting.
    let inspecting: Vec<&SandboxRules> = sandboxes
        .iter()
        .filter(|sandbox| is_selectively_inspected(sandbox))
        .collect();
    if !inspecting.is_empty() {
        let _ = writeln!(
            out,
            "add set ip {NAT_TABLE} {INSPECTED_SET} {{ type ipv4_addr . ipv4_addr; flags timeout; }}"
        );
        let _ = writeln!(out, "flush set ip {NAT_TABLE} {INSPECTED_SET}");
        let _ = writeln!(
            out,
            "add rule ip {NAT_TABLE} prerouting ip saddr . ip daddr @{INSPECTED_SET} tcp dport 443 redirect to :{PROXY_PORT}"
        );
        for sandbox in inspecting {
            let mut seen = std::collections::HashSet::new();
            for (address, secs) in sandbox.inspected.iter().flatten() {
                if !is_redirectable(*address) || !seen.insert(*address) {
                    continue;
                }
                let _ = writeln!(
                    out,
                    "add element ip {NAT_TABLE} {INSPECTED_SET} {{ {} . {address} timeout {}s }}",
                    sandbox.guest_ip,
                    (*secs).max(1)
                );
            }
        }
    }

    for sandbox in sandboxes {
        nat_rules(out, sandbox, true);
    }
    let _ = writeln!(
        out,
        "add rule ip {NAT_TABLE} prerouting ip saddr @{REDIRECT4_SET} tcp dport {{ 80, 443 }} redirect to :{PROXY_PORT}"
    );
}

/// A sandbox's v4 redirects and translations, its masquerade only when
/// `with_masquerade`, as [`nat6_rules`].
fn nat_rules(out: &mut String, sandbox: &SandboxRules, with_masquerade: bool) {
    if !sandbox.is_bound {
        let _ = writeln!(
            out,
            "add rule ip {NAT_TABLE} postrouting ip saddr {} ip daddr != {} masquerade",
            sandbox.guest_ip,
            sandbox.pool.cidr()
        );
        return;
    }
    // Allowlist mode never routes outward on its own: its web traffic is
    // redirected to the proxy, which reads the requested hostname and
    // decides. Redirect happens in prerouting, before any routing
    // decision, so the guest needs no proxy configuration.
    if sandbox.mode == Mode::Allowlist {
        // Traffic to a private-network peer is not egress and must reach
        // the peer unchanged. Without this it is swept into the egress
        // proxy along with everything else on 80/443 and denied there for
        // not being an allowlisted *domain*, so joining a network would
        // silently stop working under allowlist mode. Ordered before the
        // redirect because nftables takes the first terminating verdict.
        if !sandbox.peers.is_empty() {
            let _ = writeln!(
                out,
                "add rule ip {NAT_TABLE} prerouting ip saddr {} ip daddr {{ {} }} accept",
                sandbox.guest_ip,
                sandbox
                    .peers
                    .iter()
                    .map(|peer| peer.address.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let _ = writeln!(
            out,
            "add rule ip {NAT_TABLE} prerouting ip saddr {} tcp dport {{ 80, 443 }} redirect to :{PROXY_PORT}",
            src4(sandbox)
        );
    }
    if let (Some(address), true) = (sandbox.public.v4.first(), sandbox.public.mark != 0) {
        let _ = writeln!(
            out,
            "add rule ip {NAT_TABLE} postrouting meta mark {:#x} ip daddr != {} snat to {address}",
            sandbox.public.mark,
            sandbox.pool.cidr()
        );
    }
    // Only open-mode sandboxes reach the internet directly; allowlist mode
    // egresses through the proxy, which is a host-local connection.
    if sandbox.mode == Mode::Open && with_masquerade {
        // Everywhere except the sandbox pool, for the same reason allowlist
        // mode exempts its peers from the redirect: traffic to a
        // private-network peer is not egress. Translated, it would reach a
        // local peer wearing the gateway's address, and a peer on another
        // node wearing this node's mesh address, which that node's rules do
        // not recognise as this sandbox and so drop.
        // A sandbox with an address of its own leaves from it even when a
        // socket chose the private one: a guest is not obliged to prefer
        // the source its default route names.
        let translation = match sandbox.public.v4.first() {
            Some(address) => format!("snat to {address}"),
            None => "masquerade".to_string(),
        };
        let _ = writeln!(
            out,
            "add rule ip {NAT_TABLE} postrouting ip saddr {} ip daddr != {} {translation}",
            sandbox.guest_ip,
            sandbox.pool.cidr()
        );
    }
    // Published ports are doors from outside the fleet. Without the
    // interface guard the rule matches on destination port alone, so any
    // sandbox, including one in `none` mode, could hit its own gateway
    // address on a published port and be translated into a neighbour's
    // service; a mesh peer could do the same across nodes.
    let external = external_only();
    for port in &sandbox.ports {
        let _ = writeln!(
            out,
            "add rule ip {NAT_TABLE} prerouting {external} {} dport {} dnat to {}:{}",
            port.protocol.keyword(),
            port.host_port,
            sandbox.guest_ip,
            port.guest_port
        );
    }
}

/// Whether `sandbox` has open mode's selective inspection.
fn is_selectively_inspected(sandbox: &SandboxRules) -> bool {
    sandbox.mode == Mode::Open && sandbox.inspected.is_some()
}

/// Whether an inspected host's address may be redirected to the proxy at all.
///
/// The proxy refuses an inspected session to a private, loopback or
/// link-local address, and the fleet's own pool is how sandboxes reach their
/// private-network peers, which must never be swept into the proxy.
fn is_redirectable(address: Ipv4Addr) -> bool {
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast())
}

/// The commands that redirect HTTPS from `guest` to each of `addresses` for
/// `secs`, as one transaction for [`apply`].
///
/// An element already in the set keeps the timeout it was added with, so it is
/// deleted and added again to restart it; the first `add` is what makes the
/// delete safe for one that is not there. Empty when nothing is redirectable.
pub fn redirect_inspected(guest: Ipv4Addr, addresses: &[Ipv4Addr], secs: u64) -> String {
    let mut out = String::new();
    let mut seen = std::collections::HashSet::new();
    for address in addresses {
        if !is_redirectable(*address) || !seen.insert(*address) {
            continue;
        }
        let element = format!("{guest} . {address}");
        let _ = writeln!(
            out,
            "add element ip {NAT_TABLE} {INSPECTED_SET} {{ {element} }}"
        );
        let _ = writeln!(
            out,
            "delete element ip {NAT_TABLE} {INSPECTED_SET} {{ {element} }}"
        );
        let _ = writeln!(
            out,
            "add element ip {NAT_TABLE} {INSPECTED_SET} {{ {element} timeout {}s }}",
            secs.max(1)
        );
    }
    out
}

/// Deletes every conntrack entry with `guest_ip` on either side.
///
/// The sandbox chain accepts anything in `established` state so that replies
/// to permitted traffic get back, which is also how a connection survives the
/// policy that permitted it: tightening `deny_cidrs`, leaving `open` mode, or
/// deleting the sandbox leaves the kernel holding entries whose reply
/// direction no rule names, keeping the NAT binding alive. Both directions are
/// cleared, since a published port means inbound entries whose *destination*
/// is the guest. Recycled leases make this sharper still: the address goes to
/// the next sandbox created, which would inherit the previous tenant's open
/// connections.
///
/// `conntrack` from conntrack-tools is the only interface the kernel offers
/// for deleting selected entries; `nft` can match on conntrack state but
/// cannot delete. Its absence is logged rather than fatal, because a node
/// missing it still applies its rules to every *new* connection.
///
/// A macOS node has no conntrack: its userspace stack resets the flows a new
/// policy denies itself.
pub async fn flush_conntrack(guest_ip: Ipv4Addr, guest_ip6: Ipv6Addr) {
    delete_conntrack(guest_ip, guest_ip6, &[]).await;
}

/// [`flush_conntrack`] but for flows with private network peers, which an
/// egress policy does not govern and [`cut_flows_with`] cuts on its own.
pub async fn flush_conntrack_except_peers(guest_ip: Ipv4Addr, guest_ip6: Ipv6Addr) {
    let unmarked = format!("0/{PEER_FLOW_MARK:#x}");
    delete_conntrack(guest_ip, guest_ip6, &["--mark", &unmarked]).await;
}

async fn delete_conntrack(guest_ip: Ipv4Addr, guest_ip6: Ipv6Addr, filter: &[&str]) {
    if cfg!(target_os = "macos") {
        return;
    }
    // One call per direction: `conntrack -D` ANDs its selectors, so a single
    // call naming both would only match entries that are from *and* to the
    // guest. It exits non-zero when it matched nothing, which is the ordinary
    // case, so only a failure to run it at all is worth reporting.
    for (family, address) in [
        ("ipv4", guest_ip.to_string()),
        ("ipv6", guest_ip6.to_string()),
    ] {
        for selector in ["--src", "--dst"] {
            let run = tokio::process::Command::new("conntrack")
                .args(["-D", "-f", family, selector, &address])
                .args(filter)
                .output()
                .await;
            if let Err(err) = run {
                tracing::warn!(
                    guest = %address,
                    %err,
                    "could not flush conntrack entries; connections opened under a \
                     previous policy may outlive it until they idle out"
                );
                return;
            }
        }
    }
}

/// Cuts the tracked flows between a sandbox at `guest` and its peer that
/// `peering` no longer admits, judged by the direction each was opened in,
/// and frees those it admits again.
///
/// A TCP flow's entry is deleted: the peer accepts admit only a connection's
/// first packet, so neither end takes it up again mid-stream. Any other
/// flow's entry is kept and marked cut, and the sandbox chain drops what it
/// matches. Deleted, its next packet from either end would open a new flow,
/// and a reply in flight would be admitted wherever the peering admits the
/// reverse direction, carrying the denied flow on as its replies. A cut
/// entry lasts while either end keeps sending, and one the memberships admit
/// again is deleted, so the flow can be opened anew.
pub async fn cut_flows_with(guest: Ipv4Addr, peering: &Peering) {
    if cfg!(target_os = "macos") {
        return;
    }
    let peer = peering.address;
    for (from, to, reach) in [
        (guest, peer, &peering.outbound),
        (peer, guest, &peering.inbound),
    ] {
        let (from, to) = (from.to_string(), to.to_string());
        let listed = tokio::process::Command::new("conntrack")
            .args(["-L", "-f", "ipv4", "--orig-src", &from, "--orig-dst", &to])
            .output()
            .await;
        let listed = match listed {
            Ok(listed) => String::from_utf8_lossy(&listed.stdout).into_owned(),
            Err(err) => {
                tracing::warn!(
                    %err,
                    "could not list conntrack entries; flows between peers that a \
                     membership no longer admits may outlive it until they idle out"
                );
                return;
            }
        };
        let cut = format!("{CUT_FLOW_MARK:#x}/{CUT_FLOW_MARK:#x}");
        for flow in listed.lines().filter_map(TrackedFlow::parse) {
            let is_cut = flow.mark & CUT_FLOW_MARK != 0;
            let verb = match (flow.is_admitted_by(reach), is_cut) {
                (true, false) | (false, true) => continue,
                (true, true) => "-D",
                (false, false) if flow.protocol == "tcp" => "-D",
                (false, false) => "-U",
            };
            let mut args = vec![verb, "-f", "ipv4", "-p", flow.protocol, "--orig-src", &from];
            args.extend(["--orig-dst", &to]);
            if let Some((sport, dport)) = &flow.ports {
                args.extend(["--sport", sport, "--dport", dport]);
            }
            if verb == "-U" {
                args.extend(["--mark", &cut]);
            }
            let _ = tokio::process::Command::new("conntrack")
                .args(&args)
                .output()
                .await;
        }
    }
}

/// One `conntrack -L` line's protocol, original ports and mark.
#[derive(Debug, PartialEq)]
struct TrackedFlow<'a> {
    protocol: &'a str,
    ports: Option<(&'a str, &'a str)>,
    mark: u32,
}

impl<'a> TrackedFlow<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let protocol = line.split_whitespace().next()?;
        let field = |name: &str| {
            line.split_whitespace()
                .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
        };
        let ports = match protocol {
            "tcp" | "udp" => Some((field("sport")?, field("dport")?)),
            _ => None,
        };
        let mark = field("mark")
            .and_then(|mark| mark.parse().ok())
            .unwrap_or(0);
        Some(Self {
            protocol,
            ports,
            mark,
        })
    }

    fn is_admitted_by(&self, reach: &Reach) -> bool {
        let transport = match self.protocol {
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            "icmp" => Transport::Icmp,
            _ => return *reach == Reach::Open,
        };
        let port = self
            .ports
            .and_then(|(_, dport)| dport.parse().ok())
            .unwrap_or(0);
        reach.admits(transport, port)
    }
}

/// Deletes every conntrack entry with `address` on either side, for a public
/// address leaving its sandbox.
pub async fn flush_conntrack_address(address: IpAddr) {
    let family = if address.is_ipv4() { "ipv4" } else { "ipv6" };
    let address = address.to_string();
    for selector in ["--src", "--dst", "--reply-src", "--reply-dst"] {
        let _ = tokio::process::Command::new("conntrack")
            .args(["-D", "-f", family, selector, &address])
            .output()
            .await;
    }
}

/// Applies a rendered ruleset. `nft -f -` is transactional: either the whole
/// script commits or nothing changes.
pub async fn apply(ruleset: &str) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut child = tokio::process::Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ruleset.as_bytes()).await?;
        stdin.flush().await?;
    }

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        return Err(NetError::Command {
            command: "nft -f -".into(),
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox(mode: Mode) -> SandboxRules {
        SandboxRules {
            sandbox_id: "sbx_test".into(),
            tap: "bt1".into(),
            host_ip: Ipv4Addr::new(10, 99, 0, 5),
            guest_ip: Ipv4Addr::new(10, 99, 0, 6),
            host_ip6: "fd99:b070:0:1::1".parse().unwrap(),
            guest_ip6: "fd99:b070:0:1::2".parse().unwrap(),
            pool: Default::default(),
            mode,
            allow_cidrs: vec![],
            deny_cidrs: vec![],
            deny_ports: vec![],
            is_ipv6_denied: false,
            allow_ports: vec![],
            peers: vec![],
            ports: vec![],
            inspected: None,
            public: Public::default(),
            is_bound: true,
        }
    }

    fn standby() -> SandboxRules {
        SandboxRules {
            sandbox_id: "standby-1".into(),
            is_bound: false,
            ..sandbox(Mode::None)
        }
    }

    /// A standby is ruled before any policy is. Nothing it sends may be
    /// accepted, redirected or let reach its gateway until a create binds a
    /// policy to it, whichever way its rules were added.
    #[test]
    fn a_standby_is_ruled_with_no_accept() {
        for log in [DropLog::Off, DropLog::Nflog] {
            let premade = render_premade(&standby(), log);
            for line in premade.lines().filter(|line| !line.starts_with('#')) {
                assert!(
                    line.ends_with(" drop")
                        || line.ends_with(" return")
                        || line.ends_with(" masquerade")
                        || line.starts_with("add counter ")
                        || line.contains(" counter name "),
                    "{line}"
                );
            }
            assert!(premade.contains("antispoof iifname \"bt1\" ip saddr 10.99.0.6 return"));
            assert!(premade.contains("ip saddr 10.99.0.6 ip daddr 169.254.0.0/16"));
            assert!(premade.contains("allow ip saddr 10.99.0.6 ip daddr 10.99.0.0/16"));
            assert!(premade.contains("counter name \"tx_10_99_0_6\""));
        }
        let full = render(&[standby()]);
        assert!(!full.contains("ip saddr 10.99.0.6 accept"));
        assert!(!full.contains("ip6 saddr fd99:b070:0:1::2 accept"));
        assert!(!full.contains("ip saddr 10.99.0.6 ip daddr 10.99.0.5"));
        assert!(!full.contains("ip saddr 10.99.0.6 tcp dport"));
        assert!(full.contains("ip saddr 10.99.0.6 ip daddr 169.254.0.0/16 drop"));
        assert!(full.contains("allow ip saddr 10.99.0.6 ip daddr 10.99.0.0/16 drop"));
    }

    /// A policy that is a mode alone is bound to a standby's rules by set
    /// elements, each granting what the sandbox's own rules of that mode
    /// would, and only for its own addresses.
    #[test]
    fn a_mode_alone_binds_through_set_elements() {
        let bound = |rules: &SandboxRules| -> Vec<(&str, Vec<u8>)> {
            binding(rules)
                .unwrap()
                .0
                .into_iter()
                .map(|element| (element.set, element.key))
                .collect()
        };
        let guest = vec![10, 99, 0, 6];
        let pair = vec![10, 99, 0, 6, 10, 99, 0, 5];
        let guest6: Vec<u8> = "fd99:b070:0:1::2"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets()
            .into();
        let pair6 = [
            guest6.clone(),
            "fd99:b070:0:1::1"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
                .into(),
        ]
        .concat();
        assert_eq!(bound(&sandbox(Mode::None)), [(DNS4_SET, pair.clone())]);
        assert_eq!(
            bound(&sandbox(Mode::Open)),
            [
                (DNS4_SET, pair.clone()),
                (OPEN4_SET, guest.clone()),
                (OPEN6_SET, guest6.clone())
            ]
        );
        assert_eq!(
            bound(&sandbox(Mode::Allowlist)),
            [
                (DNS4_SET, pair.clone()),
                (PROXY4_SET, pair.clone()),
                (REDIRECT4_SET, guest.clone()),
                (PROXY6_SET, pair6),
                (REDIRECT6_SET, guest6.clone())
            ]
        );
        let mut denied = sandbox(Mode::Allowlist);
        denied.is_ipv6_denied = true;
        assert_eq!(
            bound(&denied),
            [
                (DNS4_SET, pair.clone()),
                (IPV6_DENIED_SET, guest6),
                (PROXY4_SET, pair),
                (REDIRECT4_SET, guest)
            ]
        );
        let mut ranged = sandbox(Mode::Open);
        ranged.deny_cidrs = vec!["192.0.2.0/24".into()];
        assert!(binding(&ranged).is_none());
        let mut allowed = sandbox(Mode::None);
        allowed.allow_cidrs = vec!["192.0.2.0/24".into()];
        assert!(binding(&allowed).is_none());
        assert!(binding(&public(Mode::Open)).is_none());
    }

    /// Every full render empties the sets, so a sandbox rendered in full is
    /// held to its own rules alone, and the rules naming them sit where a
    /// sandbox's own would: the v6 denial ahead of the established accept,
    /// the open accepts after the pool drops.
    #[test]
    fn a_full_render_empties_the_bound_sets() {
        let ruleset = render(&[standby()]);
        for (family, table, set) in [
            ("inet", FILTER_TABLE, OPEN4_SET),
            ("inet", FILTER_TABLE, OPEN6_SET),
            ("inet", FILTER_TABLE, IPV6_DENIED_SET),
            ("inet", FILTER_TABLE, DNS4_SET),
            ("inet", FILTER_TABLE, PROXY4_SET),
            ("inet", FILTER_TABLE, PROXY6_SET),
            ("ip", NAT_TABLE, REDIRECT4_SET),
            ("ip6", NAT6_TABLE, REDIRECT6_SET),
        ] {
            assert!(
                ruleset.contains(&format!("flush set {family} {table} {set}\n")),
                "{set}"
            );
        }
        let at = |needle: &str| ruleset.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(
            at("sandbox ip6 saddr @ipv6_denied drop")
                < at("sandbox ct state established,related accept")
        );
        assert!(
            at("allow ip saddr 10.99.0.6 ip daddr 10.99.0.0/16") < at("ip saddr @open4 accept")
        );
        assert!(
            at("allow ip6 saddr fd99:b070:0:1::2 ip6 daddr fd99:b070::/48")
                < at("ip6 saddr @open6 accept")
        );
        assert!(at("tohost ip saddr . ip daddr @dns4 udp dport 53 accept") < at("tohost drop"));
    }

    /// A sandbox taking over a standby's rules adds its policy and nothing
    /// the standby's already hold: no anti-spoofing, pool drop, masquerade
    /// or counter twice.
    #[test]
    fn a_taken_over_standby_adds_only_its_policy() {
        let mut rules = sandbox(Mode::Open);
        rules.deny_cidrs = vec!["192.0.2.0/24".into()];
        let script = render_binding(&rules, DropLog::Off).unwrap();
        assert!(script.contains("ip saddr 10.99.0.6 ip daddr 192.0.2.0/24 drop"));
        assert!(script.contains("allow ip saddr 10.99.0.6 accept"));
        assert!(script.contains("allow ip6 saddr fd99:b070:0:1::2 accept"));
        assert!(
            script.contains("tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 udp dport 53 accept")
        );
        for absent in [
            "antispoof",
            METER_TABLE,
            "masquerade",
            "10.99.0.0/16",
            "169.254.0.0/16",
        ] {
            assert!(!script.contains(absent), "{absent}");
        }
        assert!(render_binding(&public(Mode::Open), DropLog::Off).is_none());
    }

    fn public(mode: Mode) -> SandboxRules {
        let mut rules = sandbox(mode);
        rules.public = Public {
            v4: vec![Ipv4Addr::new(203, 0, 113, 17)],
            v6: vec![("2001:db8:100:1::1".parse().unwrap(), 64)],
            mark: egress_mark(1),
            new_per_sec: 50,
            kbytes_per_sec: 1000,
            ..Default::default()
        };
        rules
    }

    fn door(protocol: IngressProtocol, ports: &[(u32, u32)], sources: &[&str]) -> IngressRule {
        IngressRule {
            protocol,
            ports: ports.to_vec(),
            sources: sources.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_public_address_admits_nothing_without_a_rule() {
        let ruleset = render(&[public(Mode::Open)]);
        assert!(!ruleset.contains("ip daddr 203.0.113.17 tcp"));
        assert!(!ruleset.contains(
            "oifname \"bt1\" iifname != \"bt*\" iifname != \"burrow-wg\" ip daddr 203.0.113.17 meta"
        ));
        assert!(ruleset.trim_end().contains("sandbox drop"));
    }

    #[test]
    fn ingress_rules_open_doors_on_every_public_address_from_outside_only() {
        let mut rules = public(Mode::None);
        rules.public.ingress = vec![
            door(IngressProtocol::Tcp, &[(25, 0), (587, 0)], &[]),
            door(IngressProtocol::Tcp, &[(22, 0)], &["198.51.100.0/24"]),
            door(IngressProtocol::Udp, &[(27000, 27015)], &[]),
            door(IngressProtocol::Icmp, &[], &[]),
        ];
        let ruleset = render(&[rules]);
        let door = "add rule inet burrow allow oifname \"bt1\" iifname != \"bt*\" iifname != \"burrow-wg\"";
        assert!(ruleset.contains(&format!(
            "{door} ip daddr 203.0.113.17 tcp dport {{ 25, 587 }} accept"
        )));
        assert!(ruleset.contains(&format!(
            "{door} ip6 daddr 2001:db8:100:1::/64 tcp dport {{ 25, 587 }} accept"
        )));
        // A v4 source admits nothing over v6.
        assert!(ruleset.contains(&format!(
            "{door} ip daddr 203.0.113.17 ip saddr 198.51.100.0/24 tcp dport {{ 22 }} accept"
        )));
        assert!(!ruleset.contains("ip6 daddr 2001:db8:100:1::/64 tcp dport { 22 }"));
        assert!(ruleset.contains(&format!(
            "{door} ip daddr 203.0.113.17 udp dport {{ 27000-27015 }} accept"
        )));
        assert!(ruleset.contains(&format!(
            "{door} ip daddr 203.0.113.17 icmp type echo-request accept"
        )));
        assert!(ruleset.contains(&format!(
            "{door} ip6 daddr 2001:db8:100:1::/64 icmpv6 type echo-request accept"
        )));
        // Doors come after the established accept and before the chain's drop.
        let established = ruleset
            .find("sandbox ct state established,related accept")
            .unwrap();
        assert!(ruleset.find("tcp dport { 25, 587 } accept").unwrap() > established);
    }

    #[test]
    fn a_malformed_ingress_rule_admits_nothing() {
        let mut rules = public(Mode::Open);
        rules.public.ingress = vec![
            door(IngressProtocol::Tcp, &[(22, 0)], &[]),
            door(IngressProtocol::Tcp, &[(0, 0)], &[]),
        ];
        assert!(!render(&[rules]).contains("dport { 22 } accept"));
        let mut rules = public(Mode::Open);
        rules.public.ingress = vec![door(
            IngressProtocol::Tcp,
            &[],
            &["10.0.0.0/8\nflush ruleset"],
        )];
        let ruleset = render(&[rules]);
        assert!(!ruleset.contains("flush ruleset"));
        assert!(!ruleset.contains("meta l4proto tcp accept"));
    }

    #[test]
    fn a_suspended_holder_queues_to_wake_or_drops() {
        let mut rules = public(Mode::Open);
        rules.public.ingress = vec![door(IngressProtocol::Tcp, &[(80, 0)], &[])];
        rules.public.state = IngressState::Wake;
        let ruleset = render(std::slice::from_ref(&rules));
        assert!(ruleset.contains(&format!("tcp dport {{ 80 }} queue num {WAKE_QUEUE} bypass")));
        rules.public.state = IngressState::Closed;
        let ruleset = render(&[rules]);
        assert!(!ruleset.contains("dport { 80 }"));
    }

    #[test]
    fn a_public_address_is_its_sandboxs_source_and_its_egress() {
        let ruleset = render(&[public(Mode::Open)]);
        assert!(ruleset.contains("antispoof iifname \"bt1\" ip saddr 203.0.113.17 return"));
        assert!(ruleset.contains("antispoof iifname \"bt1\" ip6 saddr 2001:db8:100:1::/64 return"));
        assert!(ruleset.contains("allow ip saddr { 10.99.0.6, 203.0.113.17 } accept"));
        // The private address leaves translated to the public one, not the node's.
        assert!(
            ruleset.contains("ip saddr 10.99.0.6 ip daddr != 10.99.0.0/16 snat to 203.0.113.17")
        );
        assert!(!ruleset.contains("ip saddr 10.99.0.6 ip daddr != 10.99.0.0/16 masquerade"));
        assert!(ruleset.contains(
            "ip6 saddr fd99:b070:0:1::2 ip6 daddr != fd99:b070::/48 snat to 2001:db8:100:1::1"
        ));
        assert!(
            !ruleset.contains("ip6 saddr fd99:b070:0:1::2 ip6 daddr != fd99:b070::/48 masquerade")
        );
        // So do the proxy's upstream connections for it.
        assert!(ruleset.contains(
            "postrouting meta mark 0xb700001 ip daddr != 10.99.0.0/16 snat to 203.0.113.17"
        ));
        assert!(ruleset.contains(
            "postrouting meta mark 0xb700001 ip6 daddr != fd99:b070::/48 snat to 2001:db8:100:1::1"
        ));
    }

    #[test]
    fn smtp_and_the_policy_denials_cover_public_sources() {
        let mut rules = public(Mode::Open);
        rules.deny_ports = smtp();
        rules.deny_cidrs = vec!["192.0.2.0/24".into()];
        let ruleset = render(std::slice::from_ref(&rules));
        let established = ruleset
            .find("sandbox ct state established,related accept")
            .unwrap();
        let smtp = ruleset
            .find("sandbox ip saddr { 10.99.0.6, 203.0.113.17 } ct direction original tcp dport 25 drop")
            .unwrap();
        assert!(smtp < established);
        assert!(
            ruleset
                .contains("ip6 saddr { fd99:b070:0:1::2, 2001:db8:100:1::/64 } ct direction original tcp dport 25 drop")
        );
        assert!(
            ruleset.contains(
                "sandbox ip saddr { 10.99.0.6, 203.0.113.17 } ip daddr 192.0.2.0/24 drop"
            )
        );
        assert!(
            ruleset.contains("ip saddr { 10.99.0.6, 203.0.113.17 } ip daddr 169.254.0.0/16 drop")
        );
        rules.deny_ports.clear();
        rules.public.is_smtp4_allowed = true;
        let ruleset = render(&[rules]);
        assert!(!ruleset.contains(
            "ip saddr { 10.99.0.6, 203.0.113.17 } ct direction original tcp dport 25 drop"
        ));
    }

    #[test]
    fn a_neighbour_on_the_node_cannot_walk_through_a_public_address() {
        let ruleset = render(&[public(Mode::Open), sandbox(Mode::Open)]);
        let established = ruleset
            .find("sandbox ct state established,related accept")
            .unwrap();
        let hairpin = ruleset
            .find("sandbox iifname \"bt*\" ip daddr 203.0.113.17 drop")
            .unwrap();
        assert!(hairpin > established);
        assert!(ruleset.contains("sandbox iifname \"bt*\" ip6 daddr 2001:db8:100:1::/64 drop"));
    }

    #[test]
    fn inbound_rate_and_bandwidth_are_limited_per_sandbox() {
        let ruleset = render(&[public(Mode::Open)]);
        assert!(ruleset.contains(
            "oifname \"bt1\" ip daddr 203.0.113.17 limit rate over 1000 kbytes/second drop"
        ));
        assert!(ruleset.contains("ct state new limit rate over 50/second burst 50 packets drop"));
    }

    #[test]
    fn a_sandbox_without_public_addresses_renders_as_before() {
        let ruleset = render(&[sandbox(Mode::Open)]);
        assert!(!ruleset.contains("snat"));
        assert!(!ruleset.contains("limit rate"));
        assert!(!ruleset.contains("tcp dport 25 drop"));
    }

    #[test]
    fn ingress_doors_decide_by_protocol_port_and_source() {
        let rules = [
            door(IngressProtocol::Tcp, &[(22, 0)], &["198.51.100.0/24"]),
            door(IngressProtocol::Both, &[(27000, 27015)], &[]),
            door(IngressProtocol::Icmp, &[], &[]),
        ];
        let doors = crate::policy::validated_ingress("sbx", &rules).unwrap();
        use crate::policy::Transport;
        let admits = |source: &str, transport, port| {
            doors
                .iter()
                .any(|d| d.admits(source.parse().unwrap(), transport, port))
        };
        assert!(admits("198.51.100.9", Transport::Tcp, 22));
        assert!(!admits("192.0.2.9", Transport::Tcp, 22));
        assert!(!admits("198.51.100.9", Transport::Udp, 22));
        assert!(admits("2001:db8::9", Transport::Udp, 27010));
        assert!(admits("2001:db8::9", Transport::Icmp, 0));
        assert!(!admits("2001:db8::9", Transport::Tcp, 80));
    }

    #[test]
    fn base_chains_never_default_to_drop() {
        // A drop policy on a base hook would filter all host traffic, not just
        // burrow's, so this is a safety property worth pinning down.
        let ruleset = render(&[sandbox(Mode::Open)]);
        assert!(ruleset.contains("hook forward priority 0; policy accept"));
        assert!(!ruleset.contains("policy drop"));
    }

    #[test]
    fn sandbox_traffic_ends_in_a_drop() {
        let ruleset = render(&[]);
        assert!(ruleset.trim_end().contains("sandbox drop"));
    }

    #[test]
    fn only_open_mode_masquerades_general_traffic() {
        assert!(
            render(&[sandbox(Mode::Open)])
                .contains("ip saddr 10.99.0.6 ip daddr != 10.99.0.0/16 masquerade")
        );
        // Allowlist masquerades nothing. Everything it sends is either
        // redirected to the proxy, which opens its own upstream connection, or
        // answered by the resolver on the host; neither leaves as guest source
        // traffic.
        assert!(!render(&[sandbox(Mode::Allowlist)]).contains("masquerade"));
        assert!(!render(&[sandbox(Mode::None)]).contains("masquerade"));
    }

    #[test]
    fn dns_never_leaves_the_node_in_any_mode() {
        // The guest resolves through burrow's resolver on its own gateway, and
        // nothing else. A guest that rewrites /etc/resolv.conf to a public
        // resolver therefore emits packets matching no accept, which the
        // chain's drop catches: there is no rule that lets port 53 out.
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let ruleset = render(&[sandbox(mode)]);
            for line in ruleset.lines().filter(|l| l.contains("sandbox ip saddr")) {
                assert!(
                    !line.contains(&format!("dport {DNS_PORT} accept")),
                    "{mode:?} lets DNS leave the node: {line}"
                );
            }
        }
        // Reaching arbitrary hosts is still refused in allowlist mode.
        assert!(!render(&[sandbox(Mode::Allowlist)]).contains("allow ip saddr 10.99.0.6 accept"));
    }

    #[test]
    fn allowlist_mode_redirects_web_traffic_to_the_proxy() {
        let ruleset = render(&[sandbox(Mode::Allowlist)]);
        assert!(ruleset.contains(&format!(
            "prerouting ip saddr 10.99.0.6 tcp dport {{ 80, 443 }} redirect to :{PROXY_PORT}"
        )));
        // Other modes must not be silently proxied.
        let redirect = "ip saddr 10.99.0.6 tcp dport { 80, 443 } redirect";
        assert!(!render(&[sandbox(Mode::Open)]).contains(redirect));
        assert!(!render(&[sandbox(Mode::None)]).contains(redirect));
    }

    #[test]
    fn allowlist_mode_permits_only_proxy_and_dns_on_the_host() {
        let ruleset = render(&[sandbox(Mode::Allowlist)]);
        assert!(ruleset.contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 tcp dport {PROXY_PORT} accept"
        )));
        assert!(ruleset.contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 udp dport {DNS_PORT} accept"
        )));
        // No blanket egress accept for the guest address.
        assert!(!ruleset.contains("allow ip saddr 10.99.0.6 accept"));
    }

    #[test]
    fn mesh_traffic_is_admitted_but_not_anti_spoofed() {
        // WireGuard already refuses packets sourced outside a peer's own
        // range, and the mesh interface is not a tap, so anti-spoofing has
        // nothing to check.
        let ruleset = render(&[sandbox(Mode::Open)]);
        assert!(ruleset.contains(&format!(
            "forward iifname \"{MESH_INTERFACE}\" jump sandbox"
        )));
        assert!(!ruleset.contains(&format!(
            "forward iifname \"{MESH_INTERFACE}\" jump antispoof"
        )));
    }

    #[test]
    fn a_remote_peer_is_reachable_in_both_directions() {
        let mut s = sandbox(Mode::None);
        // An address outside this node's own slice: it lives on another node.
        s.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 4, 6)]);
        let ruleset = render(&[s]);

        assert!(ruleset.contains("ip saddr 10.99.0.6 ip daddr 10.99.4.6 tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept"));
        // The inbound rule is what lets a connection *started* by the remote
        // peer through: it arrives over the mesh with no conntrack entry, so
        // the established rule does not cover it.
        assert!(ruleset.contains("ip saddr 10.99.4.6 ip daddr 10.99.0.6 tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept"));
    }

    #[test]
    fn traffic_is_selected_by_interface_not_by_source_address() {
        // A guest controls its own source address, so any rule that selects
        // sandbox traffic by address alone can be stepped around by forging
        // one. Selection must key off the tap, which burrow owns.
        let ruleset = render(&[sandbox(Mode::Open)]);
        assert!(ruleset.contains(&format!("forward iifname \"{TAP_PREFIX}*\" jump sandbox")));
        assert!(ruleset.contains(&format!("input iifname \"{TAP_PREFIX}*\" jump tohost")));
        assert!(!ruleset.contains("forward ip saddr 10.99.0.0/16 jump"));
        assert!(!ruleset.contains("input ip saddr 10.99.0.0/16 jump"));
    }

    #[test]
    fn forged_source_addresses_are_dropped_on_both_hooks() {
        let ruleset = render(&[sandbox(Mode::Open)]);
        // Only this sandbox's own address is let through on its own tap...
        assert!(ruleset.contains("antispoof iifname \"bt1\" ip saddr 10.99.0.6 return"));
        // ...and anything else arriving on a burrow tap is dropped.
        assert!(ruleset.contains(&format!("antispoof iifname \"{TAP_PREFIX}*\" counter log")));
        // The check must run before policy is evaluated on either hook.
        let antispoof_fwd = ruleset
            .find(&format!("forward iifname \"{TAP_PREFIX}*\" jump antispoof"))
            .expect("forward must anti-spoof");
        let policy_fwd = ruleset
            .find(&format!("forward iifname \"{TAP_PREFIX}*\" jump sandbox"))
            .expect("forward must apply policy");
        assert!(antispoof_fwd < policy_fwd, "anti-spoof must run first");

        let antispoof_in = ruleset
            .find(&format!("input iifname \"{TAP_PREFIX}*\" jump antispoof"))
            .expect("input must anti-spoof");
        let policy_in = ruleset
            .find(&format!("input iifname \"{TAP_PREFIX}*\" jump tohost"))
            .expect("input must apply policy");
        assert!(antispoof_in < policy_in, "anti-spoof must run first");
    }

    #[test]
    fn a_sandbox_cannot_borrow_another_sandboxes_address() {
        let mut a = sandbox(Mode::Open);
        a.tap = "bt1".into();
        a.guest_ip = Ipv4Addr::new(10, 99, 0, 6);
        let mut b = sandbox(Mode::Open);
        b.sandbox_id = "sbx_other".into();
        b.tap = "bt2".into();
        b.guest_ip = Ipv4Addr::new(10, 99, 0, 10);

        let ruleset = render(&[a, b]);
        // Each address is bound to exactly one tap, so B's address arriving on
        // A's tap matches no `return` and falls to the drop.
        assert!(ruleset.contains("antispoof iifname \"bt1\" ip saddr 10.99.0.6 return"));
        assert!(ruleset.contains("antispoof iifname \"bt2\" ip saddr 10.99.0.10 return"));
        assert!(!ruleset.contains("antispoof iifname \"bt1\" ip saddr 10.99.0.10 return"));
    }

    /// The resolver and proxy take traffic from a tap, which the tap's own
    /// chain decides, or from loopback addresses on loopback, and nothing
    /// from any other interface or under any other source.
    #[test]
    fn the_resolver_and_proxy_answer_only_sandboxes_and_loopback() {
        let ruleset = render(&[sandbox(Mode::Allowlist)]);
        let line = |rule: &str| {
            ruleset
                .find(&format!("add rule inet {FILTER_TABLE} {rule}\n"))
                .unwrap_or_else(|| panic!("missing {rule}"))
        };
        let tohost = line(&format!("input iifname \"{TAP_PREFIX}*\" jump tohost"));
        assert!(tohost < line(&format!("input udp dport {DNS_PORT} jump fenced")));
        assert!(
            tohost
                < line(&format!(
                    "input tcp dport {{ {DNS_PORT}, {PROXY_PORT} }} jump fenced"
                ))
        );
        let loopback = line("fenced iifname \"lo\" ip saddr 127.0.0.0/8 return");
        line("fenced iifname \"lo\" ip6 saddr ::1 return");
        assert!(loopback < line("fenced counter drop"));
    }

    #[test]
    fn host_services_are_denied_by_default() {
        // Reaching the host means reaching burrowd's own API, so every mode
        // must end in a drop on the input path.
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let ruleset = render(&[sandbox(mode)]);
            assert!(
                ruleset.contains("hook input priority 0; policy accept"),
                "input hook must not filter non-sandbox traffic"
            );
            assert!(
                ruleset.contains(&format!("add rule inet {FILTER_TABLE} tohost drop")),
                "{mode:?} must end the host chain in a drop"
            );
        }
    }

    #[test]
    fn open_mode_reaches_the_resolver_but_not_the_proxy_or_anything_else() {
        let ruleset = render(&[sandbox(Mode::Open)]);
        // "Open" means the internet, not burrow's own control plane. The
        // resolver is the one exception, because it records what it is asked.
        assert!(ruleset.contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 udp dport {DNS_PORT} accept"
        )));
        assert!(!ruleset.contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 tcp dport {PROXY_PORT}"
        )));
    }

    /// "Open" is egress off the node. A blanket accept also reached every other
    /// sandbox on the node and, over the mesh, every sandbox in the fleet, so
    /// private-network membership was no longer the only way one sandbox
    /// reached another.
    #[test]
    fn open_mode_cannot_reach_another_sandbox_here_or_on_another_node() {
        let ruleset = render(&[sandbox(Mode::Open)]);

        let deny = "allow ip saddr 10.99.0.6 ip daddr 10.99.0.0/16 drop";
        assert!(
            ruleset.contains(deny),
            "missing the pool denial:\n{ruleset}"
        );
        // The whole pool, not this node's slice: a sandbox on another node has
        // an address from another slice and is reached over the mesh.
        assert!(!ruleset.contains("ip daddr 10.99.0.0/22 drop"));

        // Before the blanket accept, or the accept wins.
        let accept = "allow ip saddr 10.99.0.6 accept";
        assert!(
            ruleset.find(deny) < ruleset.find(accept),
            "the denial must precede the blanket accept"
        );
        // And peer traffic is not egress, so it is not translated either.
        assert!(!ruleset.contains("ip saddr 10.99.0.6 masquerade"));
    }

    /// Open mode has no proxy in front of it to refuse the cloud metadata
    /// address the way the allowlist path does, so the firewall must refuse
    /// it directly, ahead of the blanket accept or the accept wins.
    #[test]
    fn open_mode_cannot_reach_the_cloud_metadata_address() {
        let ruleset = render(&[sandbox(Mode::Open)]);

        let deny = "sandbox ip saddr 10.99.0.6 ip daddr 169.254.0.0/16 drop";
        assert!(
            ruleset.contains(deny),
            "missing the metadata denial:\n{ruleset}"
        );

        let accept = "allow ip saddr 10.99.0.6 accept";
        assert!(
            ruleset.find(deny) < ruleset.find(accept),
            "the denial must precede the blanket accept"
        );
    }

    /// The metadata denial is not something an operator opts out of: it
    /// applies even to a sandbox that names the address as a peer, since
    /// nothing on the fleet legitimately lives there.
    #[test]
    fn the_metadata_denial_outranks_a_declared_peer() {
        let mut s = sandbox(Mode::None);
        s.peers = crate::policy::open_peers(&["169.254.169.254".parse().unwrap()]);
        let ruleset = render(&[s]);

        let deny = "sandbox ip saddr 10.99.0.6 ip daddr 169.254.0.0/16 drop";
        let peer_accept = "allow ip saddr 10.99.0.6 ip daddr 169.254.169.254 tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept";
        assert!(
            ruleset.contains(deny),
            "missing the metadata denial:\n{ruleset}"
        );
        assert!(
            ruleset.find(deny) < ruleset.find(peer_accept),
            "the metadata denial must precede any peer accept naming it"
        );
    }

    /// The denial sits between the peer accepts and the blanket accept, so a
    /// private network keeps working, including for a member on another node
    /// whose address is in the pool the denial names.
    #[test]
    fn a_private_network_peer_outranks_the_pool_denial() {
        let mut s = sandbox(Mode::Open);
        s.peers =
            crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10), Ipv4Addr::new(10, 99, 4, 6)]);
        let ruleset = render(&[s]);

        let deny = "allow ip saddr 10.99.0.6 ip daddr 10.99.0.0/16 drop";
        for peer in [
            "allow ip saddr 10.99.0.6 ip daddr 10.99.0.10 tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept",
            "allow ip saddr 10.99.0.6 ip daddr 10.99.4.6 tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept",
        ] {
            assert!(ruleset.contains(peer), "missing {peer}:\n{ruleset}");
            assert!(
                ruleset.find(peer) < ruleset.find(deny),
                "{peer} must precede the denial"
            );
        }
    }

    /// The pool holds the gateway addresses too, so a denial written without
    /// care would take the resolver and the egress proxy with it. Both are
    /// reached on the host, which is a different hook.
    #[test]
    fn the_pool_denial_leaves_the_host_services_alone() {
        let open = render(&[sandbox(Mode::Open)]);
        assert!(open.contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 udp dport {DNS_PORT} accept"
        )));
        // Egress itself is untouched: everything outside the pool is accepted
        // and translated.
        assert!(open.contains("allow ip saddr 10.99.0.6 accept"));
        assert!(open.contains("ip daddr != 10.99.0.0/16 masquerade"));

        // Every mode denies the pool, and the proxy stays reachable.
        let mut allowlist = sandbox(Mode::Allowlist);
        allowlist.allow_cidrs = vec!["10.0.0.0/8".into()];
        let allowlist = render(&[allowlist]);
        assert!(allowlist.contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 tcp dport {PROXY_PORT} accept"
        )));
        let pool = "allow ip saddr 10.99.0.6 ip daddr 10.99.0.0/16 drop";
        assert!(
            allowlist.find(pool) < allowlist.find("ip daddr 10.0.0.0/8 accept"),
            "an allowance spanning the pool reaches no sandbox:\n{allowlist}"
        );
        assert!(render(&[sandbox(Mode::None)]).contains(pool));
    }

    /// Every pool-wide rule names the pool the fleet was given, not the
    /// default one.
    #[test]
    fn a_custom_pool_is_the_one_every_rule_names() {
        let pool = crate::ipam::AddressPool::new("100.64.0.0/16", "fd00:b070::/48", 1024).unwrap();
        let open = render(&[SandboxRules {
            pool,
            ..sandbox(Mode::Open)
        }]);
        assert!(open.contains("allow ip saddr 10.99.0.6 ip daddr 100.64.0.0/16 drop"));
        assert!(open.contains("ip daddr != 100.64.0.0/16 masquerade"));
        assert!(open.contains("ip6 daddr fd00:b070::/48 drop"));
        assert!(open.contains("ip6 daddr != fd00:b070::/48 masquerade"));
        assert!(!open.contains("10.99.0.0/16"));
        assert!(!open.contains("fd99:b070::/48"));
    }

    /// The rules above are only as good as the routes: the orchestrator's API
    /// creates, deletes and execs into every sandbox in the fleet, and a node's
    /// edge router proxies into any of its sandboxes' published ports for
    /// whoever asks. A sandbox that can reach either reaches other sandboxes
    /// without a packet ever being matched against a rule about them.
    #[test]
    fn the_control_plane_is_denied_to_every_sandbox() {
        let orchestrator = IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4));
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let mut s = sandbox(mode);
            s.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10)]);
            let ruleset = render_with(&[s], &[orchestrator], DropLog::Off);

            let deny = "sandbox ip daddr 172.18.0.4 drop";
            assert!(
                ruleset.contains(deny),
                "{mode:?} must deny the control plane"
            );
            // Before the established accept, or a connection open when the
            // policy changed would outlive it.
            assert!(
                ruleset.find(deny) < ruleset.find("sandbox ct state established,related accept"),
                "{mode:?}: the denial must precede the conntrack accept"
            );
        }
        // On the destination only: traffic *from* one of these addresses is how
        // a node's edge reaches a guest port.
        assert!(
            !render_with(&[sandbox(Mode::Open)], &[orchestrator], DropLog::Off)
                .contains("sandbox ip saddr 172.18.0.4")
        );
        // And a node with none named renders none.
        assert!(!render(&[sandbox(Mode::Open)]).contains("172.18.0.4"));
    }

    /// The matcher is family-specific, so an address of either family has to
    /// render its own. A v6 control plane used to be discarded before it got
    /// here, which denied it to nobody.
    #[test]
    fn a_control_plane_is_denied_whichever_family_it_has() {
        let v6: IpAddr = "2001:db8::4".parse().unwrap();
        let ruleset = render_with(&[sandbox(Mode::Open)], &[v6], DropLog::Off);
        assert!(
            ruleset.contains("sandbox ip6 daddr 2001:db8::4 drop"),
            "a v6 control plane must be denied with a v6 matcher:\n{ruleset}"
        );
        // Never the v4 matcher, which nft would refuse to load.
        assert!(!ruleset.contains("ip daddr 2001:db8::4"));

        // Both families at once, which is what a dual-stack control plane
        // resolves to.
        let both = render_with(
            &[sandbox(Mode::Open)],
            &[IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4)), v6],
            DropLog::Off,
        );
        assert!(both.contains("sandbox ip daddr 172.18.0.4 drop"));
        assert!(both.contains("sandbox ip6 daddr 2001:db8::4 drop"));
    }

    /// Anti-spoofing is per tap and per address in both families. A blanket
    /// `ip6 saddr` return would let a guest forge any v6 source, which is
    /// what every address-based rule below trusts it cannot do.
    #[test]
    fn antispoof_binds_each_tap_to_its_own_address_in_both_families() {
        let ruleset = render(&[sandbox(Mode::Open)]);
        let returns: Vec<&str> = ruleset
            .lines()
            .filter(|line| line.contains("antispoof") && line.contains("return"))
            .collect();
        assert_eq!(
            returns.len(),
            3,
            "v4, v6 and neighbour discovery:\n{ruleset}"
        );
        assert!(
            returns
                .iter()
                .any(|l| l.contains("ip saddr 10.99.0.6 return"))
        );
        assert!(
            returns
                .iter()
                .any(|l| l.contains("ip6 saddr fd99:b070:0:1::2 return"))
        );
        // The one link-local allowance is narrowed to discovery, not traffic.
        let nd = returns
            .iter()
            .find(|l| l.contains("fe80::/10"))
            .expect("neighbour discovery must be allowed");
        assert!(
            nd.contains("icmpv6 type"),
            "link-local must be ND-only: {nd}"
        );
        assert!(!nd.contains("return\n") || nd.contains("nd-neighbor-solicit"));
        // And nothing returns on a bare family match.
        assert!(
            !returns
                .iter()
                .any(|l| l.trim().ends_with("ip6 saddr return"))
        );
        assert!(ruleset.contains(&format!(
            "antispoof iifname \"{TAP_PREFIX}*\" counter log prefix \"burrow-spoof \" level warn drop"
        )));
    }

    /// IPv6 egress follows the same policy as IPv4, mode for mode. Open
    /// reaches the internet, the other two reach nothing, and the chain's
    /// closing drop is what enforces the latter.
    #[test]
    fn ipv6_egress_follows_the_same_mode_as_ipv4() {
        let accept = "allow ip6 saddr fd99:b070:0:1::2 accept";
        for mode in [Mode::None, Mode::Allowlist] {
            let ruleset = render(&[sandbox(mode)]);
            assert!(
                !ruleset.contains(accept),
                "{mode:?} must not accept guest v6:\n{ruleset}"
            );
        }
        let open = render(&[sandbox(Mode::Open)]);
        assert!(open.contains(accept), "open must accept guest v6:\n{open}");
        // And the fleet is not the internet: the pool is dropped first, so an
        // open sandbox reaches out and never sideways.
        let pool = "allow ip6 saddr fd99:b070:0:1::2 ip6 daddr fd99:b070::/48 drop";
        assert!(open.contains(pool), "{open}");
        assert!(
            open.find(pool) < open.find(accept),
            "the pool drop must precede the accept, or neighbours are reachable"
        );
    }

    /// Link-local is denied in every mode, the v6 counterpart of the metadata
    /// denial: it is where a v6 metadata service lives.
    #[test]
    fn ipv6_link_local_is_denied_in_every_mode() {
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let ruleset = render(&[sandbox(mode)]);
            let deny = "sandbox ip6 saddr fd99:b070:0:1::2 ip6 daddr fe80::/10 drop";
            assert!(ruleset.contains(deny), "{mode:?}:\n{ruleset}");
            // Ahead of the conntrack accept, like every other denial.
            assert!(
                ruleset.find(deny) < ruleset.find("sandbox ct state established,related accept")
            );
            // Discovery to the host still has to work, or the link is dead.
            assert!(ruleset.contains("tohost icmpv6 type"));
            assert!(ruleset.contains("nd-neighbor-solicit"));
        }
    }

    /// Allowlist mode redirects v6 web traffic to the proxy exactly as it does
    /// v4, and only open mode masquerades. nftables has no dual-family nat, so
    /// these live in their own table and the two must not drift apart.
    #[test]
    fn the_ipv6_nat_table_mirrors_the_ipv4_one() {
        let allowlist = render(&[sandbox(Mode::Allowlist)]);
        assert!(allowlist.contains(&format!(
            "ip6 burrow_nat6 prerouting ip6 saddr fd99:b070:0:1::2 tcp dport {{ 80, 443 }} redirect to :{PROXY_PORT}"
        )));
        assert!(!allowlist.contains("burrow_nat6 postrouting ip6 saddr fd99:b070:0:1::2"));
        // The redirect lands on the input hook, so the accept has to exist in
        // the same family or every redirected v6 connection hits the drop.
        assert!(allowlist.contains(&format!(
            "tohost ip6 saddr fd99:b070:0:1::2 ip6 daddr fd99:b070:0:1::1 tcp dport {PROXY_PORT} accept"
        )));
        assert!(!render(&[sandbox(Mode::Open)]).contains(&format!(
            "tohost ip6 saddr fd99:b070:0:1::2 ip6 daddr fd99:b070:0:1::1 tcp dport {PROXY_PORT}"
        )));

        let open = render(&[sandbox(Mode::Open)]);
        assert!(open.contains("ip6 burrow_nat6 postrouting ip6 saddr fd99:b070:0:1::2 ip6 daddr != fd99:b070::/48 masquerade"));
        assert!(!render(&[sandbox(Mode::None)]).contains("burrow_nat6 prerouting ip6 saddr fd99"));
    }

    /// The resolver answers a `none` sandbox's private network names and
    /// forwards nothing for it, so it is the one thing that sandbox reaches.
    #[test]
    fn a_networkless_sandbox_reaches_only_the_resolver() {
        let ruleset = render(&[sandbox(Mode::None)]);
        let accepts: Vec<&str> = ruleset
            .lines()
            .filter(|line| line.contains("saddr 10.99.0.6 ") && line.ends_with(" accept"))
            .collect();
        assert_eq!(
            accepts,
            [format!(
                "add rule inet burrow tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 udp dport {DNS_PORT} accept"
            )]
        );
    }

    /// The resolver binds UDP and nothing else, so a TCP/53 accept is a hole
    /// pointed at a port with no listener behind it.
    #[test]
    fn the_resolver_is_reachable_over_udp_only() {
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let ruleset = render(&[sandbox(mode)]);
            assert!(
                !ruleset.contains(&format!("tcp dport {DNS_PORT}")),
                "{mode:?} opens TCP/53, which nothing on the host answers"
            );
        }
        assert!(render(&[sandbox(Mode::Allowlist)]).contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 udp dport {DNS_PORT} accept"
        )));
    }

    #[test]
    fn none_mode_grants_nothing() {
        let ruleset = render(&[sandbox(Mode::None)]);
        assert!(!ruleset.contains("10.99.0.6 accept"));
        assert!(!ruleset.contains("masquerade"));
    }

    #[test]
    fn peers_are_allowed_independently_of_egress_mode() {
        let mut s = sandbox(Mode::None);
        s.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10)]);
        let ruleset = render(&[s]);
        assert!(ruleset.contains("ip saddr 10.99.0.6 ip daddr 10.99.0.10 tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept"));
    }

    /// A cut peer flow is dropped ahead of the established accept, so its
    /// entry outranks the replies it would otherwise let through.
    #[test]
    fn a_cut_flow_is_dropped_ahead_of_the_established_accept() {
        let mut s = sandbox(Mode::None);
        s.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10)]);
        let ruleset = render(&[s]);
        let cut = ruleset
            .find("sandbox ct mark & 0x20000000 == 0x20000000 drop")
            .unwrap();
        let established = ruleset
            .find("sandbox ct state established,related accept")
            .unwrap();
        assert!(cut < established);
    }

    /// A tracked flow is judged by the direction and port it was opened on,
    /// which `conntrack -L` lists first.
    #[test]
    fn a_tracked_flow_is_judged_by_how_it_was_opened() {
        let tcp = TrackedFlow::parse(
            "tcp      6 431999 ESTABLISHED src=10.99.4.2 dst=10.99.0.6 sport=48430 dport=9090 \
             src=10.99.0.6 dst=10.99.4.2 sport=9090 dport=48430 [ASSURED] mark=0 use=1",
        )
        .unwrap();
        assert_eq!(tcp.ports, Some(("48430", "9090")));
        let cut = TrackedFlow::parse(
            "udp      17 119 src=10.99.4.6 dst=10.99.4.2 sport=9999 dport=41001 \
             src=10.99.4.2 dst=10.99.4.6 sport=41001 dport=9999 [ASSURED] mark=1610612736 use=1",
        )
        .unwrap();
        assert_eq!(cut.mark, PEER_FLOW_MARK | CUT_FLOW_MARK);
        assert!(!tcp.is_admitted_by(&Reach::Ports(vec![8080])));
        assert!(tcp.is_admitted_by(&Reach::Ports(vec![8080, 9090])));
        assert!(tcp.is_admitted_by(&Reach::Open));
        assert!(!tcp.is_admitted_by(&Reach::Closed));

        let echo = TrackedFlow::parse(
            "icmp     1 29 src=10.99.4.2 dst=10.99.0.6 type=8 code=0 id=7 \
             src=10.99.0.6 dst=10.99.4.2 type=0 code=0 id=7 mark=0 use=1",
        )
        .unwrap();
        assert_eq!((echo.ports, echo.mark), (None, 0));
        assert!(!echo.is_admitted_by(&Reach::Ports(vec![8080])));
        assert!(echo.is_admitted_by(&Reach::Open));
        assert_eq!(TrackedFlow::parse(""), None);
    }

    /// Each direction renders what the memberships admit: every flow, the
    /// accepted ports over both transports, or no accept at all.
    #[test]
    fn peer_accepts_follow_what_the_memberships_admit() {
        let mut s = sandbox(Mode::Allowlist);
        s.peers = vec![
            Peering {
                address: Ipv4Addr::new(10, 99, 0, 10),
                outbound: Reach::Ports(vec![80, 8080]),
                inbound: Reach::Closed,
            },
            Peering {
                address: Ipv4Addr::new(10, 99, 4, 6),
                outbound: Reach::Closed,
                inbound: Reach::Ports(vec![5432]),
            },
        ];
        let ruleset = render(&[s]);
        let peer_rules: Vec<&str> = ruleset
            .lines()
            .filter(|line| line.contains("allow ip saddr") && line.contains("ip daddr 10.99."))
            .filter(|line| !line.contains("10.99.0.0/16"))
            .collect();
        assert_eq!(
            peer_rules,
            [
                "add rule inet burrow allow ip saddr 10.99.0.6 ip daddr 10.99.0.10 tcp dport { 80, 8080 } tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept",
                "add rule inet burrow allow ip saddr 10.99.0.6 ip daddr 10.99.0.10 udp dport { 80, 8080 } ct mark set 0x40000000 accept",
                "add rule inet burrow allow ip saddr 10.99.4.6 ip daddr 10.99.0.6 tcp dport { 5432 } tcp flags & (syn | ack) == syn ct mark set 0x40000000 accept",
                "add rule inet burrow allow ip saddr 10.99.4.6 ip daddr 10.99.0.6 udp dport { 5432 } ct mark set 0x40000000 accept",
            ]
        );
        // Both are exempt from the redirect, so the firewall refuses what
        // they do not admit rather than the proxy.
        assert!(
            ruleset.contains(
                "prerouting ip saddr 10.99.0.6 ip daddr { 10.99.0.10, 10.99.4.6 } accept"
            )
        );
        let pool = ruleset
            .find("allow ip saddr 10.99.0.6 ip daddr 10.99.0.0/16 drop")
            .unwrap();
        assert!(
            ruleset
                .find("dport { 5432 } ct mark set 0x40000000 accept")
                .unwrap()
                < pool
        );
    }

    #[test]
    fn published_ports_are_dnatted_and_accepted() {
        let mut s = sandbox(Mode::Open);
        s.ports = vec![PortMap {
            host_port: 18080,
            guest_port: 8000,
            protocol: Protocol::Tcp,
        }];
        let ruleset = render(&[s]);
        assert!(ruleset.contains("tcp dport 18080 dnat to 10.99.0.6:8000"));
        assert!(ruleset.contains("ip daddr 10.99.0.6 tcp dport 8000 accept"));
    }

    /// A UDP mapping is the same two rules with the other keyword. Getting
    /// the protocol from the mapping is what keeps the DNAT and the accept
    /// from ever disagreeing about which one a port carries.
    #[test]
    fn a_udp_mapping_renders_udp_rules_and_no_tcp_ones() {
        let mut s = sandbox(Mode::Open);
        s.ports = vec![PortMap {
            host_port: 18080,
            guest_port: 5353,
            protocol: Protocol::Udp,
        }];
        let ruleset = render(&[s]);
        assert!(ruleset.contains("udp dport 18080 dnat to 10.99.0.6:5353"));
        assert!(ruleset.contains("ip daddr 10.99.0.6 udp dport 5353 accept"));
        assert!(!ruleset.contains("tcp dport 18080"));
        assert!(!ruleset.contains("tcp dport 5353"));
    }

    /// A published port is a door from outside. Matching on destination port
    /// alone would also open it to every other sandbox on the node, which can
    /// reach its own gateway address and be translated straight into a
    /// neighbour's service.
    #[test]
    fn a_published_port_is_not_reachable_from_another_sandbox_or_the_mesh() {
        let mut s = sandbox(Mode::Open);
        s.ports = vec![PortMap {
            host_port: 18080,
            guest_port: 8000,
            protocol: Protocol::Tcp,
        }];
        let ruleset = render(&[s]);

        let guard = format!("iifname != \"{TAP_PREFIX}*\" iifname != \"{MESH_INTERFACE}\"");
        assert!(
            ruleset.contains(&format!("prerouting {guard} tcp dport 18080 dnat")),
            "the dnat must exclude sandbox and mesh traffic:\n{ruleset}"
        );
        assert!(
            ruleset.contains(&format!(
                "allow {guard} ip daddr 10.99.0.6 tcp dport 8000 accept"
            )),
            "the forward accept must not grant sandbox-to-sandbox access:\n{ruleset}"
        );
    }

    /// `nft -f -` reads a script line by line, so a caller-supplied string
    /// reaching it verbatim is arbitrary rule injection, including rules that
    /// undo the isolation of every other sandbox on the node.
    #[test]
    fn a_cidr_carrying_nft_commands_is_refused_outright() {
        let mut s = sandbox(Mode::Allowlist);
        s.allow_cidrs = vec![
            "0.0.0.0/0 accept\nadd rule inet burrow sandbox accept\n# ".into(),
            "10.77.0.0/16".into(),
        ];
        let rules = render(&[s]);

        assert!(!rules.contains("add rule inet burrow sandbox accept"));
        // Fail closed for the whole record: the entry that parsed is dropped
        // too rather than half-applying a policy the caller did not write.
        assert!(!rules.contains("ip daddr 10.77.0.0/16"));
        // And the ruleset is still a ruleset: one bad record must not stop the
        // rest of the node being rendered.
        assert!(rules.contains("add rule inet burrow sandbox drop"));
    }

    #[test]
    fn malformed_cidrs_and_out_of_range_ports_are_rejected() {
        for bad in [
            "",
            "   ",
            "10.77.0.0/33",
            "10.77.0.0/+8",
            "10.77.0.0/",
            "10.77.0.0/16/8",
            "not-an-address",
            "10.77.0.0/16 accept",
            "::1/129",
            "fe80::1%eth0/64",
            "2001:db8::/32\nadd rule inet burrow sandbox accept",
        ] {
            assert!(parse_cidr(bad).is_none(), "{bad:?} must not parse");
        }
        assert_eq!(
            parse_cidr("10.77.0.0/16"),
            Some(Cidr {
                addr: IpAddr::V4(Ipv4Addr::new(10, 77, 0, 0)),
                prefix: 16
            })
        );
        // Either family: a denial may name v6 ranges, and a bare v6 address
        // is a /128.
        assert_eq!(
            parse_cidr("2001:db8::/32"),
            Some(Cidr {
                addr: "2001:db8::".parse().unwrap(),
                prefix: 32
            })
        );
        assert_eq!(parse_cidr("2001:db8::1").map(|c| c.prefix), Some(128));
        // A bare address is the /32 the operator meant.
        assert_eq!(parse_cidr("10.77.0.1").map(|c| c.prefix), Some(32));

        // A port outside the 16-bit range would abort the transaction, which
        // re-renders every sandbox on the node: one bad record must not be
        // able to freeze the whole ruleset.
        let mut s = sandbox(Mode::Allowlist);
        s.allow_cidrs = vec!["10.77.0.0/16".into()];
        s.allow_ports = vec![70_000];
        let rules = render(&[s]);
        assert!(!rules.contains("70000"));
        assert!(!rules.contains("ip daddr 10.77.0.0/16"));
    }

    /// One malformed record must not cost every *other* sandbox its rules,
    /// since the whole node is rendered into one transactional script.
    #[test]
    fn a_bad_record_does_not_poison_another_sandboxs_rules() {
        let mut bad = sandbox(Mode::Open);
        bad.sandbox_id = "sbx_bad".into();
        bad.tap = "bt1".into();
        bad.allow_cidrs = vec!["whatever\n".into()];
        let mut good = sandbox(Mode::Open);
        good.sandbox_id = "sbx_good".into();
        good.tap = "bt2".into();
        good.guest_ip = Ipv4Addr::new(10, 99, 0, 10);
        good.allow_cidrs = vec!["10.77.0.0/16".into()];

        let rules = render(&[bad, good]);
        assert!(rules.contains("ip saddr 10.99.0.10 ip daddr 10.77.0.0/16 accept"));
        assert!(!rules.contains("whatever"));
        // Every line is a single nft command; nothing the caller wrote can add
        // one of its own.
        assert!(rules.lines().all(|line| {
            line.is_empty()
                || line.starts_with("add ")
                || line.starts_with("flush ")
                || line.starts_with('#')
        }));
    }

    /// A live policy update re-renders the whole node and the script starts
    /// with a flush, so the previous policy's allowances are gone rather than
    /// layered under the new ones.
    #[test]
    fn re_rendering_replaces_the_previous_policy() {
        let mut before = sandbox(Mode::Open);
        before.allow_cidrs = vec!["10.77.0.0/16".into()];
        let before = render(&[before]);
        assert!(before.contains("ip daddr 10.77.0.0/16 accept"));
        assert!(before.contains("allow ip saddr 10.99.0.6 accept"));

        let mut after = sandbox(Mode::None);
        after.deny_cidrs = vec!["10.77.0.0/16".into()];
        let after = render(&[after]);

        assert!(after.contains("flush table inet burrow"));
        assert!(!after.contains("ip daddr 10.77.0.0/16 accept"));
        assert!(!after.contains("allow ip saddr 10.99.0.6 accept"));
        assert!(after.contains("ip daddr 10.77.0.0/16 drop"));
    }

    #[test]
    fn render_is_idempotent_for_the_same_input() {
        let s = sandbox(Mode::Open);
        assert_eq!(render(std::slice::from_ref(&s)), render(&[s]));
    }

    /// A peer is not the internet. Redirecting peer traffic into the egress
    /// proxy would have it denied for not being an allowlisted domain, which
    /// makes private networks silently useless in allowlist mode.
    #[test]
    fn peer_traffic_is_exempt_from_the_egress_redirect() {
        let mut s = sandbox(Mode::Allowlist);
        s.peers =
            crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10), Ipv4Addr::new(10, 99, 4, 6)]);
        let rules = render(&[s]);

        let exempt = "prerouting ip saddr 10.99.0.6 ip daddr { 10.99.0.10, 10.99.4.6 } accept";
        assert!(rules.contains(exempt), "missing peer exemption:\n{rules}");

        // And it must come first, or the redirect wins.
        let redirect = "prerouting ip saddr 10.99.0.6 tcp dport { 80, 443 } redirect";
        assert!(
            rules.find(exempt) < rules.find(redirect),
            "the exemption must precede the redirect"
        );
    }

    #[test]
    fn a_sandbox_with_no_peers_gets_no_exemption_rule() {
        let rules = render(&[sandbox(Mode::Allowlist)]);
        assert!(!rules.contains("ip daddr {  } accept"));
        assert!(!rules.contains("prerouting ip saddr 10.99.0.6 ip daddr"));
    }

    /// A CIDR allowance is a hole at the IP layer, bypassing the proxy. Naming
    /// ports must narrow it, or `allow_ports` is a field that looks like a
    /// restriction and enforces nothing.
    #[test]
    fn named_ports_narrow_a_cidr_allowance() {
        let mut s = sandbox(Mode::Allowlist);
        s.allow_cidrs = vec!["10.77.0.0/16".into()];
        s.allow_ports = vec![5432, 6379];
        let rules = render(&[s]);

        assert!(
            rules.contains("ip daddr 10.77.0.0/16 tcp dport { 5432, 6379 } accept"),
            "tcp should be limited to the named ports:\n{rules}"
        );
        assert!(rules.contains("ip daddr 10.77.0.0/16 udp dport { 5432, 6379 } accept"));
        // The unrestricted form must not also be emitted, or it would swallow
        // the narrower one.
        assert!(
            !rules.contains("ip daddr 10.77.0.0/16 accept"),
            "the any-port rule must not survive alongside the narrowed one"
        );
    }

    #[test]
    fn a_cidr_without_named_ports_stays_unrestricted() {
        let mut s = sandbox(Mode::Allowlist);
        s.allow_cidrs = vec!["10.77.0.0/16".into()];
        let rules = render(&[s]);
        assert!(rules.contains("ip daddr 10.77.0.0/16 accept"));
        // Scoped to the CIDR rule: the ruleset legitimately has other dport
        // rules for DNS and the proxy.
        assert!(!rules.contains("ip daddr 10.77.0.0/16 tcp dport"));
    }

    /// A denial is worth nothing unless it outranks every allowance, since
    /// nftables stops at the first terminating verdict.
    #[test]
    fn a_denied_range_is_dropped_before_any_allowance() {
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let mut s = sandbox(mode);
            s.deny_cidrs = vec!["169.254.169.254/32".into(), "10.77.0.0/16".into()];
            s.allow_cidrs = vec!["10.77.0.0/16".into()];
            s.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10)]);
            let rules = render(&[s]);

            let deny = "sandbox ip saddr 10.99.0.6 ip daddr 10.77.0.0/16 drop";
            assert!(rules.contains(deny), "{mode:?} must render the denial");
            assert!(rules.contains("sandbox ip saddr 10.99.0.6 ip daddr 169.254.169.254/32 drop"));

            // Every accept for this sandbox must come after it: the
            // allowance, the peer, and open mode's blanket egress.
            for accept in rules
                .lines()
                .filter(|line| line.contains("ip saddr 10.99.0.6") && line.ends_with("accept"))
            {
                assert!(
                    rules.find(deny) < rules.find(accept),
                    "{mode:?}: {accept:?} precedes the denial"
                );
            }
        }
    }

    /// Dropping an unparseable denial would grant exactly the access the
    /// operator asked to withhold, so the sandbox loses its egress instead.
    #[test]
    fn a_malformed_denial_costs_the_sandbox_its_egress() {
        let mut s = sandbox(Mode::Open);
        s.deny_cidrs = vec!["10.77.0.0/16\nadd rule inet burrow sandbox accept".into()];
        s.allow_cidrs = vec!["10.77.0.0/16".into()];
        let rules = render(&[s]);

        assert!(!rules.contains("add rule inet burrow sandbox accept"));
        assert!(rules.contains("sandbox ip saddr 10.99.0.6 drop"));
        assert!(!rules.contains("ip saddr 10.99.0.6 accept"));
        assert!(!rules.contains("ip daddr 10.77.0.0/16 accept"));
        // The rest of the node still renders.
        assert!(rules.contains("add rule inet burrow sandbox drop"));
    }

    /// A counter name is built from the address burrow assigned, so nothing a
    /// caller wrote can reach the script, and it round-trips, which is what
    /// lets a reading be attributed back to a sandbox.
    #[test]
    fn counter_names_come_from_the_assigned_address_and_round_trip() {
        let (rx, tx) = counter_names(Ipv4Addr::new(10, 99, 4, 6));
        assert_eq!((rx.as_str(), tx.as_str()), ("rx_10_99_4_6", "tx_10_99_4_6"));
        assert_eq!(
            parse_counter_name(&rx),
            Some((Ipv4Addr::new(10, 99, 4, 6), true))
        );
        assert_eq!(
            parse_counter_name(&tx),
            Some((Ipv4Addr::new(10, 99, 4, 6), false))
        );

        // Every address renders as digits and underscores and nothing else, so
        // no address can produce a name carrying nft syntax.
        for octet in [0u8, 1, 127, 255] {
            let (rx, _) = counter_names(Ipv4Addr::new(octet, octet, octet, octet));
            assert!(
                rx.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "{rx:?} must be a bare identifier"
            );
        }

        // Anything that is not one of burrow's own counters is not attributed
        // to a sandbox rather than guessed at.
        for bad in [
            "rx_",
            "counter",
            "rx_10_99_4",
            "rx_10_99_4_6_7",
            "rx_10_99_4_300",
            "zz_10_99_4_6",
            "rx_a_b_c_d",
        ] {
            assert!(parse_counter_name(bad).is_none(), "{bad:?}");
        }
    }

    /// The sandbox id never reaches a counter name: it is a caller-influenced
    /// string, and this table is rendered into the same `nft -f -` script as
    /// the policy rules. The one place an id appears, the comment above a
    /// sandbox's rules, carries only the id charset.
    #[test]
    fn a_sandbox_id_is_never_rendered_into_a_counter() {
        let mut s = sandbox(Mode::Open);
        s.sandbox_id = "sbx_evil\nadd rule inet burrow sandbox accept".into();
        let rules = render(&[s]);
        assert!(!rules.contains("add rule inet burrow sandbox accept"));
        assert!(rules.contains("# sandbox sbx_evil?add"));
        assert!(rules.contains("add counter inet burrow_meter rx_10_99_0_6"));
        assert!(rules.contains("counter name \"tx_10_99_0_6\""));
    }

    /// Allowlist egress terminates at the proxy on the host, which never
    /// crosses the forward hook, so counting there would report zero for every
    /// sandbox that is actually using its allowlist.
    #[test]
    fn traffic_is_counted_on_both_of_the_taps_directions() {
        let rules = render(&[sandbox(Mode::Allowlist)]);
        assert!(rules.contains("hook prerouting priority -300"));
        assert!(rules.contains("hook postrouting priority -300"));
        assert!(rules.contains("meter tx iifname \"bt1\" counter name \"tx_10_99_0_6\""));
        assert!(rules.contains("meter rx oifname \"bt1\" counter name \"rx_10_99_0_6\""));
    }

    /// Counters go with the rest of a sandbox's rules: the whole table is
    /// flushed and rebuilt from whoever is still running.
    #[test]
    fn a_departed_sandbox_leaves_no_counter_behind() {
        let mut gone = sandbox(Mode::Open);
        gone.guest_ip = Ipv4Addr::new(10, 99, 0, 10);
        assert!(render(&[gone]).contains("rx_10_99_0_10"));

        let after = render(&[sandbox(Mode::Open)]);
        assert!(after.contains("flush table inet burrow_meter"));
        assert!(!after.contains("10_99_0_10"));
    }

    /// A create adds its own counters to the table rather than rebuilding it,
    /// so the others' counts carry on and nothing is read back first. Its
    /// policy is the full render's.
    #[test]
    fn an_added_sandbox_is_counted_without_resetting_the_others() {
        let mut other = sandbox(Mode::Open);
        other.guest_ip = Ipv4Addr::new(10, 99, 0, 10);
        other.tap = "bt2".into();
        let added = sandbox(Mode::Open);
        let all = [other, added.clone()];
        let adding = render_adding(&all, &[], Some(&added), DropLog::Off);
        assert!(!adding.contains("flush table inet burrow_meter"));
        assert!(adding.contains("add counter inet burrow_meter rx_10_99_0_6"));
        assert!(adding.contains("meter tx iifname \"bt1\" counter name \"tx_10_99_0_6\""));
        assert!(!adding.contains("10_99_0_10"));
        let policy = |rules: &str| {
            rules
                .lines()
                .filter(|line| !line.contains("burrow_meter"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(policy(&adding), policy(&render(&all)));
    }

    /// A denial rendered after the `established` accept applies only to
    /// connections that are not already open, so the sandbox keeps whatever it
    /// had until the entry idles out. Every unconditional drop must precede
    /// the accept.
    #[test]
    fn every_denial_precedes_the_established_accept() {
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let mut s = sandbox(mode);
            s.deny_cidrs = vec!["10.77.0.0/16".into()];
            s.allow_cidrs = vec!["10.88.0.0/16".into()];
            s.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10)]);
            let rules = render_with(
                &[s],
                &[IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4))],
                DropLog::Off,
            );

            let established = rules
                .find("sandbox ct state established,related accept")
                .expect("the chain must accept return traffic");
            for deny in [
                "sandbox ip daddr 172.18.0.4 drop",
                "sandbox ip saddr 10.99.0.6 ip daddr 169.254.0.0/16 drop",
                "sandbox ip saddr 10.99.0.6 ip daddr 10.77.0.0/16 drop",
            ] {
                let at = rules
                    .find(deny)
                    .unwrap_or_else(|| panic!("{mode:?} must render {deny}:\n{rules}"));
                assert!(
                    at < established,
                    "{mode:?}: {deny} must precede the established accept"
                );
            }
        }
    }

    /// The blanket drop a malformed `deny_cidrs` earns is a denial like any
    /// other, so it too outranks the established accept, and the sandbox's
    /// allowances are not rendered at all.
    #[test]
    fn a_malformed_denial_drops_ahead_of_the_established_accept() {
        let mut s = sandbox(Mode::Open);
        s.deny_cidrs = vec!["nonsense\n".into()];
        s.allow_cidrs = vec!["10.77.0.0/16".into()];
        s.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10)]);
        let rules = render(&[s]);

        let drop = rules
            .find("sandbox ip saddr 10.99.0.6 drop")
            .expect("a malformed denial must cost the sandbox its egress");
        let established = rules
            .find("sandbox ct state established,related accept")
            .expect("the chain must accept return traffic");
        assert!(drop < established);
        // Nothing of this sandbox's policy is rendered at all, so no accept
        // survives to be reached by a conntrack entry.
        assert!(!rules.contains("ip saddr 10.99.0.6 ip daddr 10.99.0.10 "));
        assert!(!rules.contains("ip daddr 10.77.0.0/16 accept"));
    }

    /// Everything not explicitly permitted falls to the chain's drop, which is
    /// what rejects arbitrary TCP.
    #[test]
    fn arbitrary_traffic_falls_to_the_drop() {
        let rules = render(&[sandbox(Mode::Allowlist)]);
        let sandbox_chain = rules
            .lines()
            .filter(|line| line.contains("burrow sandbox"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            sandbox_chain.trim_end().ends_with("drop"),
            "the sandbox chain must end in a drop:\n{sandbox_chain}"
        );
    }

    fn smtp() -> Vec<PortDenial> {
        vec![
            PortDenial {
                protocol: Some(Protocol::Tcp),
                first: 25,
                ..Default::default()
            },
            PortDenial {
                protocol: Some(Protocol::Tcp),
                first: 465,
                last: 587,
                ..Default::default()
            },
        ]
    }

    /// Where each line sits relative to the chain's established accept.
    fn before_established(ruleset: &str, needle: &str) -> bool {
        let established = ruleset
            .find("sandbox ct state established,related accept")
            .unwrap();
        ruleset.find(needle).is_some_and(|at| at < established)
    }

    #[test]
    fn denied_ports_are_dropped_ahead_of_every_accept_in_open_mode() {
        let mut s = sandbox(Mode::Open);
        s.deny_ports = smtp();
        let ruleset = render(&[s]);
        for line in [
            "add rule inet burrow sandbox ip saddr 10.99.0.6 ct direction original tcp dport 25 drop",
            "add rule inet burrow sandbox ip saddr 10.99.0.6 ct state invalid,untracked tcp dport 25 drop",
            "add rule inet burrow sandbox ip6 saddr fd99:b070:0:1::2 ct direction original tcp dport 25 drop",
            "add rule inet burrow sandbox ip saddr 10.99.0.6 ct direction original tcp dport 465-587 drop",
            "add rule inet burrow sandbox ip6 saddr fd99:b070:0:1::2 ct direction original tcp dport 465-587 drop",
        ] {
            assert!(ruleset.contains(line), "missing {line}:\n{ruleset}");
            // Ahead of the established accept, so a connection opened before
            // the denial does not ride its conntrack entry past it.
            assert!(before_established(&ruleset, line), "{line}");
        }
        // TCP only: nothing was said about UDP.
        assert!(!ruleset.contains("udp dport 25"));
        // And the rest of open mode is as it was.
        assert!(ruleset.contains("allow ip saddr 10.99.0.6 accept"));
        assert!(ruleset.contains("allow ip6 saddr fd99:b070:0:1::2 accept"));
    }

    #[test]
    fn denied_ports_are_dropped_in_allowlist_mode_too() {
        let mut s = sandbox(Mode::Allowlist);
        s.allow_cidrs = vec!["10.2.0.0/16".into()];
        s.deny_ports = vec![PortDenial {
            protocol: None,
            first: 5432,
            cidrs: vec!["10.2.0.0/16".into(), "2001:db8::/32".into()],
            ..Default::default()
        }];
        let ruleset = render(&[s]);
        for line in [
            "sandbox ip saddr 10.99.0.6 ip daddr { 10.2.0.0/16 } ct direction original tcp dport 5432 drop",
            "sandbox ip saddr 10.99.0.6 ip daddr { 10.2.0.0/16 } ct direction original udp dport 5432 drop",
            "sandbox ip6 saddr fd99:b070:0:1::2 ip6 daddr { 2001:db8::/32 } ct direction original tcp dport 5432 drop",
            "sandbox ip6 saddr fd99:b070:0:1::2 ip6 daddr { 2001:db8::/32 } ct state invalid,untracked udp dport 5432 drop",
        ] {
            assert!(ruleset.contains(line), "missing {line}:\n{ruleset}");
            assert!(before_established(&ruleset, line), "{line}");
        }
        // The denial is rendered before the allowance it carves out of.
        assert!(
            ruleset
                .find("ct direction original tcp dport 5432 drop")
                .unwrap()
                < ruleset.find("ip daddr 10.2.0.0/16 accept").unwrap()
        );
    }

    #[test]
    fn a_port_denial_scoped_to_one_family_leaves_the_other_alone() {
        let mut s = sandbox(Mode::Open);
        s.deny_ports = vec![PortDenial {
            protocol: Some(Protocol::Udp),
            first: 53,
            cidrs: vec!["10.0.0.0/8".into()],
            ..Default::default()
        }];
        let ruleset = render(&[s]);
        assert!(
            ruleset.contains("ip daddr { 10.0.0.0/8 } ct direction original udp dport 53 drop")
        );
        assert!(!ruleset.contains("ip6 saddr fd99:b070:0:1::2 ct direction original udp dport 53"));
    }

    #[test]
    fn a_malformed_port_denial_drops_the_sandbox_in_both_families() {
        let mut s = sandbox(Mode::Open);
        s.deny_ports = vec![PortDenial {
            first: 70000,
            ..Default::default()
        }];
        let ruleset = render(&[s]);
        assert!(ruleset.contains("add rule inet burrow sandbox ip saddr 10.99.0.6 drop"));
        assert!(ruleset.contains("add rule inet burrow sandbox ip6 saddr fd99:b070:0:1::2 drop"));
        assert!(!ruleset.contains("70000"));
        assert!(!ruleset.contains("allow ip saddr 10.99.0.6 accept"));
    }

    #[test]
    fn v6_denied_ranges_are_rendered_in_their_own_family() {
        let mut s = sandbox(Mode::Open);
        s.deny_cidrs = vec!["10.2.9.0/24".into(), "2001:db8::/32".into()];
        let ruleset = render(&[s]);
        let v4 = "sandbox ip saddr 10.99.0.6 ip daddr 10.2.9.0/24 drop";
        let v6 = "sandbox ip6 saddr fd99:b070:0:1::2 ip6 daddr 2001:db8::/32 drop";
        assert!(ruleset.contains(v4) && before_established(&ruleset, v4));
        assert!(ruleset.contains(v6) && before_established(&ruleset, v6));
        assert!(!ruleset.contains("ip daddr 2001:db8"));
    }

    #[test]
    fn ipv6_denied_removes_every_v6_path_in_every_mode() {
        for mode in [Mode::Open, Mode::Allowlist, Mode::None] {
            let mut s = sandbox(mode);
            s.is_ipv6_denied = true;
            let ruleset = render(&[s]);
            let drop = "add rule inet burrow sandbox ip6 saddr fd99:b070:0:1::2 drop";
            assert!(ruleset.contains(drop), "{mode:?}");
            assert!(before_established(&ruleset, drop), "{mode:?}");
            // No translation either way: not to the proxy, not off the node.
            assert!(
                !ruleset
                    .lines()
                    .any(|l| l.starts_with("add rule ip6 burrow_nat6")
                        && l.contains("fd99:b070:0:1::2")),
                "{mode:?}:\n{ruleset}"
            );
            assert!(!ruleset.contains("tohost ip6 saddr fd99:b070:0:1::2"));
            // The gateway link stays up: neighbour discovery and its antispoof
            // return are rendered as before.
            assert!(ruleset.contains("ip6 saddr fd99:b070:0:1::2 return"));
            assert!(ruleset.contains("nd-neighbor-solicit"));
            // And v4 is untouched.
            if mode == Mode::Open {
                assert!(ruleset.contains("allow ip saddr 10.99.0.6 accept"));
                assert!(ruleset.contains("ip saddr 10.99.0.6 ip daddr != 10.99.0.0/16 masquerade"));
            }
        }
    }

    #[test]
    fn ipv6_is_rendered_as_before_when_not_denied() {
        let open = render(&[sandbox(Mode::Open)]);
        assert!(open.contains("allow ip6 saddr fd99:b070:0:1::2 accept"));
        assert!(open.contains("ip6 saddr fd99:b070:0:1::2 ip6 daddr != fd99:b070::/48 masquerade"));
        assert!(!open.contains("sandbox ip6 saddr fd99:b070:0:1::2 drop"));
        let allow = render(&[sandbox(Mode::Allowlist)]);
        assert!(
            allow.contains("prerouting ip6 saddr fd99:b070:0:1::2 tcp dport { 80, 443 } redirect")
        );
        assert!(allow.contains("tohost ip6 saddr fd99:b070:0:1::2"));
    }

    #[test]
    fn a_port_denial_set_never_overlaps() {
        let cidrs: Vec<Cidr> = [
            "2001:db8::/32",
            "2001:db8:1::5/128",
            "10.0.0.0/8",
            "10.0.0.0/8",
            "10.1.0.0/16",
            "192.168.0.0/24",
        ]
        .iter()
        .map(|c| parse_cidr(c).unwrap())
        .collect();
        let kept: Vec<String> = disjoint(&cidrs).iter().map(Cidr::to_string).collect();
        assert_eq!(kept, ["2001:db8::/32", "10.0.0.0/8", "192.168.0.0/24"]);
    }

    /// Open mode's selective inspection sends HTTPS for the pinned addresses
    /// of inspected hosts to the proxy, and nothing else of the sandbox's
    /// traffic. A node with no such sandbox renders exactly what it did.
    #[test]
    fn open_mode_redirects_only_inspected_addresses_to_the_proxy() {
        let plain = render(&[sandbox(Mode::Open)]);
        assert!(!plain.contains(INSPECTED_SET));
        assert!(!plain.contains("tcp dport 443 redirect"));

        let mut open = sandbox(Mode::Open);
        open.inspected = Some(vec![
            (Ipv4Addr::new(93, 184, 216, 34), 300),
            (Ipv4Addr::new(93, 184, 216, 34), 300),
            // Never into the fleet or a private range.
            (Ipv4Addr::new(10, 99, 0, 9), 300),
            (Ipv4Addr::new(169, 254, 169, 254), 300),
        ]);
        let ruleset = render(&[open.clone()]);
        assert!(ruleset.contains(&format!(
            "add set ip {NAT_TABLE} {INSPECTED_SET} {{ type ipv4_addr . ipv4_addr; flags timeout; }}"
        )));
        assert!(ruleset.contains(&format!("flush set ip {NAT_TABLE} {INSPECTED_SET}")));
        assert!(ruleset.contains(&format!(
            "add rule ip {NAT_TABLE} prerouting ip saddr . ip daddr @{INSPECTED_SET} tcp dport 443 redirect to :{PROXY_PORT}"
        )));
        let element = format!(
            "add element ip {NAT_TABLE} {INSPECTED_SET} {{ 10.99.0.6 . 93.184.216.34 timeout 300s }}"
        );
        assert_eq!(ruleset.matches(&element).count(), 1, "{ruleset}");
        assert!(!ruleset.contains("10.99.0.6 . 10.99.0.9"));
        assert!(!ruleset.contains("169.254.169.254 timeout"));
        // The redirected connections are delivered to the proxy on the host.
        assert!(ruleset.contains(&format!(
            "tohost ip saddr 10.99.0.6 ip daddr 10.99.0.5 tcp dport {PROXY_PORT} accept"
        )));
        // Everything else is still open mode's blanket accept and masquerade,
        // with no blanket redirect of 80 or 443.
        assert!(ruleset.contains("allow ip saddr 10.99.0.6 accept"));
        assert!(!ruleset.contains("ip saddr 10.99.0.6 tcp dport { 80, 443 } redirect"));

        // Selective inspection is an open-mode notion: an allowlist sandbox
        // already sends all its web traffic to the proxy.
        let mut allowlist = sandbox(Mode::Allowlist);
        allowlist.inspected = Some(vec![(Ipv4Addr::new(93, 184, 216, 34), 300)]);
        assert!(!render(&[allowlist]).contains(INSPECTED_SET));

        // An open sandbox inspecting hosts nobody has resolved yet still gets
        // the set and the rule, for the resolver to add to.
        open.inspected = Some(Vec::new());
        let empty = render(&[open]);
        assert!(empty.contains(&format!("@{INSPECTED_SET}")));
        assert!(!empty.contains("add element"));
    }

    /// What the resolver applies when it answers for an inspected host: each
    /// address once, its timeout restarted, nothing private.
    #[test]
    fn a_redirect_restarts_each_elements_timeout() {
        let guest = Ipv4Addr::new(10, 99, 0, 6);
        let commands = redirect_inspected(
            guest,
            &[
                Ipv4Addr::new(93, 184, 216, 34),
                Ipv4Addr::new(93, 184, 216, 34),
                Ipv4Addr::new(192, 168, 1, 1),
            ],
            120,
        );
        let lines: Vec<&str> = commands.lines().collect();
        assert_eq!(
            lines,
            vec![
                "add element ip burrow_nat inspected { 10.99.0.6 . 93.184.216.34 }",
                "delete element ip burrow_nat inspected { 10.99.0.6 . 93.184.216.34 }",
                "add element ip burrow_nat inspected { 10.99.0.6 . 93.184.216.34 timeout 120s }",
            ]
        );
        assert!(redirect_inspected(guest, &[Ipv4Addr::new(10, 0, 0, 1)], 60).is_empty());
    }

    /// An added sandbox's rules are the ones a full render gives it, so a
    /// node that adds them to what it applied holds what it would render.
    #[test]
    fn an_added_sandbox_gets_exactly_its_full_render_rules() {
        let neighbour = SandboxRules {
            sandbox_id: "sbx_other".into(),
            tap: "bt2".into(),
            host_ip: Ipv4Addr::new(10, 99, 0, 9),
            guest_ip: Ipv4Addr::new(10, 99, 0, 10),
            host_ip6: "fd99:b070:0:2::1".parse().unwrap(),
            guest_ip6: "fd99:b070:0:2::2".parse().unwrap(),
            ..sandbox(Mode::Open)
        };
        for (mode, log) in [Mode::None, Mode::Allowlist, Mode::Open]
            .into_iter()
            .flat_map(|mode| [(mode, DropLog::Off), (mode, DropLog::Nflog)])
        {
            let mut added = sandbox(mode);
            added.deny_cidrs = vec!["192.0.2.0/24".into()];
            added.deny_ports = vec![PortDenial {
                first: 25,
                ..Default::default()
            }];
            added.is_ipv6_denied = mode == Mode::Allowlist;
            let before = render_with(std::slice::from_ref(&neighbour), &[], log);
            let after = render_with(&[neighbour.clone(), added.clone()], &[], log);
            let rules = |text: &str| -> std::collections::BTreeSet<String> {
                text.lines()
                    .filter(|line| line.starts_with("add rule") || line.starts_with("add counter"))
                    .map(str::to_string)
                    .collect()
            };
            let gained: std::collections::BTreeSet<String> =
                rules(&after).difference(&rules(&before)).cloned().collect();
            let incremental: std::collections::BTreeSet<String> = render_added(&added, log)
                .unwrap()
                .lines()
                .filter(|line| !line.starts_with('#'))
                .map(|line| line.replacen("insert rule", "add rule", 1))
                .collect();
            assert_eq!(incremental, gained, "{mode:?} {log:?}");
        }
    }

    #[test]
    fn a_sandbox_that_changes_others_is_not_added_alone() {
        let mut peered = sandbox(Mode::Open);
        peered.peers = crate::policy::open_peers(&[Ipv4Addr::new(10, 99, 0, 10)]);
        assert!(render_added(&peered, DropLog::Off).is_none());
        assert!(render_added(&public(Mode::Open), DropLog::Off).is_none());
    }

    fn audited(mode: Mode) -> SandboxRules {
        SandboxRules {
            public: public(mode).public,
            ..denying(mode)
        }
    }

    fn denying(mode: Mode) -> SandboxRules {
        let mut rules = sandbox(mode);
        rules.deny_cidrs = vec!["192.0.2.0/24".into(), "2001:db8:dead::/48".into()];
        rules.deny_ports = vec![PortDenial {
            protocol: Some(Protocol::Tcp),
            first: 5432,
            ..Default::default()
        }];
        rules.is_ipv6_denied = mode == Mode::Allowlist;
        rules
    }

    /// Logging changes what the log sees and nothing the packets meet: with
    /// the rate rules and the log statements taken out, the audited ruleset
    /// is the silent one.
    #[test]
    fn logged_drops_drop_exactly_what_silent_ones_do() {
        let control = [IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4))];
        let log = format!(" log group {DROP_LOG_GROUP} prefix ");
        for mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            let mut broken = sandbox(mode);
            broken.sandbox_id = "sbx_broken".into();
            broken.tap = "bt9".into();
            broken.deny_cidrs = vec!["not a cidr".into()];
            let sandboxes = [audited(mode), broken];
            let silent = render_with(&sandboxes, &control, DropLog::Off).replace(
                " counter log prefix \"burrow-spoof \" level warn drop",
                " drop",
            );
            let stripped: Vec<String> = render_with(&sandboxes, &control, DropLog::Nflog)
                .lines()
                .filter(|line| !line.contains(&format!("update @{DROP_RATE_SET} ")))
                .filter(|line| {
                    !(line.starts_with("add set ")
                        && (line.contains(DROP_RATE_SET) || line.contains(DROP_SUPPRESSED_SET)))
                })
                .map(|line| match line.split_once(&log) {
                    Some((rule, rest)) => {
                        let verdict = rest.rsplit_once(' ').unwrap().1;
                        format!("{rule} {verdict}")
                    }
                    None => line.to_string(),
                })
                .collect();
            // A shared drop is logged per tap ahead of its unlogged self,
            // which the silent ruleset has alone.
            let silent_lines: std::collections::HashSet<&str> = silent.lines().collect();
            let logged: String = stripped
                .iter()
                .filter(|line| {
                    if silent_lines.contains(line.as_str()) {
                        return true;
                    }
                    let unscoped = [" iifname \"bt*\"", " oifname \"bt*\""]
                        .iter()
                        .map(|scope| line.replacen(scope, "", 1))
                        .find(|unscoped| unscoped != *line)
                        .expect(line);
                    assert!(silent_lines.contains(unscoped.as_str()), "{line}");
                    false
                })
                .map(|line| format!("{line}\n"))
                .collect();
            assert_eq!(logged, silent, "{mode:?}");
        }
    }

    /// Every drop the policy makes is logged, each one behind its rate rule,
    /// and under a prefix that reads back as the refusal it was written for.
    #[test]
    fn every_policy_drop_is_logged_behind_its_rate_limit() {
        let ruleset = render_with(
            &[audited(Mode::Allowlist)],
            &[IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4))],
            DropLog::Nflog,
        );
        let lines: Vec<&str> = ruleset.lines().collect();
        let mut seen = std::collections::BTreeSet::new();
        for (i, line) in lines.iter().enumerate() {
            // The fence drops what no sandbox sent, which no sandbox's audit
            // log is for.
            if !line.ends_with(" drop")
                || line.contains(" fenced ")
                || line.contains("kbytes/second")
                || line.contains("ct state new limit")
            {
                continue;
            }
            if line.contains(&format!("update @{DROP_RATE_SET} ")) {
                assert!(lines[i + 1].contains(" log group "), "{line}");
                continue;
            }
            if !line.contains(" log group ") && lines[i - 1].contains(" log group ") {
                continue;
            }
            let (_, prefix) = line.split_once(" prefix \"").expect(line);
            let prefix = prefix.split('"').next().unwrap();
            seen.insert(format!("{:?}", Refusal::from_prefix(prefix).expect(prefix)));
            assert!(
                lines[i - 1].contains(&format!("update @{DROP_RATE_SET} ")),
                "{line}"
            );
            let key = if line.contains(" oifname \"bt*\"") {
                "oifname"
            } else {
                "iifname"
            };
            assert!(
                lines[i - 1].contains(&format!("@{DROP_RATE_SET} {{ {key} limit rate over"))
                    && lines[i - 1].contains(&format!("update @{DROP_SUPPRESSED_SET} {{ {key} }}")),
                "{}",
                lines[i - 1]
            );
        }
        for want in [
            "ControlPlane",
            "Internal",
            "Ipv6",
            "Range",
            "Port",
            "Smtp",
            "PublicAddress",
            "Unmatched",
            "Host",
            "Forged",
        ] {
            assert!(seen.contains(want), "{want} not logged: {seen:?}");
        }
        assert!(ruleset.contains(&format!("add set inet burrow {DROP_SUPPRESSED_SET} ")));
    }

    /// `insert` reverses what it is given, so an added sandbox's rate rule
    /// is written after its log rule to land in front of it.
    #[test]
    fn an_added_sandbox_keeps_each_rate_rule_ahead_of_its_log() {
        let script = render_added(&denying(Mode::Open), DropLog::Nflog).unwrap();
        let lines: Vec<&str> = script.lines().collect();
        let mut pairs = 0;
        for (i, line) in lines.iter().enumerate() {
            if line.starts_with("insert rule") && line.contains(" log group ") {
                assert!(
                    lines[i + 1].contains(&format!("update @{DROP_RATE_SET} ")),
                    "{line}"
                );
                pairs += 1;
            }
        }
        assert!(pairs >= 4, "{script}");
    }

    #[test]
    fn refusal_prefixes_read_back_and_no_other_prefix_does() {
        for refusal in Refusal::ALL {
            assert_eq!(Refusal::from_prefix(&refusal.prefix()), Some(refusal));
        }
        assert_eq!(Refusal::from_prefix("burrow-spoof "), None);
        assert_eq!(Refusal::from_prefix("burrow:nonsense"), None);
        assert_eq!(
            Refusal::Unmatched.reason(Mode::Allowlist, false, false),
            "destination not in allowlist"
        );
        assert_eq!(
            Refusal::Unmatched.reason(Mode::Open, false, true),
            "no rule admits this inbound traffic"
        );
    }

    #[test]
    fn the_probe_uses_its_own_table_only() {
        let probe = drop_log_probe();
        assert!(probe.contains(" log group "));
        assert!(
            probe
                .lines()
                .all(|line| line.contains("inet burrow_probe") && !line.contains("inet burrow ")),
            "{probe}"
        );
    }

    /// Each drop is charged to the sandbox whose tap it crossed: a refused
    /// destination never gets a bucket of its own, the input hook keys on the
    /// input interface alone, and only the closing drop logs inbound packets.
    #[test]
    fn drops_are_rate_limited_per_sandbox_tap() {
        let ruleset = render_with(
            &[audited(Mode::Open)],
            &[IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4))],
            DropLog::Nflog,
        );
        let limited: Vec<&str> = ruleset
            .lines()
            .filter(|line| line.contains(&format!("update @{DROP_RATE_SET} ")))
            .collect();
        assert!(limited.iter().all(|line| !line.contains(" . ")));
        for line in &limited {
            let is_outbound = line.contains("{ oifname limit");
            let chain = line.split(' ').nth(4).unwrap();
            if is_outbound {
                assert_eq!(chain, "sandbox", "{line}");
                assert!(line.contains(" oifname \"bt*\" "), "{line}");
            }
        }
        assert_eq!(
            limited
                .iter()
                .filter(|line| line.contains("{ oifname limit"))
                .count(),
            1
        );
        for chain in ["tohost", "antispoof"] {
            assert!(
                limited
                    .iter()
                    .filter(|line| line.split(' ').nth(4) == Some(chain))
                    .all(|line| line.contains("{ iifname limit")),
                "{chain}"
            );
        }
        assert!(ruleset.contains(&format!("size {DROP_SET_SIZE};")));
    }

    #[cfg(target_os = "linux")]
    async fn nft(args: &[&str], stdin: &str) -> std::io::Result<std::process::Output> {
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new("nft")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .await?;
        child.wait_with_output().await
    }

    /// Needs nft and CAP_NET_ADMIN, and passes without comparing anything
    /// where they are missing.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netlink_counters_match_nft_on_a_real_ruleset() {
        let table = format!("burrow_meter_test_{}", std::process::id());
        let ruleset = format!(
            "add table inet {table}\n\
             add counter inet {table} rx_10_99_0_6 {{ packets 12 bytes 3456 }}\n\
             add counter inet {table} tx_10_99_0_6 {{ packets 9 bytes 1099511627776 }}\n\
             add counter inet {table} rx_10_99_0_10\n\
             add counter inet {table} unrelated {{ packets 1 bytes 5 }}\n\
             add quota inet {table} tx_10_99_0_10 {{ over 1 mbytes }}\n"
        );
        match nft(&["-f", "-"], &ruleset).await {
            Ok(out) if out.status.success() => {}
            _ => {
                eprintln!("skipped: nft cannot add a table here");
                return;
            }
        }
        let read = counters_in(&table).await;
        let listing = nft(&["-j", "list", "counters", "table", "inet", &table], "").await;
        let _ = nft(&["delete", "table", "inet", &table], "").await;

        let listing: serde_json::Value = serde_json::from_slice(&listing.unwrap().stdout).unwrap();
        let mut listed: std::collections::HashMap<Ipv4Addr, Traffic> = Default::default();
        for counter in listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.get("counter"))
        {
            let Some((address, is_rx)) = parse_counter_name(counter["name"].as_str().unwrap())
            else {
                continue;
            };
            let bytes = counter["bytes"].as_u64().unwrap();
            let entry = listed.entry(address).or_default();
            match is_rx {
                true => entry.rx_bytes = bytes,
                false => entry.tx_bytes = bytes,
            }
        }
        let read = read.unwrap();
        assert_eq!(read, listed);
        assert_eq!(
            read[&Ipv4Addr::new(10, 99, 0, 6)],
            Traffic {
                rx_bytes: 3456,
                tx_bytes: 1 << 40
            }
        );
        assert_eq!(read.len(), 2);
    }
}
