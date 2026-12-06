//! Whether a sandbox may reach a destination, and why not.
//!
//! One decision with two enforcers. On Linux [`crate::firewall`] renders it as
//! nftables rules; on a node with no nftables, [`crate::usernet`] asks it per
//! flow. Both read the validated forms built here, and a test renders the
//! ruleset and evaluates it against [`decide`] over a table of cases, so a
//! change to one that the other does not follow fails the build rather than
//! leaving two policies that disagree about the same sandbox.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::firewall::{DNS_PORT, Mode, PROXY_PORT, Protocol};

/// Link-local space, home to `169.254.169.254`: on EC2, GCP, Azure and most
/// other clouds, the instance's own credentials are an unauthenticated HTTP
/// GET away at that address. Denied to every sandbox regardless of egress
/// mode, the same way `crate::proxy`'s `is_forbidden_destination` denies it
/// on the allowlist path. Open mode has no proxy in front of it to do that,
/// so without this the metadata service is reachable from any open-mode
/// sandbox on a cloud host.
pub(crate) const METADATA_CIDR: Cidr = Cidr {
    addr: IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)),
    prefix: 16,
};

/// Ports allowlist mode hands to the egress proxy, which decides by name.
pub const PROXIED_PORTS: [u16; 2] = [80, 443];

/// Most port denials one policy may carry. Each renders a handful of rules
/// into the node's one ruleset, so the count is part of every packet's cost.
pub const MAX_PORT_DENIALS: usize = 64;
/// Most destination ranges one port denial may be narrowed to.
pub const MAX_PORT_DENIAL_CIDRS: usize = 16;

/// A validated CIDR, of either family.
///
/// `nft -f -` reads a script, one command per line, so a caller's string
/// reaching it verbatim is rule injection: a newline inside a "CIDR" would
/// append rules of the attacker's choosing to burrow's own tables. Only the
/// parsed address and prefix are rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cidr {
    pub(crate) addr: IpAddr,
    pub(crate) prefix: u8,
}

impl Cidr {
    /// Whether `address` is inside this range. A range only ever covers its
    /// own family, exactly as an `ip daddr` match never sees a v6 packet.
    pub(crate) fn contains(self, address: IpAddr) -> bool {
        match (self.addr, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                // A /0 covers everything, and shifting by the width is
                // undefined.
                let mask = match self.prefix {
                    0 => 0,
                    bits => u32::MAX << (32 - bits),
                };
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = match self.prefix {
                    0 => 0,
                    bits => u128::MAX << (128 - bits),
                };
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }

    pub(crate) fn is_v4(self) -> bool {
        self.addr.is_ipv4()
    }

    /// The nftables destination match for this range's family.
    pub(crate) fn daddr(self) -> &'static str {
        if self.is_v4() {
            "ip daddr"
        } else {
            "ip6 daddr"
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Parses `a.b.c.d[/len]` or `v6[/len]`, rejecting anything else.
///
/// A bare address is a host route, /32 or /128, which is what an operator
/// writing one means. Whitespace, a second slash, `+32`, a zone id and a
/// prefix longer than the family's are refused rather than interpreted.
pub(crate) fn parse_cidr(value: &str) -> Option<Cidr> {
    let (addr, len) = match value.split_once('/') {
        Some((addr, len)) => {
            // `str::parse` for integers accepts a leading `+`; a prefix length
            // is digits and nothing else.
            if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (addr, Some(len.parse::<u8>().ok()?))
        }
        None => (value, None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let width = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = len.unwrap_or(width);
    if prefix > width {
        return None;
    }
    Some(Cidr { addr, prefix })
}

/// One `deny_ports` entry as the caller wrote it, before validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortDenial {
    /// The transport it applies to; `None` is both TCP and UDP.
    pub protocol: Option<Protocol>,
    /// First port of the range.
    pub first: u32,
    /// Last port of the range, inclusive. 0 means `first` alone.
    pub last: u32,
    /// Destination ranges it is narrowed to, of either family. Empty is every
    /// destination.
    pub cidrs: Vec<String>,
}

impl From<&burrow_proto::common::v1::PortRule> for PortDenial {
    /// Validation happens at the ruleset, where a malformed entry costs the
    /// sandbox its egress rather than being skipped. An unknown protocol reads
    /// as both, the broader denial, for the same reason.
    fn from(rule: &burrow_proto::common::v1::PortRule) -> Self {
        use burrow_proto::common::v1::PortProtocol;
        Self {
            protocol: match PortProtocol::try_from(rule.protocol) {
                Ok(PortProtocol::Tcp) => Some(Protocol::Tcp),
                Ok(PortProtocol::Udp) => Some(Protocol::Udp),
                _ => None,
            },
            first: rule.port,
            last: rule.port_end,
            cidrs: rule.cidrs.clone(),
        }
    }
}

/// A validated [`PortDenial`]: only these numbers ever reach the ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortBlock {
    pub(crate) protocol: Option<Protocol>,
    pub(crate) first: u16,
    pub(crate) last: u16,
    pub(crate) cidrs: Vec<Cidr>,
}

impl PortBlock {
    fn validate(denial: &PortDenial) -> Option<Self> {
        let first = u16::try_from(denial.first).ok().filter(|p| *p != 0)?;
        let last = match denial.last {
            0 => first,
            last => u16::try_from(last).ok().filter(|l| *l >= first)?,
        };
        if denial.cidrs.len() > MAX_PORT_DENIAL_CIDRS {
            return None;
        }
        let cidrs = denial
            .cidrs
            .iter()
            .map(|entry| parse_cidr(entry))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            protocol: denial.protocol,
            first,
            last,
            cidrs,
        })
    }

    /// The nftables keywords of the transports this covers.
    pub(crate) fn protocols(&self) -> &'static [&'static str] {
        match self.protocol {
            None => &["tcp", "udp"],
            Some(Protocol::Tcp) => &["tcp"],
            Some(Protocol::Udp) => &["udp"],
        }
    }

    /// The ports as an nftables value: `25`, or the range `465-587`.
    pub(crate) fn ports(&self) -> String {
        if self.first == self.last {
            self.first.to_string()
        } else {
            format!("{}-{}", self.first, self.last)
        }
    }

    fn matches(&self, destination: IpAddr, transport: Transport, port: u16) -> bool {
        let protocol = match transport {
            Transport::Tcp => Protocol::Tcp,
            Transport::Udp => Protocol::Udp,
            Transport::Icmp => return false,
        };
        self.protocol.is_none_or(|p| p == protocol)
            && (self.first..=self.last).contains(&port)
            && (self.cidrs.is_empty() || self.cidrs.iter().any(|c| c.contains(destination)))
    }
}

/// A sandbox's validated denials: ranges and ports refused ahead of every
/// allowance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Denials {
    pub(crate) cidrs: Vec<Cidr>,
    pub(crate) ports: Vec<PortBlock>,
}

impl Denials {
    fn refusal(
        &self,
        destination: IpAddr,
        transport: Transport,
        port: u16,
    ) -> Option<&'static str> {
        if self.cidrs.iter().any(|cidr| cidr.contains(destination)) {
            Some("destination is in a denied range")
        } else if self
            .ports
            .iter()
            .any(|block| block.matches(destination, transport, port))
        {
            Some("destination port is denied")
        } else {
            None
        }
    }
}

/// The validated form of a sandbox's L3 allowance, or `None` when any part of
/// it is malformed.
///
/// All-or-nothing per sandbox, failing to no allowance at all rather than to
/// the subset that happened to parse. Letting one bad record abort the render
/// would freeze the whole node's ruleset, since every sandbox is re-rendered
/// into one transactional `nft -f -` script.
pub(crate) fn validated_allowance(
    sandbox_id: &str,
    allow_cidrs: &[String],
    allow_ports: &[u32],
) -> Option<(Vec<Cidr>, Vec<u16>)> {
    let mut cidrs = Vec::with_capacity(allow_cidrs.len());
    for entry in allow_cidrs {
        // IPv4 only: an allowance is forwarded at L3, and nothing but open
        // mode forwards IPv6.
        match parse_cidr(entry).filter(|cidr| cidr.is_v4()) {
            Some(cidr) => cidrs.push(cidr),
            None => {
                tracing::error!(
                    sandbox = sandbox_id,
                    "rejecting a malformed allow_cidrs entry; this sandbox gets no \
                     address allowance"
                );
                return None;
            }
        }
    }

    let mut ports = Vec::with_capacity(allow_ports.len());
    for port in allow_ports {
        match u16::try_from(*port) {
            Ok(port) => ports.push(port),
            Err(_) => {
                tracing::error!(
                    sandbox = sandbox_id,
                    port,
                    "rejecting an out-of-range allow_ports entry; this sandbox gets no \
                     address allowance"
                );
                return None;
            }
        }
    }
    Some((cidrs, ports))
}

/// The validated form of a sandbox's denied ranges and ports, or `None` when
/// any entry is malformed.
///
/// Fails the opposite way from [`validated_allowance`]: dropping an unparseable
/// denial would grant exactly the access the operator asked to withhold, so the
/// caller turns `None` into a blanket drop for the sandbox.
pub(crate) fn validated_denials(
    sandbox_id: &str,
    deny_cidrs: &[String],
    deny_ports: &[PortDenial],
) -> Option<Denials> {
    let mut cidrs = Vec::with_capacity(deny_cidrs.len());
    for entry in deny_cidrs {
        match parse_cidr(entry) {
            Some(cidr) => cidrs.push(cidr),
            None => {
                tracing::error!(
                    sandbox = sandbox_id,
                    "rejecting a malformed deny_cidrs entry; this sandbox gets no egress \
                     at all"
                );
                return None;
            }
        }
    }
    if deny_ports.len() > MAX_PORT_DENIALS {
        tracing::error!(
            sandbox = sandbox_id,
            count = deny_ports.len(),
            "rejecting an oversized deny_ports list; this sandbox gets no egress at all"
        );
        return None;
    }
    let mut ports = Vec::with_capacity(deny_ports.len());
    for denial in deny_ports {
        match PortBlock::validate(denial) {
            Some(block) => ports.push(block),
            None => {
                tracing::error!(
                    sandbox = sandbox_id,
                    "rejecting a malformed deny_ports entry; this sandbox gets no egress \
                     at all"
                );
                return None;
            }
        }
    }
    Some(Denials { cidrs, ports })
}

/// Most ingress rules one policy may carry, and most ports or sources one rule
/// may name.
pub const MAX_INGRESS_RULES: usize = 64;
pub const MAX_INGRESS_ENTRIES: usize = 16;

/// What an ingress rule admits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IngressProtocol {
    /// TCP and UDP.
    #[default]
    Both,
    Tcp,
    Udp,
    /// Echo requests, in the family each source names.
    Icmp,
}

/// One `NetworkPolicy.ingress` entry as the caller wrote it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngressRule {
    pub protocol: IngressProtocol,
    /// `(first, last)`, with 0 as `last` meaning `first` alone. Empty is every
    /// port.
    pub ports: Vec<(u32, u32)>,
    /// Source ranges of either family. Empty is anyone.
    pub sources: Vec<String>,
}

impl From<&burrow_proto::common::v1::IngressRule> for IngressRule {
    fn from(rule: &burrow_proto::common::v1::IngressRule) -> Self {
        use burrow_proto::common::v1::IngressProtocol as Proto;
        Self {
            protocol: match Proto::try_from(rule.protocol) {
                Ok(Proto::Tcp) => IngressProtocol::Tcp,
                Ok(Proto::Udp) => IngressProtocol::Udp,
                Ok(Proto::Icmp) => IngressProtocol::Icmp,
                _ => IngressProtocol::Both,
            },
            ports: rule.ports.iter().map(|r| (r.port, r.port_end)).collect(),
            sources: rule.sources.clone(),
        }
    }
}

/// A validated [`IngressRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Door {
    pub(crate) protocol: IngressProtocol,
    pub(crate) ports: Vec<(u16, u16)>,
    pub(crate) sources: Vec<Cidr>,
}

impl Door {
    fn validate(rule: &IngressRule) -> Option<Self> {
        if rule.ports.len() > MAX_INGRESS_ENTRIES || rule.sources.len() > MAX_INGRESS_ENTRIES {
            return None;
        }
        if rule.protocol == IngressProtocol::Icmp && !rule.ports.is_empty() {
            return None;
        }
        let ports = rule
            .ports
            .iter()
            .map(|(first, last)| {
                let first = u16::try_from(*first).ok().filter(|p| *p != 0)?;
                let last = match last {
                    0 => first,
                    last => u16::try_from(*last).ok().filter(|l| *l >= first)?,
                };
                Some((first, last))
            })
            .collect::<Option<Vec<_>>>()?;
        let sources = rule
            .sources
            .iter()
            .map(|entry| parse_cidr(entry))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            protocol: rule.protocol,
            ports,
            sources,
        })
    }

    /// The ports as an nftables value, `{ 25, 465-587 }`, or `None` for every
    /// port.
    pub(crate) fn port_set(&self) -> Option<String> {
        if self.ports.is_empty() {
            return None;
        }
        let ports: Vec<String> = self
            .ports
            .iter()
            .map(|(first, last)| match first == last {
                true => first.to_string(),
                false => format!("{first}-{last}"),
            })
            .collect();
        Some(format!("{{ {} }}", ports.join(", ")))
    }

    /// The sources of one family, `None` when the rule admits anyone and an
    /// empty list when it names only the other family's.
    pub(crate) fn sources_of(&self, is_v4: bool) -> Option<Vec<Cidr>> {
        if self.sources.is_empty() {
            return None;
        }
        Some(
            self.sources
                .iter()
                .copied()
                .filter(|cidr| cidr.is_v4() == is_v4)
                .collect(),
        )
    }

    /// Whether this admits `transport` from `source` on `port`.
    #[cfg(test)]
    pub(crate) fn admits(&self, source: IpAddr, transport: Transport, port: u16) -> bool {
        let is_protocol = matches!(
            (self.protocol, transport),
            (IngressProtocol::Both, Transport::Tcp | Transport::Udp)
                | (IngressProtocol::Tcp, Transport::Tcp)
                | (IngressProtocol::Udp, Transport::Udp)
                | (IngressProtocol::Icmp, Transport::Icmp)
        );
        is_protocol
            && (self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|(first, last)| (*first..=*last).contains(&port)))
            && (self.sources.is_empty() || self.sources.iter().any(|cidr| cidr.contains(source)))
    }
}

/// A sandbox's validated ingress, or `None` when any rule is malformed, which
/// admits nothing at all rather than the rules that happened to parse.
pub(crate) fn validated_ingress(sandbox_id: &str, rules: &[IngressRule]) -> Option<Vec<Door>> {
    if rules.len() > MAX_INGRESS_RULES {
        tracing::error!(
            sandbox = sandbox_id,
            "rejecting an oversized ingress list; nothing is admitted"
        );
        return None;
    }
    let doors = rules.iter().map(Door::validate).collect::<Option<Vec<_>>>();
    if doors.is_none() {
        tracing::error!(
            sandbox = sandbox_id,
            "rejecting a malformed ingress rule; nothing is admitted"
        );
    }
    doors
}

/// What a sandbox's policy refuses ahead of every allowance, as the caller
/// wrote it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Deny<'a> {
    pub cidrs: &'a [String],
    pub ports: &'a [PortDenial],
    /// Refuse every IPv6 destination beyond the sandbox's own gateway.
    pub is_ipv6_denied: bool,
}

/// Most ports one private-network membership may accept peers on.
pub const MAX_MEMBER_INGRESS_PORTS: usize = 64;

/// The new flows private-network membership admits in one direction between
/// two sandboxes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Reach {
    #[default]
    Closed,
    /// TCP and UDP to these destination ports, sorted. Nothing else, ICMP
    /// included.
    Ports(Vec<u16>),
    Open,
}

impl Reach {
    pub fn admits(&self, transport: Transport, port: u16) -> bool {
        match self {
            Reach::Closed => false,
            Reach::Ports(ports) => {
                transport != Transport::Icmp && ports.binary_search(&port).is_ok()
            }
            Reach::Open => true,
        }
    }

    fn widen(&mut self, other: Reach) {
        *self = match (std::mem::take(self), other) {
            (Reach::Open, _) | (_, Reach::Open) => Reach::Open,
            (Reach::Closed, other) | (other, Reach::Closed) => other,
            (Reach::Ports(mut ours), Reach::Ports(theirs)) => {
                ours.extend(theirs);
                ours.sort_unstable();
                ours.dedup();
                Reach::Ports(ours)
            }
        };
    }

    /// Whether this admits every flow `other` does.
    pub fn covers(&self, other: &Reach) -> bool {
        match (self, other) {
            (Reach::Open, _) | (_, Reach::Closed) => true,
            (Reach::Closed, _) | (Reach::Ports(_), Reach::Open) => false,
            (Reach::Ports(ours), Reach::Ports(theirs)) => {
                theirs.iter().all(|port| ours.binary_search(port).is_ok())
            }
        }
    }
}

/// One sandbox's membership of one private network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub address: Ipv4Addr,
    pub network: String,
    /// Ports peers may open flows to; empty is every port.
    pub ingress_ports: Vec<u32>,
    pub is_egress_allowed: bool,
    pub is_ingress_allowed: bool,
}

impl Member {
    /// What peers on this network may open to this member. A port out of
    /// range admits nothing rather than the ports that happened to parse.
    fn ingress(&self) -> Reach {
        if !self.is_ingress_allowed || self.ingress_ports.len() > MAX_MEMBER_INGRESS_PORTS {
            return Reach::Closed;
        }
        if self.ingress_ports.is_empty() {
            return Reach::Open;
        }
        let ports: Option<Vec<u16>> = self
            .ingress_ports
            .iter()
            .map(|port| u16::try_from(*port).ok().filter(|p| *p != 0))
            .collect();
        match ports {
            Some(mut ports) => {
                ports.sort_unstable();
                ports.dedup();
                Reach::Ports(ports)
            }
            None => Reach::Closed,
        }
    }

    /// What this member may open to `peer`, a member of the same network.
    fn reach(&self, peer: &Member) -> Reach {
        if self.is_egress_allowed {
            peer.ingress()
        } else {
            Reach::Closed
        }
    }
}

/// A sandbox sharing a private network with another, and the flows each may
/// open to the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peering {
    pub address: Ipv4Addr,
    /// New flows this sandbox may open to the peer.
    pub outbound: Reach,
    /// New flows the peer may open to this sandbox.
    pub inbound: Reach,
}

/// The peerings of the sandbox at `address`, from every membership the node
/// knows of, its own among them.
///
/// A flow from one member to another is admitted when some network both
/// belong to admits it: the sender's membership allows egress and the
/// receiver's allows ingress to the flow's port. Each network is a grant of
/// its own, so a pair sharing several is admitted by any of them. Every
/// address sharing a network appears, even with both directions closed.
pub fn peerings(address: Ipv4Addr, members: &[Member]) -> Vec<Peering> {
    let mut out: std::collections::BTreeMap<Ipv4Addr, Peering> = Default::default();
    for own in members.iter().filter(|m| m.address == address) {
        for peer in members
            .iter()
            .filter(|m| m.network == own.network && m.address != address)
        {
            let peering = out.entry(peer.address).or_insert_with(|| Peering {
                address: peer.address,
                outbound: Reach::Closed,
                inbound: Reach::Closed,
            });
            peering.outbound.widen(own.reach(peer));
            peering.inbound.widen(peer.reach(own));
        }
    }
    out.into_values().collect()
}

/// Peerings open both ways to each of `addresses`.
#[cfg(test)]
pub(crate) fn open_peers(addresses: &[Ipv4Addr]) -> Vec<Peering> {
    addresses
        .iter()
        .map(|&address| Peering {
            address,
            outbound: Reach::Open,
            inbound: Reach::Open,
        })
        .collect()
}

/// The peers whose flows with a sandbox must be judged again now that its
/// peerings are `after`: every one whose peering differs from `before`, a
/// peer gone or new among them, since a narrower peering cuts flows and a
/// wider one frees flows cut before. With `before` unknown, every peer.
pub fn changed(before: Option<&[Peering]>, after: &[Peering]) -> Vec<Ipv4Addr> {
    let Some(before) = before else {
        return after.iter().map(|p| p.address).collect();
    };
    let mut out: Vec<Ipv4Addr> = before
        .iter()
        .filter(|old| !after.contains(old))
        .chain(after.iter().filter(|new| !before.contains(new)))
        .map(|peering| peering.address)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// One sandbox's L3 policy, validated once rather than per flow.
#[derive(Debug, Clone)]
pub struct Rules {
    mode: Mode,
    allowance: Option<(Vec<Cidr>, Vec<u16>)>,
    denials: Option<Denials>,
    is_ipv6_denied: bool,
    peers: Vec<Peering>,
}

impl Rules {
    /// Validates a sandbox's policy fields, logging (once, here) any entry
    /// that costs the sandbox its allowance or its egress.
    pub fn new(
        sandbox_id: &str,
        mode: Mode,
        allow_cidrs: &[String],
        allow_ports: &[u32],
        deny: Deny<'_>,
        peers: &[Peering],
    ) -> Self {
        Self {
            mode,
            allowance: validated_allowance(sandbox_id, allow_cidrs, allow_ports),
            denials: validated_denials(sandbox_id, deny.cidrs, deny.ports),
            is_ipv6_denied: deny.is_ipv6_denied,
            peers: peers.to_vec(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }
}

/// Addresses denied to every sandbox on a node, whatever its policy.
#[derive(Debug, Clone, Default)]
pub struct NodeDenials {
    /// The orchestrator, every edge router and every node's API and Access
    /// endpoints. See [`crate::firewall::render_with`].
    pub control_plane: Vec<IpAddr>,
    /// This node's own addresses. On Linux a packet for one is delivered
    /// locally and meets the host input chain, which admits nothing but the
    /// gateway's services; a userspace stack dials outward from the node, so
    /// it must refuse these itself, loopback included, and the unspecified
    /// address, which a host socket dials as one of the node's own.
    pub node: Vec<IpAddr>,
    /// The fleet's sandbox addresses, which open mode reaches no further into
    /// than its peers.
    pub pool: crate::ipam::AddressPool,
}

impl NodeDenials {
    fn is_node(&self, address: IpAddr) -> bool {
        address.is_loopback() || address.is_unspecified() || self.node.contains(&address)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    /// An echo request. Carries no port.
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// One of the gateway's own services: the resolver, or ICMP echo.
    Host,
    /// Through the egress proxy, which decides by name.
    Proxy,
    /// Straight to the destination.
    Direct,
    /// Refused, with a reason suitable for an audit record.
    Deny(&'static str),
}

/// Decides one new flow from a sandbox whose gateway is `host`.
///
/// Ordered exactly as the ruleset is evaluated: the allowlist redirect in NAT
/// prerouting first, then the host input chain for anything addressed to the
/// node, then the sandbox chain with its unconditional denials ahead of every
/// accept.
pub fn decide(
    rules: &Rules,
    host: Ipv4Addr,
    node: &NodeDenials,
    destination: IpAddr,
    transport: Transport,
    port: u16,
) -> Verdict {
    let peer = match destination {
        IpAddr::V4(v4) => rules.peers.iter().find(|p| p.address == v4),
        IpAddr::V6(_) => None,
    };
    let is_peer = peer.is_some();
    // A sandbox denied IPv6 gets no v6 redirect: the proxy is egress too.
    let is_redirected_family = destination.is_ipv4() || !rules.is_ipv6_denied;
    // Denied ports on 80 and 443 are not exempt from the redirect. The proxy
    // refuses them, as it refuses a denied range, and records the refusal.
    if rules.mode == Mode::Allowlist
        && transport == Transport::Tcp
        && PROXIED_PORTS.contains(&port)
        && !is_peer
        && is_redirected_family
    {
        return Verdict::Proxy;
    }

    if destination == IpAddr::V4(host) || node.is_node(destination) {
        return match transport {
            Transport::Icmp => Verdict::Host,
            Transport::Udp if destination == IpAddr::V4(host) && port == DNS_PORT => Verdict::Host,
            Transport::Tcp
                if destination == IpAddr::V4(host)
                    && port == PROXY_PORT
                    && rules.mode == Mode::Allowlist =>
            {
                Verdict::Proxy
            }
            _ => Verdict::Deny("destination is this node"),
        };
    }

    if node.control_plane.contains(&destination) {
        return Verdict::Deny("destination is a control-plane address");
    }

    let v4 = match destination {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => return decide_v6(rules, node.pool, v6, transport, port),
    };
    if METADATA_CIDR.contains(destination) {
        return Verdict::Deny("destination is an internal or metadata address");
    }
    let Some(denials) = &rules.denials else {
        return Verdict::Deny("policy has a malformed denial");
    };
    if let Some(reason) = denials.refusal(destination, transport, port) {
        return Verdict::Deny(reason);
    }
    let destination = v4;
    if let Some(peer) = peer {
        return match peer.outbound.admits(transport, port) {
            true => Verdict::Direct,
            false => Verdict::Deny(PEER_REFUSAL),
        };
    }
    // Membership is the only way to another sandbox: neither open mode nor an
    // allowance reaches into the pool.
    if node.pool.contains(IpAddr::V4(destination)) {
        return Verdict::Deny("destination is another sandbox");
    }
    if rules.mode == Mode::Open {
        return Verdict::Direct;
    }
    if let Some((cidrs, ports)) = &rules.allowance
        && cidrs
            .iter()
            .any(|cidr| cidr.contains(IpAddr::V4(destination)))
        && (ports.is_empty() || (transport != Transport::Icmp && ports.contains(&port)))
    {
        return Verdict::Direct;
    }
    Verdict::Deny(match rules.mode {
        Mode::None | Mode::Unspecified => "sandbox has no egress",
        _ => "destination not in allowlist",
    })
}

const PEER_REFUSAL: &str = "private network membership does not admit this flow";

/// Decides a new flow arriving for the sandbox with `rules` from `source`,
/// another sandbox's address: the `ip saddr {peer} ip daddr {guest}` accepts
/// its sandbox chain renders, which are all a flow arriving over the mesh
/// meets on Linux.
pub fn decide_ingress(rules: &Rules, source: Ipv4Addr, transport: Transport, port: u16) -> Verdict {
    match rules.peers.iter().find(|p| p.address == source) {
        Some(peer) if peer.inbound.admits(transport, port) => Verdict::Direct,
        Some(_) => Verdict::Deny(PEER_REFUSAL),
        None => Verdict::Deny("source shares no private network with this sandbox"),
    }
}

/// Decides a new flow from one sandbox to another sandbox's address, on a
/// node that forwards between them itself.
///
/// `sender` is the sending sandbox's own [`decide`] when it is on this node,
/// and `None` when the flow arrived over the mesh, already admitted by the
/// sender's node. `receiver` is the receiving sandbox's rules when it is on
/// this node, and `None` when the flow leaves over the mesh for the
/// receiver's node to admit. Anything but `Direct` from the sender stands, so
/// allowlist web traffic to a non-member still goes to the proxy.
pub fn decide_peer(
    sender: Option<Verdict>,
    receiver: Option<&Rules>,
    source: Ipv4Addr,
    transport: Transport,
    port: u16,
) -> Verdict {
    if let Some(verdict) = sender
        && verdict != Verdict::Direct
    {
        return verdict;
    }
    match receiver {
        Some(rules) => decide_ingress(rules, source, transport, port),
        None => Verdict::Direct,
    }
}

/// The sandbox chain's v6 rules: link-local denied in every mode, then the
/// policy's own denials, and only open mode forwarding at all, never into the
/// fleet's v6 pool.
fn decide_v6(
    rules: &Rules,
    pool: crate::ipam::AddressPool,
    destination: Ipv6Addr,
    transport: Transport,
    port: u16,
) -> Verdict {
    if (destination.segments()[0] & 0xffc0) == 0xfe80 {
        return Verdict::Deny("destination is an internal or metadata address");
    }
    if rules.is_ipv6_denied {
        return Verdict::Deny("ipv6 egress is denied");
    }
    let Some(denials) = &rules.denials else {
        return Verdict::Deny("policy has a malformed denial");
    };
    if let Some(reason) = denials.refusal(IpAddr::V6(destination), transport, port) {
        return Verdict::Deny(reason);
    }
    if rules.mode != Mode::Open {
        return Verdict::Deny("ipv6 egress is open mode only");
    }
    if pool.contains(IpAddr::V6(destination)) {
        return Verdict::Deny("destination is another sandbox");
    }
    Verdict::Direct
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{DropLog, SandboxRules, render_with};

    const HOST: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 5);
    const GUEST: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 6);
    const NODE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    const CONTROL: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

    fn sandbox(mode: Mode) -> SandboxRules {
        SandboxRules {
            sandbox_id: "sbx_test".into(),
            tap: "bt1".into(),
            host_ip: HOST,
            guest_ip: GUEST,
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
            public: Default::default(),
            is_bound: true,
        }
    }

    fn rules_of(sandbox: &SandboxRules) -> Rules {
        Rules::new(
            &sandbox.sandbox_id,
            sandbox.mode,
            &sandbox.allow_cidrs,
            &sandbox.allow_ports,
            Deny {
                cidrs: &sandbox.deny_cidrs,
                ports: &sandbox.deny_ports,
                is_ipv6_denied: sandbox.is_ipv6_denied,
            },
            &sandbox.peers,
        )
    }

    /// The `<proto> dport <ports>` match of a rule, if it has one, as
    /// inclusive ranges: a port is `25` or `465-587`.
    fn dport(rule: &str) -> Option<(&str, Vec<(u16, u16)>)> {
        let (head, rest) = rule.split_once(" dport ")?;
        let proto = head.rsplit(' ').next()?;
        let list = match rest.strip_prefix("{ ") {
            Some(set) => set.split(" }").next()?,
            None => rest.split(' ').next()?,
        };
        Some((
            proto,
            list.split(", ")
                .map(|p| match p.split_once('-') {
                    Some((a, b)) => (a.parse().unwrap(), b.parse().unwrap()),
                    None => (p.parse().unwrap(), p.parse().unwrap()),
                })
                .collect(),
        ))
    }

    /// Whether a rule's `ip daddr` match, a CIDR or a `{ set }` of them,
    /// covers `to`.
    fn daddr(rule: &str, to: Ipv4Addr) -> bool {
        let Some((_, rest)) = rule.split_once("ip daddr ") else {
            return true;
        };
        let covers = |entry: &str| parse_cidr(entry).is_some_and(|c| c.contains(IpAddr::V4(to)));
        match rest.strip_prefix("{ ") {
            Some(set) => set.split(" }").next().unwrap().split(", ").any(covers),
            None => covers(rest.split(' ').next().unwrap()),
        }
    }

    /// What the rendered ruleset does with the first packet of a new v4 flow
    /// from the guest: a small evaluator over exactly the rule shapes the
    /// renderer emits for one sandbox. Returns the verdict kind only, since
    /// nftables carries no reasons.
    fn evaluate(ruleset: &str, to: Ipv4Addr, transport: Transport, port: u16) -> Verdict {
        let guest = format!("ip saddr {GUEST}");
        let proto = match transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
            Transport::Icmp => "icmp",
        };
        let matches = |rule: &str, to: Ipv4Addr, port: u16| {
            daddr(rule, to)
                && dport(rule).is_none_or(|(p, ports)| {
                    p == proto && ports.iter().any(|(a, b)| (*a..=*b).contains(&port))
                })
        };
        let chain = |name: &str| {
            let prefix = format!("add rule {name} ");
            let rules = |prefix: &str| {
                ruleset
                    .lines()
                    .filter_map(|line| line.strip_prefix(prefix).map(str::to_string))
                    .collect::<Vec<_>>()
            };
            // The sandbox chain jumps to its accepts, which return to it.
            rules(&prefix)
                .into_iter()
                .flat_map(|rule| match rule.as_str() {
                    "jump allow" => rules("add rule inet burrow allow "),
                    _ => vec![rule],
                })
                .collect::<Vec<_>>()
        };

        // NAT prerouting, where a peer accept skips the redirect.
        let redirected = chain("ip burrow_nat prerouting")
            .iter()
            .find(|rule| rule.starts_with(&guest) && matches(rule, to, port))
            .is_some_and(|rule| rule.contains("redirect to"));
        let (to, port) = if redirected {
            (HOST, PROXY_PORT)
        } else {
            (to, port)
        };

        if to == HOST || IpAddr::V4(to) == NODE {
            for rule in chain("inet burrow tohost") {
                if rule == "icmp type echo-request accept" {
                    if transport == Transport::Icmp {
                        return Verdict::Host;
                    }
                } else if rule == "drop" {
                    return Verdict::Deny("");
                } else if rule.starts_with(&guest) && matches(&rule, to, port) {
                    return if port == PROXY_PORT {
                        Verdict::Proxy
                    } else {
                        Verdict::Host
                    };
                }
            }
            unreachable!("tohost ends in a drop");
        }

        for rule in chain("inet burrow sandbox") {
            if rule.starts_with("ct state") || rule.contains("ip6 ") {
                continue;
            }
            let applies = rule == "drop"
                || ((rule.starts_with(&guest) || rule.starts_with("ip daddr "))
                    && matches(&rule, to, port));
            if !applies {
                continue;
            }
            return match rule.rsplit(' ').next() {
                Some("drop") => Verdict::Deny(""),
                _ => Verdict::Direct,
            };
        }
        unreachable!("the sandbox chain ends in a drop");
    }

    fn same_kind(a: Verdict, b: Verdict) -> bool {
        std::mem::discriminant(&a) == std::mem::discriminant(&b)
    }

    #[test]
    fn the_ruleset_and_the_decision_agree() {
        let public = Ipv4Addr::new(93, 184, 216, 34);
        let lan = Ipv4Addr::new(10, 2, 3, 4);
        let denied_in_lan = Ipv4Addr::new(10, 2, 9, 9);
        let peer = Ipv4Addr::new(10, 99, 4, 6);
        let neighbour = Ipv4Addr::new(10, 99, 0, 10);
        let metadata = Ipv4Addr::new(169, 254, 169, 254);
        let control = match CONTROL {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!(),
        };
        let node = match NODE {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!(),
        };

        let mut allow = sandbox(Mode::Allowlist);
        allow.allow_cidrs = vec!["10.2.0.0/16".into()];
        allow.deny_cidrs = vec!["10.2.9.0/24".into()];
        let mut allow_ports = allow.clone();
        allow_ports.allow_ports = vec![5432];
        let mut open = sandbox(Mode::Open);
        open.deny_cidrs = vec!["10.2.9.0/24".into()];
        open.peers = open_peers(&[peer]);
        let mut broken = sandbox(Mode::Open);
        broken.deny_cidrs = vec!["not a cidr".into()];
        let mut allow_with_peer = sandbox(Mode::Allowlist);
        allow_with_peer.peers = open_peers(&[peer]);
        // Port denials: everywhere, a range, one transport, and one scoped to
        // a range, in both modes that have egress to deny.
        let smtp = vec![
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
            PortDenial {
                protocol: None,
                first: 5432,
                cidrs: vec!["10.2.0.0/16".into(), "2001:db8::/32".into()],
                ..Default::default()
            },
        ];
        let mut open_ports = sandbox(Mode::Open);
        open_ports.deny_ports = smtp.clone();
        open_ports.peers = open_peers(&[peer]);
        let mut allow_ports_denied = sandbox(Mode::Allowlist);
        allow_ports_denied.allow_cidrs = vec!["10.2.0.0/16".into()];
        allow_ports_denied.deny_ports = smtp.clone();
        allow_ports_denied.deny_ports.push(PortDenial {
            protocol: Some(Protocol::Tcp),
            first: 443,
            ..Default::default()
        });
        let mut broken_ports = sandbox(Mode::Open);
        broken_ports.deny_ports = vec![PortDenial {
            first: 600,
            last: 599,
            ..Default::default()
        }];
        // Peers a membership narrows: one reachable on two ports, and one
        // not at all from a sandbox whose allowance spans the pool.
        let mut open_narrowed = sandbox(Mode::Open);
        open_narrowed.peers = vec![Peering {
            address: peer,
            outbound: Reach::Ports(vec![22, 5432]),
            inbound: Reach::Open,
        }];
        let mut allow_pool = sandbox(Mode::Allowlist);
        allow_pool.allow_cidrs = vec!["10.99.0.0/16".into()];
        allow_pool.peers = vec![Peering {
            address: peer,
            outbound: Reach::Closed,
            inbound: Reach::Open,
        }];
        // No egress but a membership: the resolver on the gateway and the
        // peer's port 53, and nothing else on 53.
        let mut none_with_peer = sandbox(Mode::None);
        none_with_peer.peers = vec![Peering {
            address: peer,
            outbound: Reach::Ports(vec![53]),
            inbound: Reach::Open,
        }];

        let destinations = [
            public,
            lan,
            denied_in_lan,
            peer,
            neighbour,
            metadata,
            control,
            node,
            HOST,
        ];
        let probes = [
            (Transport::Tcp, 443),
            (Transport::Tcp, 80),
            (Transport::Tcp, 5432),
            (Transport::Tcp, 22),
            (Transport::Udp, 53),
            (Transport::Tcp, 53),
            (Transport::Udp, 5432),
            (Transport::Tcp, PROXY_PORT),
            (Transport::Tcp, 25),
            (Transport::Udp, 25),
            (Transport::Tcp, 500),
            (Transport::Icmp, 0),
        ];
        let node_denials = NodeDenials {
            control_plane: vec![CONTROL],
            node: vec![NODE],
            ..Default::default()
        };
        let mut checked = 0;
        for sandbox in [
            sandbox(Mode::None),
            sandbox(Mode::Allowlist),
            sandbox(Mode::Open),
            allow,
            allow_ports,
            open,
            broken,
            allow_with_peer,
            open_ports,
            allow_ports_denied,
            broken_ports,
            open_narrowed,
            allow_pool,
            none_with_peer,
        ] {
            let ruleset = render_with(std::slice::from_ref(&sandbox), &[CONTROL], DropLog::Off);
            let rules = rules_of(&sandbox);
            for to in destinations {
                for (transport, port) in probes {
                    let decided =
                        decide(&rules, HOST, &node_denials, IpAddr::V4(to), transport, port);
                    let rendered = evaluate(&ruleset, to, transport, port);
                    assert!(
                        same_kind(decided, rendered),
                        "{:?} {:?} {to} {transport:?}/{port}: decide says {decided:?}, \
                         nftables says {rendered:?}",
                        sandbox.mode,
                        sandbox.allow_cidrs,
                    );
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 14 * 9 * 12);
    }

    /// What the rendered ruleset does with the first packet of a new flow
    /// from one sandbox address to another, whichever of them the ruleset
    /// names: the NAT redirect for a local sender, then the sandbox chain.
    fn evaluate_between(
        ruleset: &str,
        from: Ipv4Addr,
        to: Ipv4Addr,
        transport: Transport,
        port: u16,
    ) -> Verdict {
        let proto = match transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
            Transport::Icmp => "icmp",
        };
        let applies = |rule: &str| {
            let source = rule
                .strip_prefix("ip saddr ")
                .map(|rest| rest.split(' ').next().unwrap());
            !rule.contains("iifname")
                && source.is_none_or(|source| source == from.to_string())
                && daddr(rule, to)
                && dport(rule).is_none_or(|(p, ports)| {
                    p == proto && ports.iter().any(|(a, b)| (*a..=*b).contains(&port))
                })
        };
        let chain = |name: &str| {
            let prefix = format!("add rule {name} ");
            let rules = |prefix: &str| {
                ruleset
                    .lines()
                    .filter_map(|line| line.strip_prefix(prefix).map(str::to_string))
                    .collect::<Vec<_>>()
            };
            // The sandbox chain jumps to its accepts, which return to it.
            rules(&prefix)
                .into_iter()
                .flat_map(|rule| match rule.as_str() {
                    "jump allow" => rules("add rule inet burrow allow "),
                    _ => vec![rule],
                })
                .collect::<Vec<_>>()
        };
        let redirected = chain("ip burrow_nat prerouting")
            .iter()
            .find(|rule| rule.starts_with(&format!("ip saddr {from} ")) && applies(rule))
            .is_some_and(|rule| rule.contains("redirect to"));
        if redirected {
            return Verdict::Proxy;
        }
        for rule in chain("inet burrow sandbox") {
            // A new flow is tracked in no state and carries no mark.
            if rule.starts_with("ct ") || rule.contains("ip6 ") {
                continue;
            }
            if rule == "drop" || applies(&rule) {
                return match rule.rsplit(' ').next() {
                    Some("drop") => Verdict::Deny(""),
                    _ => Verdict::Direct,
                };
            }
        }
        unreachable!("the sandbox chain ends in a drop");
    }

    /// A node with no ruleset forwards between sandboxes itself, deciding
    /// each new flow with [`decide_peer`]. Rendered for the same pair, the
    /// ruleset must agree, both for two sandboxes on one node and for either
    /// half of a flow crossing the mesh.
    #[test]
    fn the_ruleset_and_the_peer_decision_agree() {
        let local = (Ipv4Addr::new(10, 99, 0, 5), Ipv4Addr::new(10, 99, 0, 6));
        let neighbour = (Ipv4Addr::new(10, 99, 0, 9), Ipv4Addr::new(10, 99, 0, 10));
        let remote = Ipv4Addr::new(10, 99, 4, 6);
        // The sender's egress, the receiver's ingress and the ports it
        // accepts on; `None` shares no network.
        let memberships: [Option<(bool, bool, &[u32])>; 6] = [
            None,
            Some((true, true, &[])),
            Some((true, true, &[22, 8080])),
            Some((true, true, &[5432])),
            Some((false, true, &[])),
            Some((true, false, &[])),
        ];
        let peers_of = |own: Ipv4Addr,
                        sender: Ipv4Addr,
                        receiver: Ipv4Addr,
                        membership: Option<(bool, bool, &[u32])>| {
            let Some((is_egress_allowed, is_ingress_allowed, ports)) = membership else {
                return vec![];
            };
            peerings(
                own,
                &[
                    Member {
                        address: sender,
                        network: "team".into(),
                        ingress_ports: vec![],
                        is_egress_allowed,
                        is_ingress_allowed: true,
                    },
                    Member {
                        address: receiver,
                        network: "team".into(),
                        ingress_ports: ports.to_vec(),
                        is_egress_allowed: true,
                        is_ingress_allowed,
                    },
                ],
            )
        };
        let member = |(host, guest): (Ipv4Addr, Ipv4Addr), mode, peers: Vec<Peering>| {
            let mut s = sandbox(mode);
            s.sandbox_id = format!("sbx_{guest}");
            s.host_ip = host;
            s.guest_ip = guest;
            s.peers = peers;
            s
        };
        let probes = [
            (Transport::Tcp, 80),
            (Transport::Tcp, 443),
            (Transport::Tcp, 22),
            (Transport::Udp, 22),
            (Transport::Tcp, 8080),
            (Transport::Udp, 5432),
            (Transport::Icmp, 0),
        ];
        let mut checked = 0;
        for sender_mode in [Mode::None, Mode::Allowlist, Mode::Open] {
            // An allowance over the whole pool reaches no sandbox that
            // membership does not.
            for is_pool_allowed in [false, true] {
                for receiver_mode in [Mode::None, Mode::Allowlist, Mode::Open] {
                    for membership in memberships {
                        // A denied range covering the peer, or denied ports
                        // narrowed to nothing else: either is egress, and
                        // holds between peers as it does towards the internet.
                        for denial in [None, Some(false), Some(true)] {
                            let is_denied = denial.is_some();
                            let deny = |sandbox: &mut SandboxRules, cidr: &str| {
                                if is_pool_allowed {
                                    sandbox.allow_cidrs = vec!["10.99.0.0/16".into()];
                                }
                                match denial {
                                    Some(false) => sandbox.deny_cidrs = vec![cidr.into()],
                                    Some(true) => {
                                        sandbox.deny_ports = vec![
                                            PortDenial {
                                                protocol: Some(Protocol::Tcp),
                                                first: 22,
                                                cidrs: vec![cidr.into()],
                                                ..Default::default()
                                            },
                                            PortDenial {
                                                protocol: None,
                                                first: 5000,
                                                last: 6000,
                                                ..Default::default()
                                            },
                                        ]
                                    }
                                    None => {}
                                }
                            };
                            let case = format!(
                                "{sender_mode:?} pool={is_pool_allowed} -> {receiver_mode:?} \
                                 {membership:?} denied={is_denied}"
                            );
                            for (transport, port) in probes {
                                // Both on this node.
                                let mut sender = member(
                                    local,
                                    sender_mode,
                                    peers_of(local.1, local.1, neighbour.1, membership),
                                );
                                deny(&mut sender, "10.99.0.8/29");
                                let receiver = member(
                                    neighbour,
                                    receiver_mode,
                                    peers_of(neighbour.1, local.1, neighbour.1, membership),
                                );
                                let ruleset = render_with(
                                    &[sender.clone(), receiver.clone()],
                                    &[],
                                    DropLog::Off,
                                );
                                let decided = decide_peer(
                                    Some(decide(
                                        &rules_of(&sender),
                                        local.0,
                                        &NodeDenials::default(),
                                        IpAddr::V4(neighbour.1),
                                        transport,
                                        port,
                                    )),
                                    Some(&rules_of(&receiver)),
                                    local.1,
                                    transport,
                                    port,
                                );
                                let rendered = evaluate_between(
                                    &ruleset,
                                    local.1,
                                    neighbour.1,
                                    transport,
                                    port,
                                );
                                assert!(
                                    same_kind(decided, rendered),
                                    "local {case} {transport:?}/{port}: {decided:?} vs {rendered:?}"
                                );

                                // Leaving for a peer on another node.
                                let mut sender = member(
                                    local,
                                    sender_mode,
                                    peers_of(local.1, local.1, remote, membership),
                                );
                                deny(&mut sender, "10.99.4.0/24");
                                let ruleset =
                                    render_with(std::slice::from_ref(&sender), &[], DropLog::Off);
                                let decided = decide_peer(
                                    Some(decide(
                                        &rules_of(&sender),
                                        local.0,
                                        &NodeDenials::default(),
                                        IpAddr::V4(remote),
                                        transport,
                                        port,
                                    )),
                                    None,
                                    local.1,
                                    transport,
                                    port,
                                );
                                let rendered =
                                    evaluate_between(&ruleset, local.1, remote, transport, port);
                                assert!(
                                    same_kind(decided, rendered),
                                    "outbound {case} {transport:?}/{port}: {decided:?} vs {rendered:?}"
                                );

                                // Arriving over the mesh from a peer on another node.
                                let mut receiver = member(
                                    neighbour,
                                    receiver_mode,
                                    peers_of(neighbour.1, remote, neighbour.1, membership),
                                );
                                deny(&mut receiver, "10.99.4.0/24");
                                let ruleset =
                                    render_with(std::slice::from_ref(&receiver), &[], DropLog::Off);
                                let decided = decide_peer(
                                    None,
                                    Some(&rules_of(&receiver)),
                                    remote,
                                    transport,
                                    port,
                                );
                                let rendered = evaluate_between(
                                    &ruleset,
                                    remote,
                                    neighbour.1,
                                    transport,
                                    port,
                                );
                                assert!(
                                    same_kind(decided, rendered),
                                    "inbound {case} {transport:?}/{port}: {decided:?} vs {rendered:?}"
                                );
                                checked += 3;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 3 * 2 * 3 * 6 * 3 * 7 * 3);
    }

    const API: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 6);
    const WORKER: Ipv4Addr = Ipv4Addr::new(10, 99, 4, 6);

    fn joined(address: Ipv4Addr, network: &str) -> Member {
        Member {
            address,
            network: network.into(),
            ingress_ports: vec![],
            is_egress_allowed: true,
            is_ingress_allowed: true,
        }
    }

    fn peering(own: Ipv4Addr, peer: Ipv4Addr, members: &[Member]) -> Peering {
        peerings(own, members)
            .into_iter()
            .find(|p| p.address == peer)
            .expect("the pair shares a network")
    }

    /// Both directions of every flow kind between the two, as each end's
    /// node decides it: the sender's [`decide`], and the receiver's
    /// [`decide_ingress`].
    fn flows(members: &[Member], from: Ipv4Addr, to: Ipv4Addr) -> Vec<(Transport, u16, bool)> {
        let sender = Rules::new(
            "sbx_from",
            Mode::None,
            &[],
            &[],
            Deny::default(),
            &peerings(from, members),
        );
        let receiver = Rules::new(
            "sbx_to",
            Mode::None,
            &[],
            &[],
            Deny::default(),
            &peerings(to, members),
        );
        let node = NodeDenials::default();
        [
            (Transport::Tcp, 8080),
            (Transport::Udp, 8080),
            (Transport::Tcp, 9090),
            (Transport::Udp, 9999),
            (Transport::Icmp, 0),
        ]
        .into_iter()
        .map(|(transport, port)| {
            let sent = decide(&sender, HOST, &node, IpAddr::V4(to), transport, port);
            let received = decide_ingress(&receiver, from, transport, port);
            assert_eq!(
                sent == Verdict::Direct,
                received == Verdict::Direct,
                "both ends decide {from} -> {to} {transport:?}/{port} alike"
            );
            (transport, port, sent == Verdict::Direct)
        })
        .collect()
    }

    fn admitted(flows: &[(Transport, u16, bool)]) -> Vec<(Transport, u16)> {
        flows
            .iter()
            .filter(|(_, _, is_admitted)| *is_admitted)
            .map(|(transport, port, _)| (*transport, *port))
            .collect()
    }

    #[test]
    fn ingress_ports_narrow_what_peers_may_open_over_both_transports() {
        let mut api = joined(API, "team");
        api.ingress_ports = vec![8080];
        let members = [api, joined(WORKER, "team")];
        assert_eq!(
            admitted(&flows(&members, WORKER, API)),
            vec![(Transport::Tcp, 8080), (Transport::Udp, 8080)]
        );
        // The rule is the receiver's: the api still opens anything to the
        // worker.
        assert_eq!(admitted(&flows(&members, API, WORKER)).len(), 5);
        assert_eq!(
            decide_ingress(
                &Rules::new(
                    "sbx_api",
                    Mode::Open,
                    &[],
                    &[],
                    Deny::default(),
                    &peerings(API, &members)
                ),
                WORKER,
                Transport::Tcp,
                9090
            ),
            Verdict::Deny(PEER_REFUSAL)
        );
    }

    #[test]
    fn a_member_refusing_ingress_accepts_no_peer_initiated_flow() {
        let mut worker = joined(WORKER, "team");
        worker.is_ingress_allowed = false;
        worker.ingress_ports = vec![8080];
        let members = [joined(API, "team"), worker];
        assert!(admitted(&flows(&members, API, WORKER)).is_empty());
        assert_eq!(admitted(&flows(&members, WORKER, API)).len(), 5);
        assert_eq!(
            peering(WORKER, API, &members),
            Peering {
                address: API,
                outbound: Reach::Open,
                inbound: Reach::Closed,
            }
        );
    }

    #[test]
    fn a_member_refusing_egress_opens_no_flow_to_peers() {
        let mut worker = joined(WORKER, "team");
        worker.is_egress_allowed = false;
        let members = [joined(API, "team"), worker];
        assert!(admitted(&flows(&members, WORKER, API)).is_empty());
        assert_eq!(admitted(&flows(&members, API, WORKER)).len(), 5);
    }

    #[test]
    fn each_shared_network_is_a_grant_of_its_own() {
        // Two networks, each admitting one port: the pair gets both.
        let mut api_a = joined(API, "a");
        api_a.ingress_ports = vec![8080];
        let mut api_b = joined(API, "b");
        api_b.ingress_ports = vec![9090];
        let members = [api_a, api_b, joined(WORKER, "a"), joined(WORKER, "b")];
        assert_eq!(
            peering(WORKER, API, &members).outbound,
            Reach::Ports(vec![8080, 9090])
        );

        // One network lets the worker send but the api refuses ingress
        // there; the other admits ingress but the worker may not send on
        // it. Neither admits the flow, so the pair does not either.
        let mut api_a = joined(API, "a");
        api_a.is_ingress_allowed = false;
        let mut worker_b = joined(WORKER, "b");
        worker_b.is_egress_allowed = false;
        let members = [api_a, joined(API, "b"), joined(WORKER, "a"), worker_b];
        assert_eq!(peering(WORKER, API, &members).outbound, Reach::Closed);
        assert_eq!(peering(API, WORKER, &members).inbound, Reach::Closed);
        assert!(admitted(&flows(&members, WORKER, API)).is_empty());

        // An open network outranks a narrowed one.
        let mut api_a = joined(API, "a");
        api_a.ingress_ports = vec![8080];
        let members = [
            api_a,
            joined(API, "b"),
            joined(WORKER, "a"),
            joined(WORKER, "b"),
        ];
        assert_eq!(peering(WORKER, API, &members).outbound, Reach::Open);

        // A network the pair does not share grants nothing.
        let members = [joined(API, "a"), joined(WORKER, "b")];
        assert!(peerings(WORKER, &members).is_empty());
    }

    #[test]
    fn a_malformed_ingress_port_list_admits_nothing() {
        for ports in [
            vec![0],
            vec![8080, 65536],
            vec![1; MAX_MEMBER_INGRESS_PORTS + 1],
        ] {
            let mut api = joined(API, "team");
            api.ingress_ports = ports.clone();
            let members = [api, joined(WORKER, "team")];
            assert_eq!(
                peering(WORKER, API, &members).outbound,
                Reach::Closed,
                "{ports:?}"
            );
        }
        let mut api = joined(API, "team");
        api.ingress_ports = vec![9090, 8080, 8080];
        let members = [api, joined(WORKER, "team")];
        assert_eq!(
            peering(WORKER, API, &members).outbound,
            Reach::Ports(vec![8080, 9090])
        );
    }

    #[test]
    fn flows_are_judged_again_with_peers_whose_peering_changed() {
        let peer = |address: [u8; 4], outbound: Reach, inbound: Reach| Peering {
            address: Ipv4Addr::from(address),
            outbound,
            inbound,
        };
        let before = [
            peer([10, 99, 0, 10], Reach::Open, Reach::Open),
            peer([10, 99, 0, 14], Reach::Open, Reach::Ports(vec![80])),
            peer([10, 99, 0, 18], Reach::Open, Reach::Open),
            peer([10, 99, 0, 22], Reach::Ports(vec![80]), Reach::Open),
        ];
        let after = [
            peer([10, 99, 0, 10], Reach::Open, Reach::Ports(vec![8080])),
            peer([10, 99, 0, 14], Reach::Open, Reach::Ports(vec![80, 443])),
            peer([10, 99, 0, 22], Reach::Ports(vec![80]), Reach::Open),
            peer([10, 99, 0, 26], Reach::Closed, Reach::Closed),
        ];
        // Narrowed, widened, gone and new; never unchanged.
        assert_eq!(
            changed(Some(&before), &after),
            vec![
                Ipv4Addr::new(10, 99, 0, 10),
                Ipv4Addr::new(10, 99, 0, 14),
                Ipv4Addr::new(10, 99, 0, 18),
                Ipv4Addr::new(10, 99, 0, 26),
            ]
        );
        // Unknown before: every peer.
        assert_eq!(
            changed(None, &after),
            vec![
                Ipv4Addr::new(10, 99, 0, 10),
                Ipv4Addr::new(10, 99, 0, 14),
                Ipv4Addr::new(10, 99, 0, 22),
                Ipv4Addr::new(10, 99, 0, 26),
            ]
        );
    }

    #[test]
    fn a_narrower_reach_is_not_covered() {
        let ports = |p: &[u16]| Reach::Ports(p.to_vec());
        assert!(Reach::Open.covers(&ports(&[1])));
        assert!(ports(&[1, 2]).covers(&ports(&[2])));
        assert!(ports(&[1]).covers(&Reach::Closed));
        assert!(!ports(&[1]).covers(&ports(&[1, 2])));
        assert!(!ports(&[1, 2]).covers(&Reach::Open));
        assert!(!Reach::Closed.covers(&ports(&[1])));
    }

    #[test]
    fn an_allowance_over_the_pool_reaches_no_sandbox_membership_does_not() {
        let rules = Rules::new(
            "sbx",
            Mode::Allowlist,
            &["10.99.0.0/16".into()],
            &[],
            Deny::default(),
            &[Peering {
                address: WORKER,
                outbound: Reach::Closed,
                inbound: Reach::Open,
            }],
        );
        let node = NodeDenials::default();
        for to in [WORKER, Ipv4Addr::new(10, 99, 8, 6)] {
            assert!(matches!(
                decide(&rules, HOST, &node, IpAddr::V4(to), Transport::Tcp, 5432),
                Verdict::Deny(_)
            ));
        }
    }

    #[test]
    fn a_denied_range_beats_an_allowed_one() {
        let rules = Rules::new(
            "sbx",
            Mode::Allowlist,
            &["10.2.0.0/16".into()],
            &[],
            Deny {
                cidrs: &["10.2.9.0/24".into()],
                ..Default::default()
            },
            &[],
        );
        let at = |a: [u8; 4]| {
            decide(
                &rules,
                HOST,
                &NodeDenials::default(),
                IpAddr::from(a),
                Transport::Tcp,
                5432,
            )
        };
        assert_eq!(at([10, 2, 3, 4]), Verdict::Direct);
        assert_eq!(
            at([10, 2, 9, 9]),
            Verdict::Deny("destination is in a denied range")
        );
    }

    #[test]
    fn loopback_is_the_node() {
        let rules = Rules::new("sbx", Mode::Open, &[], &[], Deny::default(), &[]);
        assert_eq!(
            decide(
                &rules,
                HOST,
                &NodeDenials::default(),
                IpAddr::from([127, 0, 0, 1]),
                Transport::Tcp,
                22
            ),
            Verdict::Deny("destination is this node")
        );
    }

    /// Without egress the gateway's resolver is all a sandbox reaches: over
    /// UDP, on its own gateway, and nowhere else on port 53.
    #[test]
    fn no_egress_still_reaches_the_resolver_and_nothing_else() {
        let node = NodeDenials {
            node: vec![NODE],
            ..Default::default()
        };
        for mode in [Mode::None, Mode::Unspecified] {
            let rules = Rules::new("sbx", mode, &[], &[], Deny::default(), &[]);
            let verdict = |to: IpAddr, transport| decide(&rules, HOST, &node, to, transport, 53);
            assert_eq!(verdict(IpAddr::V4(HOST), Transport::Udp), Verdict::Host);
            assert_eq!(
                verdict(IpAddr::V4(HOST), Transport::Tcp),
                Verdict::Deny("destination is this node")
            );
            assert_eq!(
                verdict(NODE, Transport::Udp),
                Verdict::Deny("destination is this node")
            );
            assert_eq!(
                verdict(IpAddr::from([1, 1, 1, 1]), Transport::Udp),
                Verdict::Deny("sandbox has no egress")
            );
        }
    }

    #[test]
    fn port_restrictions_narrow_the_allowance() {
        let rules = Rules::new(
            "sbx",
            Mode::Allowlist,
            &["10.2.0.0/16".into()],
            &[5432],
            Deny::default(),
            &[],
        );
        let to = IpAddr::from([10, 2, 3, 4]);
        let node = NodeDenials::default();
        assert_eq!(
            decide(&rules, HOST, &node, to, Transport::Udp, 5432),
            Verdict::Direct
        );
        assert!(matches!(
            decide(&rules, HOST, &node, to, Transport::Tcp, 22),
            Verdict::Deny(_)
        ));
        assert!(matches!(
            decide(&rules, HOST, &node, to, Transport::Icmp, 0),
            Verdict::Deny(_)
        ));
    }

    fn decide_v6(rules: &Rules, to: &str, transport: Transport, port: u16) -> Verdict {
        decide(
            rules,
            HOST,
            &NodeDenials::default(),
            to.parse().unwrap(),
            transport,
            port,
        )
    }

    #[test]
    fn a_denied_port_beats_open_mode_and_peers_in_both_families() {
        let peer = Ipv4Addr::new(10, 99, 4, 6);
        let rules = Rules::new(
            "sbx",
            Mode::Open,
            &[],
            &[],
            Deny {
                ports: &[PortDenial {
                    protocol: Some(Protocol::Tcp),
                    first: 25,
                    ..Default::default()
                }],
                ..Default::default()
            },
            &open_peers(&[peer]),
        );
        let node = NodeDenials::default();
        let at = |to: IpAddr, transport, port| decide(&rules, HOST, &node, to, transport, port);
        let public = IpAddr::from([93, 184, 216, 34]);
        assert_eq!(
            at(public, Transport::Tcp, 25),
            Verdict::Deny("destination port is denied")
        );
        assert_eq!(
            at(IpAddr::V4(peer), Transport::Tcp, 25),
            Verdict::Deny("destination port is denied")
        );
        // Only the transport and port named.
        assert_eq!(at(public, Transport::Udp, 25), Verdict::Direct);
        assert_eq!(at(public, Transport::Tcp, 26), Verdict::Direct);
        assert_eq!(
            decide_v6(&rules, "2001:db8::25", Transport::Tcp, 25),
            Verdict::Deny("destination port is denied")
        );
        assert_eq!(
            decide_v6(&rules, "2001:db8::25", Transport::Tcp, 443),
            Verdict::Direct
        );
    }

    #[test]
    fn a_scoped_port_denial_applies_only_to_its_ranges_and_family() {
        let rules = Rules::new(
            "sbx",
            Mode::Open,
            &[],
            &[],
            Deny {
                ports: &[PortDenial {
                    protocol: None,
                    first: 5000,
                    last: 5999,
                    cidrs: vec!["10.2.0.0/16".into()],
                }],
                ..Default::default()
            },
            &[],
        );
        let node = NodeDenials::default();
        let at = |to: [u8; 4], transport, port| {
            decide(&rules, HOST, &node, IpAddr::from(to), transport, port)
        };
        assert!(matches!(
            at([10, 2, 3, 4], Transport::Udp, 5432),
            Verdict::Deny(_)
        ));
        assert!(matches!(
            at([10, 2, 3, 4], Transport::Tcp, 5999),
            Verdict::Deny(_)
        ));
        assert_eq!(at([10, 3, 3, 4], Transport::Tcp, 5432), Verdict::Direct);
        assert_eq!(at([10, 2, 3, 4], Transport::Tcp, 6000), Verdict::Direct);
        // A v4-only scope says nothing about v6.
        assert_eq!(
            decide_v6(&rules, "2001:db8::1", Transport::Tcp, 5432),
            Verdict::Direct
        );
    }

    #[test]
    fn allowlist_hands_a_denied_web_port_to_the_proxy_to_refuse() {
        let rules = Rules::new(
            "sbx",
            Mode::Allowlist,
            &["10.2.0.0/16".into()],
            &[],
            Deny {
                ports: &[PortDenial {
                    protocol: Some(Protocol::Tcp),
                    first: 443,
                    ..Default::default()
                }],
                ..Default::default()
            },
            &[],
        );
        let node = NodeDenials::default();
        // The proxy refuses it, and records the refusal.
        assert_eq!(
            decide(
                &rules,
                HOST,
                &node,
                IpAddr::from([1, 2, 3, 4]),
                Transport::Tcp,
                443
            ),
            Verdict::Proxy
        );
        // Off the proxied ports, the firewall refuses it ahead of allow_cidrs.
        let rules = Rules::new(
            "sbx",
            Mode::Allowlist,
            &["10.2.0.0/16".into()],
            &[],
            Deny {
                ports: &[PortDenial {
                    protocol: Some(Protocol::Tcp),
                    first: 5432,
                    ..Default::default()
                }],
                ..Default::default()
            },
            &[],
        );
        assert_eq!(
            decide(
                &rules,
                HOST,
                &node,
                IpAddr::from([10, 2, 3, 4]),
                Transport::Tcp,
                5432
            ),
            Verdict::Deny("destination port is denied")
        );
    }

    #[test]
    fn ipv6_follows_the_mode_unless_denied() {
        let rules = |mode, is_ipv6_denied, cidrs: &[String]| {
            Rules::new(
                "sbx",
                mode,
                &[],
                &[],
                Deny {
                    cidrs,
                    is_ipv6_denied,
                    ..Default::default()
                },
                &[],
            )
        };
        let public = "2606:2800:220:1::1";
        // The defaults, unchanged: open forwards, allowlist proxies the web
        // ports, none forwards nothing.
        assert_eq!(
            decide_v6(&rules(Mode::Open, false, &[]), public, Transport::Tcp, 22),
            Verdict::Direct
        );
        assert_eq!(
            decide_v6(
                &rules(Mode::Allowlist, false, &[]),
                public,
                Transport::Tcp,
                443
            ),
            Verdict::Proxy
        );
        assert!(matches!(
            decide_v6(&rules(Mode::None, false, &[]), public, Transport::Tcp, 443),
            Verdict::Deny(_)
        ));
        // Denied: nothing, in any mode, the proxy included.
        for mode in [Mode::Open, Mode::Allowlist, Mode::None] {
            for (transport, port) in [
                (Transport::Tcp, 443),
                (Transport::Udp, 53),
                (Transport::Icmp, 0),
            ] {
                assert!(
                    matches!(
                        decide_v6(&rules(mode, true, &[]), public, transport, port),
                        Verdict::Deny(_)
                    ),
                    "{mode:?} {transport:?}/{port}"
                );
            }
        }
        // IPv4 is untouched by the v6 denial.
        assert_eq!(
            decide(
                &rules(Mode::Open, true, &[]),
                HOST,
                &NodeDenials::default(),
                IpAddr::from([93, 184, 216, 34]),
                Transport::Tcp,
                443
            ),
            Verdict::Direct
        );
        // A v6 range in deny_cidrs is a denial on the v6 path.
        let ranged = rules(Mode::Open, false, &["2606:2800::/32".into()]);
        assert_eq!(
            decide_v6(&ranged, public, Transport::Tcp, 22),
            Verdict::Deny("destination is in a denied range")
        );
        assert_eq!(
            decide_v6(&ranged, "2001:db8::1", Transport::Tcp, 22),
            Verdict::Direct
        );
    }

    #[test]
    fn a_malformed_port_denial_costs_the_sandbox_its_egress() {
        let rules = Rules::new(
            "sbx",
            Mode::Open,
            &[],
            &[],
            Deny {
                ports: &[PortDenial {
                    first: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            &[],
        );
        assert!(matches!(
            decide(
                &rules,
                HOST,
                &NodeDenials::default(),
                IpAddr::from([93, 184, 216, 34]),
                Transport::Tcp,
                443
            ),
            Verdict::Deny(_)
        ));
        assert!(matches!(
            decide_v6(&rules, "2001:db8::1", Transport::Tcp, 443),
            Verdict::Deny(_)
        ));
    }
}
