//! The usage ledger.
//!
//! One writer, on the leader, consumes every node's event log in that node's
//! order and appends an interval each time a sandbox leaves a state or a
//! shape. The usage inside an interval is the difference of the totals on the
//! two readings that bound it, never a sum of samples, so a replayed event
//! changes nothing and a missing one moves a boundary without changing the
//! amount.
//!
//! Open intervals carry the latest totals a heartbeat reported. Those are
//! what an hourly checkpoint closes an interval with, so a long one is
//! visible before it ends, and what a node's write-off closes it with, so no
//! time after the node went silent is attributed to anyone. A sandbox that
//! stays on such a node, or is placed back on it, logs nothing when the node
//! returns, so its first heartbeat after that opens its interval again.
//!
//! No time inside a node's outage, from its last heartbeat before its
//! write-off until it registers again, is billed. An event dated inside one,
//! which the node logged while written off and delivered once back, moves
//! nothing, and an interval that began before one closes at its last
//! reading, which no heartbeat moves past the outage's start.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use burrow_proto::api::v1 as api;
use burrow_proto::common::v1::{EventKind, SandboxState};
use burrow_proto::node::v1 as nodepb;
use burrow_store::{EventRow, OpenUsageChange, OpenUsageRow, Outage, Store, UsageCommit, UsageRow};

use crate::OrchestratorState;

pub const RUNNING: i32 = api::UsageState::Running as i32;
pub const SUSPENDED: i32 = api::UsageState::Suspended as i32;
pub const STOPPED: i32 = api::UsageState::Stopped as i32;

pub const CLOSED_BY_CHECKPOINT: &str = "checkpoint";
pub const CLOSED_BY_WRITE_OFF: &str = "write_off";
pub const CLOSED_BY_VANISHED: &str = "vanished";

/// How long an open interval's sandbox may go unreported by any heartbeat,
/// and unplaced, before it is taken to be gone without a `destroyed`. A
/// backstop: a node logs `destroyed` for every sandbox it loses, so this only
/// closes what a lost event or a node's lost store left open.
const VANISHED_AFTER_MS: i64 = 120_000;

/// The detail of an event a node logs for a VM it found gone on restart. Its
/// totals are the last the node wrote down, which a heartbeat may have
/// passed, and the VM stopped somewhere after that heartbeat.
const DETAIL_LOST: &str = "lost";

/// The detail of the `stopped` event a node logs as it lets go of a sandbox
/// for a move, its state in the object store.
const DETAIL_RELEASED: &str = "released";

const HOUR_MS: i64 = 3_600_000;
const BATCH: usize = 500;

/// What an event does to the state a sandbox is counted in.
enum Effect {
    Enter(i32),
    End,
    Keep,
}

fn counted(state: i32) -> Option<i32> {
    match SandboxState::try_from(state).unwrap_or_default() {
        SandboxState::Creating | SandboxState::Running => Some(RUNNING),
        SandboxState::Suspended => Some(SUSPENDED),
        // A failed sandbox is one a node kept on disk and could not run.
        SandboxState::Stopped | SandboxState::Failed => Some(STOPPED),
        _ => None,
    }
}

fn kind(event: &EventRow) -> EventKind {
    EventKind::try_from(event.kind).unwrap_or_default()
}

fn effect(event: &EventRow) -> Effect {
    match kind(event) {
        EventKind::Created | EventKind::Started | EventKind::AgentReady => Effect::Enter(RUNNING),
        // The VM of a sandbox being deleted; `destroyed` follows at once.
        EventKind::Stopped if event.detail == "deleted" => Effect::Keep,
        EventKind::Stopped => Effect::Enter(match counted(event.state) {
            Some(SUSPENDED) => SUSPENDED,
            _ => STOPPED,
        }),
        EventKind::Destroyed => Effect::End,
        // A node's restart reporting each sandbox it holds, in the state it
        // found it.
        EventKind::Recovered => counted(event.state).map_or(Effect::Keep, Effect::Enter),
        _ => Effect::Keep,
    }
}

/// Only an event that puts a sandbox on a node can move it there: a node that
/// lets go of a sandbox another node adopted reports that after the adoption.
fn places(event: &EventRow) -> bool {
    matches!(
        kind(event),
        EventKind::Created | EventKind::Started | EventKind::AgentReady
    )
}

/// The node holding the sandbox after `event`: none once its node released
/// it for a move, until a node takes it up.
fn holder(event: &EventRow) -> &str {
    match kind(event) {
        EventKind::Stopped if event.detail == DETAIL_RELEASED => "",
        _ => &event.node_id,
    }
}

fn open_at(event: &EventRow, state: i32) -> OpenUsageRow {
    OpenUsageRow {
        sandbox_id: event.sandbox_id.clone(),
        node_id: holder(event).to_string(),
        template: event.template.clone(),
        metadata_json: event.metadata_json.clone(),
        state,
        vcpus: event.vcpus,
        mem_mib: event.mem_mib,
        started_at_ms: event.at_unix_ms,
        cpu_usage_usec: event.cpu_usage_usec,
        rx_bytes: event.rx_bytes,
        tx_bytes: event.tx_bytes,
        seen_at_ms: event.at_unix_ms,
        seen_cpu_usage_usec: event.cpu_usage_usec,
        seen_rx_bytes: event.rx_bytes,
        seen_tx_bytes: event.tx_bytes,
        lessee: event.lessee.clone(),
    }
}

/// Closes `open` at `at` with the totals read then.
fn close(open: &OpenUsageRow, at: i64, totals: (u64, u64, u64), closed_by: &str) -> UsageRow {
    UsageRow {
        id: 0,
        sandbox_id: open.sandbox_id.clone(),
        node_id: open.node_id.clone(),
        template: open.template.clone(),
        metadata_json: open.metadata_json.clone(),
        state: open.state,
        vcpus: open.vcpus,
        mem_mib: open.mem_mib,
        started_at_ms: open.started_at_ms,
        ended_at_ms: at.max(open.started_at_ms),
        cpu_usage_usec: totals.0.saturating_sub(open.cpu_usage_usec),
        rx_bytes: totals.1.saturating_sub(open.rx_bytes),
        tx_bytes: totals.2.saturating_sub(open.tx_bytes),
        closed_by: closed_by.to_string(),
        lessee: open.lessee.clone(),
    }
}

fn seen(open: &OpenUsageRow) -> (u64, u64, u64) {
    (
        open.seen_cpu_usage_usec,
        open.seen_rx_bytes,
        open.seen_tx_bytes,
    )
}

/// Whether `open` began before an outage of its node that started by `at`.
/// Its last reading is from before that outage.
fn straddles(open: &OpenUsageRow, at: i64, outages: &[Outage]) -> bool {
    outages.iter().any(|outage| {
        outage.node_id == open.node_id
            && open.started_at_ms < outage.from_ms
            && outage.from_ms <= at
    })
}

/// One event applied to a sandbox's open interval: the row it closed, if
/// any, and the open interval after it. An interval that began before an
/// outage of its node closes at its last reading before the event applies,
/// and an event dated inside an outage of its own node moves nothing.
pub fn advance(
    open: Option<&OpenUsageRow>,
    event: &EventRow,
    outages: &[Outage],
) -> (Option<UsageRow>, Option<OpenUsageRow>) {
    if let Some(stale) = open.filter(|open| straddles(open, event.at_unix_ms, outages)) {
        let (_, next) = step(None, event, outages);
        return (Some(write_off(stale)), next);
    }
    step(open, event, outages)
}

fn step(
    open: Option<&OpenUsageRow>,
    event: &EventRow,
    outages: &[Outage],
) -> (Option<UsageRow>, Option<OpenUsageRow>) {
    if outages
        .iter()
        .any(|outage| outage.node_id == event.node_id && outage.covers(event.at_unix_ms))
    {
        return (None, open.cloned());
    }
    let effect = effect(event);
    let Some(open) = open else {
        let state = match effect {
            Effect::Enter(state) => Some(state),
            Effect::Keep => counted(event.state),
            Effect::End => None,
        };
        return (None, state.map(|state| open_at(event, state)));
    };
    // Older than the interval it would close, or from a node the sandbox has
    // left: a replay or a late report, which moves nothing.
    if event.at_unix_ms < open.started_at_ms || (event.node_id != open.node_id && !places(event)) {
        return (None, Some(open.clone()));
    }
    let next_state = match effect {
        Effect::Enter(state) => Some(state),
        Effect::Keep => Some(open.state),
        Effect::End => None,
    };
    let unchanged = next_state == Some(open.state)
        && holder(event) == open.node_id
        && event.vcpus == open.vcpus
        && event.mem_mib == open.mem_mib;
    if unchanged {
        let mut open = open.clone();
        if event.at_unix_ms >= open.seen_at_ms {
            open.seen_at_ms = event.at_unix_ms;
            open.seen_cpu_usage_usec = event.cpu_usage_usec;
            open.seen_rx_bytes = event.rx_bytes;
            open.seen_tx_bytes = event.tx_bytes;
        }
        return (None, Some(open));
    }
    let (at, totals) = if event.detail == DETAIL_LOST {
        let seen = seen(open);
        (
            open.seen_at_ms,
            (
                event.cpu_usage_usec.max(seen.0),
                event.rx_bytes.max(seen.1),
                event.tx_bytes.max(seen.2),
            ),
        )
    } else {
        (
            event.at_unix_ms,
            (event.cpu_usage_usec, event.rx_bytes, event.tx_bytes),
        )
    };
    let row = close(open, at, totals, kind(event).label());
    (Some(row), next_state.map(|state| open_at(event, state)))
}

/// Splits an open interval at its latest heartbeat once that heartbeat is in
/// a later hour than the interval began.
pub fn checkpoint(open: &OpenUsageRow) -> Option<(UsageRow, OpenUsageRow)> {
    if open.seen_at_ms.div_euclid(HOUR_MS) <= open.started_at_ms.div_euclid(HOUR_MS) {
        return None;
    }
    let row = close(open, open.seen_at_ms, seen(open), CLOSED_BY_CHECKPOINT);
    let next = OpenUsageRow {
        started_at_ms: open.seen_at_ms,
        cpu_usage_usec: open.seen_cpu_usage_usec,
        rx_bytes: open.seen_rx_bytes,
        tx_bytes: open.seen_tx_bytes,
        ..open.clone()
    };
    Some((row, next))
}

/// Closes an open interval at the last heartbeat that reported it.
pub fn write_off(open: &OpenUsageRow) -> UsageRow {
    close(open, open.seen_at_ms, seen(open), CLOSED_BY_WRITE_OFF)
}

/// The interval a sandbox's node reports it in again after a write-off
/// closed its last one: from `at`, in the reported state, at the shape and
/// with the tags it was closed at, which nothing could change without the
/// node. `None` when the last row was closed by anything else, or the state
/// is not counted.
pub fn put_back(
    last: &UsageRow,
    node_id: &str,
    report: &nodepb::SandboxStateReport,
    at: i64,
) -> Option<OpenUsageRow> {
    if last.closed_by != CLOSED_BY_WRITE_OFF {
        return None;
    }
    Some(OpenUsageRow {
        sandbox_id: last.sandbox_id.clone(),
        node_id: node_id.to_string(),
        template: last.template.clone(),
        metadata_json: last.metadata_json.clone(),
        state: counted(report.state)?,
        vcpus: last.vcpus,
        mem_mib: last.mem_mib,
        started_at_ms: at,
        cpu_usage_usec: report.cpu_usage_usec,
        rx_bytes: report.rx_bytes,
        tx_bytes: report.tx_bytes,
        seen_at_ms: at,
        seen_cpu_usage_usec: report.cpu_usage_usec,
        seen_rx_bytes: report.rx_bytes,
        seen_tx_bytes: report.tx_bytes,
        lessee: last.lessee.clone(),
    })
}

/// Opens an interval at `at` for each sandbox a heartbeat reports that the
/// store places on the node at the reported generation, that has no open
/// interval, and whose last one a write-off closed. One whose open interval
/// began before an outage of the node is closed at its last reading and
/// opened again the same way. Returns how many it opened. Opening is
/// conditional on the open interval being the one read, so a repeated beat
/// or an event the ledger reads meanwhile opens nothing twice.
pub async fn meter_put_back(
    store: &Store,
    node_id: &str,
    at: i64,
    reported: &[nodepb::SandboxStateReport],
) -> burrow_store::Result<usize> {
    let outages = store.list_outages().await?;
    let open: HashMap<String, OpenUsageRow> = store
        .list_open_usage(Some(node_id))
        .await?
        .into_iter()
        .map(|open| (open.sandbox_id.clone(), open))
        .collect();
    let mut opened = 0;
    for report in reported {
        let stale = match open.get(&report.sandbox_id) {
            None => None,
            Some(open) if straddles(open, at, &outages) => Some(open),
            Some(_) => continue,
        };
        if report.is_in_flight || counted(report.state).is_none() {
            continue;
        }
        let placed = store.get_placement(&report.sandbox_id).await?;
        if !placed
            .is_some_and(|row| row.node_id == node_id && row.generation == report.generation as i64)
        {
            continue;
        }
        let last = match stale {
            Some(open) => Some(write_off(open)),
            None => store.last_usage(&report.sandbox_id).await?,
        };
        let Some(next) = last
            .as_ref()
            .and_then(|last| put_back(last, node_id, report, at))
        else {
            continue;
        };
        opened += store
            .commit_usage(&UsageCommit {
                cursor: None,
                rows: stale.map(write_off).into_iter().collect(),
                changes: vec![OpenUsageChange {
                    sandbox_id: report.sandbox_id.clone(),
                    expected: stale.map(|open| open.started_at_ms),
                    next: Some(next),
                }],
            })
            .await? as usize;
    }
    Ok(opened)
}

/// Consumes one batch of a node's log after `cursor`, moving the cursor on.
/// Returns whether there may be more.
async fn drain_batch(store: &Store, node_id: &str, cursor: u64) -> burrow_store::Result<bool> {
    let events = store.list_node_events(node_id, cursor, BATCH).await?;
    let Some(last) = events.last().map(|event| event.node_seq) else {
        return Ok(false);
    };
    let outages = store.list_outages().await?;
    // Each touched sandbox's interval as stored, and as this batch leaves it.
    let mut touched: HashMap<String, (Option<OpenUsageRow>, Option<OpenUsageRow>)> = HashMap::new();
    let mut lessees: HashMap<String, String> = HashMap::new();
    let mut rows = Vec::new();
    for event in &events {
        // A node records a sandbox's lessee just after the events of its
        // create; the lessee is fixed at the create, so its row says it.
        let filled;
        let event = match event.lessee.is_empty() {
            false => event,
            true => {
                let lessee = match lessees.get(&event.sandbox_id) {
                    Some(lessee) => lessee.clone(),
                    None => {
                        let lessee = store
                            .get_placement(&event.sandbox_id)
                            .await?
                            .and_then(|row| crate::sandboxes::decode(&row.record))
                            .map(|sandbox| sandbox.lessee)
                            .unwrap_or_default();
                        lessees.insert(event.sandbox_id.clone(), lessee.clone());
                        lessee
                    }
                };
                filled = EventRow {
                    lessee,
                    ..event.clone()
                };
                &filled
            }
        };
        if !touched.contains_key(&event.sandbox_id) {
            let stored = store.open_usage(&event.sandbox_id).await?;
            touched.insert(event.sandbox_id.clone(), (stored.clone(), stored));
        }
        let (_, current) = touched.get_mut(&event.sandbox_id).expect("inserted above");
        let (row, next) = advance(current.as_ref(), event, &outages);
        rows.extend(row);
        *current = next;
    }
    let changes = touched
        .into_iter()
        .filter(|(_, (stored, current))| stored != current)
        .map(|(sandbox_id, (stored, next))| OpenUsageChange {
            sandbox_id,
            expected: stored.map(|open| open.started_at_ms),
            next,
        })
        .collect();
    let committed = store
        .commit_usage(&UsageCommit {
            cursor: Some((node_id.to_string(), cursor, last)),
            rows,
            changes,
        })
        .await?;
    if !committed {
        tracing::debug!(node_id, "another writer moved the ledger; re-reading");
    }
    Ok(true)
}

/// Consumes a node's log.
async fn drain(store: &Store, node_id: &str) -> burrow_store::Result<()> {
    loop {
        let cursor = store
            .usage_cursors()
            .await?
            .into_iter()
            .find(|(id, _)| id == node_id)
            .map_or(0, |(_, seq)| seq);
        if !drain_batch(store, node_id, cursor).await? {
            return Ok(());
        }
    }
}

/// Every node the fleet knows, and every node the ledger ever read from,
/// which covers a node written off with events still unread.
async fn drain_all(store: &Store) -> burrow_store::Result<()> {
    let mut nodes: HashSet<String> = store
        .usage_cursors()
        .await?
        .into_iter()
        .map(|(node_id, _)| node_id)
        .collect();
    nodes.extend(store.list_nodes().await?.into_iter().map(|row| row.id));
    for node_id in nodes {
        drain(store, &node_id).await?;
    }
    Ok(())
}

/// Checkpoints long intervals and closes those whose sandbox is gone.
///
/// A sandbox no node holds, released for a move and not yet taken up,
/// has no heartbeat to read it. Each sweep reads it instead while it is
/// still placed, at the totals it was released with, since it runs nowhere.
async fn sweep_open(
    store: &Store,
    now: i64,
    is_cached: impl Fn(&str) -> bool,
) -> burrow_store::Result<(usize, usize)> {
    let mut unheld = Vec::new();
    for open in store.list_open_usage(Some("")).await? {
        if store.get_placement(&open.sandbox_id).await?.is_some() {
            let (cpu, rx, tx) = seen(&open);
            unheld.push((open.sandbox_id, cpu, rx, tx));
        }
    }
    store.observe_usage("", now, &unheld).await?;
    let (mut split, mut vanished) = (0, 0);
    for open in store.list_open_usage(None).await? {
        let (row, next) = if let Some((row, next)) = checkpoint(&open) {
            (row, Some(next))
        } else if open.seen_at_ms < now - VANISHED_AFTER_MS
            && !is_cached(&open.sandbox_id)
            && store.get_placement(&open.sandbox_id).await?.is_none()
        {
            (
                close(&open, open.seen_at_ms, seen(&open), CLOSED_BY_VANISHED),
                None,
            )
        } else {
            continue;
        };
        let is_split = next.is_some();
        let committed = store
            .commit_usage(&UsageCommit {
                cursor: None,
                rows: vec![row],
                changes: vec![OpenUsageChange {
                    sandbox_id: open.sandbox_id.clone(),
                    expected: Some(open.started_at_ms),
                    next,
                }],
            })
            .await?;
        match (committed, is_split) {
            (true, true) => split += 1,
            (true, false) => vanished += 1,
            _ => {}
        }
    }
    Ok((split, vanished))
}

/// Closes every open interval on a node, after consuming whatever of its
/// log is not in the ledger yet. Returns how many it closed.
async fn close_node(store: &Store, node_id: &str) -> burrow_store::Result<usize> {
    drain(store, node_id).await?;
    let mut closed = 0;
    for open in store.list_open_usage(Some(node_id)).await? {
        closed += store
            .commit_usage(&UsageCommit {
                cursor: None,
                rows: vec![write_off(&open)],
                changes: vec![OpenUsageChange {
                    sandbox_id: open.sandbox_id.clone(),
                    expected: Some(open.started_at_ms),
                    next: None,
                }],
            })
            .await? as usize;
    }
    Ok(closed)
}

/// Closes every open interval on a node being written off.
pub async fn write_off_node(state: &OrchestratorState, node_id: &str) {
    let Some(store) = &state.store else {
        return;
    };
    match close_node(store, node_id).await {
        Ok(0) => {}
        Ok(closed) => tracing::warn!(
            node_id,
            closed,
            "closed open usage intervals at the node's last heartbeat"
        ),
        Err(err) => tracing::error!(node_id, %err, "could not write off the node's usage"),
    }
}

/// Runs the ledger writer while this replica leads.
pub async fn run(state: Arc<OrchestratorState>) {
    let Some(store) = state.store.clone() else {
        return;
    };
    let mut events = state.events.subscribe();
    let mut last_checkpoint = tokio::time::Instant::now();
    loop {
        state.leader.wait().await;
        if let Err(err) = drain_all(&store).await {
            tracing::warn!(%err, "the usage ledger could not consume the event log");
        }
        if last_checkpoint.elapsed() >= Duration::from_secs(60) {
            last_checkpoint = tokio::time::Instant::now();
            let now = burrow_common::unix_now_ms();
            match sweep_open(&store, now, |id| state.sandboxes.get(id).is_some()).await {
                Ok((0, 0)) => {}
                Ok((split, vanished)) => {
                    tracing::info!(
                        split,
                        vanished,
                        "checkpointed or closed open usage intervals"
                    )
                }
                Err(err) => tracing::warn!(%err, "could not sweep open usage intervals"),
            }
        }
        // Woken by an event pushed here; events pushed to another replica
        // wait for the tick.
        let _ = tokio::time::timeout(Duration::from_secs(1), events.recv()).await;
    }
}

const PAGE: u32 = 5_000;

type Tags = HashMap<String, String>;

fn tags(metadata_json: &str) -> Tags {
    serde_json::from_str(metadata_json).unwrap_or_default()
}

/// The stretch since an open interval began, up to its last reading, as a
/// row of its own.
fn so_far(open: &OpenUsageRow) -> UsageRow {
    close(open, open.seen_at_ms, seen(open), "")
}

fn to_proto(row: UsageRow, is_open: bool) -> api::UsageInterval {
    api::UsageInterval {
        id: row.id,
        tags: tags(&row.metadata_json),
        sandbox_id: row.sandbox_id,
        node_id: row.node_id,
        template: row.template,
        state: row.state,
        vcpus: row.vcpus,
        mem_mib: row.mem_mib,
        started_at_unix_ms: row.started_at_ms,
        ended_at_unix_ms: row.ended_at_ms,
        cpu_usage_usec: row.cpu_usage_usec,
        rx_bytes: row.rx_bytes,
        tx_bytes: row.tx_bytes,
        closed_by: row.closed_by,
        is_open,
        lessee: row.lessee,
    }
}

fn group_of(interval: &api::UsageInterval, req: &api::QueryUsageRequest) -> String {
    match api::UsageGroup::try_from(req.group_by).unwrap_or_default() {
        api::UsageGroup::Sandbox => interval.sandbox_id.clone(),
        api::UsageGroup::Template => interval.template.clone(),
        api::UsageGroup::Node => interval.node_id.clone(),
        api::UsageGroup::State => api::UsageState::try_from(interval.state)
            .unwrap_or_default()
            .label()
            .to_string(),
        api::UsageGroup::Tag => interval
            .tags
            .get(&req.group_by_tag)
            .cloned()
            .unwrap_or_default(),
        api::UsageGroup::Lessee => interval.lessee.clone(),
        api::UsageGroup::Unspecified => String::new(),
    }
}

/// Answers `QueryUsage`. `sandbox` is already resolved to an id.
pub async fn query(
    store: &Store,
    req: &api::QueryUsageRequest,
    sandbox: Option<String>,
) -> burrow_store::Result<api::QueryUsageResponse> {
    let window = |at: i64| {
        (req.from_unix_ms == 0 || at >= req.from_unix_ms)
            && (req.to_unix_ms == 0 || at < req.to_unix_ms)
    };
    let tagged = |tags: &Tags| req.tags.iter().all(|(k, v)| tags.get(k) == Some(v));
    let mut filter = burrow_store::UsageFilter {
        from_ms: (req.from_unix_ms != 0).then_some(req.from_unix_ms),
        to_ms: (req.to_unix_ms != 0).then_some(req.to_unix_ms),
        sandbox_id: sandbox.clone(),
        lessee: (!req.lessee.is_empty()).then(|| req.lessee.clone()),
        after_id: req.after_id,
        limit: match req.limit {
            0 => 1_000,
            limit => limit.min(PAGE),
        },
    };
    let is_summed = req.group_by != api::UsageGroup::Unspecified as i32;
    if is_summed {
        filter.limit = PAGE;
    }
    // Summed page by page, so a month of a fleet is never held at once.
    let mut sums: std::collections::BTreeMap<(String, i32), api::UsageSum> = Default::default();
    let mut add = |interval: &api::UsageInterval| {
        let key = (group_of(interval, req), interval.state);
        let sum = sums.entry(key.clone()).or_insert_with(|| api::UsageSum {
            group: key.0,
            state: key.1,
            ..Default::default()
        });
        let duration = (interval.ended_at_unix_ms - interval.started_at_unix_ms).max(0) as u64;
        sum.intervals += 1;
        sum.duration_ms += duration;
        sum.vcpu_ms += duration * interval.vcpus as u64;
        sum.mem_mib_ms += duration * interval.mem_mib as u64;
        sum.cpu_usage_usec += interval.cpu_usage_usec;
        sum.rx_bytes += interval.rx_bytes;
        sum.tx_bytes += interval.tx_bytes;
    };
    let mut intervals = Vec::new();
    let mut next_after_id = 0;
    loop {
        let page = store.list_usage(&filter).await?;
        let full = page.len() == filter.limit as usize;
        let last = page.last().map(|row| row.id);
        for interval in page.into_iter().map(|row| to_proto(row, false)) {
            if !tagged(&interval.tags) {
                continue;
            }
            if is_summed {
                add(&interval);
            } else {
                intervals.push(interval);
            }
        }
        match last {
            Some(last) if full && is_summed => filter.after_id = last,
            Some(last) if full => {
                next_after_id = last;
                break;
            }
            _ => break,
        }
    }
    if req.is_open_included && req.after_id == 0 {
        for open in store.list_open_usage(None).await? {
            if sandbox.as_ref().is_some_and(|id| id != &open.sandbox_id)
                || (!req.lessee.is_empty() && open.lessee != req.lessee)
                || !window(open.started_at_ms)
            {
                continue;
            }
            let interval = to_proto(so_far(&open), true);
            if !tagged(&interval.tags) {
                continue;
            }
            if is_summed {
                add(&interval);
            } else {
                intervals.push(interval);
            }
        }
    }
    Ok(api::QueryUsageResponse {
        intervals,
        sums: sums.into_values().collect(),
        next_after_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_proto::common::v1 as common;

    fn event(kind: EventKind, state: SandboxState, at: i64, cpu: u64, rx: u64) -> EventRow {
        EventRow {
            node_id: "node_a".into(),
            at_unix_ms: at,
            sandbox_id: "sbx_1".into(),
            kind: kind as i32,
            state: state as i32,
            template: "alpine".into(),
            metadata_json: r#"{"team":"search"}"#.into(),
            cpu_usage_usec: cpu,
            rx_bytes: rx,
            tx_bytes: rx / 2,
            vcpus: 2,
            mem_mib: 2048,
            ..Default::default()
        }
    }

    /// Feeds events through, returning the rows closed and what stays open.
    fn replay(events: &[EventRow]) -> (Vec<UsageRow>, Option<OpenUsageRow>) {
        let mut open = None;
        let mut rows = Vec::new();
        for event in events {
            let (row, next) = advance(open.as_ref(), event, &[]);
            rows.extend(row);
            open = next;
        }
        (rows, open)
    }

    fn life() -> Vec<EventRow> {
        use SandboxState::*;
        vec![
            event(EventKind::Created, Running, 1_000, 0, 0),
            event(EventKind::Started, Running, 1_010, 10, 0),
            event(EventKind::AgentReady, Running, 1_200, 50, 100),
            event(EventKind::Stopped, Suspended, 60_000, 30_000_000, 5_000),
            event(EventKind::Started, Running, 120_000, 30_000_000, 5_000),
            EventRow {
                detail: "deleted".into(),
                ..event(EventKind::Stopped, Running, 150_000, 40_000_000, 9_000)
            },
            event(EventKind::Destroyed, Running, 150_005, 40_000_000, 9_000),
        ]
    }

    fn sums(rows: &[UsageRow]) -> (u64, u64, u64, i64) {
        rows.iter().fold((0, 0, 0, 0), |acc, row| {
            (
                acc.0 + row.cpu_usage_usec,
                acc.1 + row.rx_bytes,
                acc.2 + row.tx_bytes,
                acc.3 + (row.ended_at_ms - row.started_at_ms),
            )
        })
    }

    #[test]
    fn a_life_becomes_one_row_per_state() {
        let (rows, open) = replay(&life());
        assert!(open.is_none());
        let states: Vec<_> = rows.iter().map(|row| row.state).collect();
        assert_eq!(states, [RUNNING, SUSPENDED, RUNNING]);
        assert_eq!(rows[0].started_at_ms, 1_000);
        assert_eq!(rows[0].ended_at_ms, 60_000);
        assert_eq!(rows[0].cpu_usage_usec, 30_000_000);
        assert_eq!(rows[1].cpu_usage_usec, 0);
        assert_eq!(rows[2].cpu_usage_usec, 10_000_000);
        assert_eq!(rows[2].closed_by, "destroyed");
        assert_eq!(rows[0].metadata_json, r#"{"team":"search"}"#);
        assert_eq!(sums(&rows), (40_000_000, 9_000, 4_500, 149_005));
    }

    /// vCPUs brought online while a sandbox runs are billed from the resize.
    #[test]
    fn a_live_resize_starts_a_row_at_the_new_shape() {
        use SandboxState::*;
        let (rows, open) = replay(&[
            event(EventKind::Created, Running, 1_000, 0, 0),
            EventRow {
                vcpus: 4,
                ..event(EventKind::Resized, Running, 30_000, 10_000_000, 0)
            },
            event(EventKind::Destroyed, Running, 60_000, 50_000_000, 0),
        ]);
        assert!(open.is_none());
        let shapes: Vec<_> = rows.iter().map(|row| (row.vcpus, row.state)).collect();
        assert_eq!(shapes, [(2, RUNNING), (4, RUNNING)]);
        assert_eq!(rows[0].ended_at_ms, 30_000);
        assert_eq!(rows[1].cpu_usage_usec, 40_000_000);
    }

    #[test]
    fn a_replayed_event_changes_nothing() {
        let mut events = life();
        events.insert(4, events[2].clone());
        events.insert(6, events[3].clone());
        assert_eq!(replay(&events), replay(&life()));
    }

    #[test]
    fn a_missing_event_moves_a_boundary_and_not_the_amount() {
        let full = replay(&life()).0;
        let mut events = life();
        // The suspend never arrived: the first running interval runs on
        // through the resume, and the suspended one is gone.
        events.remove(3);
        let (rows, _) = replay(&events);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ended_at_ms, 150_005);
        let (cpu, rx, tx, duration) = sums(&rows);
        let (full_cpu, full_rx, full_tx, full_duration) = sums(&full);
        assert_eq!(
            (cpu, rx, tx, duration),
            (full_cpu, full_rx, full_tx, full_duration)
        );
    }

    #[test]
    fn a_late_report_from_a_node_the_sandbox_left_moves_nothing() {
        use SandboxState::*;
        let mut adopted = event(EventKind::Started, Running, 2_000, 500, 0);
        adopted.node_id = "node_b".into();
        let released = event(EventKind::Stopped, Suspended, 3_000, 400, 0);
        let (rows, open) = replay(&[
            event(EventKind::Stopped, Suspended, 1_000, 400, 0),
            adopted,
            released,
        ]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, SUSPENDED);
        let open = open.unwrap();
        assert_eq!((open.node_id.as_str(), open.state), ("node_b", RUNNING));
    }

    #[test]
    fn a_checkpoint_splits_at_the_heartbeat_without_changing_the_sum() {
        let start = 10 * HOUR_MS + 1_000;
        let (_, open) = replay(&[event(
            EventKind::Started,
            SandboxState::Running,
            start,
            100,
            10,
        )]);
        let mut open = open.unwrap();
        open.seen_at_ms = start + 1_000;
        open.seen_cpu_usage_usec = 900;
        assert!(checkpoint(&open).is_none(), "same hour");
        open.seen_at_ms = 11 * HOUR_MS + 2_000;
        open.seen_cpu_usage_usec = 5_000;
        open.seen_rx_bytes = 70;
        let (row, next) = checkpoint(&open).unwrap();
        assert_eq!(row.closed_by, CLOSED_BY_CHECKPOINT);
        assert_eq!(
            (row.started_at_ms, row.ended_at_ms),
            (start, 11 * HOUR_MS + 2_000)
        );
        assert_eq!((row.cpu_usage_usec, row.rx_bytes), (4_900, 60));
        assert_eq!(next.started_at_ms, row.ended_at_ms);
        let (closed, _) = advance(
            Some(&next),
            &event(
                EventKind::Destroyed,
                SandboxState::Running,
                12 * HOUR_MS,
                8_000,
                100,
            ),
            &[],
        );
        let closed = closed.unwrap();
        assert_eq!((closed.cpu_usage_usec, closed.rx_bytes), (3_000, 30));
        assert_eq!(row.cpu_usage_usec + closed.cpu_usage_usec, 8_000 - 100);
    }

    #[test]
    fn a_write_off_closes_at_the_last_heartbeat() {
        let (_, open) = replay(&[event(
            EventKind::Started,
            SandboxState::Running,
            1_000,
            0,
            0,
        )]);
        let mut open = open.unwrap();
        open.seen_at_ms = 41_000;
        open.seen_cpu_usage_usec = 7_000_000;
        open.seen_rx_bytes = 300;
        let row = write_off(&open);
        assert_eq!(row.closed_by, CLOSED_BY_WRITE_OFF);
        assert_eq!((row.started_at_ms, row.ended_at_ms), (1_000, 41_000));
        assert_eq!((row.cpu_usage_usec, row.rx_bytes), (7_000_000, 300));
    }

    #[tokio::test]
    async fn the_writer_consumes_a_log_once_and_resumes() {
        let store = Store::open_in_memory().await.unwrap();
        for (i, event) in life().into_iter().enumerate() {
            let row = EventRow {
                node_seq: i as u64 + 1,
                ..event
            };
            store.append_event(&row).await.unwrap();
            if i == 3 {
                drain(&store, "node_a").await.unwrap();
                let open = store.open_usage("sbx_1").await.unwrap().unwrap();
                assert_eq!(open.state, SUSPENDED);
            }
        }
        drain(&store, "node_a").await.unwrap();
        drain(&store, "node_a").await.unwrap();
        let rows = store
            .list_usage(&burrow_store::UsageFilter {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let expected = replay(&life()).0;
        assert_eq!(rows.len(), expected.len());
        assert_eq!(sums(&rows), sums(&expected));
        assert!(store.open_usage("sbx_1").await.unwrap().is_none());
        // A writer that read a stale cursor is refused rather than doubling.
        let stale = UsageCommit {
            cursor: Some(("node_a".into(), 3, 7)),
            rows: expected.clone(),
            changes: Vec::new(),
        };
        assert!(!store.commit_usage(&stale).await.unwrap());
    }

    /// Which sandboxes ran on which node for which lessee, and when, is one
    /// query: the lessee rides each event into the rows it closes, and the
    /// ledger filters and groups by it.
    #[tokio::test]
    async fn the_ledger_answers_by_lessee() {
        let store = Store::open_in_memory().await.unwrap();
        let mut seq = 0;
        for (sandbox, lessee) in [("sbx_a", "acme"), ("sbx_b", "globex"), ("sbx_c", "")] {
            for event in life() {
                seq += 1;
                store
                    .append_event(&EventRow {
                        node_seq: seq,
                        sandbox_id: sandbox.into(),
                        lessee: lessee.into(),
                        ..event
                    })
                    .await
                    .unwrap();
            }
        }
        drain(&store, "node_a").await.unwrap();
        let acme = query(
            &store,
            &api::QueryUsageRequest {
                lessee: "acme".into(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!acme.intervals.is_empty());
        assert!(
            acme.intervals
                .iter()
                .all(|i| i.sandbox_id == "sbx_a" && i.lessee == "acme" && i.node_id == "node_a")
        );
        let grouped = query(
            &store,
            &api::QueryUsageRequest {
                group_by: api::UsageGroup::Lessee as i32,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        let mut groups: Vec<_> = grouped.sums.iter().map(|sum| sum.group.as_str()).collect();
        groups.dedup();
        assert_eq!(groups, ["", "acme", "globex"]);
    }

    /// Events from before the node recorded a sandbox's lessee take it from
    /// the sandbox's row.
    #[tokio::test]
    async fn an_event_without_a_lessee_takes_the_sandboxs() {
        let store = Store::open_in_memory().await.unwrap();
        store
            .insert_placement(&burrow_store::PlacementRow {
                id: "sbx_1".into(),
                node_id: "node_a".into(),
                record: crate::sandboxes::encode(&common::Sandbox {
                    id: "sbx_1".into(),
                    lessee: "acme".into(),
                    ..Default::default()
                }),
                generation: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        for (i, event) in life().into_iter().enumerate() {
            store
                .append_event(&EventRow {
                    node_seq: i as u64 + 1,
                    ..event
                })
                .await
                .unwrap();
        }
        drain(&store, "node_a").await.unwrap();
        let rows = store
            .list_usage(&burrow_store::UsageFilter {
                lessee: Some("acme".into()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), replay(&life()).0.len());
    }

    /// A node that lost a VM on restart reports it from the totals it last
    /// wrote down, which heartbeats had passed, and long after it died.
    #[test]
    fn a_lost_vm_closes_at_its_last_heartbeat_with_what_that_heartbeat_saw() {
        let (_, open) = replay(&[event(
            EventKind::Started,
            SandboxState::Running,
            1_000,
            100,
            0,
        )]);
        let mut open = open.unwrap();
        open.seen_at_ms = 50_000;
        open.seen_cpu_usage_usec = 9_000;
        open.seen_rx_bytes = 70;
        let lost = EventRow {
            detail: DETAIL_LOST.into(),
            ..event(EventKind::Stopped, SandboxState::Stopped, 900_000, 100, 0)
        };
        let (row, next) = advance(Some(&open), &lost, &[]);
        let row = row.unwrap();
        assert_eq!((row.started_at_ms, row.ended_at_ms), (1_000, 50_000));
        assert_eq!((row.cpu_usage_usec, row.rx_bytes), (8_900, 70));
        let next = next.unwrap();
        assert_eq!((next.state, next.started_at_ms), (STOPPED, 900_000));
        // The node's totals go on from what it wrote down.
        let (row, _) = advance(
            Some(&next),
            &event(EventKind::Started, SandboxState::Running, 950_000, 100, 0),
            &[],
        );
        assert_eq!(row.unwrap().cpu_usage_usec, 0);
    }

    /// A sandbox suspended across an upgrade logged nothing with a shape
    /// until it was next used; a node's restart now reports it.
    #[test]
    fn a_recovered_event_opens_what_the_ledger_did_not_know_and_keeps_what_it_did() {
        let recovered = |state| event(EventKind::Recovered, state, 5_000, 300, 10);
        let (rows, open) = replay(&[recovered(SandboxState::Suspended)]);
        assert!(rows.is_empty());
        assert_eq!(open.unwrap().state, SUSPENDED);
        let (rows, open) = replay(&[
            event(EventKind::Stopped, SandboxState::Suspended, 1_000, 300, 10),
            recovered(SandboxState::Suspended),
        ]);
        assert!(rows.is_empty());
        assert_eq!(open.unwrap().started_at_ms, 1_000);
        // A failed sandbox holds its disk, as a stopped one does.
        let (rows, open) = replay(&[
            event(EventKind::Stopped, SandboxState::Suspended, 1_000, 300, 10),
            recovered(SandboxState::Failed),
        ]);
        assert_eq!(rows[0].state, SUSPENDED);
        assert_eq!(open.unwrap().state, STOPPED);
    }

    #[tokio::test]
    async fn sums_cover_closed_and_open_intervals_of_the_tagged_sandboxes() {
        let store = Store::open_in_memory().await.unwrap();
        for (i, event) in life().into_iter().take(5).enumerate() {
            store
                .append_event(&EventRow {
                    node_seq: i as u64 + 1,
                    ..event
                })
                .await
                .unwrap();
        }
        drain(&store, "node_a").await.unwrap();
        let query = |is_open_included, tags: &[(&str, &str)]| api::QueryUsageRequest {
            group_by: api::UsageGroup::Tag as i32,
            group_by_tag: "team".into(),
            is_open_included,
            tags: tags
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        };
        let sums = super::query(&store, &query(false, &[]), None)
            .await
            .unwrap()
            .sums;
        assert_eq!(sums.len(), 2);
        let running = sums.iter().find(|sum| sum.state == RUNNING).unwrap();
        assert_eq!(
            (
                running.group.as_str(),
                running.intervals,
                running.duration_ms
            ),
            ("search", 1, 59_000)
        );
        assert_eq!(running.vcpu_ms, 2 * 59_000);
        let with_open = super::query(&store, &query(true, &[("team", "search")]), None)
            .await
            .unwrap()
            .sums;
        let running = with_open.iter().find(|sum| sum.state == RUNNING).unwrap();
        assert_eq!(running.intervals, 2);
        let none = super::query(&store, &query(true, &[("team", "other")]), None)
            .await
            .unwrap();
        assert!(none.sums.is_empty());
    }

    async fn placed(registry: &crate::sandboxes::SandboxRegistry, sandbox: common::Sandbox) {
        let mut reservation = registry.reserve(&sandbox.id, "").await.unwrap();
        registry
            .write_ahead(&mut reservation, sandbox.clone())
            .await
            .unwrap();
        registry.settle(sandbox, 1).await.unwrap();
        reservation.keep();
    }

    fn report(id: &str, state: SandboxState, generation: u64) -> nodepb::SandboxStateReport {
        nodepb::SandboxStateReport {
            sandbox_id: id.into(),
            state: state as i32,
            generation,
            cpu_usage_usec: 9_000,
            rx_bytes: 80,
            ..Default::default()
        }
    }

    /// A write-off closes every interval on the node at its last heartbeat.
    /// What stays on the node, or is placed back on it, is metered again
    /// from its first heartbeat back, in the state it reports, and nothing
    /// is opened twice or for a copy placed elsewhere since.
    #[tokio::test]
    async fn a_sandbox_kept_through_a_write_off_is_metered_from_its_return() {
        use SandboxState::*;
        let registry = crate::sandboxes::SandboxRegistry::in_memory().await;
        let store = registry.store().as_ref();
        let node = |id: &str| burrow_store::NodeRow {
            id: id.into(),
            ..Default::default()
        };
        store.register_node(&node("n1"), None, 8).await.unwrap();
        store.register_node(&node("n2"), None, 8).await.unwrap();
        let held = [
            ("sbx_suspended", Suspended, false),
            ("sbx_durable", Suspended, true),
            ("sbx_running", Running, false),
            ("sbx_stopped", Stopped, false),
            ("sbx_moved", Suspended, true),
        ];
        for (i, (id, state, is_durable)) in held.into_iter().enumerate() {
            let sandbox = common::Sandbox {
                id: id.into(),
                node_id: "n1".into(),
                state: state as i32,
                is_durable,
                ..Default::default()
            };
            placed(&registry, sandbox).await;
            let kind = match state {
                Running => EventKind::Started,
                _ => EventKind::Stopped,
            };
            let logged = EventRow {
                node_id: "n1".into(),
                node_seq: i as u64 + 1,
                sandbox_id: id.into(),
                ..event(kind, state, 1_000, 100, 0)
            };
            store.append_event(&logged).await.unwrap();
        }
        drain(store, "n1").await.unwrap();
        let totals: Vec<_> = held
            .iter()
            .map(|(id, ..)| (id.to_string(), 4_000, 40, 20))
            .collect();
        store.observe_usage("n1", 5_000, &totals).await.unwrap();

        let epoch = store.next_leader_epoch().await.unwrap();
        let out = registry
            .write_off("n1", &common::NodeInfo::default(), i64::MAX, epoch)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((out.stayed.len(), out.unplaced.len()), (3, 2));
        assert_eq!(close_node(store, "n1").await.unwrap(), 5);
        assert!(store.list_open_usage(None).await.unwrap().is_empty());
        for (id, ..) in held {
            let last = store.last_usage(id).await.unwrap().unwrap();
            assert_eq!(last.closed_by, CLOSED_BY_WRITE_OFF);
            assert_eq!((last.ended_at_ms, last.cpu_usage_usec), (5_000, 3_900));
        }

        let (moved, generation) = registry.placed("sbx_moved").await.unwrap();
        let on_n2 = registry
            .move_to(&moved, "", generation, "n2")
            .await
            .unwrap();
        let moved = common::Sandbox {
            node_id: "n2".into(),
            ..moved
        };
        registry.settle(moved, on_n2).await.unwrap();

        store.register_node(&node("n1"), None, 8).await.unwrap();
        let back = vec![
            report("sbx_suspended", Suspended, 1),
            report("sbx_durable", Suspended, 1),
            // Its VM died with the node, which brings it back stopped.
            report("sbx_running", Stopped, 1),
            report("sbx_stopped", Stopped, 1),
            report("sbx_moved", Suspended, 1),
        ];
        let row = burrow_store::NodeRow {
            last_heartbeat_ms: burrow_common::unix_now_ms(),
            ..node("n1")
        };
        let reconciled = registry
            .reconcile(
                row,
                &common::NodeInfo::default(),
                1,
                &back,
                crate::sandboxes::Holdings::default(),
            )
            .await
            .unwrap();
        assert_eq!(reconciled.replaced, ["sbx_durable"]);
        assert_eq!(meter_put_back(store, "n1", 90_000, &back).await.unwrap(), 4);
        for (id, state) in [
            ("sbx_suspended", SUSPENDED),
            ("sbx_durable", SUSPENDED),
            ("sbx_running", STOPPED),
            ("sbx_stopped", STOPPED),
        ] {
            let open = store.open_usage(id).await.unwrap().unwrap();
            assert_eq!((open.node_id.as_str(), open.state), ("n1", state), "{id}");
            assert_eq!((open.started_at_ms, open.cpu_usage_usec), (90_000, 9_000));
            assert_eq!((open.vcpus, open.mem_mib), (2, 2048));
            assert_eq!(open.metadata_json, r#"{"team":"search"}"#);
        }
        assert!(store.open_usage("sbx_moved").await.unwrap().is_none());

        // A repeated beat, and the node's own report of a restart from
        // before it was heard from again, open nothing more.
        assert_eq!(
            meter_put_back(store, "n1", 120_000, &back).await.unwrap(),
            0
        );
        let recovered = EventRow {
            node_id: "n1".into(),
            node_seq: 6,
            sandbox_id: "sbx_suspended".into(),
            ..event(EventKind::Recovered, Suspended, 60_000, 9_000, 80)
        };
        store.append_event(&recovered).await.unwrap();
        drain(store, "n1").await.unwrap();
        let open = store.open_usage("sbx_suspended").await.unwrap().unwrap();
        assert_eq!(open.started_at_ms, 90_000);
        let rows = store
            .list_usage(&burrow_store::UsageFilter {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 5);
    }

    /// A sandbox the ledger has not seen yet, or whose interval closed for
    /// any reason but a write-off, is left to the events that meter it.
    #[test]
    fn only_a_write_off_is_reopened() {
        let report = report("sbx_1", SandboxState::Running, 1);
        let closed = |closed_by: &str| UsageRow {
            sandbox_id: "sbx_1".into(),
            closed_by: closed_by.into(),
            ..Default::default()
        };
        assert!(put_back(&closed(CLOSED_BY_WRITE_OFF), "n1", &report, 1).is_some());
        for closed_by in [
            "destroyed",
            "stopped",
            CLOSED_BY_VANISHED,
            CLOSED_BY_CHECKPOINT,
        ] {
            assert!(put_back(&closed(closed_by), "n1", &report, 1).is_none());
        }
    }

    fn outage(from_ms: i64, to_ms: Option<i64>) -> Outage {
        Outage {
            node_id: "node_a".into(),
            from_ms,
            to_ms,
        }
    }

    /// Whether any closed row or open interval bills time inside `from..to`.
    fn bills_inside(rows: &[UsageRow], open: Option<&OpenUsageRow>, from: i64, to: i64) -> bool {
        rows.iter()
            .map(|row| (row.started_at_ms, row.ended_at_ms))
            .chain(open.map(|open| (open.started_at_ms, open.seen_at_ms.max(open.started_at_ms))))
            .any(|(start, end)| start < to && end > from)
    }

    fn replay_through(
        events: &[EventRow],
        outages: &[Outage],
    ) -> (Vec<UsageRow>, Option<OpenUsageRow>) {
        let mut open = None;
        let mut rows = Vec::new();
        for event in events {
            let (row, next) = advance(open.as_ref(), event, outages);
            rows.extend(row);
            open = next;
        }
        (rows, open)
    }

    /// An event the node logged while written off, delivered once it was
    /// back, opens nothing inside the outage; one dated after it applies.
    #[test]
    fn an_event_inside_an_outage_moves_nothing() {
        use SandboxState::*;
        let outages = [outage(10_000, Some(50_000))];
        let late = [
            event(EventKind::Started, Running, 20_000, 500, 0),
            event(EventKind::Stopped, Suspended, 30_000, 900, 0),
            event(EventKind::Recovered, Suspended, 49_999, 900, 0),
        ];
        assert_eq!(replay_through(&late, &outages), (Vec::new(), None));
        let mut events = late.to_vec();
        events.push(event(EventKind::Started, Running, 50_000, 900, 0));
        let (rows, open) = replay_through(&events, &outages);
        assert!(rows.is_empty());
        assert_eq!(open.unwrap().started_at_ms, 50_000);
        // An outage that has not ended takes everything after its start.
        let (rows, open) = replay_through(&events, &[outage(10_000, None)]);
        assert!(rows.is_empty() && open.is_none());
        // Another node's outage is not this one's.
        let elsewhere = Outage {
            node_id: "node_b".into(),
            ..outage(10_000, None)
        };
        let (rows, _) = replay_through(&late, &[elsewhere]);
        assert_eq!(rows[0].started_at_ms, 20_000);
    }

    /// An interval a late event opened before the outage closes at its last
    /// reading, never across the outage, and the amount it carried is kept.
    #[test]
    fn an_interval_begun_before_an_outage_closes_at_its_last_reading() {
        use SandboxState::*;
        let outages = [outage(10_000, Some(50_000))];
        let events = [
            event(EventKind::Stopped, Suspended, 7_000, 400, 30),
            event(EventKind::Started, Running, 30_000, 900, 30),
            event(EventKind::Started, Running, 60_000, 900, 30),
            event(EventKind::Destroyed, Running, 70_000, 2_900, 90),
        ];
        let (rows, open) = replay_through(&events, &outages);
        assert!(open.is_none());
        assert!(!bills_inside(&rows, None, 10_000, 50_000), "{rows:?}");
        let spans: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row.state,
                    row.started_at_ms,
                    row.ended_at_ms,
                    row.closed_by.as_str(),
                )
            })
            .collect();
        assert_eq!(
            spans,
            [
                (SUSPENDED, 7_000, 7_000, CLOSED_BY_WRITE_OFF),
                (RUNNING, 60_000, 70_000, "destroyed"),
            ]
        );
        assert_eq!(rows[1].cpu_usage_usec, 2_000);
        // The same log replayed, and the in-outage event replayed, change
        // nothing.
        let mut doubled = events.to_vec();
        doubled.insert(2, events[1].clone());
        doubled.insert(4, events[2].clone());
        assert_eq!(replay_through(&doubled, &outages), (rows, None));
    }

    /// The write-off opens an outage at the node's last heartbeat and its
    /// registration ends it. Events the node logged meanwhile, read before
    /// or after its first heartbeat back, bill nothing inside it, and the
    /// heartbeat meters what the node holds from then on.
    #[tokio::test]
    async fn nothing_is_billed_inside_a_nodes_outage() {
        use SandboxState::*;
        let registry = crate::sandboxes::SandboxRegistry::in_memory().await;
        let store = registry.store().as_ref();
        let node = |heartbeat: i64| burrow_store::NodeRow {
            id: "n1".into(),
            last_heartbeat_ms: heartbeat,
            ..Default::default()
        };
        store.register_node(&node(8_000), None, 8).await.unwrap();
        let mut seq = 0;
        let mut log = |sandbox: &str, event: EventRow| {
            seq += 1;
            EventRow {
                node_id: "n1".into(),
                node_seq: seq,
                sandbox_id: sandbox.into(),
                ..event
            }
        };
        let mut logged = Vec::new();
        for id in ["sbx_late", "sbx_quiet"] {
            placed(
                &registry,
                common::Sandbox {
                    id: id.into(),
                    node_id: "n1".into(),
                    state: Running as i32,
                    ..Default::default()
                },
            )
            .await;
            logged.push(log(id, event(EventKind::Started, Running, 1_000, 0, 0)));
        }
        for event in &logged {
            store.append_event(event).await.unwrap();
        }
        drain(store, "n1").await.unwrap();
        let beat = |cpu| {
            ["sbx_late", "sbx_quiet"]
                .map(|id| (id.to_string(), cpu, 0u64, 0u64))
                .to_vec()
        };
        store
            .observe_usage("n1", 5_000, &beat(4_000))
            .await
            .unwrap();

        let epoch = store.next_leader_epoch().await.unwrap();
        registry
            .write_off("n1", &common::NodeInfo::default(), i64::MAX, epoch)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(close_node(store, "n1").await.unwrap(), 2);
        assert_eq!(
            store.list_outages().await.unwrap(),
            [Outage {
                node_id: "n1".into(),
                from_ms: 8_000,
                to_ms: None
            }]
        );
        store.register_node(&node(80_000), None, 8).await.unwrap();
        assert_eq!(store.list_outages().await.unwrap()[0].to_ms, Some(80_000));

        // Logged before the node went silent and pushed once it was back.
        let late = [
            log(
                "sbx_late",
                event(EventKind::Stopped, Suspended, 7_000, 4_500, 0),
            ),
            log(
                "sbx_quiet",
                event(EventKind::Stopped, Suspended, 7_000, 4_500, 0),
            ),
            // Logged while it was written off.
            log(
                "sbx_late",
                event(EventKind::Started, Running, 30_000, 4_600, 0),
            ),
            log(
                "sbx_late",
                event(EventKind::Recovered, Running, 40_000, 4_700, 0),
            ),
        ];
        for event in &late {
            store.append_event(event).await.unwrap();
        }
        drain(store, "n1").await.unwrap();
        // A heartbeat after its return moves no reading taken before the
        // outage.
        store
            .observe_usage("n1", 85_000, &beat(9_000))
            .await
            .unwrap();
        let quiet = store.open_usage("sbx_quiet").await.unwrap().unwrap();
        assert_eq!((quiet.started_at_ms, quiet.seen_at_ms), (7_000, 7_000));

        let back = vec![
            report("sbx_late", Running, 1),
            report("sbx_quiet", Suspended, 1),
        ];
        assert_eq!(meter_put_back(store, "n1", 85_000, &back).await.unwrap(), 2);
        let rows = store
            .list_usage(&burrow_store::UsageFilter {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        for open in store.list_open_usage(None).await.unwrap() {
            assert_eq!(open.started_at_ms, 85_000, "{}", open.sandbox_id);
            assert!(!bills_inside(&rows, Some(&open), 8_000, 80_000), "{rows:?}");
        }
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|row| row.closed_by == CLOSED_BY_WRITE_OFF));
        let cpu: u64 = rows.iter().map(|row| row.cpu_usage_usec).sum();
        assert_eq!(cpu, 2 * 4_000);
        assert_eq!(meter_put_back(store, "n1", 90_000, &back).await.unwrap(), 0);
    }

    fn released(at: i64, cpu: u64, rx: u64) -> EventRow {
        EventRow {
            detail: DETAIL_RELEASED.into(),
            ..event(EventKind::Stopped, SandboxState::Suspended, at, cpu, rx)
        }
    }

    /// A sandbox leaves its node's interval as the node lets go of it for a
    /// move, is counted suspended with no node until another takes it up,
    /// and a late report from the node it left moves nothing.
    #[test]
    fn a_released_sandbox_is_suspended_on_no_node_until_taken_up() {
        use SandboxState::*;
        let mut adopted = event(EventKind::Started, Running, 200_000, 3_000, 70);
        adopted.node_id = "node_b".into();
        let (rows, open) = replay(&[
            event(EventKind::Started, Running, 1_000, 0, 0),
            released(60_000, 3_000, 70),
            event(EventKind::Stopped, Suspended, 70_000, 3_000, 70),
            adopted,
        ]);
        let spans: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row.node_id.as_str(),
                    row.state,
                    row.started_at_ms,
                    row.ended_at_ms,
                )
            })
            .collect();
        assert_eq!(
            spans,
            [
                ("node_a", RUNNING, 1_000, 60_000),
                ("", SUSPENDED, 60_000, 200_000),
            ]
        );
        assert_eq!((rows[0].cpu_usage_usec, rows[1].cpu_usage_usec), (3_000, 0));
        let open = open.unwrap();
        assert_eq!((open.node_id.as_str(), open.state), ("node_b", RUNNING));
        // Handed back to the node it left.
        let (rows, open) = replay(&[
            event(EventKind::Started, Running, 1_000, 0, 0),
            released(60_000, 3_000, 70),
            event(EventKind::Started, Running, 61_000, 3_000, 70),
        ]);
        assert_eq!(rows.last().unwrap().node_id, "");
        assert_eq!(open.unwrap().node_id, "node_a");
    }

    /// A move that left the sandbox unplaced, its start waiting for a slot,
    /// keeps no interval open on the node it left. The sweep reads the
    /// unheld interval, so it checkpoints hourly, and it ends when a node
    /// takes the sandbox up, or as vanished at the last sweep that found it
    /// placed once it is removed.
    #[tokio::test]
    async fn a_sandbox_left_unplaced_by_a_move_is_metered_suspended_on_no_node() {
        let store = Store::open_in_memory().await.unwrap();
        for id in ["sbx_waits", "sbx_removed"] {
            store
                .insert_placement(&burrow_store::PlacementRow {
                    id: id.into(),
                    generation: 1,
                    ..Default::default()
                })
                .await
                .unwrap();
        }
        store
            .put_pending(&burrow_store::PendingPlacementRow {
                sandbox_id: "sbx_waits".into(),
                lessee: String::new(),
                source: String::new(),
                node_id: String::new(),
                node_labels: "{}".into(),
                is_cpuset_dropped: false,
                reason: "no slot free".into(),
                requested_at_ms: 61_000,
                attempted_at_ms: 61_000,
            })
            .await
            .unwrap();
        let mut seq = 0;
        let mut append = |id: &str, node: &str, event: EventRow| {
            seq += 1;
            EventRow {
                sandbox_id: id.into(),
                node_id: node.into(),
                node_seq: seq,
                ..event
            }
        };
        let mut logged = Vec::new();
        for id in ["sbx_waits", "sbx_removed"] {
            logged.push(append(
                id,
                "n1",
                event(EventKind::Started, SandboxState::Running, 1_000, 0, 0),
            ));
            logged.push(append(id, "n1", released(60_000, 3_000, 70)));
        }
        for event in &logged {
            store.append_event(event).await.unwrap();
        }
        drain(&store, "n1").await.unwrap();
        assert!(store.list_open_usage(Some("n1")).await.unwrap().is_empty());
        assert_eq!(store.list_open_usage(Some("")).await.unwrap().len(), 2);
        // A heartbeat from the node it left reads nothing of it.
        let beat = [("sbx_waits".to_string(), 9_999u64, 9_999u64, 9_999u64)];
        store.observe_usage("n1", 90_000, &beat).await.unwrap();

        store.remove_placement("sbx_removed").await.unwrap();
        let hour = HOUR_MS;
        for now in [120_000, hour + 1_000, hour + 61_000] {
            sweep_open(&store, now, |_| false).await.unwrap();
        }
        let waits = store.open_usage("sbx_waits").await.unwrap().unwrap();
        assert_eq!(
            (waits.node_id.as_str(), waits.state, waits.started_at_ms),
            ("", SUSPENDED, hour + 1_000)
        );
        assert_eq!(waits.seen_at_ms, hour + 61_000);
        assert!(store.open_usage("sbx_removed").await.unwrap().is_none());

        store.remove_pending("sbx_waits").await.unwrap();
        let taken_up = EventRow {
            node_seq: 1,
            sandbox_id: "sbx_waits".into(),
            node_id: "n2".into(),
            ..event(
                EventKind::Started,
                SandboxState::Running,
                hour + 90_000,
                3_000,
                70,
            )
        };
        store.append_event(&taken_up).await.unwrap();
        drain(&store, "n2").await.unwrap();
        let rows = store
            .list_usage(&burrow_store::UsageFilter {
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap();
        let of = |id: &str| -> Vec<_> {
            rows.iter()
                .filter(|row| row.sandbox_id == id)
                .map(|row| {
                    (
                        row.node_id.as_str(),
                        row.state,
                        row.started_at_ms,
                        row.ended_at_ms,
                        row.closed_by.as_str(),
                    )
                })
                .collect()
        };
        assert_eq!(
            of("sbx_waits"),
            [
                ("n1", RUNNING, 1_000, 60_000, "stopped"),
                ("", SUSPENDED, 60_000, hour + 1_000, CLOSED_BY_CHECKPOINT),
                ("", SUSPENDED, hour + 1_000, hour + 90_000, "started"),
            ]
        );
        assert_eq!(
            of("sbx_removed"),
            [
                ("n1", RUNNING, 1_000, 60_000, "stopped"),
                ("", SUSPENDED, 60_000, 60_000, CLOSED_BY_VANISHED),
            ]
        );
        assert!(
            rows.iter()
                .filter(|row| row.node_id.is_empty())
                .all(|row| row.cpu_usage_usec == 0)
        );
        let open = store.open_usage("sbx_waits").await.unwrap().unwrap();
        assert_eq!((open.node_id.as_str(), open.state), ("n2", RUNNING));
    }

    #[tokio::test]
    async fn heartbeats_feed_the_write_off() {
        let store = Store::open_in_memory().await.unwrap();
        let started = EventRow {
            node_seq: 1,
            ..event(EventKind::Started, SandboxState::Running, 1_000, 100, 0)
        };
        store.append_event(&started).await.unwrap();
        drain(&store, "node_a").await.unwrap();
        let beat = |at, cpu| (at, vec![("sbx_1".to_string(), cpu, 50u64, 25u64)]);
        let (at, totals) = beat(6_000, 2_100);
        store.observe_usage("node_a", at, &totals).await.unwrap();
        // An older beat, or one about another node, does not move the reading.
        let (at, totals) = beat(5_000, 9_999);
        store.observe_usage("node_a", at, &totals).await.unwrap();
        store.observe_usage("node_b", 7_000, &totals).await.unwrap();
        let open = store.list_open_usage(Some("node_a")).await.unwrap();
        let row = write_off(&open[0]);
        assert_eq!(
            (row.ended_at_ms, row.cpu_usage_usec, row.rx_bytes),
            (6_000, 2_000, 50)
        );
    }
}
