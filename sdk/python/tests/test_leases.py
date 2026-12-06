"""Leases, slot caps and the lessee a sandbox runs for."""

from burrow import Burrow, Lease, LeaseEvent, SlotUsage
from burrow._pb import api_pb2, common_pb2
from burrow._transport import _DEFAULT


class _Recorded:
    """Answers every call with `responses[method]` and keeps the requests."""

    def __init__(self, responses):
        self.responses = responses
        self.requests = {}

    def unary(self, method, request, timeout=_DEFAULT):
        self.requests[method] = request
        return self.responses[method]

    def retain(self):
        return self

    def close(self):
        pass


def _burrow(responses):
    burrow = Burrow(endpoint="localhost:1")
    burrow.close()
    transport = _Recorded(responses)
    burrow._transport = transport
    burrow.sandboxes._transport = transport
    burrow.templates._transport = transport
    return burrow, transport


def test_a_lease_is_granted_listed_and_released():
    lease = api_pb2.Lease(
        node_id="mac-1",
        lessee="acme",
        started_at_unix_ms=1_000,
        min_release_at_unix_ms=86_401_000,
        slots=[api_pb2.SlotUsage(**{"class": "vz", "used": 1, "max": 2})],
    )
    burrow, transport = _burrow(
        {
            "LeaseNode": lease,
            "ListLeases": api_pb2.ListLeasesResponse(leases=[lease]),
            "ReleaseNode": api_pb2.ReleaseNodeResponse(),
        }
    )
    granted = burrow.lease_node("mac-1", "acme", min_duration=86_400)
    assert transport.requests["LeaseNode"].min_duration_secs == 86_400
    assert isinstance(granted, Lease)
    assert granted.slots == [SlotUsage(cls="vz", used=1, max=2)]
    assert granted.min_release_at.timestamp() == 86_401

    [listed] = burrow.leases(lessee="acme")
    assert transport.requests["ListLeases"].lessee == "acme"
    assert listed.node_id == "mac-1"

    burrow.release_node("mac-1", "acme")
    assert transport.requests["ReleaseNode"].node_id == "mac-1"
    assert transport.requests["ReleaseNode"].lessee == "acme"


def test_lease_events_name_their_kind_and_reason():
    burrow, _ = _burrow(
        {
            "ListLeaseEvents": api_pb2.ListLeaseEventsResponse(
                events=[
                    api_pb2.LeaseEvent(
                        id=2,
                        at_unix_ms=5_000,
                        node_id="mac-1",
                        lessee="acme",
                        kind=api_pb2.LEASE_EVENT_KIND_RELEASE_REFUSED,
                        reason="1 sandbox(es) or build(s) of the lessee are still on the node",
                        actor="ab12",
                    )
                ]
            )
        }
    )
    [event] = burrow.lease_events(node_id="mac-1")
    assert isinstance(event, LeaseEvent)
    assert event.kind == "release_refused"
    assert "still on the node" in event.reason
    assert event.actor == "ab12"


def test_a_create_names_its_lessee_and_waits_for_a_slot():
    burrow, transport = _burrow(
        {
            "CreateSandbox": common_pb2.Sandbox(
                id="sbx_1", node_id="mac-1", lessee="acme", state=common_pb2.SANDBOX_STATE_RUNNING
            ),
            "ListSandboxes": api_pb2.ListSandboxesResponse(
                sandboxes=[common_pb2.Sandbox(id="sbx_1", lessee="acme")]
            ),
        }
    )
    sandbox = burrow.sandboxes.create(template="macos", lessee="acme", wait_for_slot=300)
    request = transport.requests["CreateSandbox"]
    assert request.lessee == "acme"
    assert request.wait_for_slot_secs == 300
    assert sandbox.lessee == "acme"

    [listed] = burrow.sandboxes.list(lessee="acme")
    assert transport.requests["ListSandboxes"].lessee == "acme"
    assert listed.lessee == "acme"


def test_a_create_from_a_snapshot_can_require_its_memory():
    burrow, transport = _burrow(
        {
            "CreateSandbox": common_pb2.Sandbox(
                id="sbx_1",
                state=common_pb2.SANDBOX_STATE_RUNNING,
                is_memory_discarded=True,
                memory_discarded_reason="no node's CPU can take it",
            ),
        }
    )
    sandbox = burrow.sandboxes.create(snapshot="snap_1")
    assert not transport.requests["CreateSandbox"].is_memory_required
    assert sandbox.memory_discarded
    assert sandbox.memory_discarded_reason == "no node's CPU can take it"
    burrow.sandboxes.create(snapshot="snap_1", require_memory=True)
    assert transport.requests["CreateSandbox"].is_memory_required


def test_usage_filters_and_groups_by_lessee():
    burrow, transport = _burrow(
        {
            "QueryUsage": api_pb2.QueryUsageResponse(
                intervals=[api_pb2.UsageInterval(sandbox_id="sbx_1", node_id="mac-1", lessee="acme")]
            )
        }
    )
    report = burrow.usage(lessee="acme")
    assert transport.requests["QueryUsage"].lessee == "acme"
    assert report.intervals[0].lessee == "acme"
    burrow.usage(group_by="lessee")
    assert transport.requests["QueryUsage"].group_by == api_pb2.USAGE_GROUP_LESSEE


def test_a_node_reports_its_lease_rule_and_caps():
    burrow, _ = _burrow(
        {
            "ListNodes": api_pb2.ListNodesResponse(
                nodes=[
                    api_pb2.Node(
                        info=common_pb2.NodeInfo(
                            id="mac-1",
                            is_lease_required=True,
                            max_sandboxes_by_hypervisor={"vz": 2},
                        )
                    )
                ]
            )
        }
    )
    [node] = burrow.nodes()
    assert node.lease_required
    assert node.max_sandboxes == 0
    assert node.max_sandboxes_by_hypervisor == {"vz": 2}


def test_a_volume_names_its_lessee():
    burrow, transport = _burrow(
        {"CreateVolume": common_pb2.Volume(name="data", node_id="n1", lessee="acme")}
    )
    burrow.volumes._transport = transport
    volume = burrow.volumes.create("data", lessee="acme")
    assert transport.requests["CreateVolume"].lessee == "acme"
    assert volume.lessee == "acme"


def test_a_snapshot_names_its_lessee():
    burrow, transport = _burrow(
        {
            "ListSnapshots": api_pb2.ListSnapshotsResponse(
                snapshots=[common_pb2.Snapshot(id="snap_1", lessee="acme")]
            )
        }
    )
    burrow.snapshots._transport = transport
    [snapshot] = burrow.snapshots.list(lessee="acme")
    assert transport.requests["ListSnapshots"].lessee == "acme"
    assert snapshot.lessee == "acme"


def test_a_sandbox_waiting_for_a_slot_says_so():
    from burrow.sandbox import _to_sandbox_info

    info = _to_sandbox_info(
        common_pb2.Sandbox(
            id="sbx_1", is_placement_pending=True, state_reason="waiting for a slot to start"
        )
    )
    assert info.placement_pending
    assert info.state_reason.startswith("waiting for a slot")
