"""Reshaping a sandbox and moving its clocks, as the calls go out and their
answers come back."""

import pytest

from burrow import BurrowError, LimitsOutcome, ResourceOutcome, ResourcesUpdate
from burrow._pb import api_pb2, common_pb2


def answering(transport, response):
    calls = []

    def unary(method, request, timeout=None):
        calls.append((method, request))
        return response

    transport.unary = unary
    return calls


def test_a_resources_update_names_its_fields_and_reads_back_each_outcome(transport, sandbox):
    calls = answering(
        transport,
        api_pb2.UpdateResourcesResponse(
            sandbox=common_pb2.Sandbox(
                id="sbx_test",
                policy=common_pb2.Policy(resources=common_pb2.ResourcePolicy(disk_mib=1024)),
            ),
            vcpus=api_pb2.ResourceOutcome(
                change=api_pb2.RESOURCE_CHANGE_NEXT_BOOT, previous=1, value=2
            ),
            mem_mib=api_pb2.ResourceOutcome(
                change=api_pb2.RESOURCE_CHANGE_REFUSED, previous=512, value=512, reason="no"
            ),
            disk_mib=api_pb2.ResourceOutcome(
                change=api_pb2.RESOURCE_CHANGE_OFFLINE, previous=2048, value=1024
            ),
            filesystem_bytes=1 << 30,
        ),
    )
    updated = sandbox.update_resources(vcpus=2, memory_mib=1024, disk_mib=1024)
    method, request = calls[0]
    assert method == "UpdateResources"
    assert request.sandbox_id == "sbx_test"
    assert (request.vcpus, request.mem_mib, request.disk_mib) == (2, 1024, 1024)
    assert updated == ResourcesUpdate(
        vcpus=ResourceOutcome(change="next_boot", previous=1, value=2),
        memory_mib=ResourceOutcome(change="refused", previous=512, value=512, reason="no"),
        disk_mib=ResourceOutcome(change="offline", previous=2048, value=1024),
        filesystem_bytes=1 << 30,
    )
    assert sandbox.disk_mib == 1024


def test_host_limits_go_out_with_dockers_names_and_come_back_as_one_outcome(
    transport, sandbox
):
    resources = common_pb2.ResourcePolicy(
        vcpus=2, cpus=0.5, cpu_shares=512, cpuset_cpus="0-1", blkio_weight=500
    )
    calls = answering(
        transport,
        api_pb2.UpdateResourcesResponse(
            sandbox=common_pb2.Sandbox(
                id="sbx_test", policy=common_pb2.Policy(resources=resources)
            ),
            limits=api_pb2.LimitsOutcome(change=api_pb2.RESOURCE_CHANGE_LIVE),
        ),
    )
    updated = sandbox.update_resources(cpus=0.5, cpu_shares=512, cpuset_cpus="", blkio_weight=0)
    _, request = calls[0]
    assert request.cpus == 0.5
    assert request.cpu_shares == 512
    # An empty cpuset and a zero weight clear them, so they are sent.
    assert request.HasField("cpuset_cpus") and request.HasField("blkio_weight")
    assert not request.HasField("vcpus")
    assert updated.limits == LimitsOutcome(change="live")
    assert updated.vcpus is None
    policy = sandbox.policy.resources
    assert (policy.cpus, policy.cpu_shares, policy.cpuset_cpus, policy.blkio_weight) == (
        0.5,
        512,
        "0-1",
        500,
    )


def test_memory_grows_live_and_a_shrink_reports_where_it_stopped(transport, sandbox):
    answering(
        transport,
        api_pb2.UpdateResourcesResponse(
            sandbox=common_pb2.Sandbox(
                id="sbx_test",
                policy=common_pb2.Policy(
                    resources=common_pb2.ResourcePolicy(
                        mem_mib=3072, max_mem_mib=16384, boot_mem_mib=1024
                    )
                ),
            ),
            mem_mib=api_pb2.ResourceOutcome(
                change=api_pb2.RESOURCE_CHANGE_PARTIAL,
                previous=8192,
                value=3072,
                reason="pages it could not move",
            ),
        ),
    )
    updated = sandbox.update_resources(memory_mib=1024)
    assert updated.memory_mib == ResourceOutcome(
        change="partial", previous=8192, value=3072, reason="pages it could not move"
    )
    assert (sandbox.memory_mib, sandbox.max_memory_mib) == (3072, 16384)


def test_a_growth_limit_goes_out_with_a_create_policy():
    from burrow import ResourcePolicy
    from burrow._policy import from_resources, to_resources

    raw = to_resources(
        ResourcePolicy(memory_mib=1024, max_memory_mib=16384, max_vcpus=4, boot_memory_mib=9)
    )
    assert (raw.mem_mib, raw.max_mem_mib, raw.max_vcpus, raw.boot_mem_mib) == (1024, 16384, 4, 0)
    assert from_resources(raw).max_memory_mib == 16384
    assert from_resources(raw).max_vcpus == 4


def test_a_field_not_asked_for_is_absent_on_the_wire_and_in_the_answer(transport, sandbox):
    calls = answering(
        transport,
        api_pb2.UpdateResourcesResponse(
            disk_mib=api_pb2.ResourceOutcome(
                change=api_pb2.RESOURCE_CHANGE_LIVE, previous=1024, value=2048
            )
        ),
    )
    updated = sandbox.update_resources(disk_mib=2048)
    assert not calls[0][1].HasField("vcpus")
    assert updated.disk_mib.change == "live" and updated.vcpus is None


@pytest.mark.parametrize(
    "bad", [{"disk_mib": 0}, {"vcpus": -1}, {"memory_mib": 1.5}, {"vcpus": True}]
)
def test_a_value_that_is_not_a_positive_integer_is_refused_before_the_call(
    transport, sandbox, bad
):
    calls = answering(transport, api_pb2.UpdateResourcesResponse())
    with pytest.raises(BurrowError):
        sandbox.update_resources(**bad)
    assert calls == []


def test_a_lifetime_update_sends_only_what_it_was_given(transport, sandbox):
    calls = answering(transport, common_pb2.Sandbox(id="sbx_test"))
    sandbox.update_lifetime(max_lifetime_secs=7200, snapshot_keep_last=2)
    method, request = calls[0]
    assert method == "UpdateLifetime"
    assert request.max_lifetime_secs == 7200 and request.snapshot_keep_last == 2
    assert not request.HasField("idle_suspend_secs")
    assert not request.HasField("snapshot_expiration_secs")


def test_checkpoints_are_turned_on_and_a_record_says_how_old_the_latest_is(transport, sandbox):
    at_ms = 1_794_475_800_000
    calls = answering(
        transport,
        common_pb2.Sandbox(
            id="sbx_test",
            policy=common_pb2.Policy(
                lifetime=common_pb2.LifetimePolicy(checkpoint_secs=300, is_memory_checkpointed=True)
            ),
            checkpoint_at_unix_ms=at_ms,
            checkpoint_kind=common_pb2.CHECKPOINT_KIND_MEMORY,
        ),
    )
    info = sandbox.update_lifetime(checkpoint_secs=300, checkpoint_memory=True)
    _, request = calls[0]
    assert request.checkpoint_secs == 300 and request.is_memory_checkpointed
    assert not request.HasField("max_lifetime_secs")
    assert info.policy.lifetime.checkpoint_secs == 300
    assert info.policy.lifetime.checkpoint_memory
    assert int(info.checkpoint_at.timestamp() * 1000) == at_ms
    assert info.checkpoint_kind == "memory"

    answering(transport, common_pb2.Sandbox(id="sbx_test"))
    plain = sandbox.update_lifetime(max_lifetime_secs=60)
    assert plain.checkpoint_at is None and plain.checkpoint_kind is None


def test_a_remote_readers_generation_reads_back_on_its_mount(transport, sandbox):
    answering(
        transport,
        common_pb2.Sandbox(
            id="sbx_test",
            policy=common_pb2.Policy(
                volumes=[
                    common_pb2.VolumeMount(
                        volume="data", path="/data", is_read_only=True, generation=1_794_475_800_000
                    )
                ]
            ),
        ),
    )
    info = sandbox.update_lifetime(max_lifetime_secs=60)
    assert info.policy.volumes[0].read_only
    assert info.policy.volumes[0].generation == 1_794_475_800_000


def test_a_fork_sends_only_the_shape_it_changes(transport, sandbox):
    calls = answering(transport, common_pb2.Sandbox(id="sbx_child"))
    child = sandbox.fork(memory_mib=4096, disk_mib=8192)
    method, request = calls[0]
    assert method == "ForkSandbox"
    resources = request.policy.resources
    assert (resources.vcpus, resources.mem_mib, resources.disk_mib) == (0, 4096, 8192)
    assert not request.policy.HasField("network")
    assert not request.policy.HasField("lifetime")
    assert child.id == "sbx_child"
    sandbox.fork()
    assert not calls[1][1].HasField("policy")


def test_a_fork_can_require_the_memory_and_reports_it_discarded(transport, sandbox):
    calls = answering(
        transport,
        common_pb2.Sandbox(
            id="sbx_child",
            is_memory_discarded=True,
            memory_discarded_reason="saved by firecracker v1.16.1",
        ),
    )
    child = sandbox.fork()
    assert not calls[0][1].is_memory_required
    assert child.memory_discarded
    assert child.memory_discarded_reason == "saved by firecracker v1.16.1"
    sandbox.fork(require_memory=True)
    assert calls[1][1].is_memory_required


def test_a_bandwidth_update_sends_only_the_direction_it_names(transport, sandbox):
    from burrow import BandwidthLimit, BandwidthUpdate

    calls = answering(
        transport,
        api_pb2.UpdateBandwidthResponse(
            sandbox=common_pb2.Sandbox(
                id="sbx_test",
                policy=common_pb2.Policy(
                    bandwidth=common_pb2.BandwidthPolicy(
                        egress=common_pb2.BandwidthLimit(
                            bytes_per_sec=12_500_000, burst_bytes=1_250_000
                        )
                    )
                ),
            ),
            change=api_pb2.RESOURCE_CHANGE_LIVE,
        ),
    )
    updated = sandbox.update_bandwidth(egress=BandwidthLimit(bytes_per_sec=12_500_000))
    method, request = calls[0]
    assert method == "UpdateBandwidth"
    assert request.egress.bytes_per_sec == 12_500_000
    assert not request.egress.HasField("burst_bytes")
    assert not request.HasField("ingress")
    assert updated == BandwidthUpdate(change="live")
    assert sandbox.policy.bandwidth.egress.burst_bytes == 1_250_000


def test_a_bandwidth_update_naming_nothing_or_a_bad_rate_is_refused(transport, sandbox):
    calls = answering(transport, api_pb2.UpdateBandwidthResponse())
    with pytest.raises(BurrowError):
        sandbox.update_bandwidth()
    with pytest.raises(BurrowError):
        sandbox.update_bandwidth(ingress={"bytes_per_sec": -1})
    with pytest.raises(BurrowError):
        sandbox.update_bandwidth(ingress={"rate": 1})
    assert calls == []


def test_a_create_sends_bandwidth_only_when_asked():
    from burrow._policy import to_policy

    assert not to_policy().HasField("bandwidth")
    policy = to_policy(bandwidth={"ingress": {"bytes_per_sec": 0}})
    assert policy.bandwidth.ingress.bytes_per_sec == 0
    assert policy.bandwidth.ingress.HasField("bytes_per_sec")
    assert not policy.bandwidth.HasField("egress")


def test_a_disk_io_update_sends_only_what_it_names(transport, sandbox):
    from burrow import DiskIoUpdate

    calls = answering(
        transport,
        api_pb2.UpdateDiskIoResponse(
            sandbox=common_pb2.Sandbox(
                id="sbx_test",
                policy=common_pb2.Policy(
                    disk_io=common_pb2.DiskIoPolicy(
                        bytes_per_sec=100_000_000, burst_bytes=50_000_000
                    )
                ),
            ),
            change=api_pb2.RESOURCE_CHANGE_LIVE,
        ),
    )
    updated = sandbox.update_disk_io(bytes_per_sec=100_000_000)
    method, request = calls[0]
    assert method == "UpdateDiskIo"
    assert request.disk_io.bytes_per_sec == 100_000_000
    assert not request.disk_io.HasField("burst_bytes")
    assert not request.disk_io.HasField("ops_per_sec")
    assert updated == DiskIoUpdate(change="live")
    assert sandbox.policy.disk_io.burst_bytes == 50_000_000
    assert sandbox.policy.disk_io.ops_per_sec is None


def test_a_disk_io_update_naming_nothing_or_a_bad_rate_is_refused(transport, sandbox):
    calls = answering(transport, api_pb2.UpdateDiskIoResponse())
    with pytest.raises(BurrowError):
        sandbox.update_disk_io()
    with pytest.raises(BurrowError):
        sandbox.update_disk_io(ops_per_sec=-1)
    assert calls == []


def test_a_create_sends_disk_io_only_when_asked():
    from burrow._policy import to_policy

    assert not to_policy().HasField("disk_io")
    policy = to_policy(disk_io={"ops_per_sec": 0})
    assert policy.disk_io.HasField("ops_per_sec")
    assert not policy.disk_io.HasField("bytes_per_sec")
    with pytest.raises(BurrowError):
        to_policy(disk_io={"iops": 1})
