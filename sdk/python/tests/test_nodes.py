"""Nodes, as the control plane lists them."""

from burrow import Burrow, DiskCapacity
from burrow._pb import api_pb2, common_pb2
from burrow._transport import _DEFAULT


class _Unary:
    def __init__(self, response):
        self.response = response

    def unary(self, method, request, timeout=_DEFAULT):
        return self.response

    def close(self):
        pass


def test_a_node_reports_its_disk():
    burrow = Burrow(endpoint="localhost:1")
    burrow.close()
    burrow._transport = _Unary(
        api_pb2.ListNodesResponse(
            nodes=[
                api_pb2.Node(
                    info=common_pb2.NodeInfo(id="n1"),
                    status=common_pb2.NodeStatus(
                        is_disk_low=True,
                        disk=common_pb2.DiskCapacity(
                            free_bytes=10 << 30,
                            total_bytes=100 << 30,
                            reserve_bytes=5 << 30,
                            overcommit=1.5,
                            provisioned_bytes=120 << 30,
                        ),
                    ),
                )
            ]
        )
    )
    [node] = burrow.nodes()
    assert node.disk == DiskCapacity(
        free_bytes=10 << 30,
        total_bytes=100 << 30,
        reserve_bytes=5 << 30,
        overcommit=1.5,
        provisioned_bytes=120 << 30,
    )
    assert node.disk_low


def test_a_node_reports_nested_virtualization():
    burrow = Burrow(endpoint="localhost:1")
    burrow.close()
    burrow._transport = _Unary(
        api_pb2.ListNodesResponse(
            nodes=[
                api_pb2.Node(
                    info=common_pb2.NodeInfo(id="n1", is_nested_virt_supported=True)
                ),
                api_pb2.Node(info=common_pb2.NodeInfo(id="n2")),
            ]
        )
    )
    nested, plain = burrow.nodes()
    assert nested.nested_virt_supported
    assert not plain.nested_virt_supported


def test_a_node_reports_its_readiness_and_version():
    burrow = Burrow(endpoint="localhost:1")
    burrow.close()
    burrow._transport = _Unary(
        api_pb2.ListNodesResponse(
            nodes=[
                api_pb2.Node(
                    info=common_pb2.NodeInfo(id="n1", version="0.4.0"),
                    status=common_pb2.NodeStatus(
                        readiness=[
                            common_pb2.ReadinessCheck(
                                name="recovery", reason="12 sandboxes left"
                            )
                        ]
                    ),
                    is_healthy=True,
                )
            ]
        )
    )
    [node] = burrow.nodes()
    assert not node.ready
    assert node.not_ready_reasons == ["recovery: 12 sandboxes left"]
    assert node.version == "0.4.0"


def test_cluster_status_and_upgrade_check():
    burrow = Burrow(endpoint="localhost:1")
    burrow.close()
    burrow._transport = _Unary(
        api_pb2.ClusterStatus(
            version="0.4.0",
            nodes=[
                api_pb2.ClusterNode(
                    id="n1",
                    version="0.4.0",
                    is_healthy=True,
                    is_ready=True,
                    migrations=[
                        common_pb2.Migration(
                            name="reseal-0.3-snapshots",
                            scope="node",
                            remaining=2,
                            detail="2 snapshots left to reseal",
                        )
                    ],
                )
            ],
            replicas=[
                api_pb2.OrchestratorReplica(
                    id="r1", version="0.4.0", is_leader=True, is_self=True
                )
            ],
        )
    )
    status = burrow.cluster_status()
    assert status.nodes[0].migrations[0].remaining == 2
    assert not status.nodes[0].migrations[0].done
    assert status.replicas[0].leader and status.replicas[0].answering
    assert not status.migrated

    burrow._transport = _Unary(
        api_pb2.UpgradeCheckResponse(
            version="0.4.0",
            blockers=[
                api_pb2.UpgradeBlocker(
                    subject="node-3",
                    problem="reseal-0.3-snapshots: 2 snapshots left to reseal",
                    action="keep node-3 running until the pass is done",
                )
            ],
        )
    )
    check = burrow.upgrade_check()
    assert not check.ready
    assert check.blockers[0].subject == "node-3"
