"""Display tokens, as they are asked for and handed back."""

from burrow import DisplayAccess
from burrow._pb import api_pb2


def answering(transport, response):
    calls = []

    def unary(method, request, timeout=None):
        calls.append((method, request))
        return response

    transport.unary = unary
    return calls


def test_a_display_token_names_its_one_op_and_comes_back_with_its_endpoint(transport, sandbox):
    calls = answering(
        transport,
        api_pb2.AccessGrant(
            endpoint="https://node-a:7073",
            token="t",
            node_id="node_a",
            sandbox_id="sbx_test",
            expires_at_unix_ms=1_800_000_000_000,
        ),
    )
    grant = sandbox.display_access()
    assert calls[0][0] == "IssueAccess"
    assert list(calls[0][1].ops) == ["display:control"]
    assert isinstance(grant, DisplayAccess)
    assert grant.endpoint == "https://node-a:7073"
    assert (grant.token, grant.sandbox_id) == ("t", "sbx_test")
    assert not grant.view_only
    assert grant.expires_at.timestamp() == 1_800_000_000

    grant = sandbox.display_access(view_only=True, ttl_secs=60)
    assert list(calls[1][1].ops) == ["display:view"]
    assert calls[1][1].ttl_secs == 60
    assert grant.view_only
