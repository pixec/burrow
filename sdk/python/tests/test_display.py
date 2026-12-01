"""Display tokens, as they are asked for and handed back."""

import pytest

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


class Node:
    """A sandbox's node, answering display calls and noting each token's ops."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def direct(self, sandbox_id, ops=()):
        node = self

        class Direct:
            def unary(self, method, request, timeout=None):
                node.calls.append((method, request, ops, timeout))
                return node.responses[method]

        return Direct()


def test_screenshots_and_settling_go_to_the_node_on_a_view_token(transport, sandbox):
    shot = api_pb2.ScreenshotResponse(png=b"\x89PNG", width=640, height=480)
    node = Node(
        {
            "Screenshot": shot,
            "WaitForSettle": api_pb2.WaitForSettleResponse(waited_ms=700, screenshot=shot),
        }
    )
    transport.direct = node.direct
    got = sandbox.screenshot(region=(10, 20, 640, 480))
    assert (got.png, got.width, got.height) == (b"\x89PNG", 640, 480)
    method, request, ops, _ = node.calls[0]
    assert (method, ops) == ("Screenshot", ("display:view",))
    assert (request.region.x, request.region.y, request.region.width) == (10, 20, 640)

    assert sandbox.wait_for_settle(quiet_ms=1000, timeout_ms=5000, screenshot=True).width == 640
    _, request, _, timeout = node.calls[1]
    assert (request.quiet_ms, request.timeout_ms, request.screenshot) == (1000, 5000, True)
    assert not request.HasField("region")
    assert timeout == 35


def test_a_recording_writes_a_file_on_a_token_that_may_write_one(transport, sandbox):
    node = Node(
        {
            "StartRecording": api_pb2.StartRecordingResponse(
                recording_id="rec_1", path="/tmp/session.mp4"
            ),
            "StopRecording": api_pb2.StopRecordingResponse(
                path="/tmp/session.mp4", bytes=1024, duration_ms=2000, frames=40
            ),
        }
    )
    transport.direct = node.direct
    recording = sandbox.start_recording(path="/tmp/session.mp4", max_fps=15)
    assert (recording.id, recording.path) == ("rec_1", "/tmp/session.mp4")
    assert node.calls[0][2] == ("display:view", "files:write")
    assert node.calls[0][1].max_fps == 15
    summary = sandbox.stop_recording(recording)
    assert node.calls[1][1].recording_id == "rec_1"
    assert (summary.bytes, summary.duration_ms, summary.frames) == (1024, 2000, 40)


def test_input_goes_to_the_node_on_a_control_token(transport, sandbox):
    node = Node({"Input": api_pb2.InputResponse()})
    transport.direct = node.direct
    sandbox.click(640, 400, button="right", count=2)
    method, request, ops, _ = node.calls[0]
    assert (method, ops) == ("Input", ("display:control",))
    assert request.WhichOneof("action") == "click"
    assert (request.click.at.x, request.click.at.y) == (640, 400)
    assert request.click.button == api_pb2.POINTER_BUTTON_RIGHT
    assert request.click.count == 2

    sandbox.click()
    assert not node.calls[1][1].click.HasField("at")

    sandbox.move_to(1, 2)
    sandbox.drag(10, 20, 30, 40)
    sandbox.scroll(dy=3)
    sandbox.mouse_down(5, 6)
    sandbox.mouse_up()
    sandbox.type_text("hello", delay_ms=100)
    sandbox.press_keys("ctrl+c", hold_ms=500)
    kinds = [call[1].WhichOneof("action") for call in node.calls[2:]]
    assert kinds == ["move", "drag", "scroll", "button", "button", "text", "keys"]
    drag = node.calls[3][1].drag
    assert (drag.start.x, drag.start.y, drag.end.x, drag.end.y) == (10, 20, 30, 40)
    assert node.calls[4][1].scroll.dy == 3
    assert node.calls[5][1].button.is_pressed
    assert not node.calls[6][1].button.is_pressed
    assert node.calls[7][1].text.delay_ms == 100
    assert node.calls[7][3] == 30.5
    assert node.calls[8][1].keys.keys == "ctrl+c"


def test_input_arguments_are_checked_before_the_call(transport, sandbox):
    node = Node({"Input": api_pb2.InputResponse()})
    transport.direct = node.direct
    with pytest.raises(ValueError):
        sandbox.click(10)
    with pytest.raises(ValueError):
        sandbox.click(10, 10, button="back")
    assert node.calls == []
