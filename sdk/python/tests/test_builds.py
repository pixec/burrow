"""Builds: the digest a build reports, and the tag and build a listing names."""

from burrow import TemplateBuilder
from burrow._pb import api_pb2, common_pb2
from burrow.sandbox import _to_sandbox_info
from burrow.template import build_template, to_template_info

DIGEST = "sha256:" + "ab" * 32


class Streams:
    def server_stream(self, method, request, timeout):
        yield api_pb2.BuildLog(layer=api_pb2.BuildDone(template="t", digest="sha256:" + "cd" * 32))
        yield api_pb2.BuildLog(done=api_pb2.BuildDone(template="t", size_bytes=4, digest=DIGEST))


def test_a_build_reports_its_digest():
    built = build_template(Streams(), TemplateBuilder().from_image("alpine:3.20"), "t")
    assert (built.name, built.digest) == ("t", DIGEST)


class Recorder:
    def __init__(self):
        self.requests = []

    def server_stream(self, method, request, timeout):
        self.requests.append(request)
        yield api_pb2.BuildLog(done=api_pb2.BuildDone(template="win11", digest=DIGEST))


def test_a_disk_import_names_the_disk_its_node_and_the_tpm():
    recorder = Recorder()
    built = build_template(
        recorder, TemplateBuilder().from_disk("win.raw", "node_a", tpm=True), "win11"
    )
    request = recorder.requests[0]
    assert built.digest == DIGEST
    assert (request.from_disk, request.node_id, request.is_tpm) == ("win.raw", "node_a", True)
    assert getattr(request, "from") == ""


def test_a_disk_import_asks_for_a_display_and_a_sandbox_reports_it():
    recorder = Recorder()
    build_template(
        recorder, TemplateBuilder().from_disk("win.raw", "node_a", display=(1280, 800)), "win22"
    )
    request = recorder.requests[0]
    assert (request.display.width, request.display.height) == (1280, 800)
    headless = Recorder()
    build_template(headless, TemplateBuilder().from_disk("win.raw", "node_a"), "win22")
    assert not headless.requests[0].HasField("display")
    raw = common_pb2.Sandbox(id="s", display=common_pb2.Display(width=1920, height=1080))
    assert _to_sandbox_info(raw).display == (1920, 1080)
    assert _to_sandbox_info(common_pb2.Sandbox(id="s")).display is None


def test_a_listing_names_the_tag_and_the_build_it_resolves_to():
    info = to_template_info(api_pb2.TemplateInfo(name="t", tag="v1", digest=DIGEST, status="ready"))
    assert (info.tag, info.digest, info.status) == ("v1", DIGEST, "ready")
    assert _to_sandbox_info(common_pb2.Sandbox(id="s", build_digest=DIGEST)).build_digest == DIGEST


def test_an_image_build_asks_for_a_display():
    recorder = Recorder()
    build_template(
        recorder, TemplateBuilder().from_image("debian:12").with_display(1024, 768), "desk"
    )
    request = recorder.requests[0]
    assert request.from_image == "debian:12"
    assert (request.display.width, request.display.height) == (1024, 768)


def test_a_build_asks_for_the_labels_its_node_must_carry():
    recorder = Recorder()
    build_template(
        recorder,
        TemplateBuilder().from_template("node").run_cmd("npm ci"),
        "app",
        node_labels={"role": "build"},
    )
    assert dict(recorder.requests[0].node_labels) == {"role": "build"}
    unlabelled = Recorder()
    build_template(unlabelled, TemplateBuilder().from_template("node"), "app")
    assert dict(unlabelled.requests[0].node_labels) == {}


def test_a_build_names_its_registry_secrets_once_each():
    recorder = Recorder()
    builder = TemplateBuilder().from_image("ghcr.io/acme/app:1", registry_secret="ghcr")
    build_template(recorder, builder, "app", lessee="acme", registry_secrets=["ghcr", "quay"])
    request = recorder.requests[0]
    assert list(request.registry_secrets) == ["ghcr", "quay"]
    assert request.lessee == "acme"
    rebased = Recorder()
    build_template(rebased, builder.from_template("base"), "app")
    assert list(rebased.requests[0].registry_secrets) == []


class Unary:
    def __init__(self):
        self.requests = []

    def unary(self, method, request, *args, **kwargs):
        self.requests.append((method, request))
        return api_pb2.SetSecretResponse()


def test_a_registry_secret_is_stored_as_a_registry_credential():
    import json

    from burrow import Burrow

    burrow = Burrow.__new__(Burrow)
    burrow._transport = Unary()
    burrow.set_registry_secret("ghcr", "ghcr.io", "bot", "tok", lessee="acme")
    method, request = burrow._transport.requests[0]
    assert method == "SetSecret"
    assert request.is_registry_credential and request.lessee == "acme"
    assert json.loads(request.value) == {"registry": "ghcr.io", "username": "bot", "password": "tok"}
