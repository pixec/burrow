"""Sandboxes: the SDK's public surface."""

from __future__ import annotations

import contextlib
import threading
from datetime import datetime
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

import grpc

from ._fileio import open_file
from ._os import os_error
from ._pathlib import SandboxPath
from ._pb import api_pb2, common_pb2
from ._policy import (
    bandwidth_limit,
    from_policy,
    network_policy,
    to_bandwidth_limit,
    to_disk_io,
    to_exec_policy,
    to_fs_policy,
    to_network_policy,
    to_networks,
    to_policy,
)
from ._shutil import ShutilMixin
from ._subprocess import Popen, SubprocessMixin
from ._transport import _DEFAULT, Transport
from ._wire import at, at_or_none, label
from ._wire import kernel as to_kernel
from .errors import BurrowError
from .ip import to_public_ip
from .snapshot import Snapshot
from .terminal import Terminal
from .types import (
    BandwidthUpdate,
    DiskIoUpdate,
    CommandInfo,
    DeletedGroup,
    DeletedUser,
    DisplayAccess,
    Recording,
    RecordingSummary,
    Screenshot,
    GuestGroup,
    GuestUser,
    LimitsOutcome,
    NetworkMembership,
    NetworkPolicy,
    PasswordSet,
    PortMapping,
    PrunedCommands,
    PublicIp,
    RemoteDesktopCredential,
    ResourceOutcome,
    ResourcesUpdate,
    DriveStats,
    SandboxInfo,
    SandboxPolicy,
    SandboxStats,
    Session,
    Share,
    Usage,
    WatchEvent,
    WindowsActivation,
)


def _state_of(state: int) -> str:
    return label(common_pb2.SandboxState, state, "SANDBOX_STATE_") or "unknown"


def _to_resource_outcome(raw: api_pb2.ResourceOutcome) -> ResourceOutcome:
    return ResourceOutcome(
        change=label(api_pb2.ResourceChange, raw.change, "RESOURCE_CHANGE_"),
        previous=raw.previous,
        value=raw.value,
        reason=raw.reason,
    )


def _to_resources_update(raw: api_pb2.UpdateResourcesResponse) -> ResourcesUpdate:
    def field(name: str) -> Optional[ResourceOutcome]:
        return _to_resource_outcome(getattr(raw, name)) if raw.HasField(name) else None

    limits = None
    if raw.HasField("limits"):
        limits = LimitsOutcome(
            change=label(api_pb2.ResourceChange, raw.limits.change, "RESOURCE_CHANGE_"),
            reason=raw.limits.reason,
        )
    return ResourcesUpdate(
        vcpus=field("vcpus"),
        memory_mib=field("mem_mib"),
        disk_mib=field("disk_mib"),
        limits=limits,
        filesystem_bytes=raw.filesystem_bytes,
    )


def _to_sandbox_info(raw: common_pb2.Sandbox) -> SandboxInfo:
    return SandboxInfo(
        id=raw.id,
        name=raw.name,
        node_id=raw.node_id,
        template=raw.template,
        build_digest=raw.build_digest,
        state=_state_of(raw.state),
        created_at=at(raw.created_at_unix_ms),
        guest_ip=raw.guest_ip,
        tags=dict(raw.tags),
        policy=from_policy(raw.policy),
        unreachable=raw.is_unreachable,
        usage=Usage(
            cpu_usage_usec=raw.cpu_usage_usec,
            rx_bytes=raw.rx_bytes,
            tx_bytes=raw.tx_bytes,
            egress_throttled=raw.egress_throttled,
            ingress_throttled=raw.ingress_throttled,
            disk_throttled=raw.disk_throttled,
        ),
        durable=raw.is_durable,
        hypervisor=raw.hypervisor,
        hypervisor_version=raw.hypervisor_version,
        kernel=to_kernel(raw.kernel),
        chosen_kernel=raw.chosen_kernel,
        node_labels=dict(raw.node_labels),
        lessee=raw.lessee,
        placement_pending=raw.is_placement_pending,
        state_reason=raw.state_reason,
        arch=raw.arch,
        guest_os=raw.guest_os,
        public_ips=[to_public_ip(ip) for ip in raw.public_ips],
        checkpoint_at=at_or_none(raw.checkpoint_at_unix_ms),
        checkpoint_kind=(
            ("memory" if raw.checkpoint_kind == common_pb2.CHECKPOINT_KIND_MEMORY else "disk")
            if raw.checkpoint_at_unix_ms
            else None
        ),
        remote_desktop=(
            RemoteDesktopCredential(
                username=raw.remote_desktop.username,
                password=raw.remote_desktop.password,
                port=raw.remote_desktop.port,
            )
            if raw.HasField("remote_desktop")
            else None
        ),
        activation=(
            WindowsActivation(
                kms_host=raw.activation.kms_host,
                product_key_installed=raw.activation.is_product_key_installed,
                activated=raw.activation.is_activated,
                status=raw.activation.status,
                checked_at=at_or_none(raw.activation.checked_at_unix_ms),
            )
            if raw.HasField("activation")
            else None
        ),
        display=(raw.display.width, raw.display.height) if raw.HasField("display") else None,
        memory_discarded=raw.is_memory_discarded,
        memory_discarded_reason=raw.memory_discarded_reason,
    )


def _to_session(raw: common_pb2.Session) -> Session:
    return Session(
        id=raw.id,
        sandbox_id=raw.sandbox_id,
        started_at=at(raw.started_at_unix_ms),
        ended_at=at_or_none(raw.ended_at_unix_ms),
        started_by=label(common_pb2.SessionStart, raw.started_by, "SESSION_START_"),
        ended_by=label(common_pb2.SessionEnd, raw.ended_by, "SESSION_END_"),
    )


def _to_stats(raw: api_pb2.SandboxStats) -> SandboxStats:
    return SandboxStats(
        sandbox_id=raw.sandbox_id,
        state=_state_of(raw.state),
        sampled_at=at_or_none(raw.sampled_at_unix_ms),
        interval_ms=raw.interval_ms,
        cpu_percent=raw.cpu_percent,
        cpu_usage_usec=raw.cpu_usage_usec,
        vcpus=raw.vcpus,
        cpu_max_millis=raw.cpu_max_millis,
        cpu_reserve_millis=raw.cpu_reserve_millis,
        mem_limit_bytes=raw.mem_limit_bytes,
        mem_resident_bytes=raw.mem_resident_bytes,
        rx_bytes=raw.rx_bytes,
        tx_bytes=raw.tx_bytes,
        rx_bytes_per_sec=raw.rx_bytes_per_sec,
        tx_bytes_per_sec=raw.tx_bytes_per_sec,
        drives=[
            DriveStats(
                id=d.id,
                read_bytes=d.read_bytes,
                write_bytes=d.write_bytes,
                reads=d.reads,
                writes=d.writes,
                read_bytes_per_sec=d.read_bytes_per_sec,
                write_bytes_per_sec=d.write_bytes_per_sec,
                reads_per_sec=d.reads_per_sec,
                writes_per_sec=d.writes_per_sec,
            )
            for d in raw.drives
        ],
    )


def _to_command_info(raw: api_pb2.CommandInfo) -> CommandInfo:
    return CommandInfo(
        cmd_id=raw.command_id,
        cmd=list(raw.cmd),
        user=raw.user,
        state=label(api_pb2.CommandState, raw.state, "COMMAND_STATE_") or "unknown",
        exit_code=raw.exit_code,
        started_at=at(raw.started_at_unix_ms),
        ended_at=at_or_none(raw.ended_at_unix_ms),
        buffered_bytes=raw.buffered_bytes,
        exit_signal=raw.exit_signal,
        output_bytes=raw.output_bytes,
    )


def _to_kit_spec(kit: Optional[Dict[str, Any]]) -> common_pb2.KitSpec:
    """Builds a `KitSpec` from `{"args": {...}, "env": {...},
    "reject_capabilities": [...]}`. Absent inputs are sent empty, which the
    node reads as none."""
    kit = kit or {}
    spec = common_pb2.KitSpec()
    spec.args.update(kit.get("args") or {})
    spec.env.update(kit.get("env") or {})
    spec.reject_types.extend(kit.get("reject_capabilities") or [])
    return spec


def _to_share(raw: api_pb2.Share) -> Share:
    return Share(
        address=raw.address,
        ports=list(raw.ports),
        allowed_clients=list(raw.allowed_clients),
        created_at=at(raw.created_at_unix_ms),
        udp_ports=list(raw.udp_ports),
        all_udp=raw.is_all_udp,
        transparent_ip=raw.is_transparent_ip,
    )


def _to_port(raw: api_pb2.PortMapping, fallback_host: str) -> PortMapping:
    # The node advertises where it accepts traffic; when it has not, the
    # control plane's own host is the best guess, and the right one for a
    # single node.
    address = raw.host_address or f"{fallback_host}:{raw.host_port}"
    return PortMapping(
        guest_port=raw.guest_port,
        host_port=raw.host_port,
        url=f"http://{address}",
        # Empty unless the holding node's edge is serving, rather than a name
        # that resolves nowhere.
        edge_url=raw.edge_url,
        udp=raw.is_udp,
    )


class Watcher:
    """A running directory watch. Iterate it for events, `stop()` to end it."""

    def __init__(self, call: Any):
        self._call = call

    def __iter__(self) -> Iterator[WatchEvent]:
        try:
            for raw in self._call:
                yield WatchEvent(
                    kind=label(api_pb2.WatchEventKind, raw.kind, "WATCH_EVENT_KIND_"),
                    path=raw.path,
                    is_dir=raw.is_dir,
                )
        except grpc.RpcError as err:
            # A cancelled call is a stopped watch, not a failure.
            if not self._call.cancelled():
                raise BurrowError.from_grpc(err) from None

    def stop(self) -> None:
        self._call.cancel()

    def __enter__(self) -> "Watcher":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()


class StatsWatcher:
    """A running stats watch. Iterate it for readings, `stop()` to end it."""

    def __init__(self, call: Any):
        self._call = call

    def __iter__(self) -> Iterator[SandboxStats]:
        try:
            for raw in self._call:
                yield _to_stats(raw)
        except grpc.RpcError as err:
            if not self._call.cancelled():
                raise BurrowError.from_grpc(err) from None

    def stop(self) -> None:
        self._call.cancel()

    def __enter__(self) -> "StatsWatcher":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()


class Sandbox(ShutilMixin, SubprocessMixin):
    """A sandbox.

    Obtained from `Burrow.sandboxes`, the `Sandbox.create`/`get`/`list`
    shortcuts or `Sandbox.fork`; not constructed directly.

    Besides its lifecycle, a handle carries the stdlib's file and process
    functions against the guest, as its own methods: `open`, the `os` and
    `os.path` functions that touch the filesystem (`stat`, `listdir`,
    `makedirs`, `remove`, `exists`, `isdir`, ...), `shutil`'s (`copy`,
    `copytree`, `rmtree`, and `move_path` for `shutil.move`, since `move`
    moves the sandbox), and `subprocess`'s (`run`, `check_output`, ...).
    `Path` and `Popen` are `pathlib.Path` and `subprocess.Popen` bound to the
    sandbox. Each acts as this handle's user.

    ```python
    sandbox.makedirs("/work/src", exist_ok=True)
    sandbox.Path("/work/src/app.py").write_text("print('hi')\n")
    sandbox.run(["python3", "/work/src/app.py"], check=True)
    ```
    """

    def __init__(
        self,
        transport: Transport,
        info: SandboxInfo,
        owned: bool = True,
        auto_resume: bool = True,
        env: Optional[Dict[str, str]] = None,
    ):
        self._transport = transport
        self._info = info
        self._owned = owned
        # Resume a suspended sandbox and retry once, rather than failing the
        # call.
        self.auto_resume = auto_resume
        # Environment merged under every command this handle runs.
        # Client-side, because the server has nowhere to keep it: a handle
        # obtained elsewhere does not have these, and the sandbox itself never
        # learns them.
        self._env = env or {}
        # Guest user every command from this handle runs as. Empty is root.
        # Set only on a handle from `as_user`; a per-command `user` still wins.
        self._default_user = ""
        # Called after this handle resumes the sandbox, including auto-resume.
        self._on_resume: Optional[Callable[["Sandbox"], Any]] = None
        # Set by `delete`: a destroyed sandbox has nothing left to call.
        self._destroyed = False
        self._closed = False
        # pathlib's and subprocess's classes, bound to this handle.
        self.Path = type("Path", (SandboxPath,), {"__slots__": (), "_sandbox": self})
        self.Popen = type("Popen", (Popen,), {"_sandbox": self})

    def _assert_live(self) -> None:
        """Refuses a call on a deleted sandbox. `delete` released the
        connection, so the alternative is an obscure transport failure some
        calls later."""
        if self._destroyed:
            raise BurrowError(f"sandbox {self.id} was deleted", "failed_precondition")

    @staticmethod
    def create(
        *,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        tls: Optional[bool] = None,
        call_timeout: Optional[float] = 60.0,
        route: Optional[str] = None,
        **options: Any,
    ) -> "Sandbox":
        """`Burrow(...).sandboxes.create(...)` on a connection of its own.

        ```python
        sandbox = Sandbox.create(template="python", timeout=300)
        ```

        `timeout` is the wait for the sandbox to be ready, 120 seconds by
        default, and `call_timeout` the default deadline of every later call
        on the handle.
        """
        from .client import Burrow

        with Burrow(
            endpoint=endpoint, api_key=api_key, tls=tls, timeout=call_timeout, route=route
        ) as burrow:
            return burrow.sandboxes.create(**options)

    @staticmethod
    def get_or_create(
        *,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        tls: Optional[bool] = None,
        call_timeout: Optional[float] = 60.0,
        route: Optional[str] = None,
        **options: Any,
    ) -> "Sandbox":
        """`Burrow(...).sandboxes.get_or_create(...)` on a connection of its
        own. `timeout` and `call_timeout` are as in `create`."""
        from .client import Burrow

        with Burrow(
            endpoint=endpoint, api_key=api_key, tls=tls, timeout=call_timeout, route=route
        ) as burrow:
            return burrow.sandboxes.get_or_create(**options)

    @staticmethod
    def get(
        sandbox: str,
        *,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        tls: Optional[bool] = None,
        timeout: Optional[float] = 60.0,
        route: Optional[str] = None,
        auto_resume: bool = True,
    ) -> "Sandbox":
        """Returns a handle for a sandbox that already exists, by id or name.

        ```python
        sandbox = Sandbox.get("sbx_...")
        ```
        """
        from .client import Burrow

        with Burrow(endpoint=endpoint, api_key=api_key, tls=tls, timeout=timeout, route=route) as burrow:
            return burrow.sandboxes.get(sandbox, auto_resume=auto_resume)

    @staticmethod
    def list(
        *,
        tag: str = "",
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        tls: Optional[bool] = None,
        timeout: Optional[float] = 60.0,
        route: Optional[str] = None,
    ) -> List["Sandbox"]:
        """Lists sandboxes, newest state first.

        ```python
        for sandbox in Sandbox.list(tag="owner=ci"):
            sandbox.pause()
        ```

        The handles share one connection, released once the last of them is
        closed.
        """
        from .client import Burrow

        with Burrow(endpoint=endpoint, api_key=api_key, tls=tls, timeout=timeout, route=route) as burrow:
            return burrow.sandboxes.list(tag=tag)

    @property
    def id(self) -> str:
        return self._info.id

    @property
    def name(self) -> str:
        """The name the sandbox was created with, falling back to its id when
        it was created without one. Both work anywhere the API takes a
        sandbox."""
        return self._info.name or self._info.id

    @property
    def state(self) -> str:
        return self._info.state

    @property
    def template(self) -> str:
        return self._info.template

    @property
    def node_id(self) -> str:
        """Node hosting the sandbox."""
        return self._info.node_id

    @property
    def guest_ip(self) -> str:
        return self._info.guest_ip

    @property
    def lessee(self) -> str:
        """The lessee the sandbox runs for, fixed at its create; empty for
        none."""
        return self._info.lessee

    @property
    def unreachable(self) -> bool:
        """Whether the node hosting this sandbox has missed its heartbeats.

        When true, `state` is a stale reading and calls fail with
        `unavailable` until it returns. `delete()` still works: the
        orchestrator drops the sandbox on its own word and destroys it if the
        node comes back.
        """
        return self._info.unreachable

    @property
    def remote_desktop(self) -> Optional[RemoteDesktopCredential]:
        """The Remote Desktop logon a create with `remote_desktop=True` made.
        Only the handle that create returned has it; nothing shows it again."""
        return self._info.remote_desktop

    @property
    def activation(self) -> Optional[WindowsActivation]:
        """How a Windows guest created with an activation activates, and how
        its last attempt went, as of the last call that returned the record."""
        return self._info.activation

    @property
    def durable(self) -> bool:
        """Suspended with its latest suspend in the object store, so it can
        resume on another node."""
        return self._info.durable

    @property
    def memory_discarded(self) -> bool:
        """The saved memory it was to start from could not be restored, so it
        was discarded and the guest booted cold on its disk;
        `memory_discarded_reason` says why."""
        return self._info.memory_discarded

    @property
    def memory_discarded_reason(self) -> str:
        return self._info.memory_discarded_reason

    @property
    def tags(self) -> Dict[str, str]:
        """Tags, as of the last call that returned the sandbox record."""
        return self._info.tags

    @property
    def vcpus(self) -> int:
        return self._info.policy.resources.vcpus

    @property
    def memory_mib(self) -> int:
        return self._info.policy.resources.memory_mib

    @property
    def max_memory_mib(self) -> int:
        """How far `update_resources` can grow the memory while the sandbox
        runs."""
        return self._info.policy.resources.max_memory_mib

    @property
    def max_vcpus(self) -> int:
        """How far `update_resources` can take the vCPUs while the sandbox
        runs."""
        return self._info.policy.resources.max_vcpus

    @property
    def disk_mib(self) -> int:
        """The root disk's size, as of the last call that returned the sandbox
        record."""
        return self._info.policy.resources.disk_mib

    @property
    def usage(self) -> Usage:
        """What the sandbox has consumed, as of the last call that returned its
        record; `refresh` for a current reading. Accumulated across every VM it
        has run, so a pause and a resume do not reset it."""
        return self._info.usage

    @property
    def created_at(self) -> datetime:
        """There is no `updated_at`: the record does not carry one."""
        return self._info.created_at

    @property
    def policy(self) -> SandboxPolicy:
        """The whole policy in force, with injected header values redacted."""
        return self._info.policy

    def refresh(self) -> SandboxInfo:
        """Re-reads the sandbox's current state from the server."""
        return self._apply("GetSandbox", api_pb2.SandboxRef(sandbox_id=self.id))

    def _apply(self, method: str, request: Any, timeout: Any = _DEFAULT) -> SandboxInfo:
        """Makes a call that returns the sandbox record, and keeps it."""
        self._assert_live()
        raw = self._transport.unary(method, request, timeout)
        self._info = _to_sandbox_info(raw)
        return self._info

    def _with_resume(self, op: Callable[[], Any], enabled: Optional[bool] = None) -> Any:
        """Runs `op`, resuming the sandbox and retrying once if it is suspended.

        The daemon answers a call that needs a live guest with
        `FAILED_PRECONDITION: sandbox is suspended; resume it first`, and
        nothing else in the API reports that, so it is specific enough to act
        on.
        """
        if enabled is None:
            enabled = self.auto_resume
        try:
            return op()
        except BurrowError as err:
            if not enabled or not err.is_suspended:
                raise
        self.resume()
        return op()

    def _fs(self, **op: Any) -> api_pb2.FsResponse:
        """Makes one `Fs` call as this handle's user.

        A failure in the guest kernel is a reply, not the call's status, and is
        raised here as the `OSError` the stdlib would raise for it. A policy
        refusal comes back the same way, as EACCES.
        """
        self._assert_live()
        request = api_pb2.FsRequest(sandbox_id=self.id, user=self._default_user, **op)
        res = self._with_resume(
            lambda: self._transport.route(self.id).unary("Fs", request)
        )
        if res.WhichOneof("result") == "error":
            raise os_error(res.error)
        return res

    def open(
        self,
        file: Any,
        mode: str = "r",
        buffering: int = -1,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
        newline: Optional[str] = None,
    ) -> Any:
        """Builtin `open()`, for a file in the sandbox.

        ```python
        with sandbox.open("/work/app.py", "w") as f:
            f.write("print('hi')\\n")
        ```

        The modes, the objects returned and the errors raised are `open()`'s.
        Text defaults to UTF-8 rather than this machine's locale encoding,
        `buffering=-1` buffers 1 MiB since each refill is a round trip, and
        `fileno()` raises: a sandbox file has no local descriptor.
        """
        return open_file(self, file, mode, buffering, encoding, errors, newline)

    def list_commands(self) -> List[CommandInfo]:
        """Lists the commands this sandbox has run, oldest first.

        ```python
        for command in sandbox.list_commands():
            print(command.cmd_id, command.state, " ".join(command.cmd))
        ```
        """
        self._assert_live()
        res = self._transport.unary(
            "ListCommands", api_pb2.ListCommandsRequest(sandbox_id=self.id)
        )
        return [_to_command_info(raw) for raw in res.commands]

    def get_command(
        self,
        cmd_id: str,
        from_offset: int = 0,
        *,
        text: Optional[bool] = None,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
    ) -> Any:
        """Reattaches to a command by id, from anywhere.

        ```python
        server = sandbox.get_command(cmd_id)
        for line in server.stdout:
            print(line)
        ```

        The command need not have been started by this process: it lives in the
        sandbox, and so does every byte it has printed. What comes back is a
        `sandbox.Popen` whose `stdout` and `stderr` replay from
        `from_offset`, counting both streams' bytes together from the
        command's start, and then follow the command live; a reader that saw N
        bytes passes N and gets only what came after. `stdin` feeds it, a
        shell whose original stream is long gone included, and `kill()`,
        `wait()` and `returncode` work as on any other. Leaving a `with` block
        lets go of the command without ending it or its stdin. Several
        handles may follow one command at once. `info` is the `CommandInfo`
        read when it attached. Raises `not_found` when the id names nothing,
        a pruned command included.
        """
        self._assert_live()
        # Read first, so a bad id fails here rather than on the first read.
        raw = self._transport.unary(
            "GetCommand",
            api_pb2.GetCommandRequest(sandbox_id=self.id, command_id=cmd_id),
        )
        return self.Popen._attach(
            _to_command_info(raw), from_offset, encoding, errors, text
        )

    def prune_commands(self) -> PrunedCommands:
        """Removes finished commands and their output, as `docker container
        prune` does. Running commands are left alone. Returns how many were
        removed and the log bytes freed on the node.
        """
        self._assert_live()
        res = self._transport.unary(
            "PruneCommands", api_pb2.PruneCommandsRequest(sandbox_id=self.id)
        )
        return PrunedCommands(removed=res.removed, freed_bytes=res.freed_bytes)

    def _signal_command(self, cmd_id: str, signal: int) -> None:
        self._transport.unary(
            "SignalCommand",
            api_pb2.SignalCommandRequest(
                sandbox_id=self.id, command_id=cmd_id, signal=signal
            ),
        )

    def create_user(self, name: str) -> GuestUser:
        """Creates a guest user with a private home directory.

        ```python
        alice = sandbox.create_user("alice")
        sandbox.run(["whoami"], user=alice.username)
        ```

        The home is 0700, so one agent's files are not readable by another's.
        Names are `[a-z_][a-z0-9_-]*`, at most 32 characters.
        """
        self._assert_live()
        res = self._with_resume(
            lambda: self._transport.unary(
                "CreateUser", api_pb2.CreateUserRequest(sandbox_id=self.id, name=name)
            )
        )
        return GuestUser(
            username=res.username or name, uid=res.uid, gid=res.gid, home=res.home
        )

    def set_password(
        self,
        user: str | None = None,
        password: str | None = None,
        *,
        create: bool = False,
    ) -> PasswordSet:
        """Sets a guest account's password: root, or Administrator on Windows,
        unless `user` names another.

        ```python
        admin = sandbox.set_password()
        print(admin.username, admin.password)
        ```

        With no `password` one is generated and returned once; it is never
        stored. `create` makes the account when it does not exist.
        """
        self._assert_live()
        res = self._with_resume(
            lambda: self._transport.unary(
                "SetPassword",
                api_pb2.SetPasswordRequest(
                    sandbox_id=self.id,
                    user=user or "",
                    password=password or "",
                    is_created_if_missing=create,
                ),
            )
        )
        return PasswordSet(
            username=res.username, password=res.password, created=res.is_created
        )

    def create_group(self, name: str) -> GuestGroup:
        """Creates a guest group and a directory its members share.

        The directory is group-owned and setgid, so a file one member creates
        in it stays readable by the others.
        """
        self._assert_live()
        res = self._with_resume(
            lambda: self._transport.unary(
                "CreateGroup", api_pb2.CreateGroupRequest(sandbox_id=self.id, name=name)
            )
        )
        return GuestGroup(
            groupname=res.groupname or name, gid=res.gid, shared_dir=res.shared_dir
        )

    def delete_user(self, name: str, *, remove_home: bool = False) -> DeletedUser:
        """Deletes a guest user that `create_user` could have made.

        Root, system and built-in accounts, administrators and the accounts
        the agent relies on are refused, as is a user with a running process:
        end it first. The user's own group goes with them. Their home is kept,
        handed to root on Linux and macOS, unless `remove_home`.
        """
        self._assert_live()
        res = self._with_resume(
            lambda: self._transport.unary(
                "DeleteUser",
                api_pb2.DeleteUserRequest(
                    sandbox_id=self.id, name=name, is_home_removed=remove_home
                ),
            )
        )
        return DeletedUser(home=res.home, home_removed=res.is_home_removed)

    def delete_group(self, name: str, *, remove_shared_dir: bool = False) -> DeletedGroup:
        """Deletes a guest group that `create_group` could have made.

        A group that is some user's primary group is refused; delete the user.
        Members simply lose it. Its shared directory is kept, handed to root on
        Linux and macOS, unless `remove_shared_dir`.
        """
        self._assert_live()
        res = self._with_resume(
            lambda: self._transport.unary(
                "DeleteGroup",
                api_pb2.DeleteGroupRequest(
                    sandbox_id=self.id,
                    name=name,
                    is_shared_dir_removed=remove_shared_dir,
                ),
            )
        )
        return DeletedGroup(
            shared_dir=res.shared_dir, shared_dir_removed=res.is_shared_dir_removed
        )

    def add_user_to_group(self, user: str, group: str) -> None:
        """Adds a user to a group, so the group's shared directory opens to
        them."""
        self._membership("AddUserToGroup", user, group)

    def remove_user_from_group(self, user: str, group: str) -> None:
        """Removes a user from a group, closing the shared directory to them."""
        self._membership("RemoveUserFromGroup", user, group)

    def _membership(self, method: str, user: str, group: str) -> None:
        self._assert_live()
        self._with_resume(
            lambda: self._transport.unary(
                method,
                api_pb2.GroupMembershipRequest(
                    sandbox_id=self.id, user=user, group=group
                ),
            )
        )

    def as_user(self, name: str) -> "Sandbox":
        """A handle onto the same sandbox that acts as `name`.

        ```python
        alice = sandbox.as_user("alice")
        alice.run("touch ~/notes.txt", shell=True)
        alice.Path("/home/alice/notes.txt").exists()
        ```

        Its file and process methods, `Path`, `Popen` and `terminal` all act
        as the user: the guest kernel decides what the user may read and
        write, and what they create is theirs. A per-command `user` still wins.
        The user has to exist already.
        """
        self._assert_live()
        # Shares the connection but does not own it: closing a user handle must
        # not close the sandbox's.
        handle = Sandbox(self._transport, self._info, False, self.auto_resume, self._env)
        handle._default_user = name
        return handle

    def terminal(
        self,
        *,
        command: Union[str, Sequence[str]] = "/bin/sh",
        cols: int = 80,
        rows: int = 24,
        env: Optional[Dict[str, str]] = None,
        cwd: str = "",
        user: Optional[str] = None,
    ) -> Terminal:
        """Opens an interactive shell with a pty, for when input arrives over
        time (a browser terminal, an agent driving a REPL). For a command that
        runs to completion, use `run`."""
        self._assert_live()
        return Terminal(
            self._transport.route(self.id),
            self.id,
            command=command,
            cols=cols,
            rows=rows,
            env={**self._env, **(env or {})},
            cwd=cwd,
            user=self._default_user if user is None else user,
        )

    def watch(
        self,
        path: str,
        *,
        recursive: bool = False,
        interval: float = 0,
        on_event: Optional[Callable[[WatchEvent], Any]] = None,
        on_error: Optional[Callable[[Exception], Any]] = None,
    ) -> Watcher:
        """Watches a directory for changes.

        The guest polls and reports differences, so an edit is seen within
        roughly `interval` seconds and a file created and removed between two
        scans is not seen at all.

        ```python
        watcher = sandbox.watch("/work/src", recursive=True,
                                on_event=lambda e: print(e.kind, e.path))
        # ...later
        watcher.stop()
        ```
        """
        self._assert_live()
        call = self._transport.route(self.id).open_server_stream(
            "Watch",
            api_pb2.WatchRequest(
                sandbox_id=self.id,
                path=path,
                is_recursive=recursive,
                interval_ms=int(interval * 1000),
            ),
            # Watches outlive any request deadline.
            None,
        )
        watcher = Watcher(call)

        # Callback style drives the iterator in the background; iterator style
        # hands it to the caller. Both stop the same way.
        if on_event:

            def pump() -> None:
                try:
                    for event in watcher:
                        on_event(event)
                except Exception as err:  # noqa: BLE001 - handed to the caller
                    if on_error:
                        on_error(err)
                    else:
                        raise

            threading.Thread(target=pump, daemon=True).start()

        return watcher

    def expose_port(
        self, guest_port: int, *, host_port: int = 0, udp: bool = False
    ) -> PortMapping:
        """Publishes a port from inside the sandbox on its node's address.

        A host port carries one protocol, so publishing both TCP and UDP for
        a guest port takes two calls.

        ```python
        mapping = sandbox.expose_port(8000)
        print(mapping.url)
        ```
        """
        self._assert_live()
        res = self._transport.unary(
            "ExposePort",
            api_pb2.ExposePortRequest(
                sandbox_id=self.id,
                guest_port=guest_port,
                host_port=host_port,
                is_udp=udp,
            ),
        )
        return _to_port(res, self._transport.host)

    def list_ports(self) -> List[PortMapping]:
        self._assert_live()
        res = self._transport.unary("ListPorts", api_pb2.SandboxRef(sandbox_id=self.id))
        return [_to_port(port, self._transport.host) for port in res.ports]

    def domain(self, guest_port: int) -> str:
        """Where a published guest port answers.

        When the node holding the sandbox runs an edge, this is a full URL on a
        per-sandbox hostname, `http://<port>-<sandbox-id>.<edge-domain>/`, and
        traffic arriving on it wakes a suspended sandbox. When that node runs
        no edge there is no hostname routing, and this is a bare `host:port` on
        the node's own address. Raises when the port is not published.
        """
        for mapping in self.list_ports():
            if mapping.guest_port == guest_port:
                return mapping.edge_url or mapping.url.replace("http://", "", 1)
        raise BurrowError(
            f"port {guest_port} is not published; call expose_port({guest_port}) first",
            "not_found",
        )

    def close_port(self, host_port: int) -> None:
        self._assert_live()
        self._transport.unary(
            "ClosePort", api_pb2.ClosePortRequest(sandbox_id=self.id, host_port=host_port)
        )

    def share(
        self,
        *,
        ports: Optional[Sequence[int]] = None,
        allowed_clients: Optional[Sequence[str]] = None,
        rotate: bool = False,
        udp_ports: Optional[Sequence[int]] = None,
        all_udp: bool = False,
        transparent_ip: Optional[bool] = None,
    ) -> Share:
        """Shares the sandbox through a tailcat address.

        A share is a WireGuard tunnel bootstrapped over a DERP relay, dialed
        with the `tailcat` CLI: no host port, no edge, and a connection wakes
        a suspended sandbox. Calling it again reshapes an existing share and
        keeps its address; `rotate=True` issues new keys and so a new address.
        TCP is shared on every port unless `ports` narrows it; UDP only on
        `udp_ports`, or everywhere with `all_udp=True`. The guest sees each
        client's own public IPv4 as the packet source unless
        `transparent_ip=False` sources from the gateway instead.

        ```python
        share = sandbox.share(ports=[22])
        print(f"tailcat ssh {share.address}")
        ```
        """
        self._assert_live()
        request = api_pb2.ShareRequest(
            sandbox_id=self.id,
            ports=list(ports or []),
            allowed_clients=list(allowed_clients or []),
            is_rotating=rotate,
            udp_ports=list(udp_ports or []),
            is_all_udp=all_udp,
        )
        if transparent_ip is not None:
            request.is_transparent_ip = transparent_ip
        return _to_share(self._transport.unary("ShareSandbox", request))

    def get_share(self) -> Share:
        """The sandbox's share. Raises `not_found` when it has none."""
        self._assert_live()
        return _to_share(
            self._transport.unary("GetShare", api_pb2.SandboxRef(sandbox_id=self.id))
        )

    def unshare(self) -> None:
        """Revokes the share; its address stops working at once."""
        self._assert_live()
        self._transport.unary("UnshareSandbox", api_pb2.SandboxRef(sandbox_id=self.id))

    def display_access(
        self, *, view_only: bool = False, ttl_secs: int = 0
    ) -> DisplayAccess:
        """A token for the sandbox's display, and the endpoint it works at.

        The token carries "display:control" (frames, keyboard, pointer and
        resolution), or "display:view" alone with `view_only=True`. It lasts
        `ttl_secs`, five minutes when 0 and at most an hour; a session opened
        with it runs until it ends or `burrow token revoke` ends it.

        ```python
        grant = sandbox.display_access(view_only=True)
        print(grant.endpoint, grant.token)
        ```
        """
        self._assert_live()
        op = "display:view" if view_only else "display:control"
        grant = self._transport.unary(
            "IssueAccess",
            api_pb2.IssueAccessRequest(sandbox_id=self.id, ops=[op], ttl_secs=ttl_secs),
        )
        return DisplayAccess(
            endpoint=grant.endpoint,
            token=grant.token,
            sandbox_id=grant.sandbox_id,
            node_id=grant.node_id,
            expires_at=at(grant.expires_at_unix_ms),
            view_only=view_only,
        )

    def screenshot(self, *, region: Optional[Tuple[int, int, int, int]] = None) -> Screenshot:
        """The sandbox's display as a PNG, or the `region` of it given as
        (x, y, width, height). Uses a "display:view" token.

        ```python
        open("screen.png", "wb").write(sandbox.screenshot().png)
        ```
        """
        self._assert_live()
        request = api_pb2.ScreenshotRequest(sandbox_id=self.id, region=_region(region))
        return _to_screenshot(self._display().unary("Screenshot", request))

    def wait_for_settle(
        self,
        *,
        quiet_ms: int = 500,
        timeout_ms: int = 30_000,
        screenshot: bool = False,
        region: Optional[Tuple[int, int, int, int]] = None,
    ) -> Optional[Screenshot]:
        """Waits until the display has drawn nothing for `quiet_ms`, and
        returns its screenshot then when `screenshot` is set. Raises
        `deadline_exceeded` if it is still changing after `timeout_ms`, at most
        600000. Uses a "display:view" token.

        ```python
        sandbox.exec("xdg-open https://example.com")
        shot = sandbox.wait_for_settle(quiet_ms=1000, screenshot=True)
        ```
        """
        self._assert_live()
        request = api_pb2.WaitForSettleRequest(
            sandbox_id=self.id,
            quiet_ms=quiet_ms,
            timeout_ms=timeout_ms,
            screenshot=screenshot,
            region=_region(region),
        )
        settled = self._display().unary(
            "WaitForSettle", request, timeout=timeout_ms / 1000 + 30
        )
        return _to_screenshot(settled.screenshot) if settled.HasField("screenshot") else None

    def move_to(self, x: int, y: int) -> None:
        """Moves the pointer to pixel (x, y), in the coordinates of a
        screenshot. Every input method uses a "display:control" token and
        returns once its events reach the display, before the guest redraws:
        follow it with `wait_for_settle` to see the result.

        ```python
        sandbox.click(640, 400)
        sandbox.type_text("hello\\n")
        shot = sandbox.wait_for_settle(screenshot=True)
        ```
        """
        self._input(move=api_pb2.DisplayPoint(x=x, y=y))

    def click(
        self,
        x: Optional[int] = None,
        y: Optional[int] = None,
        *,
        button: str = "left",
        count: int = 1,
    ) -> None:
        """Clicks `button` ("left", "middle" or "right") `count` times, at most
        3, after moving to (x, y) when given."""
        self._input(
            click=api_pb2.InputClick(at=_point(x, y), button=_button(button), count=count)
        )

    def mouse_down(
        self, x: Optional[int] = None, y: Optional[int] = None, *, button: str = "left"
    ) -> None:
        """Presses `button` and leaves it held, after moving to (x, y) when
        given."""
        self._input(
            button=api_pb2.InputButton(at=_point(x, y), button=_button(button), is_pressed=True)
        )

    def mouse_up(
        self, x: Optional[int] = None, y: Optional[int] = None, *, button: str = "left"
    ) -> None:
        """Releases `button`, after moving to (x, y) when given."""
        self._input(button=api_pb2.InputButton(at=_point(x, y), button=_button(button)))

    def drag(
        self, start_x: int, start_y: int, end_x: int, end_y: int, *, button: str = "left"
    ) -> None:
        """Presses `button` at the start, moves to the end through a few points
        between, and releases it there."""
        self._input(
            drag=api_pb2.InputDrag(
                start=api_pb2.DisplayPoint(x=start_x, y=start_y),
                end=api_pb2.DisplayPoint(x=end_x, y=end_y),
                button=_button(button),
            )
        )

    def scroll(
        self, x: Optional[int] = None, y: Optional[int] = None, *, dx: int = 0, dy: int = 0
    ) -> None:
        """Turns the wheel `dy` steps down (up when negative) and `dx` steps
        right (left when negative), at most 100 each, after moving to (x, y)
        when given."""
        self._input(scroll=api_pb2.InputScroll(at=_point(x, y), dx=dx, dy=dy))

    def type_text(self, text: str, *, delay_ms: int = 0) -> None:
        """Types `text` as on a US keyboard, pausing `delay_ms` after each
        character. It takes printable ASCII, newlines and tabs; text with any
        other character raises `invalid_argument` naming it, and nothing is
        typed."""
        self._input(
            text=api_pb2.InputText(text=text, delay_ms=delay_ms),
            timeout=len(text) * delay_ms / 1000 + 30,
        )

    def press_keys(self, keys: str, *, hold_ms: int = 0) -> None:
        """Presses keys together, holds them for `hold_ms`, and releases them
        in reverse: "ctrl+c", "ctrl+alt+delete", "shift+tab", "enter", "f5"."""
        self._input(
            keys=api_pb2.InputKeys(keys=keys, hold_ms=hold_ms), timeout=hold_ms / 1000 + 30
        )

    def _input(self, timeout: Any = _DEFAULT, **action: Any) -> None:
        self._assert_live()
        self._display(("display:control",)).unary(
            "Input", api_pb2.InputRequest(sandbox_id=self.id, **action), timeout=timeout
        )

    def start_recording(
        self, *, path: str = "", max_fps: int = 0, bitrate_kbps: int = 0
    ) -> Recording:
        """Starts recording the display as H.264 into an MP4 file at `path` in
        the sandbox, /tmp/burrow-recording-<id>.mp4 when empty. It runs until
        `stop_recording`, and the file is written as the token's user, so the
        token carries "display:view" and "files:write".

        ```python
        recording = sandbox.start_recording(path="/tmp/session.mp4")
        ...
        sandbox.stop_recording(recording)
        with sandbox.open("/tmp/session.mp4", "rb") as src, open("session.mp4", "wb") as dst:
            shutil.copyfileobj(src, dst)
        ```
        """
        self._assert_live()
        started = self._display(("display:view", "files:write")).unary(
            "StartRecording",
            api_pb2.StartRecordingRequest(
                sandbox_id=self.id, path=path, max_fps=max_fps, bitrate_kbps=bitrate_kbps
            ),
        )
        return Recording(id=started.recording_id, path=started.path)

    def stop_recording(self, recording: Union[Recording, str]) -> RecordingSummary:
        """Stops a recording and returns once its file is complete."""
        self._assert_live()
        recording_id = recording.id if isinstance(recording, Recording) else recording
        stopped = self._display().unary(
            "StopRecording",
            api_pb2.StopRecordingRequest(sandbox_id=self.id, recording_id=recording_id),
        )
        return RecordingSummary(
            path=stopped.path,
            bytes=stopped.bytes,
            duration_ms=stopped.duration_ms,
            frames=stopped.frames,
        )

    def _display(self, ops: Tuple[str, ...] = ("display:view",)) -> Any:
        """The sandbox's node, on tokens for `ops`."""
        return self._transport.direct(self.id, ops)

    def update_lifetime(
        self,
        *,
        max_lifetime_secs: Optional[int] = None,
        idle_suspend_secs: Optional[int] = None,
        suspended_ttl_secs: Optional[int] = None,
        snapshot_expiration_secs: Optional[int] = None,
        snapshot_keep_last: Optional[int] = None,
        snapshot_evicted_kept: Optional[bool] = None,
        checkpoint_secs: Optional[int] = None,
        checkpoint_memory: Optional[bool] = None,
    ) -> SandboxInfo:
        """Moves the clocks the sandbox is measured against, and how long its
        snapshots are kept.

        An omitted field is left where it is, which is what lets `0` keep
        meaning "unlimited" here as it does on create. The snapshot fields are
        held to the rules a create's `snapshots` section is.
        """
        return self._apply(
            "UpdateLifetime",
            api_pb2.UpdateLifetimeRequest(
                sandbox_id=self.id,
                max_lifetime_secs=max_lifetime_secs,
                idle_suspend_secs=idle_suspend_secs,
                suspended_ttl_secs=suspended_ttl_secs,
                snapshot_expiration_secs=snapshot_expiration_secs,
                snapshot_keep_last=snapshot_keep_last,
                is_evicted_snapshot_kept=snapshot_evicted_kept,
                checkpoint_secs=checkpoint_secs,
                is_memory_checkpointed=checkpoint_memory,
            ),
        )

    def update_bandwidth(self, *, egress: Any = None, ingress: Any = None) -> BandwidthUpdate:
        """Changes the sandbox's bandwidth limits. Each direction takes a
        `BandwidthLimit` or a dict of its fields; a direction or field left out
        is left as it is, except that a rate without a burst takes the default
        burst for that rate.

        A running sandbox takes the change at once ("live"). A value above
        the node's maximum raises `invalid_argument`.

        ```python
        sandbox.update_bandwidth(egress={"bytes_per_sec": 12_500_000})
        ```
        """
        limits = {
            name: to_bandwidth_limit(bandwidth_limit(name, given))
            for name, given in (("egress", egress), ("ingress", ingress))
            if given is not None
        }
        if not any(limits.values()):
            raise BurrowError("name egress, ingress or both", "invalid_argument")
        self._assert_live()
        raw = self._transport.unary(
            "UpdateBandwidth",
            api_pb2.UpdateBandwidthRequest(
                sandbox_id=self.id, egress=limits.get("egress"), ingress=limits.get("ingress")
            ),
        )
        if raw.HasField("sandbox"):
            self._info = _to_sandbox_info(raw.sandbox)
        return BandwidthUpdate(
            change=label(api_pb2.ResourceChange, raw.change, "RESOURCE_CHANGE_")
        )

    def update_disk_io(
        self,
        *,
        bytes_per_sec: Optional[int] = None,
        burst_bytes: Optional[int] = None,
        ops_per_sec: Optional[int] = None,
        burst_ops: Optional[int] = None,
    ) -> DiskIoUpdate:
        """Changes the disk I/O limits each of the sandbox's drives takes. A
        field left out is left as it is, except that a rate without a burst
        takes the default burst for that rate.

        A running sandbox takes the change at once ("live"). A value above
        the node's maximum raises `invalid_argument`, as does any limit on a
        macOS sandbox.

        ```python
        sandbox.update_disk_io(bytes_per_sec=100_000_000, ops_per_sec=2000)
        ```
        """
        wire = to_disk_io(
            {
                "bytes_per_sec": bytes_per_sec,
                "burst_bytes": burst_bytes,
                "ops_per_sec": ops_per_sec,
                "burst_ops": burst_ops,
            }
        )
        if wire is None:
            raise BurrowError(
                "name bytes_per_sec, burst_bytes, ops_per_sec or burst_ops", "invalid_argument"
            )
        self._assert_live()
        raw = self._transport.unary(
            "UpdateDiskIo", api_pb2.UpdateDiskIoRequest(sandbox_id=self.id, disk_io=wire)
        )
        if raw.HasField("sandbox"):
            self._info = _to_sandbox_info(raw.sandbox)
        return DiskIoUpdate(
            change=label(api_pb2.ResourceChange, raw.change, "RESOURCE_CHANGE_")
        )

    def update_resources(
        self,
        *,
        vcpus: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_mib: Optional[int] = None,
        cpus: Optional[float] = None,
        reserved_cpus: Optional[float] = None,
        cpu_shares: Optional[int] = None,
        cpuset_cpus: Optional[str] = None,
        blkio_weight: Optional[int] = None,
        boot: bool = False,
    ) -> ResourcesUpdate:
        """Changes the sandbox's vCPUs, memory, root disk and host limits. An
        omitted field is left as it is.

        A running sandbox takes what its hypervisor can hotplug: a bigger disk
        and memory under Firecracker and Cloud Hypervisor, and vCPUs under
        Cloud Hypervisor on x86_64. Memory moves between what the sandbox booted
        with and its `max_memory_mib`; more is admitted against the node's
        memory like a create. A guest unplugs only memory it can empty, so a
        shrink can come back "partial", its `value` being where it stopped. A
        stopped one (`stop`) takes everything: vCPUs and memory on its next
        start, and its disk at once, shrunk by a helper VM that checks the
        filesystem first. A suspended sandbox takes none of it unless `boot`
        is set. A sandbox that is not running is resized only if the new
        shape fits its node, and otherwise raises `resource_exhausted` with
        nothing changed. `boot=True` resizes one that is not running and
        starts it in the same call, a suspended one being resumed and stopped
        cleanly first, once the shape is known to fit. The host limits
        (`cpus`, `reserved_cpus`, `cpu_shares`, `cpuset_cpus`,
        `blkio_weight`) move live on a running sandbox and otherwise when it
        next runs; 0, or an empty `cpuset_cpus`, clears one. What cannot be applied is reported as
        "refused" with the reason rather than raised, so check each field you
        asked for.

        ```python
        updated = sandbox.update_resources(memory_mib=3 * 1024)
        if updated.memory_mib.change != "live":
            print(updated.memory_mib.value, updated.memory_mib.reason)
        ```
        """
        for name, field, value in (
            ("vcpus", "vcpus", vcpus),
            ("memory_mib", "mem_mib", memory_mib),
            ("disk_mib", "disk_mib", disk_mib),
        ):
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise BurrowError(
                    f"{name} {value!r} is not a positive integer", "invalid_argument"
                )
        self._assert_live()
        raw = self._transport.unary(
            "UpdateResources",
            api_pb2.UpdateResourcesRequest(
                sandbox_id=self.id,
                vcpus=vcpus,
                mem_mib=memory_mib,
                disk_mib=disk_mib,
                cpus=cpus,
                reserved_cpus=reserved_cpus,
                cpu_shares=cpu_shares,
                cpuset_cpus=cpuset_cpus,
                blkio_weight=blkio_weight,
                boot=boot,
            ),
            # A shrink boots a helper VM that checks the filesystem first.
            600.0,
        )
        if raw.HasField("sandbox"):
            self._info = _to_sandbox_info(raw.sandbox)
        return _to_resources_update(raw)

    def attach_ip(self, address: str) -> PublicIp:
        """Routes an allocated public IP to this sandbox."""
        self._assert_live()
        ip = to_public_ip(
            self._transport.unary(
                "AttachIp", api_pb2.AttachIpRequest(address=address, sandbox_id=self.id)
            )
        )
        self.refresh()
        return ip

    def detach_ip(self, address: str) -> PublicIp:
        """Takes a public IP off this sandbox, keeping it allocated."""
        self._assert_live()
        ip = to_public_ip(self._transport.unary("DetachIp", api_pb2.IpRef(address=address)))
        self.refresh()
        return ip

    def update_tags(self, tags: Dict[str, str]) -> SandboxInfo:
        """Replaces the sandbox's tags. An empty map clears them."""
        return self._apply(
            "UpdateTags", api_pb2.UpdateTagsRequest(sandbox_id=self.id, tags=tags)
        )

    def update_network_policy(
        self, policy: Union[str, Dict[str, Any], NetworkPolicy]
    ) -> SandboxInfo:
        """Replaces the sandbox's egress policy.

        Firewall rules, proxy allowlist, DNS filtering and header injection all
        re-render at once, so the sandbox is never briefly half-governed. Takes
        a mode, a dict or the `NetworkPolicy` read back from `policy.network`.
        """
        return self._apply(
            "UpdateNetworkPolicy",
            api_pb2.UpdateNetworkPolicyRequest(
                sandbox_id=self.id, network=to_network_policy(network_policy(policy))
            ),
        )

    def update_networks(
        self,
        networks: Sequence[Union[str, Dict[str, Any], NetworkMembership]],
        *,
        alias: str = "",
    ) -> SandboxInfo:
        """Replaces the sandbox's private network memberships.

        The list is the whole set, in the forms `create` takes: a network left
        out is left, and an empty list leaves every network. The sandbox may be
        running, stopped or suspended. Peers on every node take the change at
        once, and a connection it denies is cut at both ends.

        ```python
        # Accept peers' connections on 8080 only, and join "ops".
        sandbox.update_networks([{"network": "team", "ingress_ports": [8080]}, "ops"])
        ```
        """
        return self._apply(
            "UpdateNetworks",
            api_pb2.UpdateNetworksRequest(
                sandbox_id=self.id, networks=to_networks(networks, alias)
            ),
        )

    def update_access_policy(
        self, *, exec_policy: Any = None, fs: Any = None
    ) -> SandboxInfo:
        """Replaces the sandbox's exec policy, its file policy, or both.

        A section you pass replaces that section wholesale, so a field left out
        of it is an allowance withdrawn. A section you do not pass is left
        exactly as it is, deliberately unlike create, where an omitted section
        means "no restriction": on a live sandbox that reading would make
        tightening files a silent re-opening of exec. Both are enforced on the
        node, before a command or a path reaches the guest.

        ```python
        # Deny exec. The file policy, whatever it is, is untouched.
        sandbox.update_access_policy(exec_policy={"allow_exec": False})
        ```
        """
        if exec_policy is None and fs is None:
            raise BurrowError(
                "update_access_policy needs exec_policy, fs or both: a call with "
                "neither would change nothing",
                "invalid_argument",
            )
        request = api_pb2.UpdateAccessPolicyRequest(sandbox_id=self.id)
        # Absent stays absent on the wire: presence is what carries "leave this
        # section alone" to the node.
        exec_wire = to_exec_policy(exec_policy)
        if exec_wire is not None:
            request.exec.CopyFrom(exec_wire)
        fs_wire = to_fs_policy(fs)
        if fs_wire is not None:
            request.fs.CopyFrom(fs_wire)
        return self._apply("UpdateAccessPolicy", request)

    def pause(self) -> SandboxInfo:
        """Snapshots the sandbox to disk and stops its VM. It keeps its
        filesystem, its address and its memory, and rejects commands until it
        is resumed; `delete` destroys one instead."""
        return self._apply("PauseSandbox", api_pb2.SandboxRef(sandbox_id=self.id))

    def resume(self) -> SandboxInfo:
        """Restores a paused sandbox, typically in a few hundred milliseconds.
        One that was stopped has no memory to restore and is refused with
        FAILED_PRECONDITION; `start` it instead.

        Every resume this handle performs goes through here, auto-resume
        included, so this is the one place `on_resume` has to fire.
        """
        info = self._apply("ResumeSandbox", api_pb2.SandboxRef(sandbox_id=self.id))
        if self._on_resume:
            self._on_resume(self)
        return info

    def stop(self) -> SandboxInfo:
        """Shuts the VM down, keeping the writable disk and volumes. Unlike
        `pause`, nothing in memory survives: processes end, and `start` runs
        the image's init again on the same disk. For a Sandbox Kit template
        that is the stop and start its spec describes, and the Kit's startup
        hooks run again on the way up."""
        return self._apply("StopSandbox", api_pb2.SandboxRef(sandbox_id=self.id))

    def start(
        self,
        *,
        keep_kernel: bool = False,
        kernel: Optional[str] = None,
        build_kernel: bool = False,
    ) -> SandboxInfo:
        """Cold-boots a stopped sandbox on its existing disks. It takes as long
        as a create, since there is no memory image to restore, and the
        sandbox keeps its id, name, address and published ports. It boots its
        chosen kernel (`SandboxInfo.chosen_kernel`) when it has one, else its
        template's current kernel. `keep_kernel` boots the one it last ran;
        `kernel` boots that kernel of its node's (`NodeInfo.kernels`) and makes
        it the sandbox's chosen kernel, which every later boot runs; and
        `build_kernel` boots its template's current kernel and clears its
        chosen one. Only a stopped sandbox changes kernel: a suspended one is
        refused with FAILED_PRECONDITION. At most one of the three is given."""
        info = self._apply(
            "StartSandbox",
            api_pb2.StartSandboxRequest(
                sandbox_id=self.id,
                is_kernel_kept=keep_kernel,
                kernel=kernel or "",
                is_build_kernel=build_kernel,
            ),
        )
        if self._on_resume:
            self._on_resume(self)
        return info

    def recreate(
        self,
        *,
        template: Optional[str] = None,
        kit: Optional[Dict[str, Any]] = None,
        keep: Optional[List[str]] = None,
    ) -> SandboxInfo:
        """Replaces the root disk, discarding everything written to it but the
        paths in `keep`, while keeping the sandbox's id, name, address and
        volumes. The old disk is let go only once the new one has booted; a
        failure leaves the sandbox as it was. With `template` the sandbox
        moves onto another template; a Kit is provisioned again on the new
        disk with the recorded inputs, as changed by `kit`: `args` and `env`
        replace by name, `reject_capabilities` wholesale, so an empty list
        clears it. Each path in `keep` is an absolute directory or file copied
        from the old disk to the same place on the new one, owners, modes,
        times, links and extended attributes included; Linux guests only."""
        info = self._apply(
            "RecreateSandbox",
            api_pb2.RecreateSandboxRequest(
                sandbox_id=self.id,
                template=template or "",
                kit=_to_kit_spec(kit),
                keep=keep or [],
            ),
        )
        if self._on_resume:
            self._on_resume(self)
        return info

    def list_sessions(self) -> List[Session]:
        """Every VM this sandbox has run, newest first.

        A sandbox outlives its VMs: `pause` ends one and `resume` starts the
        next. The node keeps only the most recent sessions of each sandbox, and
        drops them all when the sandbox is deleted.
        """
        self._assert_live()
        res = self._transport.unary("ListSessions", api_pb2.SandboxRef(sandbox_id=self.id))
        return [_to_session(raw) for raw in res.sessions]

    def console(self, tail_bytes: int = 0) -> Tuple[str, bool]:
        """The end of the sandbox's serial console as its node captured it
        since its VM last started: the guest kernel's boot and anything
        printed there, and whether the log holds more before it.

        `tail_bytes` is how much of the end, 64 KiB when 0 and at most 2 MiB.
        """
        self._assert_live()
        res = self._transport.unary(
            "GetConsole",
            api_pb2.GetConsoleRequest(sandbox_id=self.id, tail_bytes=tail_bytes),
        )
        return res.text, res.is_truncated

    def stats(self) -> SandboxStats:
        """The sandbox's usage now, as its node measures it from the host
        side: CPU against its vCPUs, host resident memory against the VM's
        memory, and network and drive rates.

        The rates cover the second before the reading. With no watch of the
        sandbox running, the node takes two readings a second apart, so the
        call can take that second.
        """
        self._assert_live()
        return _to_stats(
            self._transport.unary("GetSandboxStats", api_pb2.SandboxRef(sandbox_id=self.id))
        )

    def watch_stats(self, interval: float = 1.0) -> StatsWatcher:
        """A reading every `interval` seconds, at least 1, until `stop()` or
        the sandbox is deleted.

        ```python
        with sandbox.watch_stats(interval=1) as readings:
            for reading in readings:
                print(reading.cpu_percent, reading.mem_resident_bytes)
        ```
        """
        self._assert_live()
        call = self._transport.open_server_stream(
            "WatchSandboxStats",
            api_pb2.WatchSandboxStatsRequest(
                sandbox_id=self.id, interval_ms=int(interval * 1000)
            ),
            None,
        )
        return StatsWatcher(call)

    def current_session(self) -> Optional[Session]:
        """The VM the sandbox is running now, or `None` when it has none.

        The open session is the one `list_sessions` reports with no `ended_by`.
        """
        for session in self.list_sessions():
            if not session.ended_by:
                return session
        return None

    def fork(
        self,
        *,
        name: str = "",
        node_labels: Optional[Dict[str, str]] = None,
        tags: Optional[Dict[str, str]] = None,
        network_policy: Any = None,
        networks: Any = None,
        alias: str = "",
        exec_policy: Any = None,
        fs: Any = None,
        volumes: Any = None,
        vcpus: Optional[int] = None,
        memory_mib: Optional[int] = None,
        disk_mib: Optional[int] = None,
        bandwidth: Any = None,
        disk_io: Any = None,
        require_memory: bool = False,
    ) -> "Sandbox":
        """Creates a sandbox from this one's current state.

        This sandbox keeps running; a running source's state is written first,
        so the child starts from its state as of the call. The child lands on
        the same node, because a snapshot and its disks are node-local files.
        The policy options are `create`'s; a child with none stated inherits
        its source's whole policy.

        `vcpus`, `memory_mib` and `disk_mib` give the child another shape. It
        restores at this sandbox's and is resized live before it is returned:
        memory within this sandbox's `max_memory_mib` and not below what it
        booted with, a disk only bigger, vCPUs only under Cloud Hypervisor on
        x86_64. What cannot be done live fails before this sandbox is touched,
        as does any change for a Windows or macOS guest.

        A suspended source whose memory its node cannot restore, saved under
        another build of its hypervisor, forks by its disk: the child boots
        cold and its `memory_discarded` is set. `require_memory` raises
        `failed_precondition` instead.

        ```python
        child = sandbox.fork()
        branch = sandbox.fork(network_policy="none")
        bigger = sandbox.fork(memory_mib=4096, disk_mib=8192)
        ```
        """
        self._assert_live()
        request = api_pb2.ForkSandboxRequest(
            sandbox_id=self.id,
            name=name,
            node_labels=node_labels or {},
            is_memory_required=require_memory,
        )
        sections = (network_policy, networks, exec_policy, fs, volumes, bandwidth, disk_io)
        shape = (vcpus, memory_mib, disk_mib)
        is_reshaped = any(field is not None for field in shape)
        if is_reshaped or any(section is not None for section in sections):
            policy = to_policy(
                network_policy=network_policy,
                networks=networks,
                alias=alias,
                exec_policy=exec_policy,
                fs=fs,
                volumes=volumes,
                bandwidth=bandwidth,
                disk_io=disk_io,
            )
            # Each inherited section stays off the wire, so overriding one does
            # not strip the others off the child.
            policy.ClearField("resources")
            if is_reshaped:
                policy.resources.vcpus = vcpus or 0
                policy.resources.mem_mib = memory_mib or 0
                policy.resources.disk_mib = disk_mib or 0
            policy.ClearField("lifetime")
            policy.ClearField("snapshots")
            if network_policy is None:
                policy.ClearField("network")
            request.policy.CopyFrom(policy)
        raw = self._transport.unary("ForkSandbox", request, 120.0)
        # A fork shares its parent's connection, released once both are done.
        child = Sandbox(
            self._transport.retain(),
            _to_sandbox_info(raw),
            True,
            self.auto_resume,
            # A fork is the same sandbox again, so it runs commands with the
            # same environment this handle applies.
            dict(self._env),
        )
        if tags is not None:
            child.update_tags(tags)
        return child

    def move(
        self,
        *,
        node_id: str = "",
        node_labels: Optional[Dict[str, str]] = None,
        drop_cpuset: bool = False,
    ) -> SandboxInfo:
        """Moves the sandbox to another node through the object store.

        A running sandbox is paused, carried over and resumed. It keeps its
        id, name and policy and gets an address on the new node. `node_id`
        names the destination; otherwise it is placed like a create, on a node
        carrying `node_labels`. Durable volumes it mounts move with it; one
        mounting a volume that is not durable cannot move. A destination
        must have every CPU its `cpuset_cpus` names, and cgroup io.weight
        for a `blkio_weight`; `drop_cpuset` clears the cpuset for the move
        instead of refusing.
        """
        return self._apply(
            "MoveSandbox",
            api_pb2.MoveSandboxRequest(
                sandbox_id=self.id,
                node_id=node_id,
                node_labels=node_labels or {},
                is_cpuset_dropped=drop_cpuset,
            ),
            300.0,
        )

    def snapshot(self, *, expiration_secs: int = 0) -> Snapshot:
        """Saves the sandbox's state as a snapshot object and keeps running.

        The guest is paused only long enough to write its state. Unlike the
        sandbox's own pause state, which dies with it, a snapshot outlives its
        source and can start any number of new sandboxes:

        ```python
        snapshot = prepared.snapshot(expiration_secs=86_400)
        worker = Sandbox.create(snapshot=snapshot.id)
        ```
        """
        self._assert_live()
        raw = self._transport.unary(
            "CreateSnapshot",
            api_pb2.CreateSnapshotRequest(sandbox_id=self.id, expiration_secs=expiration_secs),
            # Writing a memory image and cloning a disk; seconds, not
            # milliseconds, on a large guest.
            120.0,
        )
        # The snapshot shares this handle's connection, released once both are
        # done.
        return Snapshot(self._transport.retain(), raw)

    def delete(self) -> None:
        """Destroys the sandbox and everything in it. The handle is inert
        afterwards: every later call raises rather than failing obscurely
        against an id that is no longer anywhere."""
        self._assert_live()
        try:
            self._transport.unary("DeleteSandbox", api_pb2.SandboxRef(sandbox_id=self.id))
        finally:
            self._destroyed = True
            self.close()

    def close(self) -> None:
        """Releases this handle's share of the connection without destroying
        the sandbox. Closing twice does nothing more."""
        if self._owned and not self._closed:
            self._closed = True
            self._transport.close()

    @contextlib.contextmanager
    def deleting(self) -> Iterator["Sandbox"]:
        """Destroys the sandbox when the block ends.

        ```python
        with Sandbox.create(template="python").deleting() as sandbox:
            ...
        ```
        """
        try:
            yield self
        finally:
            self.delete()

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc: Any) -> None:
        """Releases the connection when the `with` block ends; the sandbox
        goes on. `deleting()` is the block that destroys it."""
        self.close()


def _point(x: Optional[int], y: Optional[int]) -> Optional[api_pb2.DisplayPoint]:
    if x is None and y is None:
        return None
    if x is None or y is None:
        raise ValueError("a point needs both x and y")
    return api_pb2.DisplayPoint(x=x, y=y)


_BUTTONS = {
    "left": api_pb2.POINTER_BUTTON_LEFT,
    "middle": api_pb2.POINTER_BUTTON_MIDDLE,
    "right": api_pb2.POINTER_BUTTON_RIGHT,
}


def _button(button: str) -> int:
    if button not in _BUTTONS:
        raise ValueError(f"button is left, middle or right, not {button!r}")
    return _BUTTONS[button]


def _region(region: Optional[Tuple[int, int, int, int]]) -> Optional[api_pb2.DisplayRegion]:
    if region is None:
        return None
    x, y, width, height = region
    return api_pb2.DisplayRegion(x=x, y=y, width=width, height=height)


def _to_screenshot(raw: api_pb2.ScreenshotResponse) -> Screenshot:
    return Screenshot(png=raw.png, width=raw.width, height=raw.height)
