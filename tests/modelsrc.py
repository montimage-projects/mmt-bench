"""A fake host for the quiet-host model gate's tests (#78).

:class:`ModelSource` answers only what :meth:`mbench.sut.Collector.services`
and :meth:`mbench.sut.Collector.model_processes` read: ``systemctl show``
per unit and scope, the ``/proc`` listing and per-pid
``stat``/``cmdline``/``exe``/``cwd``/``cgroup``, ``docker ps`` for the
``mbench-*`` container ids, and ``nvidia-smi --query-compute-apps``.
:func:`quiet` is a host with every model unit loaded and stopped and no
model-server process — the state a ``quiet_host`` campaign expects; the
``units``/``processes`` mappings plant a running unit or server.
"""

from __future__ import annotations

import errno
from collections.abc import Mapping, Sequence
from typing import Any

from mbench import sut
from mbench.hostsrc import CommandResult

PROPS = "--property=Id,LoadState,ActiveState,SubState,UnitFileState"


def stat_line(pid: int, comm: str, ticks: int = 0, rss_pages: int = 0) -> str:
    """A minimal ``/proc/PID/stat``: only the fields ``parse_pid_stat`` reads."""
    fields = ["0"] * 21  # fields 4..24 after the state
    fields[10] = str(ticks)  # utime (field 14)
    fields[20] = str(rss_pages)  # rss (field 24)
    return f"{pid} ({comm}) S {' '.join(fields)}\n"


def _unit_answer(unit: str, spec: Mapping[str, Any] | None, scope: str) -> CommandResult:
    """One ``systemctl show`` answer: not-found, an error, or the unit's state."""
    if spec is not None and spec.get("error"):
        return CommandResult(1, "", str(spec["error"]))
    if spec is None or spec.get("scope") != scope:
        return CommandResult(
            0,
            f"Id={unit}\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"
            "UnitFileState=\n",
            "",
        )
    return CommandResult(
        0,
        f"Id={unit}\nLoadState=loaded\nActiveState={spec.get('active', 'active')}\n"
        f"SubState={spec.get('sub', 'running')}\nUnitFileState=enabled\n",
        "",
    )


class ModelSource:
    """A minimal ``hostsrc.Source`` for the model gate.

    ``units`` maps a unit name to ``{"scope": "system"|"user", "active": ...,
    "sub": ...}`` for a loaded unit, ``None`` for one not loaded anywhere, or
    ``{"error": "<stderr>"}`` for a unit whose state cannot be read.
    ``processes`` maps a pid to ``{"comm": ..., "cmdline": [tokens] | None,
    "exe": path, "cwd": path, "cgroup": text, "ticks": int,
    "rss_pages": int}``; a ``cmdline`` of ``None`` makes the file unreadable
    (comm alone matches), and absent ``exe``/``cwd`` entries make the links
    unreadable (another user's process). ``cgroup`` defaults to a plain
    user-session scope; give it a string containing a ``containers`` entry's
    id to plant the process inside that ``mbench-*`` container.
    ``containers`` lists the full docker ids ``docker ps --filter
    name=mbench-`` reports. ``gpu`` maps a pid to its MiB; ``None`` means
    ``nvidia-smi`` is not installed.
    """

    def __init__(
        self,
        units: Mapping[str, Mapping[str, Any] | None] | None = None,
        processes: Mapping[int, Mapping[str, Any]] | None = None,
        gpu: Mapping[int, int] | None = None,
        containers: Sequence[str] = (),
        *,
        euid: int = 1000,
    ) -> None:
        self.units = dict(units or {})
        self.processes = dict(processes or {})
        self.gpu = gpu
        self.containers = list(containers)
        self.euid = euid

    def read(self, path: str) -> str:
        parts = path.split("/")
        if len(parts) == 4 and parts[1] == "proc" and parts[2].isdigit():
            proc = self.processes.get(int(parts[2]))
            if proc is not None:
                if parts[3] == "stat":
                    return stat_line(
                        int(parts[2]),
                        str(proc["comm"]),
                        ticks=int(proc.get("ticks", 0)),
                        rss_pages=int(proc.get("rss_pages", 0)),
                    )
                if parts[3] == "cmdline" and proc.get("cmdline") is not None:
                    return "\0".join(str(t) for t in proc["cmdline"]) + "\0"
                if parts[3] == "cgroup":
                    return str(
                        proc.get(
                            "cgroup",
                            "0::/user.slice/user-1000.slice/session-1.scope",
                        )
                    )
        raise FileNotFoundError(errno.ENOENT, "not in the fake host", path)

    def listdir(self, path: str) -> list[str]:
        if path == "/proc":
            return sorted([str(p) for p in self.processes] + ["self", "sys"])
        raise FileNotFoundError(errno.ENOENT, "not in the fake host", path)

    def realpath(self, path: str) -> str:
        parts = path.split("/")
        if len(parts) == 4 and parts[1] == "proc" and parts[2].isdigit():
            proc = self.processes.get(int(parts[2]))
            if proc is not None and parts[3] in ("exe", "cwd") and proc.get(parts[3]):
                return str(proc[parts[3]])
        raise FileNotFoundError(errno.ENOENT, "not in the fake host", path)

    def run(self, argv: Sequence[str]) -> CommandResult:
        args = list(argv)
        if args and args[0] == "nvidia-smi":
            if self.gpu is None:
                raise FileNotFoundError(errno.ENOENT, "nvidia-smi is not installed")
            return CommandResult(0, "".join(f"{pid}, {mib}\n" for pid, mib in self.gpu.items()), "")
        if args and args[0] == "systemctl" and "show" in args:
            scope = "user" if "--user" in args else "system"
            unit = args[args.index("show") + 1]
            return _unit_answer(unit, self.units.get(unit), scope)
        if args and args[0] == "docker" and "ps" in args:
            return CommandResult(0, "".join(f"{cid}\n" for cid in self.containers), "")
        raise FileNotFoundError(errno.ENOENT, f"the fake host has no answer for {args[0]}")

    def sleep(self, seconds: float) -> None:
        return None

    def constants(self) -> dict[str, int]:
        return {"euid": self.euid, "page_size": 4096, "clock_ticks": 100}


def quiet(units: Mapping[str, Mapping[str, Any] | None] | None = None, **kw: Any) -> ModelSource:
    """The host a ``quiet_host`` campaign expects: units loaded, all stopped."""
    base: dict[str, Mapping[str, Any] | None] = {
        unit: {"scope": "user", "active": "inactive", "sub": "dead"} for unit in sut.MODEL_UNITS
    }
    base.update(units or {})
    return ModelSource(base, gpu={}, **kw)
