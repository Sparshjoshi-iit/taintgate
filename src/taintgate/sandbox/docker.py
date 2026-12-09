"""Genuine OS-isolated, rootless, network-restricted container execution (C-9).

:class:`DockerSandbox` runs code inside a fresh container with ``--network=none``
(no egress), ``--cap-drop=ALL`` (no privileges), ``--read-only`` (immutable root)
and a non-root ``--user``. The program's only output channel is its stdout/stderr;
it cannot reach the network, secrets, or the host filesystem.

:class:`SandboxedProgramRunner` closes the code-mode loop: it runs a tiny stdlib
worker *inside* the sandbox that emits one label-envelope per tool call, then the
host decodes each envelope (fail-closed) and routes it through
``Gateway.authorize_and_execute``. The sandbox never calls a tool directly.

This is real container isolation, not an in-process restriction. A CaMeL-style
per-value taint *interpreter* remains a separate, larger component (deferred).
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from taintgate.codemode import TaintMode, decode_request, encode_request
from taintgate.enforcement import BoundaryViolation, Gateway
from taintgate.provenance import Label, ProvenanceMap, Trust

__all__ = ["SandboxResult", "DockerSandbox", "SandboxedProgramRunner"]


@dataclass(frozen=True, slots=True)
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str


class DockerSandbox:
    """Run a program in an isolated, network-disabled, non-root container."""

    def __init__(
        self,
        image: str = "python:3.12-slim",
        *,
        timeout_s: int = 30,
        cpus: float | None = None,
        memory: str | None = None,
        pids_limit: int | None = None,
    ) -> None:
        if not isinstance(image, str) or not image:
            raise ValueError("image must be a non-empty str")
        self.image = image
        self.timeout_s = timeout_s
        self.cpus = cpus
        self.memory = memory
        self.pids_limit = pids_limit

    def run(self, code: str) -> SandboxResult:
        if not isinstance(code, str) or not code:
            raise ValueError("code must be a non-empty str")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "main.py").write_text(code, encoding="utf-8")
            cmd = [
                "docker", "run", "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "--read-only",
                "--user", "65534:65534",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
            ]
            if self.cpus is not None:
                cmd += ["--cpus", str(self.cpus)]
            if self.memory is not None:
                cmd += ["--memory", self.memory]
            if self.pids_limit is not None:
                cmd += ["--pids-limit", str(self.pids_limit)]
            cmd += [
                "-v", f"{tmp_path}:/work:ro",
                self.image,
                "python", "/work/main.py",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_s)
        return SandboxResult(proc.returncode, proc.stdout, proc.stderr)


class SandboxedProgramRunner:
    """Run a restricted program in the sandbox; enforce its tool calls on the host."""

    def __init__(self, gateway: Gateway, sandbox: DockerSandbox) -> None:
        if not isinstance(gateway, Gateway):
            raise TypeError("SandboxedProgramRunner requires a Gateway")
        if not isinstance(sandbox, DockerSandbox):
            raise TypeError("sandbox must be a DockerSandbox")
        self._gateway = gateway
        self._sandbox = sandbox

    def run(self, program) -> tuple[list[dict], SandboxResult]:
        """Execute ``program`` inside the sandbox and enforce each emitted tool call.

        ``program`` must expose ``steps`` (list of ``{tool, args, labels}``) and an
        ``execution_level`` flag, matching ``RestrictedProgram``.
        """
        steps = [
            {"tool": s.tool, "args": dict(s.args), "labels": dict(s.labels)}
            for s in program.steps
        ]
        payload = json.dumps({"steps": steps, "execution_level": program.execution_level})

        # A tiny, stdlib-only worker computes the label envelopes (no side effects,
        # no network); the host enforces them through the gateway.
        worker = (
            "import json\n"
            f"program = json.loads({payload!r})\n"
            "for step in program.get('steps', []):\n"
            "    print(json.dumps({'tool': step['tool'], 'args': step['args'], "
            "'labels': step['labels']}))\n"
        )
        result = self._sandbox.run(worker)

        mode = TaintMode.EXECUTION_LEVEL if program.execution_level else TaintMode.PER_VALUE
        outcomes: list[dict] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            step = json.loads(line)
            provenance = ProvenanceMap.from_attached(
                {(key,): Label(Trust[trust]) for key, trust in step["labels"].items()}
            )
            decoded = decode_request(
                encode_request(step["tool"], step["args"], provenance=provenance, mode=mode)
            )
            try:
                res = self._gateway.authorize_and_execute(
                    decoded.tool, decoded.args, provenance=decoded.provenance
                )
                outcomes.append({"tool": decoded.tool, "decision": "ALLOW", "value": res.value})
            except BoundaryViolation as exc:
                outcomes.append({"tool": decoded.tool, "decision": "DENY", "error": str(exc)})

        return outcomes, result
