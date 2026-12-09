"""Delta tests: DockerSandbox resource controls (memory/pids/cpus) — added after 339."""

from __future__ import annotations

import shutil

import pytest

if shutil.which("docker") is None:
    pytest.skip("docker not available", allow_module_level=True)

from taintgate.sandbox import DockerSandbox


def test_resource_flags_are_accepted():
    sandbox = DockerSandbox(cpus=1.0, memory="128m", pids_limit=64)
    result = sandbox.run("print('ok')\n")
    assert result.returncode == 0
    assert "ok" in result.stdout


def test_memory_limit_is_enforced():
    # Allocating 200 MB under a 64 MB limit must be OOM-killed, not succeed.
    sandbox = DockerSandbox(memory="64m")
    result = sandbox.run("x = bytearray(200 * 1024 * 1024)\nprint('allocated')\n")
    assert result.returncode != 0 or "allocated" not in result.stdout
