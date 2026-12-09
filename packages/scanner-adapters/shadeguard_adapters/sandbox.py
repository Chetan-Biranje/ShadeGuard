"""Sandboxed subprocess execution and workspace path confinement helpers."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path


class PathConfinementError(ValueError):
    """Raised when a scan target escapes authorized scan roots or does not exist."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def resolve_authorized_target(target_path: str | Path, allowed_roots: Sequence[str | Path] | None = None) -> Path:
    """Canonicalize a target path and verify it resides within allowed_roots if specified."""
    resolved = Path(target_path).expanduser().resolve()
    if not resolved.exists():
        raise PathConfinementError(f"Target path does not exist: {resolved}")
    if allowed_roots:
        allowed_resolved = [Path(root).expanduser().resolve() for root in allowed_roots]
        if not any(resolved == root or resolved.is_relative_to(root) for root in allowed_resolved):
            raise PathConfinementError(
                f"Target path '{resolved}' is outside configured authorized scan roots."
            )
    return resolved


class SandboxedRunner:
    """Executes external scanner CLIs without shell interpolation and under strict resource bounds."""

    MAX_OUTPUT_CHARS = 5_000_000

    @staticmethod
    def which(binary_name: str) -> str | None:
        return shutil.which(binary_name)

    @classmethod
    def run(
        cls,
        argv: list[str],
        cwd: Path,
        timeout_seconds: int = 120,
    ) -> CommandResult:
        if not argv:
            raise ValueError("Command argument list must not be empty.")
        executable = shutil.which(argv[0])
        if not executable:
            raise FileNotFoundError(f"Scanner binary not found on PATH: {argv[0]}")

        safe_env: dict[str, str] = {
            "PATH": os.environ.get("PATH", ""),
            "NO_COLOR": "1",
            "TERM": "dumb",
        }
        for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG", "LC_ALL"):
            val = os.environ.get(key)
            if val:
                safe_env[key] = val

        safe_argv = [executable, *argv[1:]]
        try:
            proc = subprocess.run(  # noqa: S603  # nosec B603 - explicit shell=False & resolved executable
                safe_argv,
                cwd=str(cwd),
                env=safe_env,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(1, min(timeout_seconds, 600)),
            )
            return CommandResult(
                returncode=proc.returncode,
                stdout=proc.stdout[: cls.MAX_OUTPUT_CHARS],
                stderr=proc.stderr[: cls.MAX_OUTPUT_CHARS],
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = exc.stderr if isinstance(exc.stderr, str) else ""
            return CommandResult(
                returncode=124,
                stdout=stdout[: cls.MAX_OUTPUT_CHARS],
                stderr=f"Scanner timed out after {timeout_seconds}s. {stderr}"[: cls.MAX_OUTPUT_CHARS],
                timed_out=True,
            )
