"""Bounded POSIX subprocess execution for trusted, operator-installed scanners."""

import os
import selectors
import signal
import subprocess
from pathlib import Path
from time import monotonic

MAX_REPORT = 16 * 1024 * 1024


class ScanError(Exception):
    """A safe diagnostic that contains no scanner-controlled text."""


def run(
    command: list[str], work: Path, timeout: int, accepted: tuple[int, ...]
) -> bytes:
    env = {
        "PATH": os.defpath,
        "HOME": str(work),
        "XDG_CONFIG_HOME": str(work),
        "XDG_CACHE_HOME": str(work),
        "TMPDIR": str(work),
        "LC_ALL": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "TRIVY_DISABLE_VEX_NOTICE": "true",
    }
    deadline = monotonic() + timeout
    try:
        process = subprocess.Popen(
            command,
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        raise ScanError("could not start scanner") from None

    output = bytearray()
    stdout = process.stdout
    try:
        if stdout is None:
            raise ScanError("scanner stdout unavailable")
        with selectors.DefaultSelector() as selector:
            selector.register(stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise ScanError("scanner timed out")
                block = os.read(stdout.fileno(), 65536)
                if not block:
                    break
                output.extend(block)
                if len(output) > MAX_REPORT:
                    raise ScanError("scanner report exceeded size limit")
        try:
            status = process.wait(timeout=max(0, deadline - monotonic()))
        except subprocess.TimeoutExpired:
            raise ScanError("scanner timed out") from None
        if status not in accepted:
            raise ScanError(f"scanner exited with status {status}")
        return bytes(output)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if stdout is not None:
            stdout.close()
        process.wait()
