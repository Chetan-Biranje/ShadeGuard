"""Command line entry point and scan orchestration."""

import argparse
import json
import os
import shutil
import sys
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from .adapters import ADAPTERS, SEVERITIES, Finding
from .runner import ScanError, run
from .workspace import snapshot


def timeout_seconds(value: str) -> int:
    seconds = int(value)
    if not 1 <= seconds <= 1800:
        raise argparse.ArgumentTypeError("timeout must be between 1 and 1800 seconds")
    return seconds


def scan(args: argparse.Namespace) -> int:
    try:
        if os.name != "posix":
            raise ScanError("scanner execution requires POSIX")
        source = args.path.resolve(strict=True)
        if not source.is_dir():
            raise ScanError("scan target must be a local directory")
        with TemporaryDirectory(prefix="shadeguard-") as temp_dir:
            work = Path(temp_dir).resolve()
            if args.trivy_cache is not None and args.trivy_cache.is_relative_to(source):
                raise ScanError("Trivy cache must be outside the scan target")
            if work.is_relative_to(source):
                raise ScanError("temporary directory must be outside the scan target")
            staged = work / "source"
            copied, skipped = snapshot(source, staged)
            findings, engines = scan_engines(args, work, staged)
    except ScanError as error:
        print(f"shadeguard: {error}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError):
        print(
            "shadeguard: could not read or stage the local workspace", file=sys.stderr
        )
        return 2

    report = {
        "schema_version": "1.0",
        "status": "failed"
        if any(engine["status"] != "completed" for engine in engines)
        else "completed",
        "workspace": {"copied_files": copied, "excluded_entries": skipped},
        "engines": engines,
        "findings": [
            asdict(finding)
            for finding in sorted(
                findings,
                key=lambda item: (
                    -SEVERITIES.index(item.severity),
                    item.engine,
                    item.path,
                    item.line or 0,
                    item.rule_id,
                ),
            )
        ],
    }
    print(json.dumps(report, indent=2))
    if report["status"] == "failed":
        return 2
    if args.fail_on and any(
        SEVERITIES.index(finding.severity) >= SEVERITIES.index(args.fail_on)
        for finding in findings
    ):
        return 1
    return 0


def scan_engines(
    args: argparse.Namespace,
    work: Path,
    staged: Path,
) -> tuple[list[Finding], list[dict[str, str]]]:
    findings: list[Finding] = []
    engines: list[dict[str, str]] = []
    for name in dict.fromkeys(args.engine or ADAPTERS):
        adapter = ADAPTERS[name]
        try:
            executable = shutil.which(adapter.executable)
            if executable is None:
                raise ScanError("scanner executable unavailable")
            executable = str(Path(executable).absolute())
            command = [executable, *adapter.command(staged, work, args.trivy_cache)]
            raw = run(command, work, args.timeout, adapter.accepted)
            findings.extend(adapter.normalize(json.loads(raw), staged))
            engines.append({"name": name, "status": "completed"})
        except ScanError as error:
            engines.append({"name": name, "status": "failed", "error": str(error)})
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
            engines.append(
                {"name": name, "status": "failed", "error": "invalid scanner report"}
            )
        except OSError:
            engines.append(
                {"name": name, "status": "failed", "error": "scanner setup failed"}
            )
    return findings, engines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shadeguard", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("scan", help="scan an authorized local directory")
    command.add_argument("path", type=Path)
    command.add_argument(
        "--authorized",
        action="store_true",
        required=True,
        help="confirm permission to scan the full directory",
    )
    command.add_argument(
        "--engine",
        choices=ADAPTERS,
        action="append",
        help="select an engine, repeat for more. Defaults to all three.",
    )
    command.add_argument(
        "--timeout",
        type=timeout_seconds,
        default=180,
        metavar="SECONDS",
        help="per-engine execution timeout (default 180 seconds)",
    )
    command.add_argument(
        "--trivy-cache",
        type=lambda value: Path(value).resolve(),
        help="trusted directory with preloaded Trivy databases",
    )
    command.add_argument(
        "--fail-on", choices=SEVERITIES[1:], help="fail at or above this severity"
    )
    return scan(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
