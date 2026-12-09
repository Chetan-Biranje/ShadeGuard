"""Common ScannerAdapter interface and file walking helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path

from shadeguard_adapters.models import (
    DependencyComponent,
    NormalizedFinding,
    ScanConfig,
    ScannerMetadata,
)


def iter_workspace_files(target_path: Path, config: ScanConfig) -> Iterator[Path]:
    """Iterate readable source/config files within target_path respecting exclusions and size limits."""
    if target_path.is_file():
        if target_path.stat().st_size <= config.max_file_size_bytes:
            yield target_path
        return

    excluded = set(config.exclude_dirs)
    seen = 0
    for root, dirs, files in target_path.walk(top_down=True):
        dirs[:] = sorted(d for d in dirs if d not in excluded and not d.startswith(".git"))
        for fname in sorted(files):
            fpath = root / fname
            if fpath.is_symlink():
                continue
            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            if size > config.max_file_size_bytes:
                continue
            yield fpath
            seen += 1
            if seen >= config.max_files:
                return


class ScannerAdapter(ABC):
    """Abstract base class implemented by all ShadeGuard built-in and external scanner adapters."""

    @abstractmethod
    def metadata(self) -> ScannerMetadata:
        """Return descriptive metadata about this scanner."""

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the scanner can execute in the current environment."""

    @abstractmethod
    def scan(
        self,
        target_path: Path,
        config: ScanConfig,
    ) -> tuple[list[NormalizedFinding], list[DependencyComponent]]:
        """Execute defensive scanning on target_path and return normalized findings & components."""
