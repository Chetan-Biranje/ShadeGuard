"""Stage regular files without following links or opening special files."""

import os
import stat
from pathlib import Path

from .runner import ScanError

MAX_FILES = 25_000
MAX_BYTES = 256 * 1024 * 1024
EXCLUDED = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "node_modules",
    "__pycache__",
    ".gitleaksignore",
}


def snapshot(source: Path, destination: Path) -> tuple[int, int]:
    count = copied = skipped = total = 0

    def raise_walk_error(error: OSError) -> None:
        raise error

    destination.mkdir()
    for directory, dirs, files, descriptor in os.fwalk(
        source, onerror=raise_walk_error
    ):
        if count + skipped + len(dirs) + len(files) > MAX_FILES:
            raise ScanError("workspace exceeded entry limit")
        relative = Path(directory).relative_to(source)
        target = destination / relative
        target.mkdir(exist_ok=True)
        for name in dirs[:]:
            item = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if name in EXCLUDED or not stat.S_ISDIR(item.st_mode):
                dirs.remove(name)
                skipped += 1
            else:
                count += 1

        for name in files:
            item = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if name in EXCLUDED or not stat.S_ISREG(item.st_mode) or item.st_nlink != 1:
                skipped += 1
                continue
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(name, flags, dir_fd=descriptor), "rb") as reader:
                current = os.fstat(reader.fileno())
                if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
                    skipped += 1
                    continue
                with (target / name).open("xb") as writer:
                    while block := reader.read(65536):
                        total += len(block)
                        if total > MAX_BYTES:
                            raise ScanError("workspace exceeded byte limit")
                        writer.write(block)
            count += 1
            copied += 1
    return copied, skipped
