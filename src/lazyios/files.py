"""Output files: captures, screenshots and reports hold private data, so owner-only."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sys
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, BinaryIO, TypeVar

T = TypeVar("T")


def private_dir(path: Path) -> Path:
    """Create path (and parents) and make it owner-only, also when it already existed.
    On Windows the user profile ACLs already keep other users out."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if sys.platform != "win32":
        path.chmod(0o700)
    return path


def create_private(path: Path) -> BinaryIO:
    """Open a new file for writing, 0600; refuses to reuse or follow an existing path."""
    private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def write_private(path: Path, data: bytes) -> Path:
    with create_private(path) as out:
        out.write(data)
    return path


def prune(folder: Path, prefix: str, keep: int) -> int:
    """Delete all but the `keep` newest <prefix>-<stamp>.* groups in folder (a report's .json,
    .csv and .sha256 count as one); keep 0 keeps everything. Returns how many files went."""
    if keep <= 0 or not folder.is_dir():
        return 0
    stems = sorted({p.name.split(".", 1)[0] for p in folder.glob(f"{prefix}-*") if p.is_file()})
    removed = 0
    for stem in stems[: max(0, len(stems) - keep)]:
        for p in folder.glob(f"{stem}.*"):
            if p.is_file() and not p.is_symlink():
                p.unlink(missing_ok=True)
                removed += 1
    return removed


def read_capped(path: Path, limit: int) -> str | None:
    """UTF-8 text of a file, or None when it is larger than `limit` bytes. Reads at most
    limit + 1 bytes from the open file, so a file that grows after a size check cannot get past."""
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    return None if len(raw) > limit else raw.decode("utf-8")


def read_config(
    path: Path, parse: Callable[[str], T], default: T, max_file: int = 64 * 1024
) -> tuple[T, str | None]:
    """A settings file read as untrusted input. Returns the default plus the reason when the file
    is unusable; parse raises ValueError with a message fit for the user."""
    try:
        if not path.is_file():
            return default, None
        text = read_capped(path, max_file)
        if text is None:
            return default, f"{path.name} is larger than {max_file // 1024} KB, using defaults"
        return parse(text), None
    except (OSError, UnicodeDecodeError) as e:
        return default, f"cannot read {path.name}: {type(e).__name__}, using defaults"
    except ValueError as e:
        return default, f"{path.name}: {e}, using defaults"


def csv_safe(value: Any) -> Any:
    """Keep spreadsheets from reading a cell as a formula."""
    return "'" + value if isinstance(value, str) and value.startswith(tuple("=+-@\t\r")) else value


def write_sums(paths: Sequence[Path], sums: Path) -> Path:
    """SHA-256 of each file in `sha256sum` format, so `sha256sum -c` (run in that folder)
    tells whether a report changed after it was written."""
    lines = (f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in paths)
    return write_private(sums, "".join(lines).encode())


Scrub = Callable[[Any], Any]


def write_tables(
    base: Path,
    document: dict[str, Any],
    header: Sequence[str],
    rows: Iterable[Sequence[Any]],
    scrub: Scrub | None = None,
) -> tuple[Path, Path, Path]:
    """base.json (the document), base.csv (header + rows) and base.sha256 over both. scrub,
    when given, rewrites every string first (anonymization)."""
    if scrub is not None:
        document = scrub(document)
        rows = (scrub(list(row)) for row in rows)
    json_path, csv_path = base.with_suffix(".json"), base.with_suffix(".csv")
    write_private(json_path, (json.dumps(document, indent=2) + "\n").encode())
    with io.TextIOWrapper(create_private(csv_path), encoding="utf-8", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(header)
        writer.writerows([csv_safe(v) for v in row] for row in rows)
    return json_path, csv_path, write_sums([json_path, csv_path], base.with_suffix(".sha256"))
