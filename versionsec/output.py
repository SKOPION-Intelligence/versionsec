import contextlib
import json
import os
import tempfile
from pathlib import Path

from .exporters.json import render_json
from .exporters.markdown import render_markdown
from .exporters.sarif import to_sarif

_WINDOWS_RESERVED_STEMS = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


def _is_reparse_or_symlink(p: Path) -> bool:
    if p.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if is_junc is not None:
        with contextlib.suppress(OSError):
            if is_junc(p):
                return True
    return False


def _validate_output_path(path: Path, input_path: Path | None = None) -> None:
    if os.name == "nt":
        stem = path.name.split(".", 1)[0].strip().lower()
        if stem in _WINDOWS_RESERVED_STEMS:
            raise ValueError("Output filename uses reserved Windows device name")
    abs_path = path.absolute()
    if any(_is_reparse_or_symlink(p) for p in (path, abs_path, *abs_path.parents)):
        raise ValueError("Output path may not contain symlinks")
    if not path.parent.is_dir():
        raise ValueError("Output directory must already exist")
    if path.exists():
        raise ValueError("Output already exists; choose a new filename")
    if input_path and path.resolve() == input_path.resolve():
        raise ValueError("Output cannot overwrite snapshot input")


def prepare_outputs(fmt: str, out: Path | None, input_path: Path | None = None):
    formats = [s.strip() for s in fmt.split(",")]
    if (
        not formats
        or len(set(formats)) != len(formats)
        or not set(formats) <= {"md", "json", "sarif"}
    ):
        raise ValueError("Unknown or repeated format; choose md,json,sarif")
    if len(formats) > 1 and out is None:
        raise ValueError("Multiple formats require --out")
    paths = {}
    for f in formats:
        path = None if out is None else out if f == "md" else out.with_suffix("." + f)
        if path:
            _validate_output_path(path, input_path)
        paths[f] = path
    resolved = [str(p.resolve()).casefold() for p in paths.values() if p is not None]
    if len(resolved) != len(set(resolved)):
        raise ValueError("Output paths resolve to the same file")
    return paths


def write_atomic(path: Path, text: str):
    abs_path = path.absolute()
    if any(_is_reparse_or_symlink(p) for p in (path, abs_path, *abs_path.parents)):
        raise ValueError("Output path may not contain symlinks")
    fd, tmp = tempfile.mkstemp(prefix=".versionsec-", dir=path.parent)
    fd_owned = True
    try:
        try:
            stream = os.fdopen(fd, "w", encoding="utf-8")
            fd_owned = False
        except BaseException:
            if fd_owned:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise
        with stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if any(_is_reparse_or_symlink(p) for p in (path, abs_path, *abs_path.parents)):
            raise ValueError("Output path may not contain symlinks")
        # Atomic no-clobber installation, including concurrent writers.
        os.link(tmp, path)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def render_outputs(result, paths):
    rendered = {}
    for fmt in paths:
        rendered[fmt] = (
            render_json(result)
            if fmt == "json"
            else (
                json.dumps(
                    to_sarif(result),
                    sort_keys=True,
                    indent=2,
                    ensure_ascii=True,
                    allow_nan=False,
                )
                + "\n"
                if fmt == "sarif"
                else render_markdown(result)
            )
        )
    written: list[Path] = []
    try:
        for fmt, path in paths.items():
            if path is not None:
                write_atomic(path, rendered[fmt])
                written.append(path)
    except BaseException:
        for created in written:
            with contextlib.suppress(OSError):
                created.unlink()
        raise
    return (
        next(iter(rendered.values()))
        if all(p is None for p in paths.values())
        else None
    )
