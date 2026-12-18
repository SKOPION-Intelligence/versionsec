from __future__ import annotations

import contextlib
import os
import re
from datetime import datetime
from pathlib import Path

# VersionSec by SKOPION Intelligence - read-only safety allowlist.
# Every network read MUST target one of these exact paths. ForgeClient enforces
# this at runtime so a future code change cannot turn VersionSec into a probe.
SAFE_GET_PATHS = frozenset(
    {
        "/api/v1/version",
        "/v2/",
        "/",
        "/api/v1/repos/search?limit=1",
        "/explore/repos",
        "/api/v1/users/search?limit=1",
    }
)
TOKEN_RE = re.compile(r"^[\x21-\x7e]{1,512}$")
CONTROL_OR_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_RFC3339_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})",
    flags=re.ASCII,
)


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink or a Windows NTFS reparse junction."""
    if path.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if is_junc is not None:
        with contextlib.suppress(OSError):
            if is_junc(path):
                return True
    return False


def validate_rfc3339_timestamp(value: str) -> str:
    """Verify value matches timezone-aware RFC 3339 timestamp syntax."""
    if not _RFC3339_RE.fullmatch(value):
        raise ValueError("Snapshot timestamp must match RFC 3339 format")
    datetime.fromisoformat(value)
    return value
