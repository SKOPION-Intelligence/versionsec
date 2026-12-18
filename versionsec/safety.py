from __future__ import annotations

import re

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
