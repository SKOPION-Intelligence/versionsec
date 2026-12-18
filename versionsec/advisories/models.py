import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..providers.base import release_version

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class Interval(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    lower: str
    upper: str

    @model_validator(mode="after")
    def validate_bounds(self):
        low, high = release_version(self.lower), release_version(self.upper)
        if low is None or high is None or low > high:
            raise ValueError("Invalid inclusive advisory interval")
        return self

    def bounds(self) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
        low, high = release_version(self.lower), release_version(self.upper)
        if low is None or high is None:
            raise ValueError("Invalid inclusive advisory interval")
        return low, high

    def contains(self, version: tuple[int, int, int]) -> bool:
        low, high = self.bounds()
        return low <= version <= high


class Advisory(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    product: Literal["gitea", "forgejo"]
    record_version: int = 1
    title: str
    sources: list[str]
    source_sha256: list[str]
    verified_at: str
    affected: list[Interval]
    fixed: list[Interval]
    severity: Literal["critical", "high", "medium", "low", "info"]
    severity_source: str
    limitations: str
    applicability: str
    retrieval_url: str = ""
    selected_record_id: str = ""
    selected_record_location: str = ""
    conditions: dict[str, bool] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_source_digests(self):
        if len(self.source_sha256) != len(self.sources):
            raise ValueError("source_sha256 count must match sources")
        for digest in self.source_sha256:
            if not _SHA256_RE.fullmatch(digest):
                raise ValueError("Invalid source SHA-256 digest format")
        return self

    @model_validator(mode="after")
    def disjoint_ranges(self):
        for a in self.affected:
            a_low, a_high = a.bounds()
            for b in self.fixed:
                b_low, b_high = b.bounds()
                if not (a_high < b_low or b_high < a_low):
                    raise ValueError("Overlapping affected/fixed intervals")
        return self
