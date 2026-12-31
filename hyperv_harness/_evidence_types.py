"""Validated manifest entries and the v1 offline audit response."""

from typing import Any, Literal, NotRequired, TypedDict

Completeness = Literal["unverified", "partial", "complete"]
Integrity = Literal["unverified", "mismatch", "unreadable", "verified"]


class Owner(TypedDict):
    job_id: str
    case_index: int
    attempt_id: str


class ManifestMember(TypedDict):
    path: str
    size: NotRequired[int]
    sha256: NotRequired[str]
    format: NotRequired[Literal["json", "jsonl", "graph", "opaque"]]
    owner: NotRequired[Owner]


class AuditCounts(TypedDict):
    files: int
    readable_files: int
    missing_files: int
    unreadable_files: int
    unlisted_files: int
    distinct_content: int
    duplicate_content_groups: int
    records: int
    diagnostics: int
    attribution: dict[str, int]


class SnapshotIndex(TypedDict):
    snapshot_sha256: str
    reused: bool
    revisions: int


class JobEvidence(TypedDict):
    attempts: list[dict[str, Any]]
    unconfirmed_evidence: list[dict[str, Any]]
    host_timeline: dict[str, Any]


class AuditReport(TypedDict):
    schema_version: Literal[1]
    ok: bool
    receipt: dict[str, Any]
    completeness: Completeness
    integrity: Integrity
    counts: AuditCounts
    diagnostics: list[dict[str, Any]]
    files: NotRequired[list[dict[str, Any]]]
    index: NotRequired[SnapshotIndex]
    attempts: NotRequired[list[dict[str, Any]]]
    unconfirmed_evidence: NotRequired[list[dict[str, Any]]]
    host_timeline: NotRequired[dict[str, Any]]
