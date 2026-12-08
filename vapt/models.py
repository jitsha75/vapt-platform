"""Findings data model.

Every scanner's output is normalised into ``Finding`` rows. A finding is unique
per (target, fingerprint) so repeated scans update the same row and give us a
lifecycle: open -> fixed -> reopened.
"""

from __future__ import annotations

import enum
from datetime import date, datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from vapt.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Role(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


class TargetKind(str, enum.Enum):
    code = "code"  # uploaded ZIP of source code
    image = "image"  # container image reference
    container = "container"  # running container on the local Docker host
    url = "url"  # web application or API


class ScanStatus(str, enum.Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    partial = "partial"  # some tools failed
    failed = "failed"
    cancelled = "cancelled"


class FindingStatus(str, enum.Enum):
    open = "open"
    fixed = "fixed"
    accepted = "accepted"  # risk accepted
    false_positive = "false_positive"


SEVERITIES = ["critical", "high", "medium", "low", "info"]


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default=Role.analyst.value)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    client_name: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    targets: Mapped[list[Target]] = relationship(back_populates="project", cascade="all, delete-orphan")
    authorisations: Mapped[list[Authorisation]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class Authorisation(Base):
    """Evidence that the client allowed us to test a host.

    Active tests (DAST, Nuclei) against anything other than the local Docker
    host need a valid authorisation whose host pattern covers the target.
    """

    __tablename__ = "authorisations"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    host_pattern: Mapped[str] = mapped_column(String(255))  # e.g. app.example.com or *.example.com
    method: Mapped[str] = mapped_column(String(30))  # letter | http-file | dns-txt
    reference: Mapped[str] = mapped_column(Text, default="")  # signatory, letter ref, notes
    letter_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    token: Mapped[str] = mapped_column(String(64), default="")
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    valid_from: Mapped[date] = mapped_column(Date)
    valid_until: Mapped[date] = mapped_column(Date)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    project: Mapped[Project] = relationship(back_populates="authorisations")


class Target(Base):
    __tablename__ = "targets"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    kind: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(255))
    ref: Mapped[str] = mapped_column(String(1000))  # image ref, container name, URL, or upload id
    criticality: Mapped[str] = mapped_column(String(10), default="medium")  # low|medium|high
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    project: Mapped[Project] = relationship(back_populates="targets")
    scans: Mapped[list[Scan]] = relationship(back_populates="target", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"))
    profile: Mapped[str] = mapped_column(String(30))
    status: Mapped[str] = mapped_column(String(20), default=ScanStatus.queued.value)
    authorisation_id: Mapped[int | None] = mapped_column(ForeignKey("authorisations.id"), nullable=True)
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    target: Mapped[Target] = relationship(back_populates="scans")
    jobs: Mapped[list[Job]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class Job(Base):
    """One tool run. Workers claim jobs from their queue."""

    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    queue: Mapped[str] = mapped_column(String(20), index=True)  # code | runtime
    tool: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    raw_path: Mapped[str] = mapped_column(String(500), default="")
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="jobs")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("target_id", "fingerprint", name="uq_finding_target_fp"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(20))  # sast|secret|sca|iac|image|posture|dast
    tools: Mapped[list] = mapped_column(JSON, default=list)
    rule_id: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10))
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    cve: Mapped[str] = mapped_column(String(40), default="", index=True)
    cwe: Mapped[str] = mapped_column(String(40), default="")
    owasp: Mapped[str] = mapped_column(String(80), default="")
    location: Mapped[str] = mapped_column(String(1000), default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    package: Mapped[str] = mapped_column(String(255), default="")
    installed_version: Mapped[str] = mapped_column(String(100), default="")
    fixed_version: Mapped[str] = mapped_column(String(255), default="")
    references: Mapped[list] = mapped_column(JSON, default=list)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)  # seen by an active test
    priority: Mapped[str] = mapped_column(String(4), default="P4")
    priority_reason: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(20), default=FindingStatus.open.value, index=True)
    regression: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen_scan: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_seen_scan: Mapped[int | None] = mapped_column(Integer, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    note: Mapped[str] = mapped_column(Text, default="")


class IntelEntry(Base):
    """Cached EPSS score and KEV flag per CVE."""

    __tablename__ = "intel"
    cve: Mapped[str] = mapped_column(String(40), primary_key=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(80))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


def audit(session, user_id: int | None, action: str, **detail) -> None:
    session.add(AuditLog(user_id=user_id, action=action, detail=detail))
