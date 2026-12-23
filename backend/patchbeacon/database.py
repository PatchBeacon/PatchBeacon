"""PostgreSQL persistence for CSAF advisories and their revisions."""
from sqlalchemy import (
    BigInteger, DateTime, ForeignKey, Identity, Integer, String, Text,
    UniqueConstraint, create_engine, func,
)
from sqlalchemy.dialects.postgresql import JSONB, BYTEA
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from datetime import datetime

class Base(DeclarativeBase):
    pass

class Provider(Base):
    __tablename__ = "providers"
    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    metadata_url: Mapped[str] = mapped_column(Text, unique=True)
    name: Mapped[str] = mapped_column(Text)

class Advisory(Base):
    __tablename__ = "advisories"
    __table_args__ = (UniqueConstraint("provider_id", "tracking_id"),)
    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("providers.id"), index=True)
    tracking_id: Mapped[str] = mapped_column(Text)

class AdvisoryRevision(Base):
    __tablename__ = "advisory_revisions"
    __table_args__ = (UniqueConstraint("advisory_id", "sha256"),)
    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    advisory_id: Mapped[int] = mapped_column(ForeignKey("advisories.id"), index=True)
    version: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    source_url: Mapped[str] = mapped_column(Text)
    release_date: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    raw_document: Mapped[dict] = mapped_column(JSONB)
    original_bytes: Mapped[bytes] = mapped_column(BYTEA)
    checksum_algorithm: Mapped[str | None] = mapped_column(Text)
    checksum_bytes: Mapped[bytes | None] = mapped_column(BYTEA)
    signature_bytes: Mapped[bytes | None] = mapped_column(BYTEA)
    signing_fingerprint: Mapped[str | None] = mapped_column(Text)
    primary_fingerprint: Mapped[str | None] = mapped_column(Text)

class RevisionVulnerability(Base):
    __tablename__ = "revision_vulnerabilities"
    revision_id: Mapped[int] = mapped_column(ForeignKey("advisory_revisions.id"), primary_key=True)
    ordinal: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str | None] = mapped_column(Text, index=True)
    details: Mapped[dict] = mapped_column(JSONB)

def make_engine(database_url: str, **kwargs):
    return create_engine(database_url, pool_pre_ping=True, **kwargs)
