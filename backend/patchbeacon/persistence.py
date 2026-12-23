"""Store validated CSAF documents transactionally."""
import hashlib
import json
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from .database import Provider, Advisory, AdvisoryRevision, RevisionVulnerability
from .normalization_v1 import project
from .product_identifiers import project_identifiers

def store_document(session: Session, metadata_url: str, provider_name: str,
                   source_url: str, payload: bytes, evidence: dict | None = None) -> bool:
    """Store a previously validated document; return True for a new revision."""
    document = json.loads(payload)
    tracking = document["document"]["tracking"]
    release = datetime.fromisoformat(tracking["current_release_date"].replace("Z", "+00:00"))
    if release.tzinfo is None:
        raise ValueError("CSAF release date must include a timezone")
    provider = insert(Provider).values(metadata_url=metadata_url, name=provider_name)
    provider_id = session.execute(provider.on_conflict_do_update(
        index_elements=[Provider.metadata_url],
        set_={"name": provider.excluded.name},
    ).returning(Provider.id)).scalar_one()
    advisory = insert(Advisory).values(provider_id=provider_id, tracking_id=tracking["id"])
    session.execute(advisory.on_conflict_do_nothing(
        index_elements=[Advisory.provider_id, Advisory.tracking_id]))
    advisory_id = session.execute(select(Advisory.id).where(
        Advisory.provider_id == provider_id, Advisory.tracking_id == tracking["id"]
    )).scalar_one()
    revision = insert(AdvisoryRevision).values(
        advisory_id=advisory_id, version=tracking["version"],
        sha256=hashlib.sha256(payload).hexdigest(), source_url=source_url,
        release_date=release, raw_document=document, original_bytes=payload,
        **(evidence or {}),
    ).on_conflict_do_nothing(
        index_elements=[AdvisoryRevision.advisory_id, AdvisoryRevision.sha256]
    ).returning(AdvisoryRevision.id)
    revision_id = session.execute(revision).scalar_one_or_none()
    if revision_id is None:
        return False
    for ordinal, vulnerability in enumerate(document.get("vulnerabilities", [])):
        session.add(RevisionVulnerability(
            revision_id=revision_id, ordinal=ordinal,
            cve_id=vulnerability.get("cve"), details=vulnerability,
        ))
    session.flush()
    project(session, revision_id, document)
    project_identifiers(session, revision_id)
    return True
