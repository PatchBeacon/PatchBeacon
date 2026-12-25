"""Host-scoped administrative trust, never cryptographic evidence."""
import hashlib
import json
from sqlalchemy import text
from .api_auth import audit, require_admin, Conflict

def repository_scope(inventory, repo):
    endpoints=repo.get("endpoints") or []
    if not endpoints or any(not e.get("origin") or not e.get("path_id") or
            e["origin"] in ("unresolved","local-or-unresolved") for e in endpoints):
        return None
    config={k:repo.get(k) for k in ("id","kind","suite","component","trust_override","gpgcheck","repo_gpgcheck")}
    config["endpoints"]=sorted({json.dumps(e,sort_keys=True,separators=(",",":")) for e in endpoints})
    config["distribution"]=inventory["distribution"]
    config["release"]=inventory["release"]
    config["variant"]=inventory.get("variant","")
    return hashlib.sha256(json.dumps(config,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def decision_rows(conn, host):
    return {r["scope"]:dict(r) for r in conn.execute(text("""
        SELECT scope,decision,actor,changed_at FROM repository_decisions WHERE host_key=:h
    """),{"h":host}).mappings()}

def decorate(repo, inventory, decisions, *, editable=False):
    scope=repository_scope(inventory,repo)
    row=decisions.get(scope)
    return dict(repo,manual_trust=row["decision"] if row else "trusted",
        manual_trust_source="administrator" if row else "default",
        manual_trust_actor=row["actor"] if row else None,
        manual_trust_changed_at=row["changed_at"].isoformat() if row else None,
        manual_trust_editable=bool(scope and editable))

def set_decision(engine,snapshot_id,ordinal,decision,actor):
    if decision not in ("automatic","trusted","untrusted"):
        raise ValueError("Invalid repository decision")
    with engine.begin() as conn:
        require_admin(conn,actor)
        row=conn.execute(text("""
            SELECT i.host_key,i.distribution,i.release,i.details,r.details AS repo
            FROM linux_inventory_snapshots i JOIN linux_repositories r ON r.snapshot_id=i.id
            WHERE i.id=:id AND r.ordinal=:ordinal
        """),dict(id=snapshot_id,ordinal=ordinal)).mappings().one_or_none()
        if row is None:
            raise LookupError("Unknown repository")
        host=row["host_key"]
        if not conn.execute(text("SELECT host_key FROM managed_hosts WHERE host_key=:h FOR UPDATE"),{"h":host}).scalar_one_or_none():
            raise LookupError("Unknown managed host")
        latest=conn.execute(text("SELECT max(id) FROM linux_inventory_snapshots WHERE host_key=:h"),{"h":host}).scalar_one()
        if latest!=snapshot_id:
            raise Conflict("Repository observation is not current")
        inventory=dict(distribution=row["distribution"],release=row["release"],variant=row["details"].get("variant",""))
        scope=repository_scope(inventory,row["repo"])
        if not scope:
            raise ValueError("Repository endpoints unavailable")
        params=dict(h=host,s=scope,d=decision,a=actor)
        if decision=="automatic":
            conn.execute(text("DELETE FROM repository_decisions WHERE host_key=:h AND scope=:s"),params)
        else:
            conn.execute(text("""
                INSERT INTO repository_decisions(host_key,scope,decision,actor)
                VALUES (:h,:s,:d,:a)
                ON CONFLICT(host_key,scope) DO UPDATE SET decision=EXCLUDED.decision,
                    actor=EXCLUDED.actor,changed_at=now()
            """),params)
        audit(conn,actor,"repository_trust_"+decision,host+":"+scope)
        return decorate(row["repo"],inventory,decision_rows(conn,host),editable=True)
