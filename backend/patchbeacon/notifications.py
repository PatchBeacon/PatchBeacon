"""Opt-in, durable notification delivery. No outbound traffic without a channel."""
from email.message import EmailMessage
from pathlib import Path
import hashlib
import hmac
import json
import logging
import re
import smtplib
import ssl
import tomllib
from urllib.parse import urlsplit
import httpx
from sqlalchemy import text
from .internal_transport import secret
from .transport import public_addresses
from .notification_events import KINDS
from .managed_hosts import scheduler_lock, SchedulerBusy

LOG=logging.getLogger(__name__)
LOCK=0x50415443484E5446
DEFAULT_POLICY=Path("/etc/patchbeacon/notifications.toml")
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
ADDRESS=re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+")
HOST=re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
LABELS={
    "en":dict(zip(KINDS,("Potential CVE match","Confirmed vulnerable finding",
        "Publisher reports a CSAF vendor fix","Distribution reports a fixed version",
        "Matching signed repository package verified","Confirmed repository fix available","Patched finding"))),
    "de":dict(zip(KINDS,("Möglicher CVE-Treffer","Bestätigter Schwachstellenbefund",
        "Hersteller meldet CSAF-Fix","Distribution meldet korrigierte Version",
        "Passendes Repository-Paket verifiziert","Bestätigter Repository-Fix verfügbar","Befund behoben"))),
}

def validate_channel(c):
    if not isinstance(c,dict) or not isinstance(c.get("id"),str) or not ID.fullmatch(c["id"]):
        raise ValueError("Invalid channel ID")
    if c.get("language","en") not in LABELS or type(c.get("include_existing",False)) is not bool:
        raise ValueError("Invalid channel language or history policy")
    events=c.get("events")
    if not isinstance(events,list) or not events or not all(isinstance(e,str) and e in KINDS for e in events):
        raise ValueError("Explicit notification event types required")
    hosts=c.get("host_keys",[])
    if not isinstance(hosts,list) or not all(isinstance(h,str) and ID.fullmatch(h) for h in hosts):
        raise ValueError("Invalid host filter")
    if c.get("type")=="smtp":
        if not isinstance(c.get("host"),str) or not HOST.fullmatch(c["host"]):
            raise ValueError("Invalid SMTP host")
        if c.get("tls","starttls") not in ("starttls","implicit"):
            raise ValueError("SMTP requires TLS")
        port=c.get("port",465 if c.get("tls")=="implicit" else 587)
        if type(port) is not int or not 1<=port<=65535:
            raise ValueError("Invalid SMTP port")
        for field in ("from","to"):
            if not isinstance(c.get(field),str) or not ADDRESS.fullmatch(c[field]):
                raise ValueError("One plain email address per channel")
        if bool(c.get("username"))!=bool(c.get("password_file")):
            raise ValueError("SMTP username and password file must be configured together")
        if c.get("username") and (not isinstance(c["username"],str) or any(ord(v)<32 for v in c["username"])):
            raise ValueError("Invalid SMTP username")
        if c.get("ca_file") and (not Path(c["ca_file"]).is_absolute() or not Path(c["ca_file"]).is_file()):
            raise ValueError("Invalid SMTP CA file")
    elif c.get("type")=="webhook":
        url=c.get("url","")
        p=urlsplit(url)
        if (p.scheme!="https" or not p.hostname or p.port not in (None,443) or p.username is not None
                or p.password is not None or p.query or p.fragment or any(ord(ch)<33 for ch in url)):
            raise ValueError("Webhook requires public HTTPS on port 443 without URL credentials or query")
        if not c.get("secret_file"):
            raise ValueError("Webhook HMAC secret file required")
    else:
        raise ValueError("Unsupported notification channel")
    for field in ("password_file","secret_file"):
        if c.get(field):
            secret(c[field])

def load_channels(path=None):
    path=Path(path or DEFAULT_POLICY)
    if not path.is_file():
        if path==DEFAULT_POLICY:
            return []
        raise ValueError("Notification configuration does not exist")
    with path.open("rb") as stream:
        cfg=tomllib.load(stream)
    channels=cfg.get("channels",[])
    if not isinstance(channels,list) or len(channels)>64:
        raise ValueError("Invalid notification channels")
    ids=set()
    for c in channels:
        validate_channel(c)
        if c["id"] in ids:
            raise ValueError("Duplicate notification channel")
        ids.add(c["id"])
    return channels

def envelope(event):
    return dict(event_id=event["event_key"],kind=event["kind"],
                created_at=event["created_at"].isoformat(),assessment_id=event["assessment_id"],
                finding=event["payload"])

def render(event,language):
    data=envelope(event)
    p=data["finding"]
    title=LABELS[language][event["kind"]]
    subject=f"[PatchBeacon] {title}: {p['cve']}"
    if language=="de":
        disclaimer=("Dieser Befund gilt für die gespeicherte Herstellerregel. Ein CSAF-Verweis oder "
                    "eine gültige Paketsignatur allein beweist keine Betroffenheit oder CVE-Behebung.")
    else:
        disclaimer=("This observation applies to the stored vendor rule. A CSAF reference or valid "
                    "package signature alone does not establish applicability or remediation.")
    return subject,title+"\n\n"+json.dumps(data,ensure_ascii=False,indent=2)+"\n\n"+disclaimer

def send_smtp(channel,event):
    ctx=ssl.create_default_context(cafile=channel.get("ca_file"))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    mode=channel.get("tls","starttls")
    host=channel["host"]
    port=channel.get("port",465 if mode=="implicit" else 587)
    message=EmailMessage()
    subject,body=render(event,channel.get("language","en"))
    message["Subject"]=subject
    message["From"]=channel["from"]
    message["To"]=channel["to"]
    token=hashlib.sha256((channel["id"]+event["event_key"]).encode()).hexdigest()
    message["Message-ID"]="<"+token+"@patchbeacon.invalid>"
    message.set_content(body)
    client=smtplib.SMTP_SSL(host,port,timeout=15,context=ctx) if mode=="implicit" else smtplib.SMTP(host,port,timeout=15)
    try:
        if mode=="starttls":
            client.ehlo()
            client.starttls(context=ctx)
            client.ehlo()
        if channel.get("username"):
            client.login(channel["username"],secret(channel["password_file"]))
        refused=client.send_message(message)
        if refused:
            raise RuntimeError("Recipient refused")
    finally:
        # QUIT failure after DATA acknowledgement must not cause another send.
        client.close()

def send_webhook(channel,event):
    body=json.dumps(envelope(event),ensure_ascii=False,separators=(",",":")).encode()
    mac=hmac.new(secret(channel["secret_file"]).encode(),body,hashlib.sha256).hexdigest()
    target=httpx.URL(channel["url"])
    hostname=target.raw_host.decode("ascii")
    headers={"Host":target.netloc.decode("ascii"),"Content-Type":"application/json",
             "X-PatchBeacon-Event":event["event_key"],"X-PatchBeacon-Signature":"sha256="+mac,
             "Idempotency-Key":event["event_key"]}
    with httpx.Client(timeout=15,follow_redirects=False,trust_env=False,
                      limits=httpx.Limits(max_keepalive_connections=0)) as client:
        for ip in public_addresses(hostname):
            try:
                with client.stream("POST",target.copy_with(host=ip),content=body,headers=headers,
                                   extensions={"sni_hostname":hostname}) as response:
                    response.raise_for_status()
                    if not 200<=response.status_code<300:
                        raise ValueError("Webhook not accepted")
                    return
            except (httpx.ConnectError,httpx.ConnectTimeout):
                continue
    raise RuntimeError("Webhook connection failed")

def send(channel,event):
    if channel["type"]=="smtp":
        send_smtp(channel,event)
    else:
        send_webhook(channel,event)

def enroll(conn,channel,limit):
    params=dict(channel=channel["id"],existing=channel.get("include_existing",False),
                kinds=channel["events"],hosts=channel.get("host_keys",[]),limit=limit)
    with conn.begin():
        conn.execute(text("""
            INSERT INTO notification_channels(channel_id,include_existing)
            VALUES (:channel,:existing) ON CONFLICT DO NOTHING
        """),params)
        conn.execute(text("""
            INSERT INTO notification_deliveries(channel_id,event_id)
            SELECT :channel,e.id FROM notification_events e
            JOIN notification_channels c ON c.channel_id=:channel
            WHERE (c.include_existing OR e.created_at>=c.created_at)
              AND e.kind=ANY(CAST(:kinds AS text[]))
              AND (cardinality(CAST(:hosts AS text[]))=0 OR e.host_key=ANY(CAST(:hosts AS text[])))
              AND NOT EXISTS (SELECT 1 FROM notification_deliveries d
                    WHERE d.channel_id=:channel AND d.event_id=e.id)
            ORDER BY e.id LIMIT :limit
            ON CONFLICT DO NOTHING
        """),params)
        conn.execute(text("""
            UPDATE notification_deliveries SET status='FAILED',error_code='attempt_limit'
            WHERE channel_id=:channel AND status='PENDING' AND attempts>=5 AND next_attempt_at<=now()
        """),params)

def next_delivery(conn,channel):
    with conn.begin():
        row=conn.execute(text("""
            SELECT d.id AS delivery_id,d.attempts,e.event_key,e.kind,e.created_at,e.assessment_id,e.payload
            FROM notification_deliveries d JOIN notification_events e ON e.id=d.event_id
            WHERE d.channel_id=:channel AND d.status='PENDING' AND d.attempts<5 AND d.next_attempt_at<=now()
              AND e.kind=ANY(CAST(:kinds AS text[]))
              AND (cardinality(CAST(:hosts AS text[]))=0 OR e.host_key=ANY(CAST(:hosts AS text[])))
            ORDER BY d.next_attempt_at,d.id LIMIT 1 FOR UPDATE OF d
        """),dict(channel=channel["id"],kinds=channel["events"],hosts=channel.get("host_keys",[]))).mappings().one_or_none()
        if row is None:
            return None
        row=dict(row)
        row["attempts"]+=1
        delay=min(3600,60*2**(row["attempts"]-1))
        conn.execute(text("""
            UPDATE notification_deliveries SET attempts=:attempts,last_attempt_at=now(),
                next_attempt_at=now()+make_interval(secs=>:delay)
            WHERE id=:id
        """),dict(attempts=row["attempts"],delay=delay,id=row["delivery_id"]))
    return row

def finish_delivery(conn,row,error):
    with conn.begin():
        status="DELIVERED" if error is None else "FAILED" if row["attempts"]>=5 else "PENDING"
        conn.execute(text("""
            UPDATE notification_deliveries SET status=:status,error_code=:error,
                delivered_at=CASE WHEN :status='DELIVERED' THEN now() ELSE NULL END
            WHERE id=:id AND attempts=:attempts AND status='PENDING'
        """),dict(status=status,error=error,id=row["delivery_id"],attempts=row["attempts"]))
    return status

def dispatch(engine,channels,*,limit=100,sender=send):
    if type(limit) is not int or not 1<=limit<=500:
        raise ValueError("Notification delivery limit must be 1..500")
    counts=dict(attempted=0,delivered=0,retry=0,failed=0)
    if not channels:
        return counts
    with scheduler_lock(engine,LOCK) as conn:
        for c in channels:
            enroll(conn,c,limit)
        # Round robin so one channel's backlog cannot monopolize delivery.
        while counts["attempted"]<limit:
            progressed=False
            for channel in channels:
                if counts["attempted"]>=limit:
                    break
                row=next_delivery(conn,channel)
                if row is None:
                    continue
                progressed=True
                counts["attempted"]+=1
                error=None
                try:
                    sender(channel,row)
                except Exception as exc:
                    error=type(exc).__name__
                    LOG.warning("Notification delivery %s failed (%s)",row["delivery_id"],error)
                state=finish_delivery(conn,row,error)
                counts[{"DELIVERED":"delivered","PENDING":"retry","FAILED":"failed"}[state]]+=1
            if not progressed:
                break
    return counts

def list_events(engine,*,host_key=None,limit=100,offset=0):
    if type(limit) is not int or not 1<=limit<=500 or type(offset) is not int or offset<0:
        raise ValueError("Invalid notification page size")
    with engine.connect() as conn:
        return [dict(r) for r in conn.execute(text("""
            SELECT e.id,e.event_key,e.host_key,e.kind,e.cve,e.assessment_id,e.created_at,e.payload,
                COALESCE(d.deliveries,'[]'::jsonb) AS deliveries
            FROM notification_events e
            LEFT JOIN LATERAL (
                SELECT jsonb_agg(jsonb_build_object('channel_id',channel_id,'status',status,'attempts',attempts,
                    'error_code',error_code,'next_attempt_at',next_attempt_at) ORDER BY channel_id) AS deliveries
                FROM notification_deliveries WHERE event_id=e.id
            ) d ON true
            WHERE CAST(:host AS text) IS NULL OR e.host_key=:host
            ORDER BY e.id DESC LIMIT :limit OFFSET :offset
        """),dict(host=host_key,limit=limit,offset=offset)).mappings()]
