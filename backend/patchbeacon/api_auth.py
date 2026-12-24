"""Database-backed authentication and administrative role management."""
import hashlib
import re
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from sqlalchemy import text

ROLES=("admin","operator","viewer")
USERNAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
TOKEN=re.compile(r"[A-Za-z0-9_-]{43}")
HASHER=PasswordHasher(time_cost=3,memory_cost=65536,parallelism=2)
DUMMY=HASHER.hash(secrets.token_urlsafe(32))
USER_LOCK=0x5041544348555345
LOGIN_LOCK=0x50415443484C4F47

class AuthError(ValueError):
    pass

class LoginLimited(AuthError):
    pass

class Conflict(ValueError):
    pass

class PasswordPolicyError(ValueError):
    """Fixed, non-sensitive password validation error code."""
    pass

def username(value):
    if not isinstance(value,str) or not USERNAME.fullmatch(value):
        raise ValueError("Invalid username")
    return value

def password_hash(value):
    if not isinstance(value,str) or not 12<=len(value)<=256 or len(value.encode())>1024:
        raise PasswordPolicyError("password_length")
    return HASHER.hash(value)

def valid_password(stored,value):
    try:
        return HASHER.verify(stored,value)
    except (VerificationError,InvalidHashError):
        return False

def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()

def lock(conn,key):
    conn.execute(text("SELECT pg_advisory_xact_lock(:key)"),{"key":key})

def audit(conn,actor,action,target):
    conn.execute(text("INSERT INTO api_audit(actor,action,target) VALUES (:actor,:action,:target)"),
                 dict(actor=actor,action=action,target=target))

def require_admin(conn,actor):
    if actor is None:  # trusted local CLI only
        return
    row=conn.execute(text("SELECT role,enabled FROM api_users WHERE username=:u FOR UPDATE"),
                     {"u":actor}).mappings().one_or_none()
    if not row or not row["enabled"] or row["role"]!="admin":
        raise AuthError("Forbidden")

def create_user(engine,name,password,role,*,actor=None,bootstrap=False,must_change_password=False):
    username(name)
    if password=="Administrator" and not must_change_password:
        raise ValueError("Default password is reserved for first installation")
    if role not in ROLES or (bootstrap and role!="admin"):
        raise ValueError("Invalid role")
    if must_change_password and (not bootstrap or actor is not None):
        raise ValueError("Initial password flag requires local bootstrap")
    hashed=password_hash(password)
    with engine.begin() as conn:
        lock(conn,USER_LOCK)
        require_admin(conn,actor)
        if bootstrap and conn.execute(text("SELECT EXISTS(SELECT 1 FROM api_users)")).scalar_one():
            raise Conflict("Bootstrap already completed")
        if not conn.execute(text("""
            INSERT INTO api_users(username,password_hash,role,must_change_password) VALUES (:u,:p,:r,:change)
            ON CONFLICT DO NOTHING
        """),dict(u=name,p=hashed,r=role,change=must_change_password)).rowcount:
            raise Conflict("User exists")
        audit(conn,actor or "local-cli","user.create",name)

def update_user(engine,name,*,role=None,enabled=None,password=None,actor=None):
    username(name)
    if role is not None and role not in ROLES:
        raise ValueError("Invalid role")
    if enabled is not None and type(enabled) is not bool:
        raise ValueError("Invalid enabled flag")
    if password=="Administrator":
        raise ValueError("Default password is reserved for first installation")
    hashed=password_hash(password) if password is not None else None
    if role is None and enabled is None and hashed is None:
        raise ValueError("No changes specified")
    with engine.begin() as conn:
        lock(conn,USER_LOCK)
        require_admin(conn,actor)
        row=conn.execute(text("SELECT role,enabled FROM api_users WHERE username=:u FOR UPDATE"),
                         {"u":name}).mappings().one_or_none()
        if row is None:
            raise LookupError("Unknown user")
        new_role=role if role is not None else row["role"]
        new_enabled=enabled if enabled is not None else row["enabled"]
        if row["role"]=="admin" and row["enabled"] and (new_role!="admin" or not new_enabled):
            count=conn.execute(text("SELECT count(*) FROM api_users WHERE enabled AND role='admin'")).scalar_one()
            if count<=1:
                raise Conflict("Cannot remove the last enabled administrator")
        conn.execute(text("""
            UPDATE api_users SET role=:r,enabled=:e,password_hash=COALESCE(CAST(:p AS text),password_hash),
                must_change_password=CASE WHEN CAST(:p AS text) IS NOT NULL THEN false ELSE must_change_password END
            WHERE username=:u
        """),dict(r=new_role,e=new_enabled,p=hashed,u=name))
        conn.execute(text("DELETE FROM api_sessions WHERE username=:u"),{"u":name})
        audit(conn,actor or "local-cli","user.update",name)

def list_users(engine,*,limit=100,offset=0):
    with engine.connect() as conn:
        return [dict(r) for r in conn.execute(text("""
            SELECT username,role,enabled,created_at FROM api_users ORDER BY username LIMIT :limit OFFSET :offset
        """),dict(limit=limit,offset=offset)).mappings()]

def increment(conn,bucket,seconds):
    return conn.execute(text("""
        INSERT INTO api_login_limits(bucket,window_started,attempts) VALUES (:b,clock_timestamp(),1)
        ON CONFLICT(bucket) DO UPDATE SET
          attempts=CASE WHEN api_login_limits.window_started<=clock_timestamp()-make_interval(secs=>:seconds)
                        THEN 1 ELSE least(api_login_limits.attempts+1,1000000) END,
          window_started=CASE WHEN api_login_limits.window_started<=clock_timestamp()-make_interval(secs=>:seconds)
                             THEN clock_timestamp() ELSE api_login_limits.window_started END
        RETURNING attempts
    """),dict(b=bucket,seconds=seconds)).scalar_one()

def login(engine,name,password):
    # A global bucket bounds CPU use and unknown-name attempts. Only actual
    # accounts get per-user buckets, so arbitrary names cannot fill the table.
    result=None
    limited=False
    with engine.begin() as conn:
        lock(conn,LOGIN_LOCK)
        if increment(conn,"global",60)>60:
            limited=True
        else:
            row=conn.execute(text("""
                SELECT username,password_hash,role,enabled,must_change_password FROM api_users WHERE username=:u FOR UPDATE
            """),{"u":name}).mappings().one_or_none()
            # Unknown or disabled accounts use the same generic response.
            if row and row["enabled"] and increment(conn,"user:"+name,900)>5:
                # Do not expose per-account lockout state to anonymous callers.
                pass
            elif valid_password(row["password_hash"] if row and row["enabled"] else DUMMY,password) and row and row["enabled"]:
                token=secrets.token_urlsafe(32)
                conn.execute(text("DELETE FROM api_login_limits WHERE bucket=:b"),{"b":"user:"+name})
                conn.execute(text("DELETE FROM api_sessions WHERE expires_at<=now()"))
                # Cap concurrent sessions per user to 20.
                conn.execute(text("""
                    DELETE FROM api_sessions WHERE token_hash IN (
                        SELECT token_hash FROM api_sessions WHERE username=:u
                        ORDER BY expires_at DESC,token_hash OFFSET 19)
                """),{"u":name})
                expiry=conn.execute(text("""
                    INSERT INTO api_sessions(token_hash,username,expires_at)
                    VALUES (:t,:u,now()+interval '8 hours') RETURNING expires_at
                """),dict(t=digest(token),u=name)).scalar_one()
                audit(conn,name,"session.login",name)
                result=dict(access_token=token,token_type="bearer",expires_at=expiry,role=row["role"],must_change_password=row["must_change_password"])
    if limited:
        raise LoginLimited("Too many login attempts")
    if result is None:
        raise AuthError("Invalid credentials")
    return result

def authenticate(engine,token):
    if not isinstance(token,str) or not TOKEN.fullmatch(token):
        raise AuthError("Invalid session")
    with engine.connect() as conn:
        row=conn.execute(text("""
            SELECT u.username,u.role,u.must_change_password FROM api_sessions s JOIN api_users u USING(username)
            WHERE s.token_hash=:t AND s.expires_at>now() AND u.enabled
        """),{"t":digest(token)}).mappings().one_or_none()
    if row is None:
        raise AuthError("Invalid session")
    return dict(row,token_hash=digest(token))

def logout(engine,principal):
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM api_sessions WHERE token_hash=:t"),{"t":principal["token_hash"]})
        audit(conn,principal["username"],"session.logout",principal["username"])

def change_password(engine,principal,old,new):
    if new=="Administrator":
        raise PasswordPolicyError("password_default")
    if old==new:
        raise PasswordPolicyError("password_unchanged")
    hashed=password_hash(new)
    with engine.begin() as conn:
        lock(conn,USER_LOCK)
        name=principal["username"]
        row=conn.execute(text("""
            SELECT password_hash,enabled FROM api_users WHERE username=:u FOR UPDATE
        """),{"u":name}).mappings().one_or_none()
        if not row or not row["enabled"] or not valid_password(row["password_hash"],old):
            raise AuthError("Invalid credentials")
        conn.execute(text("UPDATE api_users SET password_hash=:p,must_change_password=false WHERE username=:u"),dict(p=hashed,u=name))
        conn.execute(text("DELETE FROM api_sessions WHERE username=:u"),{"u":name})
        audit(conn,name,"user.password",name)
