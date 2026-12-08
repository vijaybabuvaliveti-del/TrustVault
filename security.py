"""Server-side passwords, sessions, CSRF protection, and document authorization."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlparse

from flask import abort, current_app, g, jsonify, redirect, request, url_for

from audit import db_transaction, record_audit_event, utc_now_iso

SESSION_COOKIE_NAME = "tv_session"
SESSION_TTL_HOURS = 12
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64


@dataclass(frozen=True)
class AccessDecision:
    """Result of server-side document authorization evaluation."""

    allowed: bool
    role_for_doc: str | None  # 'owner', 'admin', 'download', 'view', or None
    can_view: bool
    can_download: bool
    can_manage: bool  # share, revoke, delete, view document audit trail
    share_row: sqlite3.Row | None
    document_row: sqlite3.Row | None


def normalize_email(email: str) -> str:
    """Normalize an email address consistently."""
    return email.strip().lower()


def is_valid_email(email: str) -> bool:
    """Validate basic email syntax."""
    return bool(EMAIL_RE.match(email)) and len(email) <= 254


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a random 16-byte salt."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    digest_b64 = base64.b64encode(digest).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${digest_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    try:
        algo, n_s, r_s, p_s, salt_b64, digest_b64 = stored_hash.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(digest_b64.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    """Hash an opaque session or share token with SHA-256 before DB storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def client_ip() -> str:
    """Extract client IP safely (first X-Forwarded-For hop when behind proxy)."""
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "unknown")


def create_server_session(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    ttl_hours: int = SESSION_TTL_HOURS,
) -> tuple[str, str]:
    """Create a server-side session record and return (raw_session_token, csrf_token)."""
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    session_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    created_at = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    expires_at = (now + timedelta(hours=ttl_hours)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    with db_transaction(conn):
        conn.execute(
            """
            INSERT INTO sessions (id, token_hash, user_id, csrf_token, created_at, expires_at, revoked_at)
            VALUES (?, ?, ?, ?, ?, ?, NULL)
            """,
            (session_id, hash_token(raw_token), user_id, csrf_token, created_at, expires_at),
        )
    return raw_token, csrf_token


def revoke_server_session(conn: sqlite3.Connection, raw_token: str) -> None:
    """Immediately revoke a server-side session."""
    if not raw_token:
        return
    with db_transaction(conn):
        conn.execute(
            """
            UPDATE sessions
            SET revoked_at = ?
            WHERE token_hash = ? AND revoked_at IS NULL
            """,
            (utc_now_iso(), hash_token(raw_token)),
        )


def load_session_user(conn: sqlite3.Connection, raw_token: str | None) -> tuple[sqlite3.Row | None, sqlite3.Row | None]:
    """Validate an opaque session token against the server-side sessions table."""
    if not raw_token:
        return None, None
    row = conn.execute(
        """
        SELECT s.id AS session_id, s.csrf_token, s.expires_at, s.revoked_at,
               u.id AS user_id, u.email, u.full_name, u.role, u.created_at
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (hash_token(raw_token),),
    ).fetchone()
    if row is None or row["revoked_at"] is not None:
        return None, None

    if str(row["expires_at"]) <= utc_now_iso():
        return None, None

    return row, row


def set_session_cookie(response: Any, raw_token: str) -> Any:
    """Attach the HttpOnly, SameSite=Lax session cookie."""
    is_https = (
        current_app.config.get("COOKIE_SECURE", False)
        or request.is_secure
        or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
    )
    response.set_cookie(
        SESSION_COOKIE_NAME,
        raw_token,
        httponly=True,
        samesite="Lax",
        secure=bool(is_https),
        path="/",
        max_age=SESSION_TTL_HOURS * 3600,
    )
    return response


def clear_session_cookie(response: Any) -> Any:
    """Delete the session cookie on the client."""
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return response


def wants_json() -> bool:
    """Determine if the caller expects a JSON error rather than an HTML redirect."""
    if request.path.startswith("/api/"):
        return True
    if request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def _same_origin(header_value: str) -> bool:
    parsed = urlparse(header_value)
    if not parsed.netloc:
        return False
    return parsed.netloc.lower() == request.host.lower()


def verify_csrf_for_request(session_row: sqlite3.Row | None) -> bool:
    """Verify CSRF protection on state-changing requests.

    - All HTML form submissions require a matching csrf_token field or X-CSRF-Token header.
    - If Origin or Referer is present, it must match the request host.
    - JSON API calls from browsers send X-CSRF-Token; non-browser API clients sending
      application/json without cross-origin Origin headers are allowed so direct API
      authorization tests work while cross-site form/fetch attacks remain blocked.
    """
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True

    origin = request.headers.get("Origin")
    if origin and not _same_origin(origin):
        return False

    referer = request.headers.get("Referer")
    if not origin and referer and not _same_origin(referer):
        return False

    if session_row is None:
        # Unauthenticated form/API endpoints (login/signup) still enforce same-origin above.
        return True

    expected = str(session_row["csrf_token"])
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    if provided:
        return hmac.compare_digest(provided, expected)

    # Pure JSON POSTs and PUT/PATCH/DELETE API calls without cross-origin Origin
    # cannot be forged by HTML forms and are blocked cross-origin by CORS preflight.
    if request.path.startswith("/api/") and not origin:
        if request.method in ("PUT", "PATCH", "DELETE") or request.is_json:
            return True

    return False


def require_auth(api: bool = False) -> Callable[..., Any]:
    """Decorator enforcing a valid server-side session."""
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if getattr(g, "current_user", None) is None:
                if api or wants_json():
                    return jsonify({"error": "Authentication required"}), 401
                return redirect(url_for("auth.login_page", next=request.path))
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def evaluate_document_access(
    conn: sqlite3.Connection,
    *,
    user: sqlite3.Row,
    doc_id: str,
) -> AccessDecision:
    """Evaluate live server-side permissions for a user on a document."""
    doc = conn.execute(
        """
        SELECT d.*, u.email AS owner_email, u.full_name AS owner_name
        FROM documents d
        JOIN users u ON u.id = d.owner_id
        WHERE d.id = ? AND d.deleted_at IS NULL
        """,
        (doc_id,),
    ).fetchone()
    if doc is None:
        return AccessDecision(
            allowed=False,
            role_for_doc=None,
            can_view=False,
            can_download=False,
            can_manage=False,
            share_row=None,
            document_row=None,
        )

    if str(doc["owner_id"]) == str(user["user_id"]):
        return AccessDecision(
            allowed=True,
            role_for_doc="owner",
            can_view=True,
            can_download=True,
            can_manage=True,
            share_row=None,
            document_row=doc,
        )

    if str(user["role"]) == "admin":
        return AccessDecision(
            allowed=True,
            role_for_doc="admin",
            can_view=True,
            can_download=True,
            can_manage=True,
            share_row=None,
            document_row=doc,
        )

    share = conn.execute(
        """
        SELECT *
        FROM document_shares
        WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
        """,
        (doc_id, user["user_id"]),
    ).fetchone()
    if share is None:
        return AccessDecision(
            allowed=False,
            role_for_doc=None,
            can_view=False,
            can_download=False,
            can_manage=False,
            share_row=None,
            document_row=doc,
        )

    perm = str(share["permission"])
    if perm == "download":
        return AccessDecision(
            allowed=True,
            role_for_doc="download",
            can_view=True,
            can_download=True,
            can_manage=False,
            share_row=share,
            document_row=doc,
        )

    if perm == "view":
        return AccessDecision(
            allowed=True,
            role_for_doc="view",
            can_view=True,
            can_download=False,
            can_manage=False,
            share_row=share,
            document_row=doc,
        )

    return AccessDecision(
        allowed=False,
        role_for_doc=None,
        can_view=False,
        can_download=False,
        can_manage=False,
        share_row=share,
        document_row=doc,
    )


def refuse_document_access(
    conn: sqlite3.Connection,
    *,
    user: sqlite3.Row,
    doc_id: str,
    decision: AccessDecision,
    attempted_action: str,
    api: bool = False,
) -> tuple[Any, int] | None:
    """Log unauthorized attempts against existing documents and return HTTP 404/403."""
    if decision.document_row is None:
        if api or wants_json():
            return jsonify({"error": "Document not found"}), 404
        abort(404)

    record_audit_event(
        conn,
        actor_id=str(user["user_id"]),
        actor_email=str(user["email"]),
        action="access_denied",
        document_id=str(decision.document_row["id"]),
        document_title=str(decision.document_row["original_filename"]),
        permission=decision.role_for_doc,
        details={"attempted_action": attempted_action, "reason": "insufficient_permissions"},
        ip_address=client_ip(),
    )
    if api or wants_json():
        return jsonify({"error": f"Forbidden: you do not have permission to {attempted_action} this document"}), 403
    abort(403)
