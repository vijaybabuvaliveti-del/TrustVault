"""Comprehensive security and functional verification tests for TrustVault (G1-G5)."""

from __future__ import annotations

import io
import sqlite3
import uuid

from audit import verify_audit_chain
from db import open_connection
from security import hash_password


def _signup_api(client, email: str, full_name: str, password: str = "StrongPass!123", extra: dict | None = None):
    payload = {"email": email, "full_name": full_name, "password": password}
    if extra:
        payload.update(extra)
    return client.post("/api/signup", json=payload)


def _login_api(client, email: str, password: str = "StrongPass!123"):
    return client.post("/api/login", json={"email": email, "password": password})


def _upload_api(client, filename: str, content: bytes, description: str = "Confidential", csrf_token: str | None = None):
    if csrf_token is None:
        me = client.get("/api/me")
        if me.status_code == 200:
            csrf_token = me.get_json().get("csrf_token")
    headers = {"X-CSRF-Token": csrf_token} if csrf_token else {}
    return client.post(
        "/api/documents",
        data={
            "file": (io.BytesIO(content), filename),
            "description": description,
        },
        headers=headers,
        content_type="multipart/form-data",
    )


def _create_admin(app, email: str = "admin@vault.test", password: str = "AdminPass!123"):
    conn = open_connection(app.config["DATABASE_PATH"])
    try:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute(
            """
            INSERT INTO users (id, email, full_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, 'admin', '2026-01-01T00:00:00.000000Z')
            """,
            (str(uuid.uuid4()), email, "Vault Admin", hash_password(password)),
        )
        conn.execute("COMMIT;")
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Accounts, Server-Side Sessions, Privilege Escalation & CSRF
# ---------------------------------------------------------------------------

def test_signup_forces_user_role_and_server_session_logout_revokes(client_factory):
    alice = client_factory()
    # Attempt privilege escalation during signup
    res = _signup_api(
        alice,
        "alice@vault.test",
        "Alice",
        extra={"role": "admin"},
    )
    assert res.status_code == 201
    assert res.get_json()["user"]["role"] == "user"

    # Extract session cookie value before logging out
    cookie = alice.get_cookie("tv_session")
    assert cookie is not None
    saved_cookie = cookie.value

    # Server-side logout revokes session
    out = alice.post("/api/logout", json={})
    assert out.status_code == 200

    # Replay the old cookie manually -> must be rejected because session is revoked server-side
    replay = client_factory()
    replay.set_cookie("tv_session", saved_cookie)
    me = replay.get("/api/me")
    assert me.status_code == 401


def test_csrf_blocks_cross_origin_form_and_missing_form_token(client_factory):
    alice = client_factory()
    res = _signup_api(alice, "alice@vault.test", "Alice")
    assert res.status_code == 201

    # HTML form upload without csrf_token must fail with 403
    bad_form = alice.post(
        "/documents/upload",
        data={"file": (io.BytesIO(b"secret"), "secret.txt")},
        content_type="multipart/form-data",
    )
    assert bad_form.status_code == 403

    # Cross-origin API POST must fail with 403
    bad_origin = alice.post(
        "/api/documents",
        data={"file": (io.BytesIO(b"secret"), "secret.txt")},
        headers={"Origin": "https://evil.example"},
    )
    assert bad_origin.status_code == 403


# ---------------------------------------------------------------------------
# G1: No unauthorised access, ever
# ---------------------------------------------------------------------------

def test_g1_private_by_default_and_no_idor_or_static_exposure(client_factory):
    alice = client_factory()
    bob = client_factory()
    anon = client_factory()

    assert _signup_api(alice, "alice@vault.test", "Alice").status_code == 201
    assert _signup_api(bob, "bob@vault.test", "Bob").status_code == 201

    up = _upload_api(alice, "board_secrets.txt", b"TOP SECRET MERGER PLAN")
    assert up.status_code == 201
    doc = up.get_json()["document"]
    doc_id = doc["id"]

    # UUID format (unguessable, not sequential integer)
    parsed_uuid = uuid.UUID(doc_id)
    assert parsed_uuid.version == 4

    # Bob cannot see it in My Documents
    bob_list = bob.get("/api/documents").get_json()
    assert bob_list["owned"] == []
    assert bob_list["shared_with_me"] == []

    # Bob cannot reach any endpoint by guessing/supplying doc_id
    for path in (
        f"/api/documents/{doc_id}",
        f"/api/documents/{doc_id}/view",
        f"/api/documents/{doc_id}/download",
        f"/api/documents/{doc_id}/audit",
        f"/documents/{doc_id}",
        f"/documents/{doc_id}/view",
        f"/documents/{doc_id}/download",
    ):
        resp = bob.get(path)
        assert resp.status_code == 403, f"Expected 403 for Bob on {path}, got {resp.status_code}"
        assert b"TOP SECRET MERGER PLAN" not in resp.data

    # Unauthenticated user cannot reach API endpoints
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/view").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download").status_code == 401
    # Browser route redirects to login without leaking document bytes
    anon_html = anon.get(f"/documents/{doc_id}/download")
    assert anon_html.status_code == 302
    assert b"TOP SECRET MERGER PLAN" not in anon_html.data

    # Files are not exposed via /static or /storage
    assert anon.get("/static/board_secrets.txt").status_code == 404
    assert anon.get(f"/storage/{doc_id}.bin").status_code == 404


# ---------------------------------------------------------------------------
# G2: Revoke means revoked, immediately
# ---------------------------------------------------------------------------

def test_g2_revoke_terminates_all_paths_immediately(client_factory):
    alice = client_factory()
    bob = client_factory()
    eve = client_factory()

    _signup_api(alice, "alice@vault.test", "Alice")
    _signup_api(bob, "bob@vault.test", "Bob")
    _signup_api(eve, "eve@vault.test", "Eve")

    doc_id = _upload_api(alice, "salary.csv", b"name,salary\nAlice,200000\n").get_json()["document"]["id"]

    # Share with Bob (download)
    share_res = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@vault.test", "permission": "download"},
    )
    assert share_res.status_code == 201
    share_url = share_res.get_json()["share"]["share_url"]

    # Verify Bob can access before revocation via every path
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    dl_ok = bob.get(f"/api/documents/{doc_id}/download")
    assert dl_ok.status_code == 200
    assert b"Alice,200000" in dl_ok.data
    assert "no-store" in dl_ok.headers.get("Cache-Control", "")
    assert bob.get(share_url).status_code == 302  # redirects to /documents/<doc_id>

    # Eve (unrelated user) still cannot use Bob's share token!
    assert eve.get(share_url).status_code == 403

    # Alice revokes Bob's access
    rev = alice.post(f"/api/documents/{doc_id}/revoke", json={"email": "bob@vault.test"})
    assert rev.status_code == 200

    # Immediately, every path for Bob is refused with 403
    for path in (
        f"/documents/{doc_id}",
        f"/documents/{doc_id}/view",
        f"/documents/{doc_id}/download",
        f"/api/documents/{doc_id}",
        f"/api/documents/{doc_id}/view",
        f"/api/documents/{doc_id}/download",
        share_url,
    ):
        r = bob.get(path)
        assert r.status_code == 403, f"Expected 403 after revoke on {path}, got {r.status_code}"
        assert b"Alice,200000" not in r.data

    # Bob's My Documents list no longer contains the document
    assert bob.get("/api/documents").get_json()["shared_with_me"] == []


# ---------------------------------------------------------------------------
# G3: Permission levels are enforced (view vs download, and XSS safety)
# ---------------------------------------------------------------------------

def test_g3_view_permission_blocks_download_and_downgrade_invalidates_old_token(client_factory):
    alice = client_factory()
    bob = client_factory()

    _signup_api(alice, "alice@vault.test", "Alice")
    _signup_api(bob, "bob@vault.test", "Bob")

    doc_id = _upload_api(alice, "report.txt", b"Quarterly Confidential Report").get_json()["document"]["id"]

    # Grant view-only access
    s1 = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@vault.test", "permission": "view"},
    )
    assert s1.status_code == 201

    # Bob can view inline (API and HTML)
    v_api = bob.get(f"/api/documents/{doc_id}/view")
    assert v_api.status_code == 200
    assert v_api.get_json()["content"] == "Quarterly Confidential Report"
    assert v_api.get_json()["can_download"] is False

    v_html = bob.get(f"/documents/{doc_id}/view")
    assert v_html.status_code == 200
    assert b"Quarterly Confidential Report" in v_html.data
    assert "no-store" in v_html.headers.get("Cache-Control", "")

    # Bob MUST NOT be able to download via either endpoint
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Upgrade to download, capture token, then downgrade back to view -> old token dies
    s2 = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@vault.test", "permission": "download"},
    )
    old_download_share_url = s2.get_json()["share"]["share_url"]
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200

    s3 = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@vault.test", "permission": "view"},
    )
    assert s3.status_code == 201
    assert bob.get(old_download_share_url).status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403


def test_g3_html_and_svg_uploads_do_not_execute_stored_xss_on_view(client_factory):
    alice = client_factory()
    _signup_api(alice, "alice@vault.test", "Alice")

    doc_id = _upload_api(
        alice,
        "xss_probe.svg",
        b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script></svg>',
    ).get_json()["document"]["id"]

    res = alice.get(f"/documents/{doc_id}/view")
    assert res.status_code == 200
    assert res.mimetype == "text/html"
    # Raw <script> tag must be HTML-escaped inside <pre>, never rendered raw
    assert b"<script>alert(2)</script>" not in res.data
    assert b"&lt;script&gt;alert(2)&lt;/script&gt;" in res.data


# ---------------------------------------------------------------------------
# G4: Owners only (share, revoke, delete, audit) + admin override
# ---------------------------------------------------------------------------

def test_g4_only_owner_or_admin_can_share_revoke_delete_or_read_audit(app, client_factory):
    _create_admin(app)
    alice = client_factory()
    bob = client_factory()
    carol = client_factory()
    admin = client_factory()

    _signup_api(alice, "alice@vault.test", "Alice")
    _signup_api(bob, "bob@vault.test", "Bob")
    _signup_api(carol, "carol@vault.test", "Carol")
    assert _login_api(admin, "admin@vault.test", "AdminPass!123").status_code == 200

    doc_id = _upload_api(alice, "nda.txt", b"Mutual NDA").get_json()["document"]["id"]

    # Share with Bob at download level
    alice.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "bob@vault.test", "permission": "download"},
    )

    # Even with download access, Bob cannot share, revoke, delete, or view document audit
    assert bob.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "carol@vault.test", "permission": "view"},
    ).status_code == 403
    assert bob.post(
        f"/api/documents/{doc_id}/revoke",
        json={"email": "bob@vault.test"},
    ).status_code == 403
    assert bob.delete(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/audit").status_code == 403
    assert bob.get(f"/api/audit?document_id={doc_id}").status_code == 403

    # Carol (unshared) also gets 403 on all management endpoints
    assert carol.post(
        f"/api/documents/{doc_id}/share",
        json={"email": "carol@vault.test", "permission": "download"},
    ).status_code == 403
    assert carol.delete(f"/api/documents/{doc_id}").status_code == 403

    # Admin CAN inspect audit trail and manage/delete per G4
    admin_audit = admin.get(f"/api/documents/{doc_id}/audit")
    assert admin_audit.status_code == 200
    assert len(admin_audit.get_json()["entries"]) >= 2

    assert alice.delete(f"/api/documents/{doc_id}").status_code == 200
    # After delete, Bob can no longer view/download, but Alice can still inspect the audit trail
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 404
    post_del_audit = alice.get(f"/api/documents/{doc_id}/audit")
    assert post_del_audit.status_code == 200
    actions = [e["action"] for e in post_del_audit.get_json()["entries"]]
    assert "delete" in actions


# ---------------------------------------------------------------------------
# G5: Complete, append-only, tamper-evident audit trail
# ---------------------------------------------------------------------------

def test_g5_complete_single_entry_audit_trail_and_tamper_evidence(app, client_factory):
    alice = client_factory()
    bob = client_factory()

    _signup_api(alice, "alice@vault.test", "Alice")
    _signup_api(bob, "bob@vault.test", "Bob")

    # Explicit login
    assert _login_api(bob, "bob@vault.test").status_code == 200

    doc_id = _upload_api(alice, "contract.pdf", b"%PDF-1.4 dummy pdf content").get_json()["document"]["id"]
    alice.post(f"/api/documents/{doc_id}/share", json={"email": "bob@vault.test", "permission": "download"})

    # One view + one download by Bob
    assert bob.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/documents/{doc_id}/download").status_code == 200

    alice.post(f"/api/documents/{doc_id}/revoke", json={"email": "bob@vault.test"})

    audit_res = alice.get(f"/api/documents/{doc_id}/audit")
    assert audit_res.status_code == 200
    entries = audit_res.get_json()["entries"]

    actions = [e["action"] for e in entries]
    assert actions == ["upload", "share", "view", "download", "revoke"]

    # Every entry has actor, action, document, timestamp, prev_hash, entry_hash
    for e in entries:
        assert e["actor_email"]
        assert e["action"]
        assert e["document_id"] == doc_id
        assert e["timestamp"].endswith("Z")
        assert len(e["entry_hash"]) == 64

    # Check login was recorded too
    bob_logs = bob.get("/api/audit?action=login").get_json()["entries"]
    assert any(e["actor_email"] == "bob@vault.test" and e["action"] == "login" for e in bob_logs)

    # HTTP mutations against audit trail are rejected
    for method in ("post", "put", "patch", "delete"):
        assert getattr(alice, method)("/api/audit", json={}).status_code == 405
        assert getattr(alice, method)("/api/audit/1", json={}).status_code == 405

    # Database triggers prevent UPDATE and DELETE on audit_logs even at SQL layer
    conn = open_connection(app.config["DATABASE_PATH"])
    try:
        assert verify_audit_chain(conn)["valid"] is True

        try:
            conn.execute("UPDATE audit_logs SET action = 'upload' WHERE seq = 1;")
            raise AssertionError("Expected SQLite trigger to block UPDATE")
        except sqlite3.DatabaseError as exc:
            assert "append-only" in str(exc)

        try:
            conn.execute("DELETE FROM audit_logs WHERE seq = 1;")
            raise AssertionError("Expected SQLite trigger to block DELETE")
        except sqlite3.DatabaseError as exc:
            assert "append-only" in str(exc)

        # Simulate offline attacker dropping triggers and tampering with a row:
        # verify_audit_chain MUST detect the exact broken sequence.
        conn.execute("DROP TRIGGER prevent_audit_update;")
        conn.execute("UPDATE audit_logs SET actor_email = 'forged@evil.test' WHERE seq = 2;")
        check = verify_audit_chain(conn)
        assert check["valid"] is False
        assert check["broken_seq"] == 2
    finally:
        conn.close()


def test_html_forms_full_lifecycle_and_path_traversal_sanitization(client_factory):
    import re

    alice = client_factory()
    bob = client_factory()

    # Sign up Alice & Bob via HTML form
    r1 = alice.post(
        "/signup",
        data={"full_name": "Alice", "email": "alice_web@vault.test", "password": "StrongPass!123"},
        follow_redirects=True,
    )
    assert r1.status_code == 200
    assert b"My Documents" in r1.data

    r2 = bob.post(
        "/signup",
        data={"full_name": "Bob", "email": "bob_web@vault.test", "password": "StrongPass!123"},
        follow_redirects=True,
    )
    assert r2.status_code == 200

    # Extract CSRF token from Alice's dashboard HTML
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r1.data.decode("utf-8"))
    assert m is not None
    alice_csrf = m.group(1)

    # Upload file with path-traversal filename -> sanitized safely
    up = alice.post(
        "/documents/upload",
        data={
            "csrf_token": alice_csrf,
            "file": (io.BytesIO(b"Audit-ready content"), "../../etc/passwd.txt"),
            "description": "Traversal test",
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert up.status_code == 302
    doc_url = up.headers["Location"]
    doc_id = doc_url.rstrip("/").split("/")[-1]

    detail = alice.get(doc_url)
    assert detail.status_code == 200
    assert b"passwd.txt" in detail.data
    assert b"../../" not in detail.data

    # Share via HTML form (view only)
    sh = alice.post(
        f"/documents/{doc_id}/share",
        data={"csrf_token": alice_csrf, "email": "bob_web@vault.test", "permission": "view"},
        follow_redirects=True,
    )
    assert sh.status_code == 200
    assert b"bob_web@vault.test" in sh.data

    # Bob sees it in My Documents (Shared with Me)
    bob_dash = bob.get("/")
    assert bob_dash.status_code == 200
    assert b"passwd.txt" in bob_dash.data

    # Bob can view, cannot download
    assert bob.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403

    # Alice revokes via HTML form
    bob_id = bob.get("/api/me").get_json()["id"]
    rev = alice.post(
        f"/documents/{doc_id}/revoke",
        data={"csrf_token": alice_csrf, "user_id": bob_id},
        follow_redirects=True,
    )
    assert rev.status_code == 200

    # Bob immediately blocked
    assert bob.get(f"/documents/{doc_id}/view").status_code == 403

    # Alice can view audit page and verify chain
    audit_html = alice.get("/audit")
    assert audit_html.status_code == 200
    assert b"Chain Integrity Verified" in audit_html.data
    verify_json = alice.get("/api/audit/verify").get_json()
    assert verify_json["valid"] is True

