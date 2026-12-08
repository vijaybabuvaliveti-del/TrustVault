"""Authentication routes: signup, login, logout, and current-user endpoint."""

from __future__ import annotations

import uuid

from flask import Blueprint, flash, g, jsonify, make_response, redirect, render_template, request, url_for

from audit import db_transaction, record_audit_event, utc_now_iso
from db import get_db
from security import (
    SESSION_COOKIE_NAME,
    clear_session_cookie,
    client_ip,
    create_server_session,
    hash_password,
    is_valid_email,
    normalize_email,
    require_auth,
    revoke_server_session,
    set_session_cookie,
    verify_password,
)

auth_bp = Blueprint("auth", __name__)


def _safe_next_url(candidate: str | None) -> str:
    """Allow only relative internal redirect paths."""
    if candidate and candidate.startswith("/") and not candidate.startswith("//"):
        return candidate
    return url_for("docs.dashboard")


@auth_bp.get("/signup")
def signup_page():
    if g.current_user is not None:
        return redirect(url_for("docs.dashboard"))
    return render_template("signup.html")


@auth_bp.post("/signup")
def signup_submit():
    email = normalize_email(request.form.get("email", ""))
    full_name = request.form.get("full_name", "").strip()
    password = request.form.get("password", "")

    if not is_valid_email(email):
        flash("Please provide a valid email address.", "error")
        return render_template("signup.html"), 400
    if not full_name or len(full_name) > 120:
        flash("Please provide your name (1-120 characters).", "error")
        return render_template("signup.html"), 400
    if len(password) < 8:
        flash("Password must be at least 8 characters long.", "error")
        return render_template("signup.html"), 400

    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing is not None:
        flash("An account with that email already exists.", "error")
        return render_template("signup.html"), 409

    user_id = str(uuid.uuid4())
    pw_hash = hash_password(password)
    with db_transaction(conn):
        # Always force role='user'; never accept role from client input.
        conn.execute(
            """
            INSERT INTO users (id, email, full_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, 'user', ?)
            """,
            (user_id, email, full_name, pw_hash, utc_now_iso()),
        )
        record_audit_event(
            conn,
            actor_id=user_id,
            actor_email=email,
            action="signup",
            details={"full_name": full_name, "role": "user"},
            ip_address=client_ip(),
        )

    raw_token, _csrf = create_server_session(conn, user_id=user_id)
    record_audit_event(
        conn,
        actor_id=user_id,
        actor_email=email,
        action="login",
        details={"method": "signup_auto_login"},
        ip_address=client_ip(),
    )
    resp = make_response(redirect(url_for("docs.dashboard")))
    set_session_cookie(resp, raw_token)
    flash("Account created. Welcome to TrustVault.", "success")
    return resp


@auth_bp.post("/api/signup")
def api_signup():
    data = request.get_json(silent=True) or {}
    email = normalize_email(str(data.get("email", "")))
    full_name = str(data.get("full_name", "")).strip()
    password = str(data.get("password", ""))

    if not is_valid_email(email):
        return jsonify({"error": "Valid email is required"}), 400
    if not full_name or len(full_name) > 120:
        return jsonify({"error": "Valid full_name is required (1-120 chars)"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing is not None:
        return jsonify({"error": "Account already exists"}), 409

    user_id = str(uuid.uuid4())
    pw_hash = hash_password(password)
    with db_transaction(conn):
        conn.execute(
            """
            INSERT INTO users (id, email, full_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, 'user', ?)
            """,
            (user_id, email, full_name, pw_hash, utc_now_iso()),
        )
        record_audit_event(
            conn,
            actor_id=user_id,
            actor_email=email,
            action="signup",
            details={"full_name": full_name, "role": "user"},
            ip_address=client_ip(),
        )

    raw_token, csrf_token = create_server_session(conn, user_id=user_id)
    record_audit_event(
        conn,
        actor_id=user_id,
        actor_email=email,
        action="login",
        details={"method": "api_signup_auto_login"},
        ip_address=client_ip(),
    )
    resp = make_response(
        jsonify(
            {
                "user": {"id": user_id, "email": email, "full_name": full_name, "role": "user"},
                "csrf_token": csrf_token,
            }
        ),
        201,
    )
    set_session_cookie(resp, raw_token)
    return resp


@auth_bp.get("/login")
def login_page():
    if g.current_user is not None:
        return redirect(url_for("docs.dashboard"))
    return render_template("login.html", next_url=request.args.get("next", ""))


@auth_bp.post("/login")
def login_submit():
    email = normalize_email(request.form.get("email", ""))
    password = request.form.get("password", "")
    next_url = _safe_next_url(request.form.get("next"))

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None or not verify_password(password, str(user["password_hash"])):
        record_audit_event(
            conn,
            actor_id=str(user["id"]) if user is not None else None,
            actor_email=email or "unknown",
            action="login_failed",
            details={"reason": "invalid_credentials"},
            ip_address=client_ip(),
        )
        flash("Invalid email or password.", "error")
        return render_template("login.html", next_url=next_url), 401

    raw_token, _csrf = create_server_session(conn, user_id=str(user["id"]))
    record_audit_event(
        conn,
        actor_id=str(user["id"]),
        actor_email=str(user["email"]),
        action="login",
        details={"method": "password"},
        ip_address=client_ip(),
    )
    resp = make_response(redirect(next_url))
    set_session_cookie(resp, raw_token)
    return resp


@auth_bp.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    email = normalize_email(str(data.get("email", "")))
    password = str(data.get("password", ""))

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None or not verify_password(password, str(user["password_hash"])):
        record_audit_event(
            conn,
            actor_id=str(user["id"]) if user is not None else None,
            actor_email=email or "unknown",
            action="login_failed",
            details={"reason": "invalid_credentials"},
            ip_address=client_ip(),
        )
        return jsonify({"error": "Invalid email or password"}), 401

    raw_token, csrf_token = create_server_session(conn, user_id=str(user["id"]))
    record_audit_event(
        conn,
        actor_id=str(user["id"]),
        actor_email=str(user["email"]),
        action="login",
        details={"method": "api_password"},
        ip_address=client_ip(),
    )
    resp = make_response(
        jsonify(
            {
                "user": {
                    "id": str(user["id"]),
                    "email": str(user["email"]),
                    "full_name": str(user["full_name"]),
                    "role": str(user["role"]),
                },
                "csrf_token": csrf_token,
            }
        ),
        200,
    )
    set_session_cookie(resp, raw_token)
    return resp


@auth_bp.post("/logout")
@require_auth()
def logout_submit():
    conn = get_db()
    raw_token = request.cookies.get(SESSION_COOKIE_NAME, "")
    revoke_server_session(conn, raw_token)
    record_audit_event(
        conn,
        actor_id=str(g.current_user["user_id"]),
        actor_email=str(g.current_user["email"]),
        action="logout",
        details={},
        ip_address=client_ip(),
    )
    resp = make_response(redirect(url_for("auth.login_page")))
    clear_session_cookie(resp)
    flash("You have been logged out securely.", "info")
    return resp


@auth_bp.post("/api/logout")
@require_auth(api=True)
def api_logout():
    conn = get_db()
    raw_token = request.cookies.get(SESSION_COOKIE_NAME, "")
    revoke_server_session(conn, raw_token)
    record_audit_event(
        conn,
        actor_id=str(g.current_user["user_id"]),
        actor_email=str(g.current_user["email"]),
        action="logout",
        details={},
        ip_address=client_ip(),
    )
    resp = make_response(jsonify({"ok": True}), 200)
    clear_session_cookie(resp)
    return resp


@auth_bp.get("/api/me")
@require_auth(api=True)
def api_me():
    user = g.current_user
    return jsonify(
        {
            "id": str(user["user_id"]),
            "email": str(user["email"]),
            "full_name": str(user["full_name"]),
            "role": str(user["role"]),
            "csrf_token": str(user["csrf_token"]),
        }
    )
