"""TrustVault Flask application factory and server-side security middleware."""

from __future__ import annotations

import os
import secrets
import uuid
from pathlib import Path
from typing import Any

from flask import Flask, abort, g, jsonify, render_template, request

from audit import db_transaction, record_audit_event, utc_now_iso
from db import close_db, get_db, init_db, open_connection
from routes_audit import audit_bp
from routes_auth import auth_bp
from routes_docs import docs_bp
from security import (
    SESSION_COOKIE_NAME,
    hash_password,
    load_session_user,
    normalize_email,
    verify_csrf_for_request,
    wants_json,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_DIR = BASE_DIR / "data"


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the TrustVault Flask application."""
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )

    secret_key = os.environ.get("TRUSTVAULT_SECRET_KEY") or secrets.token_hex(32)
    db_path = os.environ.get("TRUSTVAULT_DB_PATH") or str(DEFAULT_DATA_DIR / "trustvault.db")
    storage_dir = os.environ.get("TRUSTVAULT_STORAGE_DIR") or str(DEFAULT_DATA_DIR / "storage")
    cookie_secure = os.environ.get("TRUSTVAULT_COOKIE_SECURE", "").lower() in ("1", "true", "yes")
    max_upload_mb = int(os.environ.get("TRUSTVAULT_MAX_UPLOAD_MB", "25"))

    app.config.from_mapping(
        SECRET_KEY=secret_key,
        DATABASE_PATH=db_path,
        STORAGE_DIR=storage_dir,
        COOKIE_SECURE=cookie_secure,
        MAX_CONTENT_LENGTH=max_upload_mb * 1024 * 1024,
    )

    if test_config:
        app.config.update(test_config)

    Path(app.config["STORAGE_DIR"]).mkdir(parents=True, exist_ok=True)
    init_db(app.config["DATABASE_PATH"])
    _seed_admin_from_env(app.config["DATABASE_PATH"])

    app.teardown_appcontext(close_db)

    @app.before_request
    def authenticate_and_protect_csrf():
        conn = get_db()
        raw_token = request.cookies.get(SESSION_COOKIE_NAME)
        session_row, user_row = load_session_user(conn, raw_token)
        g.current_session = session_row
        g.current_user = user_row

        if not verify_csrf_for_request(session_row):
            if wants_json():
                return jsonify({"error": "CSRF validation failed"}), 403
            abort(403)

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'self'; form-action 'self'; base-uri 'self'",
        )
        return response

    @app.context_processor
    def inject_template_globals():
        user = getattr(g, "current_user", None)
        return {
            "current_user": user,
            "csrf_token": str(user["csrf_token"]) if user is not None else "",
        }

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "trustvault"})

    @app.errorhandler(403)
    def handle_403(_err):
        if wants_json():
            return jsonify({"error": "Forbidden"}), 403
        return render_template("error.html", code=403, title="Access Denied", message="You do not have permission to access or modify this resource."), 403

    @app.errorhandler(404)
    def handle_404(_err):
        if wants_json():
            return jsonify({"error": "Not found"}), 404
        return render_template("error.html", code=404, title="Not Found", message="The requested document or page could not be found."), 404

    @app.errorhandler(405)
    def handle_405(_err):
        if wants_json():
            return jsonify({"error": "Method not allowed"}), 405
        return render_template("error.html", code=405, title="Method Not Allowed", message="This operation is not permitted on this resource."), 405

    @app.errorhandler(413)
    def handle_413(_err):
        if wants_json():
            return jsonify({"error": "Uploaded file exceeds maximum allowed size"}), 413
        return render_template("error.html", code=413, title="File Too Large", message="Uploaded file exceeds the server size limit."), 413

    app.register_blueprint(auth_bp)
    app.register_blueprint(docs_bp)
    app.register_blueprint(audit_bp)

    return app


def _seed_admin_from_env(db_path: str) -> None:
    """Optionally bootstrap an admin account from environment variables."""
    admin_email = normalize_email(os.environ.get("TRUSTVAULT_ADMIN_EMAIL", ""))
    admin_password = os.environ.get("TRUSTVAULT_ADMIN_PASSWORD", "")
    admin_name = os.environ.get("TRUSTVAULT_ADMIN_NAME", "TrustVault Admin").strip() or "TrustVault Admin"
    if not admin_email or not admin_password:
        return

    conn = open_connection(db_path)
    try:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (admin_email,)).fetchone()
        if existing is not None:
            return
        admin_id = str(uuid.uuid4())
        with db_transaction(conn):
            conn.execute(
                """
                INSERT INTO users (id, email, full_name, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, 'admin', ?)
                """,
                (admin_id, admin_email, admin_name, hash_password(admin_password), utc_now_iso()),
            )
            record_audit_event(
                conn,
                actor_id=admin_id,
                actor_email=admin_email,
                action="admin_seed",
                details={"role": "admin"},
                ip_address="system",
            )
    finally:
        conn.close()


if __name__ == "__main__":
    from waitress import serve

    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0")
    application = create_app()
    print(f"TrustVault listening on http://{host}:{port}")
    serve(application, host=host, port=port, threads=8)
