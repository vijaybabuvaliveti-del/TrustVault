"""Document routes: upload, My Documents, view, download, share, revoke, delete."""

from __future__ import annotations

import secrets
import uuid
from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from audit import db_transaction, record_audit_event, utc_now_iso
from db import get_db
from security import (
    client_ip,
    evaluate_document_access,
    hash_token,
    normalize_email,
    refuse_document_access,
    require_auth,
)
from storage import (
    DANGEROUS_INLINE_MIME_TYPES,
    detect_content_type,
    is_media_previewable,
    is_text_previewable,
    remove_stored_file,
    resolve_stored_path,
    safe_download_filename,
    sanitize_display_filename,
    save_uploaded_file,
)

docs_bp = Blueprint("docs", __name__)

VALID_PERMISSIONS = {"view", "download"}


def _no_cache_headers(resp: Response) -> Response:
    """Prevent browser or proxy caching of sensitive document responses."""
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0, private"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def _serialize_doc(row: Any, *, permission: str | None = None) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "filename": str(row["original_filename"]),
        "content_type": str(row["content_type"]),
        "size_bytes": int(row["size_bytes"]),
        "sha256": str(row["sha256"]),
        "description": str(row["description"]),
        "owner_id": str(row["owner_id"]),
        "owner_email": str(row["owner_email"]) if "owner_email" in row.keys() else None,
        "created_at": str(row["created_at"]),
        "permission": permission,
    }


@docs_bp.get("/")
@require_auth()
def dashboard():
    conn = get_db()
    user_id = str(g.current_user["user_id"])

    owned_docs = conn.execute(
        """
        SELECT d.*,
               u.email AS owner_email,
               (SELECT COUNT(*) FROM document_shares s WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_shares
        FROM documents d
        JOIN users u ON u.id = d.owner_id
        WHERE d.owner_id = ? AND d.deleted_at IS NULL
        ORDER BY d.created_at DESC
        """,
        (user_id,),
    ).fetchall()

    shared_docs = conn.execute(
        """
        SELECT d.*, u.email AS owner_email, u.full_name AS owner_name,
               s.permission, s.granted_at
        FROM document_shares s
        JOIN documents d ON d.id = s.document_id
        JOIN users u ON u.id = d.owner_id
        WHERE s.user_id = ? AND s.revoked_at IS NULL AND d.deleted_at IS NULL
        ORDER BY s.granted_at DESC
        """,
        (user_id,),
    ).fetchall()

    return render_template(
        "dashboard.html",
        owned_docs=owned_docs,
        shared_docs=shared_docs,
    )


@docs_bp.get("/api/documents")
@require_auth(api=True)
def api_list_documents():
    conn = get_db()
    user_id = str(g.current_user["user_id"])

    owned_rows = conn.execute(
        """
        SELECT d.*, u.email AS owner_email
        FROM documents d
        JOIN users u ON u.id = d.owner_id
        WHERE d.owner_id = ? AND d.deleted_at IS NULL
        ORDER BY d.created_at DESC
        """,
        (user_id,),
    ).fetchall()

    shared_rows = conn.execute(
        """
        SELECT d.*, u.email AS owner_email, s.permission, s.granted_at
        FROM document_shares s
        JOIN documents d ON d.id = s.document_id
        JOIN users u ON u.id = d.owner_id
        WHERE s.user_id = ? AND s.revoked_at IS NULL AND d.deleted_at IS NULL
        ORDER BY s.granted_at DESC
        """,
        (user_id,),
    ).fetchall()

    return jsonify(
        {
            "owned": [_serialize_doc(r, permission="owner") for r in owned_rows],
            "shared_with_me": [_serialize_doc(r, permission=str(r["permission"])) for r in shared_rows],
        }
    )


def _handle_upload(file_obj: Any, description: str) -> tuple[dict[str, Any] | None, str | None, int]:
    if file_obj is None or not file_obj.filename:
        return None, "Please select a file to upload.", 400

    display_name = sanitize_display_filename(file_obj.filename)
    content_type = detect_content_type(display_name, getattr(file_obj, "mimetype", None))
    stored_name, size_bytes, sha256_hex = save_uploaded_file(
        current_app.config["STORAGE_DIR"], file_obj
    )

    if size_bytes == 0:
        remove_stored_file(current_app.config["STORAGE_DIR"], stored_name)
        return None, "Uploaded file cannot be empty.", 400

    doc_id = str(uuid.uuid4())
    now = utc_now_iso()
    user = g.current_user
    conn = get_db()

    try:
        with db_transaction(conn):
            conn.execute(
                """
                INSERT INTO documents (
                    id, owner_id, original_filename, stored_filename,
                    content_type, size_bytes, sha256, description, created_at, deleted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    doc_id,
                    str(user["user_id"]),
                    display_name,
                    stored_name,
                    content_type,
                    size_bytes,
                    sha256_hex,
                    description[:500],
                    now,
                ),
            )
            record_audit_event(
                conn,
                actor_id=str(user["user_id"]),
                actor_email=str(user["email"]),
                action="upload",
                document_id=doc_id,
                document_title=display_name,
                details={
                    "size_bytes": size_bytes,
                    "content_type": content_type,
                    "sha256": sha256_hex,
                    "visibility": "private",
                },
                ip_address=client_ip(),
            )
    except Exception:
        remove_stored_file(current_app.config["STORAGE_DIR"], stored_name)
        raise

    return {
        "id": doc_id,
        "filename": display_name,
        "content_type": content_type,
        "size_bytes": size_bytes,
        "sha256": sha256_hex,
        "description": description[:500],
        "owner_id": str(user["user_id"]),
        "owner_email": str(user["email"]),
        "created_at": now,
        "permission": "owner",
    }, None, 201


@docs_bp.post("/documents/upload")
@require_auth()
def upload_submit():
    file_obj = request.files.get("file")
    description = request.form.get("description", "").strip()
    doc, err, status = _handle_upload(file_obj, description)
    if err:
        flash(err, "error")
        return redirect(url_for("docs.dashboard")), status
    flash(f"Uploaded '{doc['filename']}' (private by default).", "success")
    return redirect(url_for("docs.document_detail", doc_id=doc["id"]))


@docs_bp.post("/api/documents")
@require_auth(api=True)
def api_upload():
    file_obj = request.files.get("file")
    description = request.form.get("description", "").strip()
    doc, err, status = _handle_upload(file_obj, description)
    if err:
        return jsonify({"error": err}), status
    return jsonify({"document": doc}), 201


@docs_bp.get("/documents/<doc_id>")
@require_auth()
def document_detail(doc_id: str):
    conn = get_db()
    user = g.current_user
    decision = evaluate_document_access(conn, user=user, doc_id=doc_id)
    if not decision.allowed or decision.document_row is None:
        return refuse_document_access(
            conn, user=user, doc_id=doc_id, decision=decision, attempted_action="open"
        )

    shares = []
    revoked_shares = []
    doc_audit = []
    if decision.can_manage:
        shares = conn.execute(
            """
            SELECT s.*, u.email AS recipient_email, u.full_name AS recipient_name
            FROM document_shares s
            JOIN users u ON u.id = s.user_id
            WHERE s.document_id = ? AND s.revoked_at IS NULL
            ORDER BY s.granted_at DESC
            """,
            (doc_id,),
        ).fetchall()
        revoked_shares = conn.execute(
            """
            SELECT s.*, u.email AS recipient_email, u.full_name AS recipient_name
            FROM document_shares s
            JOIN users u ON u.id = s.user_id
            WHERE s.document_id = ? AND s.revoked_at IS NOT NULL
            ORDER BY s.revoked_at DESC
            LIMIT 25
            """,
            (doc_id,),
        ).fetchall()
        doc_audit = conn.execute(
            """
            SELECT * FROM audit_logs
            WHERE document_id = ?
            ORDER BY seq DESC
            LIMIT 100
            """,
            (doc_id,),
        ).fetchall()

    resp = Response(
        render_template(
            "document.html",
            doc=decision.document_row,
            decision=decision,
            shares=shares,
            revoked_shares=revoked_shares,
            doc_audit=doc_audit,
        )
    )
    return _no_cache_headers(resp)


@docs_bp.get("/api/documents/<doc_id>")
@require_auth(api=True)
def api_document_detail(doc_id: str):
    conn = get_db()
    user = g.current_user
    decision = evaluate_document_access(conn, user=user, doc_id=doc_id)
    if not decision.allowed or decision.document_row is None:
        return refuse_document_access(
            conn, user=user, doc_id=doc_id, decision=decision, attempted_action="inspect", api=True
        )

    payload: dict[str, Any] = {
        "document": _serialize_doc(decision.document_row, permission=decision.role_for_doc),
        "can_view": decision.can_view,
        "can_download": decision.can_download,
        "can_manage": decision.can_manage,
    }
    if decision.can_manage:
        share_rows = conn.execute(
            """
            SELECT s.id, s.user_id, u.email AS recipient_email, s.permission, s.granted_at, s.revoked_at
            FROM document_shares s
            JOIN users u ON u.id = s.user_id
            WHERE s.document_id = ?
            ORDER BY s.granted_at DESC
            """,
            (doc_id,),
        ).fetchall()
        payload["shares"] = [dict(r) for r in share_rows]
    resp = jsonify(payload)
    return _no_cache_headers(resp)


def _serve_view(doc_id: str, *, api: bool) -> Response | tuple[Any, int]:
    conn = get_db()
    user = g.current_user
    decision = evaluate_document_access(conn, user=user, doc_id=doc_id)
    if not decision.can_view or decision.document_row is None:
        return refuse_document_access(
            conn, user=user, doc_id=doc_id, decision=decision, attempted_action="view", api=api
        )

    doc = decision.document_row
    file_path = resolve_stored_path(current_app.config["STORAGE_DIR"], str(doc["stored_filename"]))
    if not file_path.is_file():
        abort(404)

    record_audit_event(
        conn,
        actor_id=str(user["user_id"]),
        actor_email=str(user["email"]),
        action="view",
        document_id=str(doc["id"]),
        document_title=str(doc["original_filename"]),
        permission=decision.role_for_doc,
        details={"content_type": str(doc["content_type"])},
        ip_address=client_ip(),
    )

    filename = str(doc["original_filename"])
    content_type = str(doc["content_type"])

    # Never serve SVG/HTML/XML inline as executable active content (prevents Stored XSS).
    if is_text_previewable(filename, content_type) or content_type in DANGEROUS_INLINE_MIME_TYPES:
        raw_bytes = file_path.read_bytes()
        text_content = raw_bytes.decode("utf-8", errors="replace")
        if api:
            resp = jsonify(
                {
                    "document_id": str(doc["id"]),
                    "filename": filename,
                    "content_type": content_type,
                    "permission": decision.role_for_doc,
                    "can_download": decision.can_download,
                    "preview_mode": "text",
                    "content": text_content,
                }
            )
            return _no_cache_headers(resp)
        resp = Response(
            render_template(
                "viewer.html",
                doc=doc,
                decision=decision,
                preview_mode="text",
                text_content=text_content,
            )
        )
        return _no_cache_headers(resp)

    if is_media_previewable(content_type):
        resp = send_file(
            file_path,
            mimetype=content_type,
            as_attachment=False,
            download_name=safe_download_filename(filename),
            conditional=False,
        )
        resp.headers["Content-Disposition"] = f'inline; filename="{safe_download_filename(filename)}"'
        return _no_cache_headers(resp)

    # Non-previewable binary format
    if api:
        resp = jsonify(
            {
                "document_id": str(doc["id"]),
                "filename": filename,
                "content_type": content_type,
                "permission": decision.role_for_doc,
                "can_download": decision.can_download,
                "preview_mode": "metadata_only",
                "message": "Binary format cannot be previewed inline.",
            }
        )
        return _no_cache_headers(resp)
    resp = Response(
        render_template(
            "viewer.html",
            doc=doc,
            decision=decision,
            preview_mode="binary",
            text_content=None,
        )
    )
    return _no_cache_headers(resp)


@docs_bp.get("/documents/<doc_id>/view")
@require_auth()
def view_document(doc_id: str):
    return _serve_view(doc_id, api=False)


@docs_bp.get("/api/documents/<doc_id>/view")
@require_auth(api=True)
def api_view_document(doc_id: str):
    return _serve_view(doc_id, api=True)


def _serve_download(doc_id: str, *, api: bool) -> Response | tuple[Any, int]:
    conn = get_db()
    user = g.current_user
    decision = evaluate_document_access(conn, user=user, doc_id=doc_id)
    if not decision.can_download or decision.document_row is None:
        return refuse_document_access(
            conn, user=user, doc_id=doc_id, decision=decision, attempted_action="download", api=api
        )

    doc = decision.document_row
    file_path = resolve_stored_path(current_app.config["STORAGE_DIR"], str(doc["stored_filename"]))
    if not file_path.is_file():
        abort(404)

    record_audit_event(
        conn,
        actor_id=str(user["user_id"]),
        actor_email=str(user["email"]),
        action="download",
        document_id=str(doc["id"]),
        document_title=str(doc["original_filename"]),
        permission=decision.role_for_doc,
        details={"size_bytes": int(doc["size_bytes"]), "sha256": str(doc["sha256"])},
        ip_address=client_ip(),
    )

    safe_name = safe_download_filename(str(doc["original_filename"]))
    resp = send_file(
        file_path,
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=safe_name,
        conditional=False,
    )
    resp.headers["Content-Disposition"] = f'attachment; filename="{safe_name}"'
    return _no_cache_headers(resp)


@docs_bp.get("/documents/<doc_id>/download")
@require_auth()
def download_document(doc_id: str):
    return _serve_download(doc_id, api=False)


@docs_bp.get("/api/documents/<doc_id>/download")
@require_auth(api=True)
def api_download_document(doc_id: str):
    return _serve_download(doc_id, api=True)


def _grant_share(
    doc_id: str, target_email: str, permission: str
) -> tuple[dict[str, Any] | None, str | None, int]:
    conn = get_db()
    actor = g.current_user
    decision = evaluate_document_access(conn, user=actor, doc_id=doc_id)
    if not decision.can_manage or decision.document_row is None:
        if decision.document_row is None:
            return None, "Document not found", 404
        record_audit_event(
            conn,
            actor_id=str(actor["user_id"]),
            actor_email=str(actor["email"]),
            action="access_denied",
            document_id=str(decision.document_row["id"]),
            document_title=str(decision.document_row["original_filename"]),
            permission=decision.role_for_doc,
            details={"attempted_action": "share", "target_email": target_email},
            ip_address=client_ip(),
        )
        return None, "Forbidden: only the document owner or admin can share this document", 403

    if permission not in VALID_PERMISSIONS:
        return None, "Permission must be 'view' or 'download'", 400

    norm_email = normalize_email(target_email)
    recipient = conn.execute("SELECT * FROM users WHERE email = ?", (norm_email,)).fetchone()
    if recipient is None:
        return None, f"No user found with email '{norm_email}'", 404

    if str(recipient["id"]) == str(decision.document_row["owner_id"]):
        return None, "Document owner already has full access", 400

    share_id = str(uuid.uuid4())
    raw_share_token = secrets.token_urlsafe(32)
    token_hash = hash_token(raw_share_token)
    now = utc_now_iso()

    with db_transaction(conn):
        # Revoke any prior active share for this recipient so old tokens die on permission change.
        conn.execute(
            """
            UPDATE document_shares
            SET revoked_at = ?, revoked_by = ?
            WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (now, str(actor["user_id"]), doc_id, str(recipient["id"])),
        )
        conn.execute(
            """
            INSERT INTO document_shares (
                id, document_id, user_id, permission, share_token_hash, granted_by, granted_at, revoked_at, revoked_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
            """,
            (
                share_id,
                doc_id,
                str(recipient["id"]),
                permission,
                token_hash,
                str(actor["user_id"]),
                now,
            ),
        )
        record_audit_event(
            conn,
            actor_id=str(actor["user_id"]),
            actor_email=str(actor["email"]),
            action="share",
            document_id=doc_id,
            document_title=str(decision.document_row["original_filename"]),
            target_user_id=str(recipient["id"]),
            target_email=str(recipient["email"]),
            permission=permission,
            details={"share_id": share_id},
            ip_address=client_ip(),
        )

    return {
        "share_id": share_id,
        "document_id": doc_id,
        "recipient_id": str(recipient["id"]),
        "recipient_email": str(recipient["email"]),
        "permission": permission,
        "share_token": raw_share_token,
        "share_url": url_for("docs.open_share_token", share_token=raw_share_token),
        "granted_at": now,
    }, None, 201


@docs_bp.post("/documents/<doc_id>/share")
@require_auth()
def share_document_submit(doc_id: str):
    target_email = request.form.get("email", "")
    permission = request.form.get("permission", "").strip().lower()
    share_info, err, status = _grant_share(doc_id, target_email, permission)
    if err:
        if status == 403 or err == "Document not found":
            abort(status)
        flash(err, "error")
        return redirect(url_for("docs.document_detail", doc_id=doc_id)), status
    flash(
        f"Shared with {share_info['recipient_email']} ({share_info['permission']}). "
        f"Direct recipient link: {share_info['share_url']}",
        "success",
    )
    return redirect(url_for("docs.document_detail", doc_id=doc_id))


@docs_bp.post("/api/documents/<doc_id>/share")
@require_auth(api=True)
def api_share_document(doc_id: str):
    data = request.get_json(silent=True) or {}
    target_email = str(data.get("email", ""))
    permission = str(data.get("permission", "")).strip().lower()
    share_info, err, status = _grant_share(doc_id, target_email, permission)
    if err:
        return jsonify({"error": err}), status
    return jsonify({"share": share_info}), 201


def _revoke_share(
    doc_id: str, *, target_email: str | None = None, user_id: str | None = None
) -> tuple[dict[str, Any] | None, str | None, int]:
    conn = get_db()
    actor = g.current_user
    decision = evaluate_document_access(conn, user=actor, doc_id=doc_id)
    if not decision.can_manage or decision.document_row is None:
        if decision.document_row is None:
            return None, "Document not found", 404
        record_audit_event(
            conn,
            actor_id=str(actor["user_id"]),
            actor_email=str(actor["email"]),
            action="access_denied",
            document_id=str(decision.document_row["id"]),
            document_title=str(decision.document_row["original_filename"]),
            permission=decision.role_for_doc,
            details={"attempted_action": "revoke", "target_email": target_email, "target_user_id": user_id},
            ip_address=client_ip(),
        )
        return None, "Forbidden: only the document owner or admin can revoke access", 403

    target_user = None
    if user_id:
        target_user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    elif target_email:
        target_user = conn.execute(
            "SELECT * FROM users WHERE email = ?", (normalize_email(target_email),)
        ).fetchone()

    if target_user is None:
        return None, "Target user not found", 404

    now = utc_now_iso()
    with db_transaction(conn):
        active_shares = conn.execute(
            """
            SELECT id, permission
            FROM document_shares
            WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (doc_id, str(target_user["id"])),
        ).fetchall()
        if not active_shares:
            return None, "No active share exists for this user", 404

        conn.execute(
            """
            UPDATE document_shares
            SET revoked_at = ?, revoked_by = ?
            WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (now, str(actor["user_id"]), doc_id, str(target_user["id"])),
        )
        record_audit_event(
            conn,
            actor_id=str(actor["user_id"]),
            actor_email=str(actor["email"]),
            action="revoke",
            document_id=doc_id,
            document_title=str(decision.document_row["original_filename"]),
            target_user_id=str(target_user["id"]),
            target_email=str(target_user["email"]),
            permission=str(active_shares[0]["permission"]),
            details={"revoked_share_ids": [str(s["id"]) for s in active_shares]},
            ip_address=client_ip(),
        )

    return {
        "document_id": doc_id,
        "revoked_user_id": str(target_user["id"]),
        "revoked_email": str(target_user["email"]),
        "revoked_at": now,
    }, None, 200


@docs_bp.post("/documents/<doc_id>/revoke")
@require_auth()
def revoke_document_submit(doc_id: str):
    target_user_id = request.form.get("user_id", "").strip() or None
    target_email = request.form.get("email", "").strip() or None
    res, err, status = _revoke_share(doc_id, target_email=target_email, user_id=target_user_id)
    if err:
        if status == 403 or "Document" in err:
            abort(status)
        flash(err, "error")
        return redirect(url_for("docs.document_detail", doc_id=doc_id)), status
    flash(f"Access revoked immediately for {res['revoked_email']}.", "success")
    return redirect(url_for("docs.document_detail", doc_id=doc_id))


@docs_bp.post("/api/documents/<doc_id>/revoke")
@require_auth(api=True)
def api_revoke_document(doc_id: str):
    data = request.get_json(silent=True) or {}
    target_user_id = str(data.get("user_id", "")).strip() or None
    target_email = str(data.get("email", "")).strip() or None
    res, err, status = _revoke_share(doc_id, target_email=target_email, user_id=target_user_id)
    if err:
        return jsonify({"error": err}), status
    return jsonify({"revoked": res}), 200


def _delete_document(doc_id: str) -> tuple[dict[str, Any] | None, str | None, int]:
    conn = get_db()
    actor = g.current_user
    decision = evaluate_document_access(conn, user=actor, doc_id=doc_id)
    if not decision.can_manage or decision.document_row is None:
        if decision.document_row is None:
            return None, "Document not found", 404
        record_audit_event(
            conn,
            actor_id=str(actor["user_id"]),
            actor_email=str(actor["email"]),
            action="access_denied",
            document_id=str(decision.document_row["id"]),
            document_title=str(decision.document_row["original_filename"]),
            permission=decision.role_for_doc,
            details={"attempted_action": "delete"},
            ip_address=client_ip(),
        )
        return None, "Forbidden: only the document owner or admin can delete this document", 403

    doc = decision.document_row
    now = utc_now_iso()
    with db_transaction(conn):
        conn.execute("UPDATE documents SET deleted_at = ? WHERE id = ?", (now, doc_id))
        conn.execute(
            """
            UPDATE document_shares
            SET revoked_at = ?, revoked_by = ?
            WHERE document_id = ? AND revoked_at IS NULL
            """,
            (now, str(actor["user_id"]), doc_id),
        )
        record_audit_event(
            conn,
            actor_id=str(actor["user_id"]),
            actor_email=str(actor["email"]),
            action="delete",
            document_id=doc_id,
            document_title=str(doc["original_filename"]),
            details={"sha256": str(doc["sha256"])},
            ip_address=client_ip(),
        )

    remove_stored_file(current_app.config["STORAGE_DIR"], str(doc["stored_filename"]))
    return {"deleted_id": doc_id, "deleted_at": now}, None, 200


@docs_bp.post("/documents/<doc_id>/delete")
@require_auth()
def delete_document_submit(doc_id: str):
    res, err, status = _delete_document(doc_id)
    if err:
        abort(status)
    flash("Document deleted and all active shares terminated.", "success")
    return redirect(url_for("docs.dashboard"))


@docs_bp.delete("/api/documents/<doc_id>")
@require_auth(api=True)
def api_delete_document(doc_id: str):
    res, err, status = _delete_document(doc_id)
    if err:
        return jsonify({"error": err}), status
    return jsonify(res), 200


@docs_bp.get("/share/<share_token>")
@require_auth()
def open_share_token(share_token: str):
    """Recipient-bound share link; immediately refused if revoked or opened by another user."""
    conn = get_db()
    user = g.current_user
    row = conn.execute(
        """
        SELECT s.*, d.original_filename, d.deleted_at
        FROM document_shares s
        JOIN documents d ON d.id = s.document_id
        WHERE s.share_token_hash = ?
        """,
        (hash_token(share_token),),
    ).fetchone()

    if row is None or row["deleted_at"] is not None:
        abort(404)

    if str(row["user_id"]) != str(user["user_id"]) or row["revoked_at"] is not None:
        record_audit_event(
            conn,
            actor_id=str(user["user_id"]),
            actor_email=str(user["email"]),
            action="access_denied",
            document_id=str(row["document_id"]),
            document_title=str(row["original_filename"]),
            details={"attempted_action": "share_token", "revoked": row["revoked_at"] is not None},
            ip_address=client_ip(),
        )
        abort(403)

    return redirect(url_for("docs.document_detail", doc_id=str(row["document_id"])))
