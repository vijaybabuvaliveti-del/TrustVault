"""Append-only audit trail routes (read-only + cryptographic chain verification)."""

from __future__ import annotations

import json
from typing import Any

from flask import Blueprint, g, jsonify, render_template, request

from audit import verify_audit_chain
from db import get_db
from security import evaluate_document_access, refuse_document_access, require_auth

audit_bp = Blueprint("audit", __name__)


def _serialize_audit_row(row: Any) -> dict[str, Any]:
    try:
        details_obj = json.loads(str(row["details"]))
    except Exception:
        details_obj = {}
    return {
        "seq": int(row["seq"]),
        "id": str(row["id"]),
        "timestamp": str(row["timestamp"]),
        "actor_id": row["actor_id"],
        "actor_email": str(row["actor_email"]),
        "action": str(row["action"]),
        "document_id": row["document_id"],
        "document_title": row["document_title"],
        "target_user_id": row["target_user_id"],
        "target_email": row["target_email"],
        "permission": row["permission"],
        "details": details_obj,
        "ip_address": str(row["ip_address"]),
        "prev_hash": str(row["prev_hash"]),
        "entry_hash": str(row["entry_hash"]),
    }


def _query_visible_audit_logs(
    *,
    document_id: str | None = None,
    action_filter: str | None = None,
    limit: int = 200,
) -> list[Any]:
    conn = get_db()
    user = g.current_user
    is_admin = str(user["role"]) == "admin"
    user_id = str(user["user_id"])

    clauses: list[str] = []
    params: list[Any] = []

    if not is_admin:
        # Non-admin owners see audit entries for documents they own AND their own account events.
        clauses.append(
            """
            (
                a.document_id IN (SELECT id FROM documents WHERE owner_id = ?)
                OR (a.document_id IS NULL AND a.actor_id = ?)
            )
            """
        )
        params.extend([user_id, user_id])

    if document_id:
        clauses.append("a.document_id = ?")
        params.append(document_id)

    if action_filter:
        clauses.append("a.action = ?")
        params.append(action_filter)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)

    return conn.execute(
        f"""
        SELECT a.*
        FROM audit_logs a
        {where_sql}
        ORDER BY a.seq DESC
        LIMIT ?
        """,
        params,
    ).fetchall()


@audit_bp.get("/audit")
@require_auth()
def audit_page():
    conn = get_db()
    user = g.current_user
    doc_filter = request.args.get("document_id", "").strip() or None
    action_filter = request.args.get("action", "").strip() or None

    if doc_filter and str(user["role"]) != "admin":
        # Verify caller owns this document before filtering on it.
        owner_row = conn.execute(
            "SELECT owner_id FROM documents WHERE id = ?", (doc_filter,)
        ).fetchone()
        if owner_row is None or str(owner_row["owner_id"]) != str(user["user_id"]):
            decision = evaluate_document_access(conn, user=user, doc_id=doc_filter)
            return refuse_document_access(
                conn, user=user, doc_id=doc_filter, decision=decision, attempted_action="read_audit"
            )

    logs = _query_visible_audit_logs(
        document_id=doc_filter, action_filter=action_filter, limit=250
    )
    chain_status = verify_audit_chain(conn)
    owned_docs = conn.execute(
        "SELECT id, original_filename, deleted_at FROM documents WHERE owner_id = ? ORDER BY created_at DESC",
        (str(user["user_id"]),),
    ).fetchall()

    return render_template(
        "audit.html",
        logs=logs,
        chain_status=chain_status,
        owned_docs=owned_docs,
        doc_filter=doc_filter or "",
        action_filter=action_filter or "",
    )


@audit_bp.get("/api/audit")
@require_auth(api=True)
def api_audit_list():
    conn = get_db()
    user = g.current_user
    doc_filter = request.args.get("document_id", "").strip() or None
    action_filter = request.args.get("action", "").strip() or None

    if doc_filter and str(user["role"]) != "admin":
        owner_row = conn.execute(
            "SELECT owner_id FROM documents WHERE id = ?", (doc_filter,)
        ).fetchone()
        if owner_row is None:
            return jsonify({"error": "Document not found"}), 404
        if str(owner_row["owner_id"]) != str(user["user_id"]):
            decision = evaluate_document_access(conn, user=user, doc_id=doc_filter)
            return refuse_document_access(
                conn,
                user=user,
                doc_id=doc_filter,
                decision=decision,
                attempted_action="read_audit",
                api=True,
            )

    rows = _query_visible_audit_logs(
        document_id=doc_filter, action_filter=action_filter, limit=500
    )
    return jsonify({"entries": [_serialize_audit_row(r) for r in rows]})


@audit_bp.get("/api/documents/<doc_id>/audit")
@require_auth(api=True)
def api_document_audit(doc_id: str):
    conn = get_db()
    user = g.current_user
    # Check even if soft-deleted: only owner or admin can inspect document audit trail.
    doc_row = conn.execute("SELECT id, owner_id FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if doc_row is None:
        return jsonify({"error": "Document not found"}), 404

    if str(user["role"]) != "admin" and str(doc_row["owner_id"]) != str(user["user_id"]):
        decision = evaluate_document_access(conn, user=user, doc_id=doc_id)
        return refuse_document_access(
            conn,
            user=user,
            doc_id=doc_id,
            decision=decision,
            attempted_action="read_audit",
            api=True,
        )

    rows = conn.execute(
        "SELECT * FROM audit_logs WHERE document_id = ? ORDER BY seq ASC", (doc_id,)
    ).fetchall()
    return jsonify({"document_id": doc_id, "entries": [_serialize_audit_row(r) for r in rows]})


@audit_bp.get("/api/audit/verify")
@require_auth(api=True)
def api_verify_audit_chain():
    conn = get_db()
    return jsonify(verify_audit_chain(conn))


@audit_bp.route("/audit", methods=["POST", "PUT", "PATCH", "DELETE"])
@audit_bp.route("/api/audit", methods=["POST", "PUT", "PATCH", "DELETE"])
@audit_bp.route("/api/audit/<path:_sub>", methods=["POST", "PUT", "PATCH", "DELETE"])
def reject_audit_mutation(_sub: str | None = None):
    return jsonify({"error": "Audit trail is strictly append-only and cannot be edited or deleted"}), 405
