"""Append-only, SHA-256 hash-chained audit trail and integrity verifier."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    """Return a canonical UTC ISO-8601 timestamp with microsecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@contextmanager
def db_transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run statements inside an IMMEDIATE transaction when not already in one."""
    if conn.in_transaction:
        yield conn
        return
    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.execute("COMMIT;")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise


def compute_entry_hash(
    *,
    seq: int,
    event_id: str,
    timestamp: str,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None,
    document_title: str | None,
    target_user_id: str | None,
    target_email: str | None,
    permission: str | None,
    details: str,
    ip_address: str,
    prev_hash: str,
) -> str:
    """Compute the deterministic SHA-256 hash for an audit log entry."""
    payload = {
        "seq": seq,
        "id": event_id,
        "timestamp": timestamp,
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "document_id": document_id,
        "document_title": document_title,
        "target_user_id": target_user_id,
        "target_email": target_email,
        "permission": permission,
        "details": details,
        "ip_address": ip_address,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    conn: sqlite3.Connection,
    *,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None = None,
    document_title: str | None = None,
    target_user_id: str | None = None,
    target_email: str | None = None,
    permission: str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str = "unknown",
) -> dict[str, Any]:
    """Append one tamper-evident audit entry chained to the previous entry."""
    event_id = str(uuid.uuid4())
    timestamp = utc_now_iso()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))

    with db_transaction(conn):
        last = conn.execute(
            "SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if last is None:
            next_seq = 1
            prev_hash = GENESIS_HASH
        else:
            next_seq = int(last["seq"]) + 1
            prev_hash = str(last["entry_hash"])

        entry_hash = compute_entry_hash(
            seq=next_seq,
            event_id=event_id,
            timestamp=timestamp,
            actor_id=actor_id,
            actor_email=actor_email,
            action=action,
            document_id=document_id,
            document_title=document_title,
            target_user_id=target_user_id,
            target_email=target_email,
            permission=permission,
            details=details_json,
            ip_address=ip_address,
            prev_hash=prev_hash,
        )

        conn.execute(
            """
            INSERT INTO audit_logs (
                seq, id, timestamp, actor_id, actor_email, action,
                document_id, document_title, target_user_id, target_email,
                permission, details, ip_address, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                event_id,
                timestamp,
                actor_id,
                actor_email,
                action,
                document_id,
                document_title,
                target_user_id,
                target_email,
                permission,
                details_json,
                ip_address,
                prev_hash,
                entry_hash,
            ),
        )

    return {
        "seq": next_seq,
        "id": event_id,
        "timestamp": timestamp,
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "document_id": document_id,
        "document_title": document_title,
        "target_user_id": target_user_id,
        "target_email": target_email,
        "permission": permission,
        "details": details or {},
        "ip_address": ip_address,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    """Verify monotonic sequence numbers, prev_hash linkage, and SHA-256 digests."""
    rows = conn.execute(
        """
        SELECT seq, id, timestamp, actor_id, actor_email, action,
               document_id, document_title, target_user_id, target_email,
               permission, details, ip_address, prev_hash, entry_hash
        FROM audit_logs
        ORDER BY seq ASC
        """
    ).fetchall()

    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    checked = 0

    for row in rows:
        checked += 1
        seq = int(row["seq"])
        if seq != expected_seq:
            return {
                "valid": False,
                "total_entries": len(rows),
                "verified_entries": checked - 1,
                "broken_seq": seq,
                "reason": f"Sequence gap or mismatch: expected {expected_seq}, got {seq}",
            }

        if not hmac.compare_digest(str(row["prev_hash"]), expected_prev_hash):
            return {
                "valid": False,
                "total_entries": len(rows),
                "verified_entries": checked - 1,
                "broken_seq": seq,
                "reason": f"Previous hash mismatch at seq {seq}",
            }

        recomputed = compute_entry_hash(
            seq=seq,
            event_id=str(row["id"]),
            timestamp=str(row["timestamp"]),
            actor_id=row["actor_id"],
            actor_email=str(row["actor_email"]),
            action=str(row["action"]),
            document_id=row["document_id"],
            document_title=row["document_title"],
            target_user_id=row["target_user_id"],
            target_email=row["target_email"],
            permission=row["permission"],
            details=str(row["details"]),
            ip_address=str(row["ip_address"]),
            prev_hash=str(row["prev_hash"]),
        )
        if not hmac.compare_digest(str(row["entry_hash"]), recomputed):
            return {
                "valid": False,
                "total_entries": len(rows),
                "verified_entries": checked - 1,
                "broken_seq": seq,
                "reason": f"Entry digest mismatch at seq {seq}",
            }

        expected_seq += 1
        expected_prev_hash = str(row["entry_hash"])

    return {
        "valid": True,
        "total_entries": len(rows),
        "verified_entries": checked,
        "broken_seq": None,
        "reason": "All audit entries verified",
    }
