# TrustVault Threat Model (`THREATS.md`)

This document describes the threat vectors modeled for TrustVault, the server-side controls implemented to stop each attack, and the automated tests in `tests/test_guarantees.py` that verify each defense.

---

## 1. Unauthorized Document Access & IDOR (Guarantee G1)

**Threat:** An unauthenticated visitor or an authenticated ordinary user (`bob@vault.test`) guesses, enumerates, or reuses a document ID, share URL, or direct file path to read a document that was never shared with them.

**How TrustVault stops it:**
- **Private by default:** Uploading a document (`_handle_upload` in `routes_docs.py`) creates only a `documents` row owned by the uploader; zero `document_shares` rows exist until explicitly shared.
- **Unguessable identifiers:** Document IDs and share IDs are 128-bit random UUIDv4 values (`uuid.uuid4()`), preventing sequential enumeration.
- **Server-side authorization on every route:** Both HTML routes (`/documents/<doc_id>`, `/documents/<doc_id>/view`, `/documents/<doc_id>/download`) and JSON API routes (`/api/documents/<doc_id>`, `/api/documents/<doc_id>/view`, `/api/documents/<doc_id>/download`) call `evaluate_document_access()` in `security.py`, which checks live DB ownership, `admin` role, or an active (`revoked_at IS NULL`) `document_shares` record.
- **No static file exposure:** Uploaded files are written to `STORAGE_DIR` (outside `static/`) under opaque UUID blob names (`<uuid>.bin` via `save_uploaded_file` in `storage.py`). There is no static route serving `STORAGE_DIR`.

**Proven by:**
- `test_g1_private_by_default_and_no_idor_or_static_exposure`

---

## 2. Stale Access After Revocation (Guarantee G2)

**Threat:** After an owner revokes a recipient's access, the recipient attempts to keep reading or downloading via a bookmarked `/documents/<id>/download` URL, an `/api/documents/<id>/download` API call, a previously issued `/share/<share_token>` link, or a cached browser response.

**How TrustVault stops it:**
- **Live DB grant checks:** Every single request evaluates `document_shares WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL` in SQLite. Revocation (`_revoke_share` in `routes_docs.py`) sets `revoked_at` immediately inside a `BEGIN IMMEDIATE` transaction.
- **Recipient-bound share tokens:** `/share/<share_token>` hashes the incoming token (`SHA-256`), verifies the caller is authenticated as the exact `share.user_id` recipient, and verifies `revoked_at IS NULL` and `deleted_at IS NULL`. Opening a revoked token or opening someone else's token returns `403` and writes an `access_denied` audit entry.
- **Permission downgrades rotate tokens:** Re-sharing to downgrade from `download` to `view` revokes the previous `document_shares` row so the old `share_token` stops working immediately.
- **Anti-caching headers:** `_no_cache_headers()` in `routes_docs.py` sets `Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private`, `Pragma: no-cache`, and `Expires: 0` on document pages, inline views, and downloads.

**Proven by:**
- `test_g2_revoke_terminates_all_paths_immediately`
- `test_g3_view_permission_blocks_download_and_downgrade_invalidates_old_token`

---

## 3. Privilege Escalation Across Permission Levels (Guarantee G3)

**Threat:** A colleague granted `view` access bypasses the hidden UI download button by calling `/documents/<id>/download` or `/api/documents/<id>/download` directly.

**How TrustVault stops it:**
- **Server-side capability flags:** `evaluate_document_access()` returns `can_view=True, can_download=False, can_manage=False` when `share.permission == 'view'`.
- **Distinct download enforcement:** `_serve_download()` checks `decision.can_download`; any `view`-only user calling `/documents/<id>/download` or `/api/documents/<id>/download` receives `403 Forbidden` (and triggers an `access_denied` audit log entry).
- **Honest browser boundary:** In web applications, any bytes rendered by a user's browser (text or raster/PDF view) can technically be screenshotted or copied on the client device; server-side enforcement guarantees the download endpoint, `Content-Disposition: attachment` delivery, and non-previewable binary downloads are strictly blocked at `403` and that `view` vs `download` events are accurately separated in the audit log.

**Proven by:**
- `test_g3_view_permission_blocks_download_and_downgrade_invalidates_old_token`
- `test_html_forms_full_lifecycle_and_path_traversal_sanitization`

---

## 4. Unauthorized Share, Revoke, Delete, or Audit Read (Guarantee G4)

**Threat:** A shared recipient (even with `download` permission) or an unrelated user attempts to share a document with a third party, revoke another user's access, delete the document, or read its audit trail by naming its `doc_id`.

**How TrustVault stops it:**
- **Strict management gate:** `decision.can_manage` is `True` *only* when `doc.owner_id == user.user_id` or `user.role == 'admin'`.
- `_grant_share`, `_revoke_share`, `_delete_document` (in `routes_docs.py`), and `/api/documents/<doc_id>/audit` / `/audit?document_id=...` (in `routes_audit.py`) all enforce owner-or-admin checks and refuse all others with `403`.
- **Signup role lockdown:** `signup_submit()` and `api_signup()` in `routes_auth.py` hardcode `role = 'user'` and ignore any client-supplied `role` field.

**Proven by:**
- `test_g4_only_owner_or_admin_can_share_revoke_delete_or_read_audit`
- `test_signup_forces_user_role_and_server_session_logout_revokes`

---

## 5. Audit Log Tampering, Gaps, or Forgery (Guarantee G5)

**Threat:** A malicious user or compromised component attempts to alter, forge, or delete entries in the audit log, perform actions without leaving an audit entry, or double-log/skip entries.

**How TrustVault stops it:**
- **Atomic writes inside transactions:** `upload`, `share`, `revoke`, and `delete` execute inside `db_transaction()` (`BEGIN IMMEDIATE` ... `COMMIT`) alongside `record_audit_event()` in `audit.py`, so an action cannot succeed without its audit entry.
- **Single-entry view/download logging:** `/documents/<id>/view` and `/documents/<id>/download` each record **exactly one** audit entry per request without secondary asset sub-requests that would double-log.
- **HTTP mutation rejection:** `reject_audit_mutation()` in `routes_audit.py` rejects `POST`, `PUT`, `PATCH`, and `DELETE` on `/audit` and `/api/audit*` with `405`.
- **Database-engine append-only triggers:** `db.py` creates `prevent_audit_update` and `prevent_audit_delete` triggers (`RAISE(ABORT, ...)`) on `audit_logs`, blocking SQL `UPDATE` and `DELETE`.
- **Cryptographic SHA-256 hash chain:** Each row stores a deterministic `seq`, `prev_hash`, and `entry_hash = SHA-256(canonical_json(seq, id, timestamp, actor, action, document, target, permission, details, ip, prev_hash))`. `verify_audit_chain()` checks monotonic `seq` (no gaps) and recomputes every hash, catching even offline SQLite file tampering if triggers were dropped.
- **Preserved history after document deletion:** Documents use soft-deletion (`deleted_at`) with no `ON DELETE CASCADE` on `audit_logs`, so owners and admins can still inspect the full audit trail after a document is deleted.

**Proven by:**
- `test_g5_complete_single_entry_audit_trail_and_tamper_evidence`

---

## 6. Session Replay, Weak Passwords, CSRF, Stored XSS, & Path Traversal

**Threat:** Cookie replay after logout, brute-forced or unsalted passwords, cross-site request forgery (`CSRF`), malicious `.html`/`.svg` uploads executing JavaScript in a victim's browser (`Stored XSS`), or `../../` path traversal in uploaded filenames.

**How TrustVault stops it:**
- **Server-side revocable sessions:** `tv_session` contains a 256-bit random opaque token stored as a `SHA-256` hash in the `sessions` table (`security.py`). Logging out sets `revoked_at`, immediately invalidating replayed cookies. Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS.
- **Memory-hard password hashing:** `hash_password()` uses `hashlib.scrypt` (`n=16384, r=8, p=1, dklen=64`) with a per-password 16-byte random salt and `hmac.compare_digest` verification.
- **CSRF & Same-Origin enforcement:** `verify_csrf_for_request()` validates `Origin`/`Referer` and enforces per-session `csrf_token` on all HTML form submissions and `multipart/form-data` uploads.
- **Stored XSS neutralization + strict CSP:** Uploaded `.html`, `.svg`, and `.xml` files are never streamed as executable MIME types (`DANGEROUS_INLINE_MIME_TYPES` in `storage.py`); they are rendered escaped inside `<pre>` in `viewer.html`, paired with `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'` and `X-Content-Type-Options: nosniff`.
- **Path traversal neutralization:** `sanitize_display_filename()` strips directory components and control characters, while `save_uploaded_file()` writes to `<uuid>.bin` and `resolve_stored_path()` verifies `target.parent == root`.

**Proven by:**
- `test_signup_forces_user_role_and_server_session_logout_revokes`
- `test_csrf_blocks_cross_origin_form_and_missing_form_token`
- `test_g3_html_and_svg_uploads_do_not_execute_stored_xss_on_view`
- `test_html_forms_full_lifecycle_and_path_traversal_sanitization`
