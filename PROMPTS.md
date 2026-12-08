# Build & Review Log (`PROMPTS.md`)

> Note: Keep updating this file with your own exact prompts, manual review findings, and live deployment verification notes before final hackathon submission. Below is an accurate log of design decisions, bugs/mistakes caught during development and testing, and how they were resolved.

---

## 1. Initial Architecture & Avoiding Client-Side Session Traps
- **Potential pitfall:** Flask's built-in `flask.session` stores signed data in the client cookie, which cannot be revoked server-side on logout or session compromise without extra tracking.
- **Fix applied:** Built an explicit server-side `sessions` table in `db.py` and opaque `tv_session` tokens hashed with `SHA-256` in `security.py`. Logging out sets `revoked_at` in SQLite so replaying the old cookie immediately returns `401`. Verified in `test_signup_forces_user_role_and_server_session_logout_revokes`.

## 2. CSRF Middleware vs. Multipart Uploads and Bodyless `DELETE` API Calls
- **What went wrong:** The first version of `verify_csrf_for_request()` in `security.py` exempted `/api/*` requests only when `request.is_json` was `True`. When running the test suite:
  1. `POST /api/documents` (`multipart/form-data` file upload) was rejected with `403` because `request.is_json` is `False` for multipart uploads.
  2. `DELETE /api/documents/<id>` and bodyless `POST /api/audit` calls were also rejected with `403` because `DELETE` requests carry no JSON body (`request.is_json == False`).
- **What we did about it:**
  - Kept strict CSRF token enforcement on `multipart/form-data` and all HTML `<form>` submissions (since cross-site HTML forms *can* submit `multipart/form-data`), and updated API upload clients/tests to pass `X-CSRF-Token` retrieved from login/signup/`/api/me`.
  - Updated `verify_csrf_for_request()` so `/api/*` requests without a cross-origin `Origin` header allow `PUT`, `PATCH`, and `DELETE` (which HTML forms cannot send and which browsers block cross-origin via CORS preflight) as well as `application/json` `POST`s.
  - Added explicit `test_csrf_blocks_cross_origin_form_and_missing_form_token` to prove cross-origin and missing-token form submissions still fail with `403`.

## 3. Single-Entry Audit Logging for Inline Document Viewing (Guarantee G5)
- **Potential pitfall:** If `/documents/<id>/view` renders an HTML shell that makes a second `fetch()` or `<iframe src="/documents/<id>/raw">` request for the file body, a naive logger would either record **two** `view` entries per open or leave `/raw` unlogged if someone fetched `/raw` directly.
- **Fix applied:** Kept `/documents/<id>` as the metadata/management page (no file bytes sent, no `view` logged) and made `/documents/<id>/view` perform both authorization and rendering/streaming in **one** HTTP request — recording **exactly one** `view` entry per document view. Verified in `test_g5_complete_single_entry_audit_trail_and_tamper_evidence`.

## 4. Preventing Stored XSS When Viewing Uploaded `.html` and `.svg` Files
- **Potential pitfall:** Serving uploaded `.svg` or `.html` files with `Content-Disposition: inline` and their native MIME type (`image/svg+xml` or `text/html`) lets an attacker upload `<script>` or `onload=` payloads that execute in the victim's TrustVault origin when viewed.
- **Fix applied:** Defined `DANGEROUS_INLINE_MIME_TYPES` in `storage.py` and routed `.html`, `.htm`, `.svg`, and `.xml` uploads through the HTML-escaped `<pre>` text viewer (`viewer.html`) with strict `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'`. Verified in `test_g3_html_and_svg_uploads_do_not_execute_stored_xss_on_view`.

## 5. Werkzeug 3.1 `FlaskClient` Cookie Inspection in Tests
- **What went wrong:** The first test run failed on `alice.cookie_jar` (`AttributeError: 'FlaskClient' object has no attribute 'cookie_jar'`) because newer Werkzeug versions replaced `cookie_jar` on `FlaskClient`.
- **Fix applied:** Updated the test to use `alice.get_cookie("tv_session")` in `tests/test_guarantees.py` and re-ran the full suite (`9 passed`).

## 6. Windows Sandbox Port-Binding Finding During Live Verification
- **What happened:** Launching Waitress inside the restricted sandbox failed with `PermissionError: [WinError 10013]` on `waitress/trigger.py`. Running the live server outside the sandbox confirmed `/health` (`200`) and `/login` (`200`) bind and serve normally.

---

### Your Hackathon Submission Checklist (Add Your Own Notes Below)
- [ ] Push code to a **private** GitHub repository (keep private until deadline, then switch to public).
- [ ] Deploy using `render.yaml` / `Dockerfile` / `Procfile` and paste your live public URL here.
- [ ] Test the deployed public URL manually with two separate browser accounts (Owner vs Colleague) and record any final prompt/fix notes here.
