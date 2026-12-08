# TrustVault

Secure, server-enforced document-sharing vault with private-by-default uploads, view/download permission enforcement, instant revocation, and an append-only SHA-256 hash-chained audit trail.

## Features & Guarantees
- **Server-side accounts & sessions:** `hashlib.scrypt` salted password hashing; opaque high-entropy `tv_session` tokens stored hashed in SQLite `sessions` and revocable on logout; CSRF & same-origin protection.
- **Private by default (G1):** Uploaded documents receive random UUIDv4 IDs, are stored outside `static/` as `<uuid>.bin`, and are inaccessible to all other users unless explicitly shared.
- **Immediate revocation (G2):** Every request checks live `document_shares.revoked_at IS NULL` in SQLite; revocation immediately invalidates direct URLs, API endpoints, and recipient-bound `/share/<token>` links, with `Cache-Control: no-store` headers.
- **View vs. Download enforcement (G3):** `view`-only recipients can preview inline (with Stored XSS protection for `.html`/`.svg`) and receive `403 Forbidden` on `/download` and `/api/documents/<id>/download`.
- **Owners-only management (G4):** Only the document owner (or an `admin`) can share, revoke, delete, or read the document's audit trail.
- **Tamper-evident append-only audit trail (G5):** Every `signup`, `login`, `login_failed`, `logout`, `upload`, `share`, `revoke`, `view`, `download`, `delete`, and `access_denied` event is written inside an atomic transaction with `seq`, `prev_hash`, and `entry_hash` (`SHA-256`), protected by SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers and verifiable via `/audit` or `GET /api/audit/verify`.

## Local Quick Start (Windows PowerShell)

```powershell
cd C:\Users\vijay\.gemini\antigravity\scratch\trustvault
.\.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:8000`.

### Optional Environment Variables
- `TRUSTVAULT_SECRET_KEY`: Server secret key (auto-generated if omitted).
- `TRUSTVAULT_DB_PATH`: SQLite DB path (defaults to `data/trustvault.db`).
- `TRUSTVAULT_STORAGE_DIR`: Uploaded file directory (defaults to `data/storage`).
- `TRUSTVAULT_COOKIE_SECURE`: Set to `true` in production HTTPS deployments.
- `TRUSTVAULT_ADMIN_EMAIL` / `TRUSTVAULT_ADMIN_PASSWORD`: Optional admin account bootstrapped on startup.

## Running the Security Test Suite

```powershell
.\.venv\Scripts\python.exe -m pytest -v tests
```

## Deploying for Hackathon Submission

### Option A: Render (Free Web Service)
1. Push this directory to a **private** GitHub repository (make sure `.gitignore` excludes `.venv/` and `data/`).
2. In Render, choose **New + -> Blueprint** (or **Web Service**) and connect your GitHub repo (`render.yaml` is already configured).
3. Copy the resulting `https://<your-app>.onrender.com` URL for your submission form.
   *(Note: On Render's free tier, `/tmp` resets on service sleep/restart; attach a persistent disk or use Railway/Fly.io with a volume if you want persistent storage across restarts.)*

### Option B: Docker / Railway / Fly.io
Build and run using the included `Dockerfile`:
```bash
docker build -t trustvault .
docker run -p 8000:8000 -e TRUSTVAULT_COOKIE_SECURE=true trustvault
```
