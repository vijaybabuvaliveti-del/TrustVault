"""Safe file storage outside the web/static directory."""

from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import uuid
from pathlib import Path

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

# Active web content types that MUST NEVER be served inline directly as executable HTML/SVG/JS.
DANGEROUS_INLINE_MIME_TYPES = {
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "text/xml",
    "application/xml",
}

TEXT_PREVIEW_EXTENSIONS = {
    ".txt",
    ".md",
    ".markdown",
    ".csv",
    ".tsv",
    ".json",
    ".log",
    ".py",
    ".js",
    ".ts",
    ".html",
    ".htm",
    ".css",
    ".xml",
    ".svg",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".sql",
    ".sh",
}

INLINE_MEDIA_MIME_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
}


def sanitize_display_filename(raw_name: str | None) -> str:
    """Produce a safe display filename without path separators or control chars."""
    if not raw_name:
        return "untitled"
    # Strip any directory components first (Windows and POSIX)
    base = raw_name.replace("\\", "/").split("/")[-1].strip()
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", base)
    return cleaned[:200] or "untitled"


def safe_download_filename(display_name: str) -> str:
    """Produce an ASCII-safe filename for Content-Disposition headers."""
    safe = secure_filename(display_name)
    return safe or "document"


def detect_content_type(filename: str, supplied_mime: str | None) -> str:
    """Determine a safe normalized MIME type from filename and upload header."""
    guessed, _ = mimetypes.guess_type(filename)
    mime = (guessed or supplied_mime or "application/octet-stream").split(";")[0].strip().lower()
    return mime or "application/octet-stream"


def save_uploaded_file(storage_dir: str, file_obj: FileStorage) -> tuple[str, int, str]:
    """Save an uploaded file under an opaque UUID filename and return (stored_name, size, sha256)."""
    root = Path(storage_dir)
    root.mkdir(parents=True, exist_ok=True)

    stored_filename = f"{uuid.uuid4()}.bin"
    dest_path = root / stored_filename

    hasher = hashlib.sha256()
    total_bytes = 0
    stream = file_obj.stream
    stream.seek(0)

    with open(dest_path, "wb") as out:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            out.write(chunk)
            hasher.update(chunk)
            total_bytes += len(chunk)

    return stored_filename, total_bytes, hasher.hexdigest()


def resolve_stored_path(storage_dir: str, stored_filename: str) -> Path:
    """Resolve a stored blob path safely, blocking any path traversal."""
    root = Path(storage_dir).resolve()
    target = (root / stored_filename).resolve()
    if target.parent != root:
        raise ValueError("Invalid stored file path")
    return target


def remove_stored_file(storage_dir: str, stored_filename: str) -> None:
    """Delete a stored file blob from disk if it exists."""
    target = resolve_stored_path(storage_dir, stored_filename)
    if target.is_file():
        os.remove(target)


def is_text_previewable(filename: str, content_type: str) -> bool:
    """Return True if the file should be rendered in our safe escaped text viewer."""
    ext = Path(filename).suffix.lower()
    if ext in TEXT_PREVIEW_EXTENSIONS:
        return True
    if content_type.startswith("text/") or content_type in {
        "application/json",
        "application/xml",
        "image/svg+xml",
    }:
        return True
    return False


def is_media_previewable(content_type: str) -> bool:
    """Return True if the file can be safely streamed inline as PDF or raster image."""
    return content_type in INLINE_MEDIA_MIME_TYPES and content_type not in DANGEROUS_INLINE_MIME_TYPES
