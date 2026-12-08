"""Pytest fixtures for isolated TrustVault test instances."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app


@pytest.fixture()
def app(tmp_path: Path):
    db_path = tmp_path / "test_trustvault.db"
    storage_dir = tmp_path / "storage"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(db_path),
            "STORAGE_DIR": str(storage_dir),
            "SECRET_KEY": "test-secret-key-not-for-prod",
        }
    )
    return application


@pytest.fixture()
def client_factory(app):
    """Create independent test clients with isolated cookie jars."""
    def _make():
        return app.test_client()
    return _make
