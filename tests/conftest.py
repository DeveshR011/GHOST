"""Shared test fixtures for GHOST/footprint tests."""
from __future__ import annotations

import os
import pytest
from pathlib import Path
from footprint.workspace import Workspace
from footprint.vault import Vault


@pytest.fixture
def workspace(tmp_path: Path) -> Workspace:
    """Create a fresh workspace in a temp directory."""
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    return ws


@pytest.fixture
def vault(workspace: Workspace) -> Vault:
    """Create a vault with a test passphrase."""
    v = Vault(workspace)
    v.init("test-passphrase-for-testing", india_first=True)
    return v


@pytest.fixture
def passphrase() -> str:
    return "test-passphrase-for-testing"


@pytest.fixture(autouse=True)
def set_test_passphrase(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set GHOST_PASSPHRASE for all tests so vault operations don't prompt."""
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-passphrase-for-testing")


@pytest.fixture
def sample_source() -> dict:
    return {
        "type": "source",
        "category": "job_resume_exposure",
        "title": "Resume on Naukri",
        "source_url": "https://www.naukri.com/profile/test",
        "status": "discovered",
        "redacted_summary": "Resume found on Naukri",
        "risk_score": 45,
        "risk_level": "medium",
        "next_step": "Review and request deletion.",
    }
