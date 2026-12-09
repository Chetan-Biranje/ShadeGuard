"""Integration and security tests for the ShadeGuard FastAPI backend."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from apps.api.config import get_settings
from apps.api.database import init_db
from apps.api.main import create_app
from apps.api.security import SSRFBlockedError, decrypt_secret, encrypt_secret, validate_safe_outbound_url


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_shadeguard.db"
    monkeypatch.setenv("SHADEGUARD_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("SHADEGUARD_SECRET_KEY", "test-ephemeral-secret-key-for-pytest-only-32bytes")
    monkeypatch.setenv("SHADEGUARD_ALLOWED_SCAN_ROOTS", str(Path.cwd().resolve()))
    get_settings.cache_clear()

    # Re-bind database engine for isolated test db
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import apps.api.database as db_mod

    db_mod.engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    db_mod.SessionLocal = sessionmaker(
        bind=db_mod.engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    init_db()

    app = create_app()
    with TestClient(app) as tc:
        yield tc
    get_settings.cache_clear()


def test_ssrf_and_encryption_primitives() -> None:
    with pytest.raises(SSRFBlockedError):
        validate_safe_outbound_url("http://127.0.0.1:8080/internal")
    with pytest.raises(SSRFBlockedError):
        validate_safe_outbound_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(SSRFBlockedError):
        validate_safe_outbound_url("file:///etc/passwd")

    cipher = encrypt_secret("ghp_example_secret_value")
    assert "ghp_example_secret_value" not in cipher
    assert decrypt_secret(cipher) == "ghp_example_secret_value"


def test_full_scan_lifecycle_rbac_and_ai_gates(client: TestClient) -> None:
    # 1. Register admin user in Tenant A
    reg_a = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin@shadex.test",
            "username": "admin_a",
            "password": "StrongPassword123!",
            "tenant_name": "Tenant Alpha",
        },
    )
    assert reg_a.status_code == 201
    token_a = reg_a.json()["access_token"]
    assert reg_a.json()["user"]["role"] == "admin"
    headers_a = {"Authorization": f"Bearer {token_a}"}

    # 2. Register second user in Tenant A (should default to 'developer')
    reg_dev = client.post(
        "/api/v1/auth/register",
        json={
            "email": "dev@shadex.test",
            "username": "dev_a",
            "password": "StrongPassword123!",
            "tenant_name": "Tenant Alpha",
        },
    )
    assert reg_dev.status_code == 201
    assert reg_dev.json()["user"]["role"] == "developer"
    headers_dev = {"Authorization": f"Bearer {reg_dev.json()['access_token']}"}

    # Developer cannot view audit logs (RBAC check)
    assert client.get("/api/v1/audit-logs", headers=headers_dev).status_code == 403

    # 3. Path traversal / unauthorized root blocked when registering repo
    bad_repo = client.post(
        "/api/v1/repositories",
        headers=headers_a,
        json={"name": "escape", "source_type": "local", "location": "C:\\Windows\\System32", "authorized": True},
    )
    assert bad_repo.status_code == 400

    # SSRF URL blocked on git repository
    ssrf_repo = client.post(
        "/api/v1/repositories",
        headers=headers_a,
        json={"name": "ssrf", "source_type": "git", "location": "http://127.0.0.1:9000/repo.git", "authorized": True},
    )
    assert ssrf_repo.status_code == 400

    # 4. Register authorized sample workspace and trigger scan
    repo_resp = client.post(
        "/api/v1/repositories",
        headers=headers_a,
        json={
            "name": "vulnerable-sample",
            "source_type": "local",
            "location": str(Path("examples/vulnerable-sample").resolve()),
            "authorized": True,
        },
    )
    assert repo_resp.status_code == 201
    repo_id = repo_resp.json()["id"]

    scan_resp = client.post("/api/v1/scans", headers=headers_a, json={"repository_id": repo_id})
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    assert scan_data["status"] == "completed"
    assert scan_data["summary_counts"]["total"] >= 10
    scan_id = scan_data["id"]

    # 5. Tenant isolation: register Tenant B and ensure it cannot see Tenant A's scan
    reg_b = client.post(
        "/api/v1/auth/register",
        json={
            "email": "lead@beta.test",
            "username": "lead_b",
            "password": "StrongPassword123!",
            "tenant_name": "Tenant Beta",
        },
    )
    headers_b = {"Authorization": f"Bearer {reg_b.json()['access_token']}"}
    assert client.get(f"/api/v1/scans/{scan_id}", headers=headers_b).status_code == 404

    # 6. Findings triage + AI analysis guardrails + human approval
    findings = client.get("/api/v1/findings", headers=headers_a).json()["items"]
    assert len(findings) >= 10
    first_id = findings[0]["id"]

    triage = client.patch(f"/api/v1/findings/{first_id}", headers=headers_a, json={"status": "triaged"})
    assert triage.status_code == 200
    assert triage.json()["status"] == "triaged"

    # Cloud AI blocked when allow_remote_ai is False
    cloud_blocked = client.post(
        "/api/v1/ai/analyze",
        headers=headers_a,
        json={"finding_id": first_id, "provider": "cloud"},
    )
    assert cloud_blocked.status_code == 403

    # Local deterministic/auto AI produces pending_approval patch
    ai_ok = client.post(
        "/api/v1/ai/analyze",
        headers=headers_a,
        json={"finding_id": first_id, "provider": "local"},
    )
    assert ai_ok.status_code == 201
    rem_id = ai_ok.json()["id"]
    assert ai_ok.json()["approval_status"] == "pending_approval"

    approved = client.post(
        f"/api/v1/ai/remediations/{rem_id}/decision",
        headers=headers_a,
        json={"decision": "approved"},
    )
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "approved"

    # 7. Exports (SARIF, PDF) and SBOM download
    sarif_resp = client.get(f"/api/v1/reports/export?scan_id={scan_id}&format=sarif", headers=headers_a)
    assert sarif_resp.status_code == 200
    assert sarif_resp.json()["version"] == "2.1.0"

    pdf_resp = client.get(f"/api/v1/reports/export?scan_id={scan_id}&format=pdf", headers=headers_a)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-1.4")

    sboms = client.get("/api/v1/sboms", headers=headers_a).json()["items"]
    assert len(sboms) == 2
    sbom_dl = client.get(f"/api/v1/sboms/{sboms[0]['id']}/download", headers=headers_a)
    assert sbom_dl.status_code == 200

    # 8. Audit logs recorded
    audits = client.get("/api/v1/audit-logs", headers=headers_a).json()["items"]
    assert len(audits) >= 4
