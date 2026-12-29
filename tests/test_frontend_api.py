"""Unit, functional, and security tests for Lighthouse Vault backend API & decoupled frontend."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backup_core.alerts import _is_safe_webhook_url, log_event, log_file_path
from backup_core.api.app import _is_safe_relative_redirect, create_app
from backup_core.api.rbac import SESSION_COOKIE_NAME, SessionUser, issue_session_token
from backup_core.config import AppSettings, SamlConfig, validate_identifier, validate_production_settings


def _build_test_env(tmp_path: Path) -> tuple[TestClient, AppSettings]:
    config_dir = tmp_path / "config"
    shards_dir = config_dir / "shards"
    shards_dir.mkdir(parents=True)
    (shards_dir / "shard-01.yaml").write_text(
        "\n".join(
            [
                "shard_id: shard-01",
                "backend: s3",
                "bucket: test-immutable-bucket",
                "prefix: shard-01",
                "region: us-east-1",
                "retention_mode: COMPLIANCE",
                "retention_days: 7",
                "kopia_config_path: /tmp/kopia-test.config",
            ]
        ),
        encoding="utf-8",
    )
    (shards_dir / "shard-01.example.yaml").write_text(
        "shard_id: example-ignored\nbackend: s3\nkopia_config_path: /tmp/x.config\n",
        encoding="utf-8",
    )

    restore_root = tmp_path / "restores"
    restore_root.mkdir(parents=True)

    settings = AppSettings(
        state_dir=tmp_path / "state",
        backups_dir=tmp_path / "backups",
        config_dir=config_dir,
        templates_dir=tmp_path / "templates",
        db_path=tmp_path / "state" / "catalog.db",
        age_key_path=tmp_path / "state" / "age.key",
        session_secret="unit-test-secret-key-with-plenty-of-length-1234",
        restore_allowed_roots=[restore_root],
    )
    saml_cfg = SamlConfig(
        idp_metadata_url="http://127.0.0.1:9999/metadata.xml",
        sp_entity_id="https://lighthouse-vault.test/saml/metadata",
        acs_url="http://127.0.0.1:8000/saml/acs",
    )
    app = create_app(settings=settings, saml_config=saml_cfg)
    catalog = app.state.catalog

    catalog.upsert_host_pending(
        host_id="web-01",
        address="10.0.0.11",
        ssh_port=22,
        group_id="prod",
        shard_id="shard-01",
        allowed_roots=["/srv/app"],
        config_enc_path=str(tmp_path / "web-01.enc.yaml"),
    )
    catalog.mark_host_active(
        host_id="web-01",
        hostname="web-01",
        os_info="Ubuntu 24.04",
        rsync_version="3.2.8",
        db_clients="none",
        allowed_roots=["/srv/app"],
        host_key_fingerprint="SHA256:test",
    )
    catalog.record_backup(
        backup_id="web-01-b1",
        host_id="web-01",
        shard_id="shard-01",
        local_snapshot_id="snap-1",
        local_snapshot_path=str(tmp_path / "backups" / "web-01" / "snap-1"),
        kopia_snapshot_id="kopia-snap-1",
        status="LOCAL_AND_CLOUD",
        size_bytes=2048,
        started_at="2026-12-28T20:00:00Z",
        finished_at="2026-12-28T20:01:00Z",
    )
    catalog.record_backup(
        backup_id="web-01-b2",
        host_id="web-01",
        shard_id="shard-01",
        local_snapshot_id="snap-2",
        local_snapshot_path=str(tmp_path / "backups" / "web-01" / "snap-2"),
        kopia_snapshot_id="kopia-snap-2",
        status="LOCAL_AND_CLOUD",
        size_bytes=4096,
        started_at="2026-12-28T21:00:00Z",
        finished_at="2026-12-28T21:01:00Z",
    )
    log_event(
        settings,
        level="INFO",
        event="BACKUP_COMPLETED",
        message="Snapshot replicated to Kopia",
        host_id="web-01",
        backup_id="web-01-b2",
    )

    return TestClient(app), settings


def _auth_cookies(settings: AppSettings, role: str) -> dict[str, str]:
    token = issue_session_token(
        settings,
        SessionUser(upn=f"{role}@test.local", oid=f"oid-{role}", role=role),
    )
    return {SESSION_COOKIE_NAME: token}


def test_backend_is_headless_and_frontend_is_clean(tmp_path: Path) -> None:
    client, _ = _build_test_env(tmp_path)

    assert client.get("/").status_code == 404
    assert client.get("/dashboard").status_code == 404
    assert client.get("/static/styles.css").status_code == 404
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "no-referrer"

    repo_root = Path(__file__).resolve().parent.parent
    fe_dir = repo_root / "frontend"
    if fe_dir.is_dir():
        assert (fe_dir / "Dockerfile").is_file()
        assert (fe_dir / "nginx.conf.template").is_file()

        index_html = (fe_dir / "index.html").read_text(encoding="utf-8")
        auth_section = index_html.split('id="auth-gate"', 1)[1].split("</main>", 1)[0]
        assert "LIGHTHOUSE VAULT" in auth_section
        assert ("Iniciar sesión" in auth_section) or ("Sign In" in auth_section)
        for forbidden in ("VIEWER", "OPERATOR", "SECURITY_ADMIN", "/saml/metadata", "Kopia", "SOPS", "BACKUP-CORE"):
            assert forbidden.lower() not in auth_section.lower(), f"Forbidden disclosure on login screen: {forbidden}"


def test_me_and_logout_flow(tmp_path: Path) -> None:
    client, settings = _build_test_env(tmp_path)
    catalog = client.app.state.catalog  # type: ignore[attr-defined]

    unauth = client.get("/api/me")
    assert unauth.status_code == 401
    assert unauth.headers["cache-control"] == "no-store"

    for role in ("viewer", "operator", "security_admin"):
        resp = client.get("/api/me", cookies=_auth_cookies(settings, role))
        assert resp.status_code == 200
        assert resp.json() == {
            "upn": f"{role}@test.local",
            "oid": f"oid-{role}",
            "role": role,
        }

    logout_resp = client.post("/api/logout", cookies=_auth_cookies(settings, "operator"))
    assert logout_resp.status_code == 200
    assert logout_resp.json() == {"logged_out": True}
    assert SESSION_COOKIE_NAME in logout_resp.headers.get("set-cookie", "")
    assert any(e["action"] == "LOGOUT" for e in catalog.list_audit())


def test_viewer_fleet_logs_and_shards_endpoints(tmp_path: Path) -> None:
    client, settings = _build_test_env(tmp_path)
    cookies = _auth_cookies(settings, "viewer")

    assert client.get("/api/health/fleet?skip_ssh=true").status_code == 401
    assert client.get("/api/logs").status_code == 401
    assert client.get("/api/shards").status_code == 401

    fleet = client.get("/api/health/fleet?skip_ssh=true", cookies=cookies)
    assert fleet.status_code == 200
    body = fleet.json()
    assert body["total_hosts"] == 1
    assert body["total_backed_up_bytes"] == 6144
    assert body["hosts"][0]["host_id"] == "web-01"

    probe = client.post("/api/hosts/web-01/probe?skip_ssh=true", cookies=cookies)
    assert probe.status_code == 200
    assert probe.json()["host_id"] == "web-01"
    assert client.post("/api/hosts/missing/probe?skip_ssh=true", cookies=cookies).status_code == 404

    logs = client.get("/api/logs?limit=10", cookies=cookies)
    assert logs.status_code == 200
    assert logs.json()["entries"][0]["event"] == "BACKUP_COMPLETED"

    shards = client.get("/api/shards", cookies=cookies)
    assert shards.status_code == 200
    shard_list = shards.json()["shards"]
    assert len(shard_list) == 1
    assert shard_list[0]["shard_id"] == "shard-01"
    assert shard_list[0]["bucket"] == "test-immutable-bucket"


def test_rbac_enforcement_for_backup_prune_and_audit(tmp_path: Path) -> None:
    client, settings = _build_test_env(tmp_path)
    catalog = client.app.state.catalog  # type: ignore[attr-defined]

    viewer_cookies = _auth_cookies(settings, "viewer")
    op_cookies = _auth_cookies(settings, "operator")
    admin_cookies = _auth_cookies(settings, "security_admin")

    assert client.post("/api/hosts/web-01/backup", cookies=viewer_cookies).status_code == 403
    assert client.post("/api/hosts/web-01/prune", json={"keep_last": 1}, cookies=viewer_cookies).status_code == 403

    denied_actions = [e["result"] for e in catalog.list_audit()]
    assert denied_actions.count("DENIED_RBAC") == 2

    prune_resp = client.post("/api/hosts/web-01/prune", json={"keep_last": 1}, cookies=op_cookies)
    assert prune_resp.status_code == 200
    assert prune_resp.json()["pruned_to_cloud_only"] == ["web-01-b1"]
    assert client.get("/api/backups?host_id=web-01", cookies=op_cookies).json()["backups"][1]["status"] == "CLOUD_ONLY"

    assert client.get("/api/audit", cookies=op_cookies).status_code == 403
    audit_resp = client.get("/api/audit", cookies=admin_cookies)
    assert audit_resp.status_code == 200
    assert any(e["action"] == "PRUNE_LOCAL" for e in audit_resp.json()["entries"])


def test_security_controls(tmp_path: Path) -> None:
    client, settings = _build_test_env(tmp_path)
    op_cookies = _auth_cookies(settings, "operator")
    viewer_cookies = _auth_cookies(settings, "viewer")

    # 1. Production settings validation rejects default secret / short secret / insecure cookie
    with pytest.raises(ValueError):
        validate_production_settings(AppSettings(environment="production"))
    with pytest.raises(ValueError):
        validate_production_settings(
            AppSettings(environment="production", session_secret="too-short", cookie_secure=True)
        )
    with pytest.raises(ValueError):
        validate_production_settings(
            AppSettings(
                environment="production",
                session_secret="a" * 40,
                cookie_secure=False,
            )
        )
    validate_production_settings(
        AppSettings(environment="production", session_secret="a" * 40, cookie_secure=True)
    )

    # 2. CSRF Origin validation rejects cross-origin writes, allows same-origin
    bad_csrf = client.post(
        "/api/logout",
        cookies=op_cookies,
        headers={"Origin": "https://evil.example"},
    )
    assert bad_csrf.status_code == 403

    good_csrf = client.post(
        "/api/logout",
        cookies=op_cookies,
        headers={"Origin": "http://testserver"},
    )
    assert good_csrf.status_code == 200

    # 3. Restore path traversal and arbitrary out_dir blocked
    assert client.post(
        "/api/backups/web-01-b2/fetch",
        json={"subpath": "../../etc/shadow", "out_dir": str(settings.restore_allowed_roots[0] / "ok")},
        cookies=op_cookies,
    ).status_code == 400
    assert client.post(
        "/api/backups/web-01-b2/fetch",
        json={"subpath": "files/srv/app/a.txt", "out_dir": "/etc/cron.d"},
        cookies=op_cookies,
    ).status_code == 400

    # 4. Identifier validation blocks traversal and option injection
    for bad_id in ("../etc", "--help", "host;id", ""):
        with pytest.raises(ValueError):
            validate_identifier(bad_id, "host_id")
    assert client.post("/api/hosts/--flag/probe?skip_ssh=true", cookies=viewer_cookies).status_code == 400
    assert client.post("/api/hosts/bad$id/backup", cookies=op_cookies).status_code == 400

    # 5. Open-redirect validation on RelayState / return_to
    assert _is_safe_relative_redirect("/") is True
    assert _is_safe_relative_redirect("/api/hosts") is True
    assert _is_safe_relative_redirect("//evil.example") is False
    assert _is_safe_relative_redirect("https://evil.example") is False
    assert _is_safe_relative_redirect("/\\evil.example") is False
    assert _is_safe_relative_redirect("/ok\r\nSet-Cookie:x=1") is False

    # 6. Webhook URL validation blocks non-HTTPS remote URLs and file://
    assert _is_safe_webhook_url("https://hooks.slack.com/services/T0/B0/XX") is True
    assert _is_safe_webhook_url("http://127.0.0.1:9000/alert") is True
    assert _is_safe_webhook_url("file:///etc/passwd") is False
    assert _is_safe_webhook_url("http://169.254.169.254/latest/meta-data/") is False

    # 7. Query parameter bounds enforced
    assert client.get("/api/logs?limit=9999", cookies=viewer_cookies).status_code == 422
    assert client.get("/api/health/fleet?max_age_hours=-5", cookies=viewer_cookies).status_code == 422

    # 8. Structured log file mode is restricted (0600)
    log_mode = stat.S_IMODE(log_file_path(settings).stat().st_mode)
    assert log_mode == 0o600
