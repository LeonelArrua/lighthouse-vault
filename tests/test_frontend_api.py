"""Unit, functional, and security tests for Lighthouse Vault backend API & decoupled frontend."""

from __future__ import annotations

import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backup_core.alerts import _is_safe_webhook_url, log_event, log_file_path
from backup_core.api.app import _is_safe_relative_redirect, create_app
from backup_core.api.rbac import SESSION_COOKIE_NAME, SessionUser, issue_session_token
from backup_core.api.saml import prepare_saml_request
from backup_core.cloudwatch_metrics import clear_s3_metrics_cache, fetch_s3_bucket_metrics
from backup_core.config import (
    AppSettings,
    SamlConfig,
    ShardConfig,
    validate_identifier,
    validate_production_settings,
)
from backup_core.kopia_driver import KopiaDriver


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
                "storage_class: GLACIER_IR",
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
        paths=["/srv/app/uploads"],
        excludes=["*.tmp"],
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


def _wait_for_job(client: TestClient, job_id: str, cookies: dict[str, str], timeout_s: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/jobs/{job_id}", cookies=cookies)
        assert resp.status_code == 200
        body = resp.json()
        if body["status"] in ("SUCCEEDED", "FAILED"):
            return body
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for job {job_id}")


def test_hosts_list_reads_targets_from_sqlite_without_sops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, settings = _build_test_env(tmp_path)

    def _fail_decrypt(*_args, **_kwargs):
        raise AssertionError("GET /api/hosts must not decrypt SOPS files when targets exist in SQLite")

    monkeypatch.setattr("backup_core.api.app.decrypt_host_config", _fail_decrypt)
    assert not settings.age_key_path.exists()

    resp = client.get("/api/hosts", cookies=_auth_cookies(settings, "viewer"))
    assert resp.status_code == 200
    hosts = resp.json()["hosts"]
    assert len(hosts) == 1
    assert hosts[0]["paths"] == ["/srv/app/uploads"]
    assert hosts[0]["excludes"] == ["*.tmp"]


def test_prepare_saml_request_honors_forwarded_headers() -> None:
    class _FakeURL:
        scheme = "http"
        netloc = "172.28.0.10:8000"
        path = "/saml/acs"

    class _FakeRequest:
        headers = {
            "host": "172.28.0.10:8000",
            "x-forwarded-proto": "https, http",
            "x-forwarded-host": "vault.example.gob.ar",
        }
        url = _FakeURL()
        query_params: dict[str, str] = {}

    req_dict = prepare_saml_request(_FakeRequest(), form_data={"SAMLResponse": "abc"})  # type: ignore[arg-type]
    assert req_dict["https"] == "on"
    assert req_dict["http_host"] == "vault.example.gob.ar"
    assert req_dict["server_port"] == 443
    assert req_dict["script_name"] == "/saml/acs"
    assert req_dict["post_data"] == {"SAMLResponse": "abc"}


def test_async_jobs_lifecycle_for_backup_fetch_and_maintenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, settings = _build_test_env(tmp_path)
    op_cookies = _auth_cookies(settings, "operator")
    admin_cookies = _auth_cookies(settings, "security_admin")
    viewer_cookies = _auth_cookies(settings, "viewer")

    monkeypatch.setattr(
        "backup_core.api.app.execute_host_backup",
        lambda _cfg, _cat, host_id: {
            "backup_id": f"{host_id}-fake",
            "host_id": host_id,
            "status": "LOCAL_AND_CLOUD",
            "size_bytes": 1024,
        },
    )
    monkeypatch.setattr(
        "backup_core.api.app.fetch_backup_subpath",
        lambda _cfg, _cat, _bid, sub, out_dir: ("LOCAL", out_dir / Path(sub).name),
    )
    monkeypatch.setattr(
        "backup_core.api.app.KopiaDriver.run_maintenance",
        lambda _self, _shard: "maintenance ok",
    )

    b_resp = client.post("/api/hosts/web-01/backup", cookies=op_cookies)
    assert b_resp.status_code == 202
    b_job_id = b_resp.json()["job_id"]
    b_job = _wait_for_job(client, b_job_id, viewer_cookies)
    assert b_job["status"] == "SUCCEEDED"
    assert b_job["result"]["backup_id"] == "web-01-fake"

    f_resp = client.post(
        "/api/backups/web-01-b2/fetch",
        json={"subpath": "files/srv/app/a.txt", "out_dir": str(settings.restore_allowed_roots[0] / "out")},
        cookies=op_cookies,
    )
    assert f_resp.status_code == 202
    f_job = _wait_for_job(client, f_resp.json()["job_id"], viewer_cookies)
    assert f_job["status"] == "SUCCEEDED"
    assert f_job["result"]["source"] == "LOCAL"

    m_resp = client.post("/api/shards/shard-01/maintenance", cookies=admin_cookies)
    assert m_resp.status_code == 202
    m_job = _wait_for_job(client, m_resp.json()["job_id"], viewer_cookies)
    assert m_job["status"] == "SUCCEEDED"
    assert m_job["result"]["status"] == "OK"

    jobs_resp = client.get("/api/jobs?limit=10", cookies=viewer_cookies)
    assert jobs_resp.status_code == 200
    assert {j["kind"] for j in jobs_resp.json()["jobs"]} == {"BACKUP", "FETCH", "MAINTENANCE"}
    assert client.get("/api/jobs/job-missing", cookies=viewer_cookies).status_code == 404


def test_kopia_driver_init_shard_and_override_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def _fake_run(self, shard, args, *, password=None):
        calls.append(list(args))
        return subprocess.CompletedProcess(args=args, returncode=0, stdout='{"id":"snap-123"}', stderr="")

    monkeypatch.setattr(KopiaDriver, "_run", _fake_run)
    shard = ShardConfig(
        shard_id="shard-01",
        backend="s3",
        bucket="immutable-test",
        region="us-east-1",
        retention_mode="COMPLIANCE",
        retention_days=30,
        compression="zstd",
        keep_daily=30,
        keep_weekly=8,
        keep_monthly=12,
        kopia_config_path=tmp_path / "kopia.config",
    )

    driver = KopiaDriver()
    driver.init_shard(shard, "secret-pass")
    assert calls[0][:2] == ["repository", "create"]
    assert ["maintenance", "set", "--extend-object-locks=true"] in calls
    assert [
        "policy",
        "set",
        "--global",
        "--compression",
        "zstd",
        "--keep-daily",
        "30",
        "--keep-weekly",
        "8",
        "--keep-monthly",
        "12",
    ] in calls

    calls.clear()
    snap_id = driver.create_snapshot(
        shard,
        tmp_path,
        tags={"host_id": "web-01"},
        override_source="backup-core@web-01:/",
    )
    assert snap_id == "snap-123"
    assert "--override-source" in calls[0]
    assert "backup-core@web-01:/" in calls[0]

    calls.clear()
    driver.pin_snapshot(shard, "snap-123", "incidente-2026-01")
    driver.unpin_snapshot(shard, "snap-123", "incidente-2026-01")
    assert calls[0] == ["snapshot", "pin", "--add=incidente-2026-01", "snap-123"]
    assert calls[1] == ["snapshot", "pin", "--remove=incidente-2026-01", "snap-123"]


def test_shards_storage_class_pinning_and_manual_backup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, settings = _build_test_env(tmp_path)
    (settings.config_dir / "shards" / "shard-incidentes.yaml").write_text(
        "\n".join(
            [
                "shard_id: shard-incidentes",
                "backend: s3",
                "bucket: test-incidents-bucket",
                "prefix: incidentes",
                "region: us-east-1",
                "storage_class: STANDARD",
                "retention_mode: null",
                "retention_days: 0",
                "kopia_config_path: /tmp/kopia-inc.config",
            ]
        ),
        encoding="utf-8",
    )

    viewer_cookies = _auth_cookies(settings, "viewer")
    op_cookies = _auth_cookies(settings, "operator")
    admin_cookies = _auth_cookies(settings, "security_admin")

    # 1. GET /api/shards exposes read-only storage_class and immutability status
    shards_resp = client.get("/api/shards", cookies=viewer_cookies)
    assert shards_resp.status_code == 200
    shards_by_id = {s["shard_id"]: s for s in shards_resp.json()["shards"]}
    assert shards_by_id["shard-01"]["storage_class"] == "GLACIER_IR"
    assert shards_by_id["shard-01"]["immutable"] is True
    assert shards_by_id["shard-incidentes"]["storage_class"] == "STANDARD"
    assert shards_by_id["shard-incidentes"]["immutable"] is False

    # 2. Pinning enforces RBAC, label validation, and protects from prune-local
    monkeypatch.setattr("backup_core.cli.KopiaDriver.pin_snapshot", lambda *_a, **_kw: None)
    monkeypatch.setattr("backup_core.cli.KopiaDriver.unpin_snapshot", lambda *_a, **_kw: None)

    assert client.post(
        "/api/backups/web-01-b2/pin",
        json={"reason": "incidente-01"},
        cookies=viewer_cookies,
    ).status_code == 403
    assert client.post(
        "/api/backups/web-01-b2/pin",
        json={"reason": "--bad label"},
        cookies=op_cookies,
    ).status_code == 400
    pin_resp = client.post(
        "/api/backups/web-01-b2/pin",
        json={"reason": "incidente-01"},
        cookies=op_cookies,
    )
    assert pin_resp.status_code == 200
    assert pin_resp.json()["pinned"] is True

    prune_resp = client.post("/api/hosts/web-01/prune", json={"keep_last": 0}, cookies=op_cookies)
    assert prune_resp.status_code == 200
    assert prune_resp.json()["skipped_pinned"] == 1
    assert prune_resp.json()["pruned_to_cloud_only"] == ["web-01-b1"]

    # 3. Unpinning requires security_admin
    assert client.delete("/api/backups/web-01-b2/pin", cookies=op_cookies).status_code == 403
    unpin_resp = client.delete("/api/backups/web-01-b2/pin", cookies=admin_cookies)
    assert unpin_resp.status_code == 200
    assert unpin_resp.json()["pinned"] is False

    # 4. Manual ad-hoc backup supports shard_override and pin_reason
    captured: dict[str, object] = {}

    def _fake_exec(_cfg, _cat, host_id, *, shard_override=None, pin_reason=None):
        captured["host_id"] = host_id
        captured["shard_override"] = shard_override
        captured["pin_reason"] = pin_reason
        return {
            "backup_id": "web-01-inc",
            "host_id": host_id,
            "shard_id": shard_override,
            "status": "LOCAL_AND_CLOUD",
            "size_bytes": 512,
            "pinned": True,
            "pin_reason": pin_reason,
        }

    monkeypatch.setattr("backup_core.api.app.execute_host_backup", _fake_exec)

    assert client.post(
        "/api/hosts/web-01/backup",
        json={"shard_id": "missing-shard"},
        cookies=op_cookies,
    ).status_code == 404
    assert client.post(
        "/api/hosts/web-01/backup",
        json={"shard_id": "shard-incidentes", "pin_reason": "bad reason!"},
        cookies=op_cookies,
    ).status_code == 400

    inc_resp = client.post(
        "/api/hosts/web-01/backup",
        json={"shard_id": "shard-incidentes", "pin_reason": "incidente-01"},
        cookies=op_cookies,
    )
    assert inc_resp.status_code == 202
    inc_job = _wait_for_job(client, inc_resp.json()["job_id"], viewer_cookies)
    assert inc_job["status"] == "SUCCEEDED"
    assert captured == {
        "host_id": "web-01",
        "shard_override": "shard-incidentes",
        "pin_reason": "incidente-01",
    }


def test_cloudwatch_s3_metrics_cache_and_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clear_s3_metrics_cache()
    client, settings = _build_test_env(tmp_path)
    viewer_cookies = _auth_cookies(settings, "viewer")

    # 1. Disabled by default -> no AWS calls
    resp = client.get("/api/shards", cookies=viewer_cookies)
    assert resp.status_code == 200
    m_disabled = resp.json()["shards"][0]["s3_metrics"]
    assert m_disabled["available"] is False
    assert m_disabled["reason"] == "disabled"

    # 2. Custom endpoint (e.g. RustFS lab) is skipped even when enabled
    enabled_settings = settings.model_copy(update={"cloudwatch_s3_metrics_enabled": True})
    custom_shard = ShardConfig(
        shard_id="lab",
        backend="s3",
        bucket="lab-bucket",
        region="us-east-1",
        endpoint="172.28.0.40:9000",
        kopia_config_path=tmp_path / "lab.config",
    )
    m_custom = fetch_s3_bucket_metrics(custom_shard, enabled_settings)
    assert m_custom["available"] is False
    assert m_custom["reason"] == "custom_endpoint"

    # 3. Real AWS S3 metrics fetch, latest datapoint selection, multi-StorageType sum, and TTL cache
    class _FakeCWClient:
        def __init__(self) -> None:
            self.calls = 0

        def list_metrics(self, **_kwargs):
            self.calls += 1
            return {
                "Metrics": [
                    {"Dimensions": [{"Name": "BucketName", "Value": "test-immutable-bucket"}, {"Name": "StorageType", "Value": "GlacierInstantRetrievalStorage"}]},
                    {"Dimensions": [{"Name": "BucketName", "Value": "test-immutable-bucket"}, {"Name": "StorageType", "Value": "StandardStorage"}]},
                ]
            }

        def get_metric_statistics(self, *, MetricName, Dimensions, **_kwargs):
            self.calls += 1
            stype = next(d["Value"] for d in Dimensions if d["Name"] == "StorageType")
            t_old = datetime(2026, 12, 27, 0, 0, tzinfo=timezone.utc)
            t_new = datetime(2026, 12, 28, 0, 0, tzinfo=timezone.utc)
            if MetricName == "BucketSizeBytes" and stype == "GlacierInstantRetrievalStorage":
                return {"Datapoints": [{"Timestamp": t_old, "Average": 100.0}, {"Timestamp": t_new, "Average": 2048.0}]}
            if MetricName == "BucketSizeBytes" and stype == "StandardStorage":
                return {"Datapoints": [{"Timestamp": t_new, "Average": 1024.0}]}
            if MetricName == "NumberOfObjects":
                return {"Datapoints": [{"Timestamp": t_old, "Average": 10.0}, {"Timestamp": t_new, "Average": 42.0}]}
            return {"Datapoints": []}

    fake_cw = _FakeCWClient()
    aws_shard = ShardConfig(
        shard_id="shard-01",
        backend="s3",
        bucket="test-immutable-bucket",
        region="us-east-1",
        storage_class="GLACIER_IR",
        kopia_config_path=tmp_path / "cw.config",
    )

    m1 = fetch_s3_bucket_metrics(aws_shard, enabled_settings, cw_client=fake_cw)
    assert m1["available"] is True
    assert m1["cached"] is False
    assert m1["size_bytes"] == 3072
    assert m1["object_count"] == 42
    assert m1["storage_breakdown"] == {
        "GlacierInstantRetrievalStorage": 2048,
        "StandardStorage": 1024,
    }
    calls_after_first = fake_cw.calls

    # Cache hit performs zero extra calls
    m2 = fetch_s3_bucket_metrics(aws_shard, enabled_settings, cw_client=fake_cw)
    assert m2["cached"] is True
    assert fake_cw.calls == calls_after_first

    # force_refresh bypasses cache
    m3 = fetch_s3_bucket_metrics(aws_shard, enabled_settings, force_refresh=True, cw_client=fake_cw)
    assert m3["cached"] is False
    assert fake_cw.calls > calls_after_first

    # 4. Graceful degradation when CloudWatch raises
    clear_s3_metrics_cache()

    def _boom_client(*_args, **_kwargs):
        raise RuntimeError("AccessDenied")

    monkeypatch.setattr("backup_core.cloudwatch_metrics.boto3.client", _boom_client)
    enabled_app = create_app(
        settings=enabled_settings,
        saml_config=client.app.state.saml_config,  # type: ignore[attr-defined]
    )
    enabled_client = TestClient(enabled_app)
    err_resp = enabled_client.get("/api/shards?refresh_metrics=true", cookies=viewer_cookies)
    assert err_resp.status_code == 200
    m_err = err_resp.json()["shards"][0]["s3_metrics"]
    assert m_err["available"] is False
    assert m_err["reason"] == "cloudwatch_error"
    clear_s3_metrics_cache()
