"""End-to-end verification suite covering Scenarios 0 through 9."""

from __future__ import annotations

import asyncio
import hashlib
import html
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import boto3
import httpx
import pytest
import uvicorn
from botocore.exceptions import ClientError

from backup_core.api.app import create_app
from backup_core.catalog import CatalogDB
from backup_core.cli import execute_host_backup, fetch_backup_subpath
from backup_core.config import AppSettings, load_saml_config, load_shard_config
from backup_core.kopia_driver import KopiaDriver
from backup_core.local_store import build_local_store
from backup_core.scheduler import BackupScheduler
from backup_core.secrets import decrypt_host_config, ephemeral_ssh_key
from backup_core.verifier import known_hosts_path, verify_host

LAB_KOPIA_PASSWORD = os.environ.get("E2E_KOPIA_PASSWORD", "lab-kopia-escrow-password-01")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _max_overlap(intervals: list[tuple[float, float]]) -> int:
    events: list[tuple[float, int]] = []
    for start, end in intervals:
        events.append((start, 1))
        events.append((end, -1))
    events.sort(key=lambda x: (x[0], x[1]))
    cur = 0
    best = 0
    for _, delta in events:
        cur += delta
        if cur > best:
            best = cur
    return best


def _wait_api_job(client: httpx.Client, job_id: str, timeout_s: float = 120.0) -> dict[str, object]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = client.get(f"/api/jobs/{job_id}")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        if body["status"] == "SUCCEEDED":
            return body
        if body["status"] == "FAILED":
            raise AssertionError(f"Job {job_id} failed: {body}")
        time.sleep(0.25)
    raise AssertionError(f"Timed out waiting for job {job_id}")


def _saml_login_client(base_url: str, user_upn: str) -> tuple[httpx.Client, dict[str, object]]:
    client = httpx.Client(base_url=base_url, follow_redirects=False, timeout=15.0)
    login_resp = client.get("/saml/login")
    assert login_resp.status_code == 302
    idp_redirect = login_resp.headers["location"]

    sep = "&" if "?" in idp_redirect else "?"
    idp_resp = httpx.get(f"{idp_redirect}{sep}user={user_upn}", timeout=15.0)
    assert idp_resp.status_code == 200

    saml_match = re.search(r'name="SAMLResponse"\s+value="([^"]+)"', idp_resp.text)
    relay_match = re.search(r'name="RelayState"\s+value="([^"]*)"', idp_resp.text)
    assert saml_match is not None, "IdP did not return SAMLResponse form"

    saml_response = html.unescape(saml_match.group(1))
    relay_state = html.unescape(relay_match.group(1)) if relay_match else ""

    acs_resp = client.post(
        "/saml/acs",
        data={"SAMLResponse": saml_response, "RelayState": relay_state},
    )
    assert acs_resp.status_code == 200, acs_resp.text
    return client, acs_resp.json()


def test_scenario_0_shellcheck() -> None:
    settings = AppSettings()
    targets = [
        str(settings.templates_dir / "remote" / "dispatch.sh"),
        str(settings.templates_dir / "remote" / "ro-rsync.sh"),
    ]
    onboard_scripts = sorted(str(p) for p in (settings.state_dir / "onboarding").glob("onboard-*.sh"))
    assert onboard_scripts, "Expected rendered onboarding scripts"
    proc = subprocess.run(
        ["shellcheck", "-s", "sh", *targets, *onboard_scripts],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"ShellCheck failed:\n{proc.stdout}\n{proc.stderr}"


def test_scenario_1_least_privilege_and_0600() -> None:
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)

    for host_id in ("target-app", "target-db", "target-legacy"):
        res = verify_host(settings, catalog, host_id)
        assert all(res.negative_tests_passed.values()), res.negative_tests_passed
        row = catalog.get_host(host_id)
        assert row is not None and row["status"] == "ACTIVE"

    clean_backup_id = os.environ.get("E2E_CLEAN_APP_BACKUP_ID")
    if not clean_backup_id:
        pytest.skip("Run via tests/run_e2e.sh to validate clean backup capture before ransomware")

    with tempfile.TemporaryDirectory() as tmp:
        source, dest = fetch_backup_subpath(
            settings,
            catalog,
            clean_backup_id,
            "files/srv/app/uploads/root-only.secret",
            Path(tmp),
        )
        assert source == "LOCAL"
        assert "APP_INTERNAL_SECRET=lab-app-0600-fixture" in dest.read_text(encoding="utf-8")


def test_scenario_2_ransomware_local_recovery() -> None:
    clean_backup_id = os.environ.get("E2E_CLEAN_APP_BACKUP_ID")
    clean_sha = os.environ.get("E2E_CLEAN_FACTURA_SHA256")
    if not clean_backup_id or not clean_sha:
        pytest.skip("Run via tests/run_e2e.sh so target-app is mutated between Backup #1 and #2")

    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)

    infected_res = execute_host_backup(settings, catalog, "target-app")
    assert infected_res["status"] == "LOCAL_AND_CLOUD", infected_res

    with tempfile.TemporaryDirectory() as tmp:
        src_inf, dest_inf = fetch_backup_subpath(
            settings,
            catalog,
            str(infected_res["backup_id"]),
            "files/srv/app/uploads/factura-001.txt",
            Path(tmp) / "infected",
        )
        assert src_inf == "LOCAL"
        assert "ENCRYPTED_BY_RANSOMWARE" in dest_inf.read_text(encoding="utf-8")

        src_clean, dest_clean = fetch_backup_subpath(
            settings,
            catalog,
            clean_backup_id,
            "files/srv/app/uploads/factura-001.txt",
            Path(tmp) / "clean",
        )
        assert src_clean == "LOCAL"
        assert _sha256(dest_clean) == clean_sha


def test_scenario_3_cloud_only_transition_and_sql() -> None:
    clean_backup_id = os.environ.get("E2E_CLEAN_APP_BACKUP_ID")
    clean_sha = os.environ.get("E2E_CLEAN_FACTURA_SHA256")
    if not clean_backup_id or not clean_sha:
        pytest.skip("Run via tests/run_e2e.sh to validate clean target-app transition")

    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    store = build_local_store(settings)

    db_res = execute_host_backup(settings, catalog, "target-db")
    assert db_res["status"] == "LOCAL_AND_CLOUD", db_res
    db_backup_id = str(db_res["backup_id"])

    app_locals = catalog.list_local_backups_for_host("target-app")
    for row in app_locals[1:]:
        if row["local_snapshot_id"]:
            store.delete_snapshot("target-app", row["local_snapshot_id"])
        catalog.mark_backup_cloud_only(row["backup_id"])

    for row in catalog.list_local_backups_for_host("target-db"):
        if row["local_snapshot_id"]:
            store.delete_snapshot("target-db", row["local_snapshot_id"])
        catalog.mark_backup_cloud_only(row["backup_id"])

    clean_row = catalog.get_backup(clean_backup_id)
    db_row = catalog.get_backup(db_backup_id)
    assert clean_row is not None and clean_row["status"] == "CLOUD_ONLY"
    assert db_row is not None and db_row["status"] == "CLOUD_ONLY"

    with tempfile.TemporaryDirectory() as tmp:
        src_app, restored_app = fetch_backup_subpath(
            settings,
            catalog,
            clean_backup_id,
            "files/srv/app/uploads/factura-001.txt",
            Path(tmp) / "app",
        )
        assert src_app == "CLOUD"
        assert _sha256(restored_app) == clean_sha

        src_db, restored_sql = fetch_backup_subpath(
            settings,
            catalog,
            db_backup_id,
            "db/pg_erp_db.sql",
            Path(tmp) / "db",
        )
        assert src_db == "CLOUD"
        sql_text = restored_sql.read_text(encoding="utf-8")
        assert "CREATE TABLE public.invoices" in sql_text
        assert "PyME Norte SRL" in sql_text
        assert "12500.50" in sql_text


def test_scenario_4_s3_object_lock_and_iam() -> None:
    settings = AppSettings()
    shard_cfg = load_shard_config(settings, "shard-01")
    assert shard_cfg.backend == "s3", "shard-01 must use s3 backend"
    assert shard_cfg.bucket is not None

    endpoint_url = (
        f"https://{shard_cfg.endpoint.removeprefix('https://').removeprefix('http://')}"
        if shard_cfg.endpoint
        else None
    )
    verify_tls: str | bool = str(shard_cfg.ca_cert_path) if shard_cfg.ca_cert_path else True

    writer_s3 = boto3.client(
        "s3",
        endpoint_url=endpoint_url,
        region_name=shard_cfg.region,
        verify=verify_tls,
    )
    prefix = f"{shard_cfg.prefix.rstrip('/')}/" if shard_cfg.prefix else ""
    versions_resp = writer_s3.list_object_versions(Bucket=shard_cfg.bucket, Prefix=prefix)
    versions = versions_resp.get("Versions", [])
    assert versions, "Expected Kopia objects in S3 bucket"

    # Find a pack/blob object (not just ephemeral lock/session) and confirm COMPLIANCE Object Lock
    target_obj = next((v for v in versions if "/p" in v["Key"] or v["Key"].endswith("kopia.repository")), versions[0])
    ret = writer_s3.get_object_retention(
        Bucket=shard_cfg.bucket,
        Key=target_obj["Key"],
        VersionId=target_obj["VersionId"],
    )
    assert ret["Retention"]["Mode"] == "COMPLIANCE"

    # 1. Operational IAM user must receive AccessDenied when deleting an object version
    with pytest.raises(ClientError) as del_exc:
        writer_s3.delete_object(
            Bucket=shard_cfg.bucket,
            Key=target_obj["Key"],
            VersionId=target_obj["VersionId"],
        )
    assert del_exc.value.response["Error"]["Code"] in ("AccessDenied", "403")

    # 2. Operational IAM user must be denied BypassGovernanceRetention / put_object_retention shortening
    with pytest.raises(ClientError) as bypass_exc:
        writer_s3.put_object_retention(
            Bucket=shard_cfg.bucket,
            Key=target_obj["Key"],
            VersionId=target_obj["VersionId"],
            Retention={"Mode": "GOVERNANCE", "RetainUntilDate": "2020-01-01T00:00:00Z"},
            BypassGovernanceRetention=True,
        )
    assert bypass_exc.value.response["Error"]["Code"] in ("AccessDenied", "InvalidArgument")

    # 3. Even S3 root admin cannot delete a COMPLIANCE-locked object version
    if endpoint_url and "172.28.0.40" in endpoint_url:
        admin_s3 = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            region_name=shard_cfg.region,
            aws_access_key_id="lab-s3-admin",
            aws_secret_access_key="lab-s3-admin-secret-pass",
            verify=verify_tls,
        )
        with pytest.raises(ClientError) as admin_exc:
            admin_s3.delete_object(
                Bucket=shard_cfg.bucket,
                Key=target_obj["Key"],
                VersionId=target_obj["VersionId"],
            )
        assert admin_exc.value.response["Error"]["Code"] == "AccessDenied"

    # 4. Kopia full maintenance succeeds cleanly against S3 Object Lock
    driver = KopiaDriver()
    maint_out = driver.run_maintenance(shard_cfg)
    assert maint_out is not None

    # 5. Kopia snapshots for target-app share a single stable override-source
    snaps = driver.list_snapshots(shard_cfg)
    app_sources = {
        (s.get("source", {}).get("userName"), s.get("source", {}).get("host"), s.get("source", {}).get("path"))
        for s in snaps
        if s.get("source", {}).get("host") == "target-app"
    }
    assert app_sources == {("backup-core", "target-app", "/")}, app_sources


def test_scenario_5_legacy_alpine_without_python() -> None:
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)

    enc_path = Path(catalog.get_host("target-legacy")["config_enc_path"])  # type: ignore[index]
    legacy_cfg = decrypt_host_config(enc_path, settings.age_key_path)
    assert legacy_cfg.key_type == "rsa4096"

    res = execute_host_backup(settings, catalog, "target-legacy")
    assert res["status"] == "LOCAL_AND_CLOUD", res

    with tempfile.TemporaryDirectory() as tmp:
        src, dest = fetch_backup_subpath(
            settings,
            catalog,
            str(res["backup_id"]),
            "files/srv/legacy/root-only.dat",
            Path(tmp),
        )
        assert src == "LOCAL"
        assert dest.read_text(encoding="utf-8").strip() == "LEGACY_ROOT_ONLY_DATA"


def test_scenario_6_concurrency_limits() -> None:
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    scheduler = BackupScheduler(max_concurrent_jobs=2, max_per_group=1)

    def _run_with_pad(host_id: str) -> dict[str, object]:
        res = execute_host_backup(settings, catalog, host_id)
        time.sleep(0.35)
        return res

    jobs = [
        ("target-app", "hv-01", lambda: _run_with_pad("target-app")),
        ("target-db", "hv-01", lambda: _run_with_pad("target-db")),
        ("target-legacy", "hv-02", lambda: _run_with_pad("target-legacy")),
    ]
    outcomes = asyncio.run(scheduler.run_batch(jobs))
    assert all(o.error is None for o in outcomes), [o.error for o in outcomes]

    all_intervals = [(o.started_mono, o.finished_mono) for o in outcomes]
    hv01_intervals = [(o.started_mono, o.finished_mono) for o in outcomes if o.group_id == "hv-01"]
    assert _max_overlap(all_intervals) <= 2
    assert _max_overlap(hv01_intervals) <= 1


def test_scenario_8_entra_saml_rbac_and_audit() -> None:
    settings = AppSettings()
    saml_cfg = load_saml_config(settings)
    api_app = create_app(settings=settings, saml_config=saml_cfg)

    config = uvicorn.Config(api_app, host="127.0.0.1", port=8000, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        for _ in range(40):
            try:
                with socket.create_connection(("127.0.0.1", 8000), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)

        base_url = "http://127.0.0.1:8000"
        anon = httpx.Client(base_url=base_url, timeout=10.0)
        assert anon.get("/api/hosts").status_code == 401

        viewer_client, viewer_info = _saml_login_client(base_url, "viewer@lab.local")
        assert viewer_info["role"] == "viewer"
        hosts_resp = viewer_client.get("/api/hosts")
        assert hosts_resp.status_code == 200
        assert "ssh_private_key" not in hosts_resp.text
        assert "lab_backup_ro_pass" not in hosts_resp.text
        assert viewer_client.put(
            "/api/hosts/target-app/targets",
            json={"paths": ["/srv/app/uploads"]},
        ).status_code == 403
        assert viewer_client.get("/api/audit").status_code == 403

        op_client, op_info = _saml_login_client(base_url, "operator@lab.local")
        assert op_info["role"] == "operator"
        assert op_client.put(
            "/api/hosts/target-app/targets",
            json={"paths": ["/etc/shadow"]},
        ).status_code == 400
        upd_resp = op_client.put(
            "/api/hosts/target-app/targets",
            json={"paths": ["/srv/app/uploads", "/etc/nginx/sites-enabled"]},
        )
        assert upd_resp.status_code == 200

        backups_resp = op_client.get("/api/backups?host_id=target-legacy")
        assert backups_resp.status_code == 200
        latest_legacy_id = backups_resp.json()["backups"][0]["backup_id"]
        with tempfile.TemporaryDirectory() as tmp:
            fetch_resp = op_client.post(
                f"/api/backups/{latest_legacy_id}/fetch",
                json={"subpath": "files/srv/legacy/contabilidad-2019.csv", "out_dir": tmp},
            )
            assert fetch_resp.status_code == 202, fetch_resp.text
            fetch_job = _wait_api_job(op_client, str(fetch_resp.json()["job_id"]))
            assert fetch_job["status"] == "SUCCEEDED"

        assert op_client.post("/api/shards/shard-01/maintenance").status_code == 403
        assert op_client.get("/api/audit").status_code == 403

        admin_client, admin_info = _saml_login_client(base_url, "secadmin@lab.local")
        assert admin_info["role"] == "security_admin"
        maint_resp = admin_client.post("/api/shards/shard-01/maintenance")
        assert maint_resp.status_code == 202, maint_resp.text
        maint_job = _wait_api_job(admin_client, str(maint_resp.json()["job_id"]))
        assert maint_job["status"] == "SUCCEEDED"
        audit_resp = admin_client.get("/api/audit")
        assert audit_resp.status_code == 200
        entries = audit_resp.json()["entries"]
        upns = {e["actor_upn"] for e in entries}
        oids = {e["actor_oid"] for e in entries}
        assert {"viewer@lab.local", "operator@lab.local", "secadmin@lab.local"}.issubset(upns)
        assert {
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        }.issubset(oids)
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_scenario_9_adversarial_security() -> None:
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    app_row = catalog.get_host("target-app")
    assert app_row is not None
    enc_path = Path(app_row["config_enc_path"])
    cfg = decrypt_host_config(enc_path, settings.age_key_path)
    kh_path = known_hosts_path(settings, "target-app")

    # 1. Encrypted host configs on disk must not expose secrets in plaintext
    raw_enc = enc_path.read_text(encoding="utf-8")
    assert "BEGIN OPENSSH PRIVATE KEY" not in raw_enc
    assert "BEGIN RSA PRIVATE KEY" not in raw_enc
    db_raw = Path(catalog.get_host("target-db")["config_enc_path"]).read_text(encoding="utf-8")  # type: ignore[index]
    assert "lab_backup_ro_pass" not in db_raw

    # Decryption without age.key must fail
    with pytest.raises(FileNotFoundError):
        decrypt_host_config(enc_path, Path("/tmp/nonexistent-age.key"))

    # 2. Adversarial rsync flags, symlink-follow (-L), and path traversal must be denied
    with ephemeral_ssh_key(cfg.ssh_private_key) as key_path, tempfile.TemporaryDirectory() as tmp:
        ssh_str = (
            f"ssh -i {key_path} -p {cfg.ssh_port} -o BatchMode=yes "
            f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={kh_path}"
        )

        # -L (follow symlinks) rejected
        proc_l = subprocess.run(
            ["rsync", "-aL", "-e", ssh_str, f"backup-svc@{cfg.address}:/srv/app/uploads", tmp],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_l.returncode != 0

        # --remove-source-files rejected
        proc_rm = subprocess.run(
            ["rsync", "-a", "--remove-source-files", "-e", ssh_str, f"backup-svc@{cfg.address}:/srv/app/uploads", tmp],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_rm.returncode != 0

        # Path traversal rejected
        proc_trav = subprocess.run(
            ["rsync", "-a", "-e", ssh_str, f"backup-svc@{cfg.address}:/srv/app/../../etc/shadow", tmp],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_trav.returncode != 0

        # Sensitive .ssh directory inside an allowed root must be rejected/excluded server-side
        proc_ssh = subprocess.run(
            ["rsync", "-a", "-e", ssh_str, f"backup-svc@{cfg.address}:/srv/app/uploads/.ssh/id_rsa", tmp],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_ssh.returncode != 0

        if os.environ.get("E2E_SSH_EXCLUDE_FIXTURE") == "1":
            ssh_fixture_dir = Path(tmp) / "ssh_exclude_test"
            ssh_fixture_dir.mkdir(parents=True, exist_ok=True)
            proc_tree = subprocess.run(
                ["rsync", "-a", "-e", ssh_str, f"backup-svc@{cfg.address}:/srv/app/uploads/", str(ssh_fixture_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc_tree.returncode == 0, proc_tree.stderr
            assert not (ssh_fixture_dir / ".ssh" / "id_rsa").exists(), "Server-side .ssh exclude did not block id_rsa"

        # 3. MITM detection: corrupt known_hosts temporarily and verify SSH rejects connection
        orig_kh = kh_path.read_text(encoding="utf-8")
        try:
            kh_path.write_text(
                f"{cfg.address} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockWrongHostKeyForMitmTest123456789012\n",
                encoding="utf-8",
            )
            mitm_proc = subprocess.run(
                [
                    "ssh", "-i", str(key_path), "-p", str(cfg.ssh_port),
                    "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                    "-o", f"UserKnownHostsFile={kh_path}",
                    f"backup-svc@{cfg.address}", "healthcheck",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert mitm_proc.returncode != 0
        finally:
            kh_path.write_text(orig_kh, encoding="utf-8")

    # 4. backup-central exposes no listening ports on 0.0.0.0, *, or 172.28.0.10
    ss_proc = subprocess.run(["ss", "-tln"], capture_output=True, text=True, check=True)
    local_addrs = [
        line.split()[3]
        for line in ss_proc.stdout.splitlines()[1:]
        if len(line.split()) >= 4
    ]
    assert not any(
        addr.startswith(("0.0.0.0:", "*:", "172.28.0.10:"))
        for addr in local_addrs
    ), f"Unexpected listening socket on backup-central: {local_addrs}"


def test_scenario_7_total_central_loss_and_recovery() -> None:
    clean_backup_id = os.environ.get("E2E_CLEAN_APP_BACKUP_ID")
    clean_sha = os.environ.get("E2E_CLEAN_FACTURA_SHA256")
    if not clean_backup_id or not clean_sha:
        pytest.skip("Run via tests/run_e2e.sh to test clean backup DR recovery")

    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    shard_cfg = load_shard_config(settings, "shard-01")
    kopia = KopiaDriver()

    clean_app_row = catalog.get_backup(clean_backup_id)
    assert clean_app_row is not None and clean_app_row["kopia_snapshot_id"]
    app_kopia_id = str(clean_app_row["kopia_snapshot_id"])

    db_backups = catalog.list_backups(host_id="target-db")
    assert db_backups and db_backups[0]["kopia_snapshot_id"]
    db_kopia_id = str(db_backups[0]["kopia_snapshot_id"])

    for parent_dir in (settings.backups_dir, shard_cfg.kopia_config_path.parent):
        if parent_dir.exists():
            for child in list(parent_dir.iterdir()):
                if child.is_symlink() or child.is_file():
                    os.chmod(child, 0o600)
                    child.unlink()
                else:
                    for root, _, files in os.walk(child):
                        os.chmod(root, 0o700)
                        for f in files:
                            fp = Path(root) / f
                            if not fp.is_symlink():
                                os.chmod(fp, 0o600)
                    shutil.rmtree(child)
    assert list(settings.backups_dir.iterdir()) == []
    for db_file in settings.state_dir.glob("catalog.db*"):
        db_file.unlink()

    kopia.connect_shard(shard_cfg, LAB_KOPIA_PASSWORD)

    with tempfile.TemporaryDirectory() as tmp:
        restored_app = kopia.restore_path(
            shard_cfg,
            app_kopia_id,
            "files/srv/app/uploads/factura-001.txt",
            Path(tmp) / "dr-app",
        )
        assert _sha256(restored_app) == clean_sha

        restored_sql = kopia.restore_path(
            shard_cfg,
            db_kopia_id,
            "db/pg_erp_db.sql",
            Path(tmp) / "dr-db",
        )
        assert "PyME Norte SRL" in restored_sql.read_text(encoding="utf-8")
