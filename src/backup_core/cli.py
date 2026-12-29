"""CLI entrypoint and orchestration commands for backup-core."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Literal, Optional

import typer
import uvicorn

from backup_core import __version__
from backup_core.catalog import CatalogDB, utc_now_iso
from backup_core.config import (
    AppSettings,
    DbTargetConfig,
    load_shard_config,
    validate_identifier,
    validate_pin_label,
)
from backup_core.alerts import log_event, read_recent_logs, send_alert
from backup_core.collector import collect_host_backup
from backup_core.health import check_all_hosts_health, probe_host_health
from backup_core.kopia_driver import KopiaDriver
from backup_core.local_store import build_local_store
from backup_core.onboarding import add_host as do_add_host
from backup_core.scheduler import BackupScheduler
from backup_core.secrets import decrypt_host_config
from backup_core.verifier import verify_host as do_verify_host

app = typer.Typer(
    name="backup-core",
    help="Orchestrator CLI for immutable agentless backups.",
    no_args_is_help=True,
)

REQUIRED_TOOLS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("kopia", ("--version",)),
    ("sops", ("--version",)),
    ("age", ("--version",)),
    ("rsync", ("--version",)),
    ("ssh", ("-V",)),
)


def _get_tool_version(binary: str, args: Iterable[str]) -> tuple[bool, str]:
    path = shutil.which(binary)
    if not path:
        return False, "not found in PATH"
    try:
        proc = subprocess.run(
            [path, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except OSError as exc:
        return False, f"error running {binary}: {exc}"
    output = (proc.stdout or proc.stderr or "").strip().splitlines()
    first_line = output[0] if output else "installed"
    return True, f"{path} ({first_line})"


def _read_password(password_stdin: bool) -> str:
    if password_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
        if not pw:
            raise typer.BadParameter("Empty password provided on stdin")
        return pw
    return typer.prompt("Kopia repository password", hide_input=True)


def pin_backup_by_id(
    settings: AppSettings,
    catalog: CatalogDB,
    backup_id: str,
    reason: str,
    *,
    actor: str = "cli",
) -> dict[str, object]:
    """Freeze a backup indefinitely (in Kopia if replicated, plus local SQLite catalog)."""
    safe_reason = validate_pin_label(reason)
    row = catalog.get_backup(backup_id)
    if not row:
        raise KeyError(f"Backup not found: {backup_id}")

    if row.get("kopia_snapshot_id"):
        shard_cfg = load_shard_config(settings, row["shard_id"])
        KopiaDriver().pin_snapshot(shard_cfg, str(row["kopia_snapshot_id"]), safe_reason)

    catalog.set_backup_pin(backup_id, pinned=True, pin_reason=safe_reason, pinned_by=actor)
    return {
        "backup_id": backup_id,
        "pinned": True,
        "pin_reason": safe_reason,
        "pinned_by": actor,
    }


def unpin_backup_by_id(
    settings: AppSettings,
    catalog: CatalogDB,
    backup_id: str,
) -> dict[str, object]:
    """Remove indefinite freeze pin from a backup (in Kopia and SQLite catalog)."""
    row = catalog.get_backup(backup_id)
    if not row:
        raise KeyError(f"Backup not found: {backup_id}")

    if row.get("pinned") and row.get("kopia_snapshot_id") and row.get("pin_reason"):
        shard_cfg = load_shard_config(settings, row["shard_id"])
        KopiaDriver().unpin_snapshot(
            shard_cfg,
            str(row["kopia_snapshot_id"]),
            str(row["pin_reason"]),
        )

    catalog.set_backup_pin(backup_id, pinned=False)
    return {"backup_id": backup_id, "pinned": False}


def execute_host_backup(
    settings: AppSettings,
    catalog: CatalogDB,
    host_id: str,
    *,
    include_inventory: bool = True,
    shard_override: str | None = None,
    pin_reason: str | None = None,
) -> dict[str, object]:
    """Run full backup pipeline for a single ACTIVE host: local snapshot -> Kopia -> catalog."""
    safe_pin = validate_pin_label(pin_reason) if pin_reason else None
    row = catalog.get_host(host_id)
    if not row:
        raise KeyError(f"Host not found: {host_id}")
    if row["status"] != "ACTIVE":
        raise RuntimeError(f"Host {host_id} is {row['status']}; verify-host must succeed first")

    host_cfg = decrypt_host_config(Path(row["config_enc_path"]), settings.age_key_path)
    effective_shard_id = shard_override or host_cfg.shard_id
    shard_cfg = load_shard_config(settings, effective_shard_id)
    store = build_local_store(settings)
    kopia = KopiaDriver()

    started_at = utc_now_iso()
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    suffix = uuid.uuid4().hex[:6]
    backup_id = f"{host_id}-{ts_tag}-{suffix}"
    local_snapshot_id = f"snap-{ts_tag}-{suffix}"

    log_event(
        settings,
        level="INFO",
        event="BACKUP_STARTED",
        message=f"Starting backup for {host_id}",
        host_id=host_id,
        backup_id=backup_id,
    )

    try:
        local_path, size_bytes = collect_host_backup(settings, store, host_cfg, local_snapshot_id)
    except Exception as exc:  # noqa: BLE001
        send_alert(
            settings,
            severity="ERROR",
            title="Backup collection failed",
            message=f"Failed to collect backup for {host_id}: {exc}",
            host_id=host_id,
            backup_id=backup_id,
            catalog=catalog,
        )
        raise

    kopia_snap_id: str | None = None
    status = "LOCAL_AND_CLOUD"
    err_msg: str | None = None
    try:
        kopia_snap_id = kopia.create_snapshot(
            shard_cfg,
            local_path,
            tags={"host_id": host_id, "backup_id": backup_id, "shard": shard_cfg.shard_id},
            override_source=f"backup-core@{host_id}:/",
        )
        if include_inventory:
            kopia.backup_inventory(shard_cfg, settings.config_dir / "hosts")
    except Exception as exc:  # noqa: BLE001
        status = "LOCAL_ONLY_PENDING_CLOUD"
        err_msg = str(exc)

    finished_at = utc_now_iso()
    catalog.record_backup(
        backup_id=backup_id,
        host_id=host_id,
        shard_id=shard_cfg.shard_id,
        local_snapshot_id=local_snapshot_id,
        local_snapshot_path=str(local_path),
        kopia_snapshot_id=kopia_snap_id,
        status=status,
        size_bytes=size_bytes,
        started_at=started_at,
        finished_at=finished_at,
        error_message=err_msg,
    )
    if status == "LOCAL_AND_CLOUD":
        log_event(
            settings,
            level="INFO",
            event="BACKUP_COMPLETED",
            message=f"Backup completed ({size_bytes} bytes) and replicated to Kopia",
            host_id=host_id,
            backup_id=backup_id,
            extra={"size_bytes": size_bytes, "kopia_snapshot_id": kopia_snap_id, "status": status},
        )
    else:
        send_alert(
            settings,
            severity="WARNING",
            title="Backup cloud replication failed",
            message=f"Local snapshot saved for {host_id}, but Kopia upload failed: {err_msg}",
            host_id=host_id,
            backup_id=backup_id,
            catalog=catalog,
            extra={"size_bytes": size_bytes, "status": status},
        )
    pin_error: str | None = None
    if safe_pin:
        try:
            pin_backup_by_id(settings, catalog, backup_id, safe_pin, actor="backup-run")
        except Exception as exc:  # noqa: BLE001
            pin_error = str(exc)
            log_event(
                settings,
                level="WARNING",
                event="BACKUP_PIN_FAILED",
                message=f"Backup completed for {host_id} but pinning failed: {exc}",
                host_id=host_id,
                backup_id=backup_id,
            )

    return {
        "backup_id": backup_id,
        "host_id": host_id,
        "shard_id": shard_cfg.shard_id,
        "status": status,
        "local_snapshot_path": str(local_path),
        "kopia_snapshot_id": kopia_snap_id,
        "size_bytes": size_bytes,
        "pinned": bool(safe_pin and not pin_error),
        "pin_reason": safe_pin if (safe_pin and not pin_error) else None,
        "pin_error": pin_error,
        "error": err_msg,
    }


def fetch_backup_subpath(
    settings: AppSettings,
    catalog: CatalogDB,
    backup_id: str,
    subpath: str,
    out_dir: Path,
) -> tuple[str, Path]:
    """Fetch a path from LOCAL snapshot when available ($0 egress) or CLOUD Kopia otherwise."""
    row = catalog.get_backup(backup_id)
    if not row:
        raise KeyError(f"Backup not found: {backup_id}")

    clean_sub = subpath.strip("/")
    out_dir.mkdir(parents=True, exist_ok=True)

    local_path_raw = row.get("local_snapshot_path")
    if row["status"] == "LOCAL_AND_CLOUD" and local_path_raw:
        candidate = Path(local_path_raw) / clean_sub
        if candidate.exists():
            dest = out_dir / candidate.name
            if candidate.is_dir():
                if dest.exists():
                    shutil.rmtree(dest)
                shutil.copytree(candidate, dest)
            else:
                shutil.copy2(candidate, dest)
                os.chmod(dest, 0o644)
            return "LOCAL", dest

    kopia_id = row.get("kopia_snapshot_id")
    if not kopia_id:
        raise RuntimeError(f"Backup {backup_id} has no cloud Kopia snapshot and no local copy")

    shard_cfg = load_shard_config(settings, row["shard_id"])
    kopia = KopiaDriver()
    dest = kopia.restore_path(shard_cfg, kopia_id, clean_sub, out_dir)
    return "CLOUD", dest


@app.command()
def version() -> None:
    """Print backup-core version."""
    typer.echo(f"backup-core {__version__}")


@app.command()
def doctor() -> None:
    """Check presence and versions of required external binaries."""
    missing = False
    for binary, args in REQUIRED_TOOLS:
        ok, info = _get_tool_version(binary, args)
        status = "OK" if ok else "MISSING"
        typer.echo(f"[{status}] {binary}: {info}")
        if not ok:
            missing = True
    if missing:
        raise typer.Exit(code=1)


@app.command("init-shard")
def init_shard_cmd(
    shard: str = typer.Option(..., "--shard", help="Shard ID matching config/shards/<shard>.yaml"),
    password_stdin: bool = typer.Option(False, "--password-stdin", help="Read Kopia password from stdin"),
) -> None:
    """Initialize a Kopia shard repository using a password provided manually via stdin/prompt."""
    settings = AppSettings()
    shard_cfg = load_shard_config(settings, shard)
    pw = _read_password(password_stdin)
    KopiaDriver().init_shard(shard_cfg, pw)
    typer.echo(f"Initialized shard {shard} ({shard_cfg.backend})")


@app.command("connect-shard")
def connect_shard_cmd(
    shard: str = typer.Option(..., "--shard", help="Shard ID matching config/shards/<shard>.yaml"),
    password_stdin: bool = typer.Option(False, "--password-stdin", help="Read Kopia password from stdin"),
) -> None:
    """Reconnect to an existing Kopia shard repository (e.g. disaster recovery)."""
    settings = AppSettings()
    shard_cfg = load_shard_config(settings, shard)
    pw = _read_password(password_stdin)
    KopiaDriver().connect_shard(shard_cfg, pw)
    typer.echo(f"Connected to shard {shard} ({shard_cfg.backend})")


@app.command("add-host")
def add_host_cmd(
    host_id: str = typer.Option(..., "--host-id"),
    address: str = typer.Option(..., "--address"),
    allowed_roots: str = typer.Option(..., "--allowed-roots", help="Comma-separated allowed root paths"),
    paths: str = typer.Option(..., "--paths", help="Comma-separated target paths within allowed_roots"),
    excludes: str = typer.Option("", "--excludes", help="Comma-separated exclude patterns"),
    databases: str = typer.Option(
        "",
        "--databases",
        help="Optional JSON list of DB configs: [{\"engine\":\"pg\",\"database\":\"erp_db\",\"password\":\"...\"}]",
    ),
    ssh_port: int = typer.Option(22, "--ssh-port"),
    group_id: str = typer.Option("default", "--group-id"),
    shard_id: str = typer.Option("shard-01", "--shard-id"),
    key_type: Literal["ed25519", "rsa4096"] = typer.Option("ed25519", "--key-type"),
) -> None:
    """Register a new host, generate exclusive SSH key, encrypt config, and emit onboard script."""
    validate_identifier(host_id, "host_id")
    validate_identifier(group_id, "group_id")
    validate_identifier(shard_id, "shard_id")
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    roots = [r.strip() for r in allowed_roots.split(",") if r.strip()]
    target_paths = [p.strip() for p in paths.split(",") if p.strip()]
    excl = [e.strip() for e in excludes.split(",") if e.strip()]
    db_list = [DbTargetConfig.model_validate(item) for item in json.loads(databases)] if databases.strip() else []

    enc_path, onboard_path = do_add_host(
        settings,
        catalog,
        host_id=host_id,
        address=address,
        allowed_roots=roots,
        paths=target_paths,
        excludes=excl,
        databases=db_list,
        ssh_port=ssh_port,
        group_id=group_id,
        shard_id=shard_id,
        key_type=key_type,
    )
    typer.echo(f"Host {host_id} registered (PENDING_ONBOARD).")
    typer.echo(f"Encrypted config: {enc_path}")
    typer.echo(f"Onboarding script: {onboard_path}")


@app.command("verify-host")
def verify_host_cmd(host_id: str = typer.Argument(...)) -> None:
    """Pin SSH host key, query healthcheck, and run negative security probes."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    res = do_verify_host(settings, catalog, host_id)
    typer.echo(json.dumps(res.__dict__, indent=2))


@app.command("check-health")
def check_health_cmd(
    host: Optional[str] = typer.Option(None, "--host", help="Single host_id to probe"),
    max_age_hours: float = typer.Option(24.0, "--max-age-hours", help="Max allowed backup age in hours"),
    skip_ssh: bool = typer.Option(False, "--skip-ssh", help="Skip live SSH probe and inspect catalog only"),
    alert: bool = typer.Option(False, "--alert", help="Emit structured alert/webhook for DOWN or DEGRADED hosts"),
) -> None:
    """Check host SSH uptime, backup freshness/status, and backed-up storage totals."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    if host:
        res = probe_host_health(
            settings,
            catalog,
            host,
            max_backup_age_hours=max_age_hours,
            skip_ssh=skip_ssh,
        )
        if alert and res.health != "HEALTHY":
            send_alert(
                settings,
                severity="ERROR" if res.health == "DOWN" else "WARNING",
                title=f"Host {host} is {res.health}",
                message="; ".join(res.reasons) or "health probe failed",
                host_id=host,
                catalog=catalog,
            )
        typer.echo(json.dumps(res.to_dict(), indent=2))
        if res.health != "HEALTHY":
            raise typer.Exit(code=1)
        return

    summary = check_all_hosts_health(
        settings,
        catalog,
        max_backup_age_hours=max_age_hours,
        skip_ssh=skip_ssh,
    )
    if alert:
        for h in summary["hosts"]:
            if h["health"] != "HEALTHY":
                send_alert(
                    settings,
                    severity="ERROR" if h["health"] == "DOWN" else "WARNING",
                    title=f"Host {h['host_id']} is {h['health']}",
                    message="; ".join(h["reasons"]) or "health probe failed",
                    host_id=h["host_id"],
                    catalog=catalog,
                )
    typer.echo(json.dumps(summary, indent=2))
    if summary["down"] > 0 or summary["degraded"] > 0:
        raise typer.Exit(code=1)


@app.command("logs")
def logs_cmd(
    limit: int = typer.Option(50, "--limit", help="Max number of log entries to return"),
    host: Optional[str] = typer.Option(None, "--host", help="Filter logs by host_id"),
    level: Optional[str] = typer.Option(None, "--level", help="Filter logs by level (INFO, WARNING, ERROR)"),
) -> None:
    """Display recent structured JSON backup and alert logs."""
    settings = AppSettings()
    entries = read_recent_logs(settings, limit=limit, host_id=host, level=level)
    typer.echo(json.dumps(entries, indent=2))


@app.command("run-backup")
def run_backup_cmd(
    host: Optional[str] = typer.Option(None, "--host", help="Single host_id to back up"),
    all_hosts: bool = typer.Option(False, "--all", help="Back up all ACTIVE hosts concurrently"),
    shard: Optional[str] = typer.Option(
        None, "--shard", help="Override target shard_id for manual/incident copy (use with --host)"
    ),
    pin_reason: Optional[str] = typer.Option(
        None, "--pin-reason", help="Freeze snapshot indefinitely with this label (use with --host)"
    ),
    max_concurrent: Optional[int] = typer.Option(None, "--max-concurrent"),
    max_per_group: Optional[int] = typer.Option(None, "--max-per-group"),
) -> None:
    """Execute pull backup for one host or all ACTIVE hosts using bounded scheduler."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    if not host and not all_hosts:
        raise typer.BadParameter("Specify --host <host_id> or --all")
    if all_hosts and (shard or pin_reason):
        raise typer.BadParameter("--shard and --pin-reason can only be used with --host")

    if host:
        if shard:
            validate_identifier(shard, "shard_id")
        if pin_reason:
            validate_pin_label(pin_reason)
        res = execute_host_backup(
            settings,
            catalog,
            host,
            shard_override=shard,
            pin_reason=pin_reason,
        )
        typer.echo(json.dumps(res, indent=2))
        if res["status"] == "LOCAL_ONLY_PENDING_CLOUD":
            raise typer.Exit(code=2)
        return

    hosts = catalog.list_hosts(status="ACTIVE")
    host_shards = {h["host_id"]: h["shard_id"] for h in hosts}
    scheduler = BackupScheduler(
        max_concurrent_jobs=max_concurrent or settings.max_concurrent_jobs,
        max_per_group=max_per_group or settings.max_per_group,
    )
    jobs = [
        (
            h["host_id"],
            h["group_id"],
            lambda hid=h["host_id"]: execute_host_backup(
                settings, catalog, hid, include_inventory=False
            ),
        )
        for h in hosts
    ]
    outcomes = asyncio.run(scheduler.run_batch(jobs))

    shards_to_snapshot = {
        host_shards[o.host_id]
        for o in outcomes
        if o.error is None
        and isinstance(o.result, dict)
        and o.result.get("status") == "LOCAL_AND_CLOUD"
        and o.host_id in host_shards
    }
    kopia = KopiaDriver()
    for shard_id in sorted(shards_to_snapshot):
        try:
            shard_cfg = load_shard_config(settings, shard_id)
            kopia.backup_inventory(shard_cfg, settings.config_dir / "hosts")
        except Exception as exc:  # noqa: BLE001
            log_event(
                settings,
                level="WARNING",
                event="INVENTORY_BACKUP_FAILED",
                message=f"Failed to snapshot inventory for shard {shard_id}: {exc}",
                extra={"shard_id": shard_id},
            )

    typer.echo(json.dumps([o.__dict__ for o in outcomes], indent=2, default=str))
    if any(o.error for o in outcomes):
        raise typer.Exit(code=1)


@app.command("list-backups")
def list_backups_cmd(host: Optional[str] = typer.Option(None, "--host")) -> None:
    """List cataloged backups and their LOCAL_AND_CLOUD / CLOUD_ONLY status."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    typer.echo(json.dumps(catalog.list_backups(host_id=host), indent=2))


@app.command("prune-local")
def prune_local_cmd(
    host: str = typer.Option(..., "--host"),
    keep_last: int = typer.Option(1, "--keep-last"),
) -> None:
    """Prune older local snapshots for a host and transition them to CLOUD_ONLY."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    store = build_local_store(settings)

    all_local = catalog.list_local_backups_for_host(host, exclude_pinned=False)
    unpinned_rows = catalog.list_local_backups_for_host(host, exclude_pinned=True)
    skipped_pinned = len(all_local) - len(unpinned_rows)
    to_prune = unpinned_rows[keep_last:]
    pruned_ids: list[str] = []
    for row in to_prune:
        snap_id = row["local_snapshot_id"]
        if snap_id:
            store.delete_snapshot(host, snap_id)
        catalog.mark_backup_cloud_only(row["backup_id"])
        pruned_ids.append(row["backup_id"])
    typer.echo(
        json.dumps(
            {
                "host_id": host,
                "pruned_to_cloud_only": pruned_ids,
                "skipped_pinned": skipped_pinned,
            },
            indent=2,
        )
    )


@app.command("pin-backup")
def pin_backup_cmd(
    backup_id: str = typer.Argument(...),
    reason: str = typer.Option(..., "--reason", help="Pin label (e.g. incidente-2026-01)"),
) -> None:
    """Freeze a backup indefinitely so retention and prune-local will not remove it."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    res = pin_backup_by_id(settings, catalog, backup_id, reason, actor="cli")
    typer.echo(json.dumps(res, indent=2))


@app.command("unpin-backup")
def unpin_backup_cmd(
    backup_id: str = typer.Argument(...),
) -> None:
    """Remove an indefinite freeze pin from a backup."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    res = unpin_backup_by_id(settings, catalog, backup_id)
    typer.echo(json.dumps(res, indent=2))


@app.command("fetch")
def fetch_cmd(
    backup_id: str = typer.Argument(...),
    subpath: str = typer.Option(..., "--path", help="Subpath inside snapshot (e.g. files/srv/app/uploads/factura-001.txt)"),
    out: Path = typer.Option(..., "--out", help="Output directory"),
) -> None:
    """Restore a subpath from local snapshot (if present) or Kopia cloud repository."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    source, dest = fetch_backup_subpath(settings, catalog, backup_id, subpath, out)
    typer.echo(json.dumps({"backup_id": backup_id, "source": source, "restored_to": str(dest)}))


@app.command("maintenance")
def maintenance_cmd(shard: str = typer.Option(..., "--shard")) -> None:
    """Run full Kopia maintenance on a shard to extend retention locks."""
    settings = AppSettings()
    catalog = CatalogDB(settings.db_path)
    shard_cfg = load_shard_config(settings, shard)
    out = KopiaDriver().run_maintenance(shard_cfg)
    catalog.record_maintenance(shard, "OK", out)
    typer.echo(json.dumps({"shard_id": shard, "status": "OK", "output": out}, indent=2))


@app.command("serve-api")
def serve_api_cmd(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
) -> None:
    """Start the FastAPI + Entra SAML RBAC control plane API."""
    settings = AppSettings()
    uvicorn.run(
        "backup_core.api.app:create_app",
        factory=True,
        host=host,
        port=port,
        proxy_headers=True,
        forwarded_allow_ips=settings.trusted_proxy_ips,
    )
