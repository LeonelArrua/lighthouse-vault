"""Health check probes for host reachability (SSH uptime) and backup freshness/volume."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from backup_core.catalog import CatalogDB, utc_now_iso
from backup_core.config import AppSettings
from backup_core.secrets import decrypt_host_config, ephemeral_ssh_key
from backup_core.verifier import _run_ssh_cmd, known_hosts_path

HealthStatus = Literal["HEALTHY", "DEGRADED", "DOWN"]


def format_bytes(num_bytes: int) -> str:
    """Format byte count into a human-readable string (B, KB, MB, GB, TB)."""
    value = float(max(num_bytes, 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.2f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{value:.2f} TB"


def _parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass
class HostHealth:
    host_id: str
    address: str
    catalog_status: str
    health: HealthStatus
    ssh_up: bool | None
    ssh_latency_ms: float | None
    ssh_error: str | None
    total_backups: int
    local_and_cloud_count: int
    cloud_only_count: int
    pending_cloud_count: int
    last_backup_id: str | None
    last_backup_status: str | None
    last_backup_at: str | None
    last_backup_age_hours: float | None
    last_backup_bytes: int
    total_backed_up_bytes: int
    total_backed_up_gb: float
    total_backed_up_human: str
    reasons: list[str]
    checked_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def probe_host_health(
    settings: AppSettings,
    catalog: CatalogDB,
    host_id: str,
    *,
    max_backup_age_hours: float = 24.0,
    skip_ssh: bool = False,
) -> HostHealth:
    """Probe a single host for SSH reachability and evaluate backup success, freshness, and size."""
    row = catalog.get_host(host_id)
    if not row:
        raise KeyError(f"Host not found in catalog: {host_id}")

    checked_at = utc_now_iso()
    now = datetime.now(timezone.utc)
    reasons: list[str] = []

    ssh_up: bool | None = None
    ssh_latency_ms: float | None = None
    ssh_error: str | None = None

    if not skip_ssh:
        enc_path = Path(row["config_enc_path"])
        kh_path = known_hosts_path(settings, host_id)
        if not kh_path.exists():
            ssh_up = False
            ssh_error = "missing pinned known_hosts (run verify-host)"
        elif not enc_path.exists() or not settings.age_key_path.exists():
            ssh_up = False
            ssh_error = "missing encrypted host config or age key"
        else:
            try:
                cfg = decrypt_host_config(enc_path, settings.age_key_path)
                t0 = time.monotonic()
                with ephemeral_ssh_key(cfg.ssh_private_key) as key_path:
                    proc = _run_ssh_cmd(cfg, key_path, kh_path, "healthcheck")
                ssh_latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                if proc.returncode == 0:
                    ssh_up = True
                else:
                    ssh_up = False
                    ssh_error = (proc.stderr or proc.stdout).strip() or f"rc={proc.returncode}"
            except Exception as exc:  # noqa: BLE001
                ssh_up = False
                ssh_error = str(exc)

    backups = catalog.list_backups(host_id=host_id)
    total_backups = len(backups)
    local_and_cloud_count = sum(1 for b in backups if b["status"] == "LOCAL_AND_CLOUD")
    cloud_only_count = sum(1 for b in backups if b["status"] == "CLOUD_ONLY")
    pending_cloud_count = sum(1 for b in backups if b["status"] == "LOCAL_ONLY_PENDING_CLOUD")

    total_backed_up_bytes = sum(int(b.get("size_bytes") or 0) for b in backups)
    latest = backups[0] if backups else None
    last_backup_id = latest["backup_id"] if latest else None
    last_backup_status = latest["status"] if latest else None
    last_backup_at = (latest.get("finished_at") or latest.get("started_at")) if latest else None
    last_backup_bytes = int(latest.get("size_bytes") or 0) if latest else 0

    last_backup_age_hours: float | None = None
    last_dt = _parse_iso_utc(last_backup_at)
    if last_dt is not None:
        last_backup_age_hours = round(max((now - last_dt).total_seconds(), 0.0) / 3600.0, 2)

    if ssh_up is False:
        reasons.append(f"ssh unreachable: {ssh_error}")
    if row["status"] != "ACTIVE":
        reasons.append(f"catalog status is {row['status']}")
    if not latest:
        reasons.append("no backups recorded")
    else:
        if last_backup_status == "LOCAL_ONLY_PENDING_CLOUD":
            reasons.append("latest backup has not replicated to cloud")
        if last_backup_age_hours is not None and last_backup_age_hours > max_backup_age_hours:
            reasons.append(
                f"latest backup is stale ({last_backup_age_hours:.2f}h > {max_backup_age_hours:.2f}h)"
            )

    if ssh_up is False:
        health: HealthStatus = "DOWN"
    elif reasons:
        health = "DEGRADED"
    else:
        health = "HEALTHY"

    return HostHealth(
        host_id=host_id,
        address=row["address"],
        catalog_status=row["status"],
        health=health,
        ssh_up=ssh_up,
        ssh_latency_ms=ssh_latency_ms,
        ssh_error=ssh_error,
        total_backups=total_backups,
        local_and_cloud_count=local_and_cloud_count,
        cloud_only_count=cloud_only_count,
        pending_cloud_count=pending_cloud_count,
        last_backup_id=last_backup_id,
        last_backup_status=last_backup_status,
        last_backup_at=last_backup_at,
        last_backup_age_hours=last_backup_age_hours,
        last_backup_bytes=last_backup_bytes,
        total_backed_up_bytes=total_backed_up_bytes,
        total_backed_up_gb=round(total_backed_up_bytes / (1024**3), 6),
        total_backed_up_human=format_bytes(total_backed_up_bytes),
        reasons=reasons,
        checked_at=checked_at,
    )


def check_all_hosts_health(
    settings: AppSettings,
    catalog: CatalogDB,
    *,
    max_backup_age_hours: float = 24.0,
    skip_ssh: bool = False,
) -> dict[str, Any]:
    """Run health probes across all cataloged hosts and aggregate storage totals."""
    hosts = catalog.list_hosts()
    results = [
        probe_host_health(
            settings,
            catalog,
            h["host_id"],
            max_backup_age_hours=max_backup_age_hours,
            skip_ssh=skip_ssh,
        )
        for h in hosts
    ]
    total_bytes = sum(r.total_backed_up_bytes for r in results)
    return {
        "checked_at": utc_now_iso(),
        "total_hosts": len(results),
        "healthy": sum(1 for r in results if r.health == "HEALTHY"),
        "degraded": sum(1 for r in results if r.health == "DEGRADED"),
        "down": sum(1 for r in results if r.health == "DOWN"),
        "total_backed_up_bytes": total_bytes,
        "total_backed_up_gb": round(total_bytes / (1024**3), 6),
        "total_backed_up_human": format_bytes(total_bytes),
        "hosts": [r.to_dict() for r in results],
    }
