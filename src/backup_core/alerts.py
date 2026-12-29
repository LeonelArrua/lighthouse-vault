"""Structured JSONL logging (with rotation) and validated webhook alerting for backup-core."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from backup_core.catalog import CatalogDB, utc_now_iso
from backup_core.config import AppSettings

LogLevel = Literal["INFO", "WARNING", "ERROR"]

_LOG_LOCK = threading.Lock()
MAX_LOG_BYTES = 10 * 1024 * 1024  # 10 MiB


def log_file_path(settings: AppSettings) -> Path:
    return settings.state_dir / "logs" / "backup-core.jsonl"


def _rotate_if_needed(path: Path) -> None:
    if not path.exists():
        return
    try:
        if path.stat().st_size >= MAX_LOG_BYTES:
            rotated = path.with_suffix(".jsonl.1")
            if rotated.exists():
                rotated.unlink()
            path.replace(rotated)
    except OSError:
        pass


def _is_safe_webhook_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme == "https" and bool(parsed.hostname):
        return True
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}:
        return True
    return False


def log_event(
    settings: AppSettings,
    *,
    level: LogLevel,
    event: str,
    message: str,
    host_id: str | None = None,
    backup_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a structured JSON log entry to <state_dir>/logs/backup-core.jsonl safely."""
    entry: dict[str, Any] = {
        "timestamp": utc_now_iso(),
        "level": level,
        "event": event,
        "host_id": host_id,
        "backup_id": backup_id,
        "message": message,
    }
    if extra:
        entry["extra"] = extra

    path = log_file_path(settings)
    with _LOG_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        _rotate_if_needed(path)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return entry


def read_recent_logs(
    settings: AppSettings,
    *,
    limit: int = 100,
    host_id: str | None = None,
    level: str | None = None,
) -> list[dict[str, Any]]:
    """Read the newest structured log entries matching optional filters."""
    bounded_limit = max(1, min(int(limit), 500))
    path = log_file_path(settings)
    if not path.exists():
        return []

    lines = path.read_text(encoding="utf-8").splitlines()
    entries: list[dict[str, Any]] = []
    target_level = level.upper() if level else None

    for raw in reversed(lines):
        if not raw.strip():
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if host_id and item.get("host_id") != host_id:
            continue
        if target_level and str(item.get("level", "")).upper() != target_level:
            continue
        entries.append(item)
        if len(entries) >= bounded_limit:
            break
    return entries


def send_alert(
    settings: AppSettings,
    *,
    severity: LogLevel,
    title: str,
    message: str,
    host_id: str | None = None,
    backup_id: str | None = None,
    catalog: CatalogDB | None = None,
    webhook_url: str | None = None,
    extra: dict[str, Any] | None = None,
) -> bool:
    """Log an alert, record it in audit_log when available, and POST to a validated webhook."""
    log_event(
        settings,
        level=severity,
        event="ALERT",
        message=f"{title}: {message}",
        host_id=host_id,
        backup_id=backup_id,
        extra=extra,
    )
    if catalog is not None:
        try:
            catalog.record_audit(
                actor_upn="system@backup-core",
                actor_oid="system",
                role="system",
                action="ALERT",
                target_id=host_id or backup_id,
                result=severity,
                detail=f"{title}: {message}",
            )
        except Exception:  # noqa: BLE001
            pass

    url = webhook_url or os.environ.get("BACKUP_CORE_ALERT_WEBHOOK_URL")
    if not url:
        return False
    if not _is_safe_webhook_url(url):
        log_event(
            settings,
            level="WARNING",
            event="ALERT_WEBHOOK_REJECTED",
            message="Rejected unsafe webhook URL scheme/host (requires https:// or localhost http://)",
            host_id=host_id,
            backup_id=backup_id,
        )
        return False

    payload = {
        "text": f"[{severity}] {title} — {message}",
        "severity": severity,
        "title": title,
        "message": message,
        "host_id": host_id,
        "backup_id": backup_id,
        "timestamp": utc_now_iso(),
        "extra": extra or {},
    }
    try:
        resp = httpx.post(url, json=payload, timeout=5.0)
        return 200 <= resp.status_code < 300
    except Exception as exc:  # noqa: BLE001
        log_event(
            settings,
            level="WARNING",
            event="ALERT_WEBHOOK_FAILED",
            message=f"Webhook delivery failed: {exc}",
            host_id=host_id,
            backup_id=backup_id,
        )
        return False
