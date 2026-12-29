"""Read-only AWS CloudWatch S3 storage metrics (BucketSizeBytes & NumberOfObjects) with TTL cache."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.config import Config as BotoConfig

from backup_core.alerts import log_event
from backup_core.catalog import utc_now_iso
from backup_core.config import AppSettings, ShardConfig
from backup_core.health import format_bytes

STORAGE_CLASS_TO_CW_TYPE: dict[str, str] = {
    "STANDARD": "StandardStorage",
    "STANDARD_IA": "StandardIAStorage",
    "ONEZONE_IA": "OneZoneIAStorage",
    "INTELLIGENT_TIERING": "IntelligentTieringFAStorage",
    "GLACIER_IR": "GlacierInstantRetrievalStorage",
    "GLACIER": "GlacierStorage",
    "DEEP_ARCHIVE": "DeepArchiveStorage",
}

_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_CACHE_LOCK = threading.Lock()


def clear_s3_metrics_cache() -> None:
    """Clear the in-memory CloudWatch S3 metrics cache (used in tests)."""
    with _CACHE_LOCK:
        _CACHE.clear()


def _latest_datapoint(resp: dict[str, Any]) -> tuple[float | None, str | None]:
    datapoints = resp.get("Datapoints") or []
    if not datapoints:
        return None, None
    latest = max(datapoints, key=lambda dp: dp["Timestamp"])
    ts = latest.get("Timestamp")
    sampled_at: str | None = None
    if isinstance(ts, datetime):
        sampled_at = ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    avg = latest.get("Average")
    if avg is None:
        return None, sampled_at
    return float(avg), sampled_at


def _fallback_storage_types(shard: ShardConfig) -> list[str]:
    primary = STORAGE_CLASS_TO_CW_TYPE.get(shard.storage_class or "STANDARD", "StandardStorage")
    types = [primary]
    if primary != "StandardStorage":
        types.append("StandardStorage")
    return types


def _discover_storage_types(cw_client: Any, shard: ShardConfig) -> list[str]:
    try:
        resp = cw_client.list_metrics(
            Namespace="AWS/S3",
            MetricName="BucketSizeBytes",
            Dimensions=[{"Name": "BucketName", "Value": shard.bucket}],
        )
        found: list[str] = []
        for metric in resp.get("Metrics") or []:
            for dim in metric.get("Dimensions") or []:
                if dim.get("Name") == "StorageType" and dim.get("Value"):
                    val = str(dim["Value"])
                    if val not in found:
                        found.append(val)
        if found:
            return sorted(found)
    except Exception:  # noqa: BLE001
        pass
    return _fallback_storage_types(shard)


def fetch_s3_bucket_metrics(
    shard: ShardConfig,
    settings: AppSettings,
    *,
    force_refresh: bool = False,
    cw_client: Any = None,
) -> dict[str, Any]:
    """Fetch latest daily AWS/S3 BucketSizeBytes and NumberOfObjects from CloudWatch."""
    if shard.backend != "s3" or not shard.bucket:
        return {"available": False, "reason": "non_s3"}
    if shard.endpoint:
        return {
            "available": False,
            "bucket": shard.bucket,
            "region": shard.region,
            "reason": "custom_endpoint",
        }
    if not settings.cloudwatch_s3_metrics_enabled:
        return {
            "available": False,
            "bucket": shard.bucket,
            "region": shard.region,
            "reason": "disabled",
        }

    cache_key = (shard.region, shard.bucket)
    now_mono = time.monotonic()
    if not force_refresh:
        with _CACHE_LOCK:
            cached = _CACHE.get(cache_key)
            if cached and now_mono < cached[0]:
                result = dict(cached[1])
                result["cached"] = True
                return result

    try:
        client = cw_client or boto3.client(
            "cloudwatch",
            region_name=shard.region,
            config=BotoConfig(
                connect_timeout=3,
                read_timeout=5,
                retries={"max_attempts": 2},
            ),
        )
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=3)

        storage_types = _discover_storage_types(client, shard)
        storage_breakdown: dict[str, int] = {}
        newest_ts: str | None = None

        for storage_type in storage_types:
            resp = client.get_metric_statistics(
                Namespace="AWS/S3",
                MetricName="BucketSizeBytes",
                Dimensions=[
                    {"Name": "BucketName", "Value": shard.bucket},
                    {"Name": "StorageType", "Value": storage_type},
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,
                Statistics=["Average"],
            )
            avg, ts = _latest_datapoint(resp)
            if avg is not None:
                storage_breakdown[storage_type] = int(round(avg))
                if ts and (newest_ts is None or ts > newest_ts):
                    newest_ts = ts

        obj_resp = client.get_metric_statistics(
            Namespace="AWS/S3",
            MetricName="NumberOfObjects",
            Dimensions=[
                {"Name": "BucketName", "Value": shard.bucket},
                {"Name": "StorageType", "Value": "AllStorageTypes"},
            ],
            StartTime=start_time,
            EndTime=end_time,
            Period=86400,
            Statistics=["Average"],
        )
        obj_avg, obj_ts = _latest_datapoint(obj_resp)
        object_count = int(round(obj_avg)) if obj_avg is not None else None
        if obj_ts and (newest_ts is None or obj_ts > newest_ts):
            newest_ts = obj_ts

        fetched_at = utc_now_iso()
        if not storage_breakdown and object_count is None:
            payload: dict[str, Any] = {
                "available": False,
                "bucket": shard.bucket,
                "region": shard.region,
                "reason": "no_datapoints",
                "fetched_at": fetched_at,
                "cached": False,
            }
        else:
            total_bytes = sum(storage_breakdown.values())
            payload = {
                "available": True,
                "bucket": shard.bucket,
                "region": shard.region,
                "size_bytes": total_bytes,
                "size_human": format_bytes(total_bytes),
                "object_count": object_count,
                "storage_breakdown": storage_breakdown,
                "sampled_at": newest_ts,
                "fetched_at": fetched_at,
                "cached": False,
                "reason": None,
            }

        with _CACHE_LOCK:
            _CACHE[cache_key] = (
                time.monotonic() + settings.cloudwatch_s3_cache_ttl_seconds,
                dict(payload),
            )
        return payload
    except Exception as exc:  # noqa: BLE001
        log_event(
            settings,
            level="WARNING",
            event="CLOUDWATCH_S3_METRICS_ERROR",
            message=str(exc),
            extra={"shard_id": shard.shard_id, "bucket": shard.bucket},
        )
        return {
            "available": False,
            "bucket": shard.bucket,
            "region": shard.region,
            "reason": "cloudwatch_error",
            "fetched_at": utc_now_iso(),
            "cached": False,
        }
