"""Configuration models and loaders for backup-core."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppSettings(BaseSettings):
    """Global orchestrator settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_prefix="BACKUP_CORE_", extra="ignore")

    state_dir: Path = Path("/data/state")
    backups_dir: Path = Path("/data/backups")
    config_dir: Path = Path("/app/config")
    templates_dir: Path = Path("/app/templates")
    db_path: Path = Path("/data/state/catalog.db")
    age_key_path: Path = Path("/data/state/age.key")
    central_ip: str = "172.28.0.10"
    local_store_backend: Literal["hardlink", "zfs"] = "hardlink"
    zfs_pool_root: str = "tank/backups"
    max_concurrent_jobs: int = 4
    max_per_group: int = 2
    session_secret: str = "lab-dev-session-secret-change-in-prod"


class ShardConfig(BaseModel):
    """Decoupled Kopia repository backend profile."""

    shard_id: str
    backend: Literal["s3", "filesystem"] = "s3"
    bucket: str | None = None
    prefix: str = ""
    region: str = "us-east-1"
    endpoint: str | None = None
    retention_mode: Literal["GOVERNANCE", "COMPLIANCE"] | None = "GOVERNANCE"
    retention_days: int = 1
    ca_cert_path: Path | None = None
    filesystem_path: str | None = None
    kopia_config_path: Path


class DbTargetConfig(BaseModel):
    """Database streaming backup target configuration."""

    engine: Literal["pg", "mysql"]
    database: str
    user: str = "backup_ro"
    host: str = "127.0.0.1"
    port: int = 5432
    password: str


class HostConfig(BaseModel):
    """Encrypted host configuration stored per server in config/hosts/<host_id>.enc.yaml."""

    host_id: str
    address: str
    ssh_port: int = 22
    group_id: str = "default"
    shard_id: str = "shard-01"
    key_type: Literal["ed25519", "rsa4096"] = "ed25519"
    allowed_roots: list[str]
    paths: list[str]
    excludes: list[str] = Field(default_factory=list)
    databases: list[DbTargetConfig] = Field(default_factory=list)
    ssh_private_key: str
    ssh_public_key: str


class SamlConfig(BaseModel):
    """Microsoft Entra ID (or compatible SAML 2.0 IdP) configuration."""

    idp_metadata_url: str | None = None
    idp_metadata_file: Path | None = None
    sp_entity_id: str = "https://backup-central.lab/saml/metadata"
    acs_url: str = "http://172.28.0.10:8000/saml/acs"
    role_claim: str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
    groups_claim: str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
    oid_claim: str = "http://schemas.microsoft.com/identity/claims/objectidentifier"
    role_mapping: dict[str, list[str]] = Field(
        default_factory=lambda: {
            "viewer": ["backup.viewer"],
            "operator": ["backup.operator"],
            "security_admin": ["backup.security_admin"],
        }
    )
    group_mapping: dict[str, list[str]] = Field(default_factory=dict)


def normalize_posix_path(raw: str) -> str:
    """Normalize a POSIX path strictly without resolving host symlinks."""
    if not raw or not raw.startswith("/"):
        raise ValueError(f"Path must be absolute: {raw!r}")
    parts: list[str] = []
    for part in raw.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            raise ValueError(f"Parent traversal '..' is not allowed in path: {raw!r}")
        parts.append(part)
    return "/" + "/".join(parts)


def validate_paths_within_roots(paths: list[str], allowed_roots: list[str]) -> list[str]:
    """Ensure every target path resides inside at least one allowed_root."""
    norm_roots = [normalize_posix_path(r) for r in allowed_roots]
    if not norm_roots:
        raise ValueError("allowed_roots cannot be empty")
    validated: list[str] = []
    for p in paths:
        norm_p = normalize_posix_path(p)
        if not any(norm_p == root or norm_p.startswith(root.rstrip("/") + "/") for root in norm_roots):
            raise ValueError(f"Path {norm_p!r} is outside allowed_roots {norm_roots}")
        validated.append(norm_p)
    return validated


def load_shard_config(settings: AppSettings, shard_id: str) -> ShardConfig:
    """Load shard YAML profile from config/shards/<shard_id>.yaml (or .lab.yaml fallback)."""
    shard_file = settings.config_dir / "shards" / f"{shard_id}.yaml"
    if not shard_file.exists():
        lab_file = settings.config_dir / "shards" / f"{shard_id}.lab.yaml"
        if lab_file.exists():
            shard_file = lab_file
        else:
            raise FileNotFoundError(f"Shard config not found: {shard_file}")
    data = yaml.safe_load(shard_file.read_text(encoding="utf-8"))
    return ShardConfig.model_validate(data)


def load_saml_config(settings: AppSettings) -> SamlConfig:
    """Load SAML config from config/saml.yaml (falls back to saml.lab.yaml if present)."""
    saml_file = settings.config_dir / "saml.yaml"
    if not saml_file.exists():
        lab_file = settings.config_dir / "saml.lab.yaml"
        if lab_file.exists():
            saml_file = lab_file
        else:
            raise FileNotFoundError(f"SAML config not found: {saml_file}")
    data = yaml.safe_load(saml_file.read_text(encoding="utf-8"))
    return SamlConfig.model_validate(data)
