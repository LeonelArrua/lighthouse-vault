"""Host registration, SSH keypair generation, and POSIX sh onboarding script rendering."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Literal

from backup_core.catalog import CatalogDB
from backup_core.config import (
    AppSettings,
    DbTargetConfig,
    HostConfig,
    normalize_posix_path,
    validate_paths_within_roots,
)
from backup_core.secrets import encrypt_host_config


def generate_ssh_keypair(key_type: Literal["ed25519", "rsa4096"], comment: str) -> tuple[str, str]:
    """Generate an exclusive SSH keypair without writing to persistent project directories."""
    with tempfile.TemporaryDirectory(dir="/dev/shm" if Path("/dev/shm").is_dir() else None) as tmp:
        priv_path = Path(tmp) / "id_key"
        cmd = ["ssh-keygen", "-q", "-N", "", "-C", comment, "-f", str(priv_path)]
        if key_type == "ed25519":
            cmd.extend(["-t", "ed25519"])
        else:
            cmd.extend(["-t", "rsa", "-b", "4096"])
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        priv = priv_path.read_text(encoding="utf-8")
        pub = Path(f"{priv_path}.pub").read_text(encoding="utf-8").strip()
        return priv, pub


def render_onboarding_script(
    settings: AppSettings,
    allowed_roots: list[str],
    ssh_public_key: str,
) -> str:
    """Render standalone POSIX sh onboarding script embedding dispatch.sh and ro-rsync.sh."""
    tmpl = (settings.templates_dir / "remote" / "onboard.sh.tmpl").read_text(encoding="utf-8")
    dispatch_script = (settings.templates_dir / "remote" / "dispatch.sh").read_text(encoding="utf-8").rstrip("\n")
    ro_rsync_script = (settings.templates_dir / "remote" / "ro-rsync.sh").read_text(encoding="utf-8").rstrip("\n")

    roots_csv = ",".join(normalize_posix_path(r) for r in allowed_roots)
    rendered = (
        tmpl.replace("__CENTRAL_IP__", settings.central_ip)
        .replace("__ALLOWED_ROOTS__", roots_csv)
        .replace("__SSH_PUBKEY__", ssh_public_key.strip())
        .replace("__DISPATCH_SCRIPT__", dispatch_script)
        .replace("__RO_RSYNC_SCRIPT__", ro_rsync_script)
    )
    return rendered


def add_host(
    settings: AppSettings,
    catalog: CatalogDB,
    *,
    host_id: str,
    address: str,
    allowed_roots: list[str],
    paths: list[str],
    excludes: list[str] | None = None,
    databases: list[DbTargetConfig] | None = None,
    ssh_port: int = 22,
    group_id: str = "default",
    shard_id: str = "shard-01",
    key_type: Literal["ed25519", "rsa4096"] = "ed25519",
) -> tuple[Path, Path]:
    """Create encrypted host config and standalone POSIX sh onboarding script."""
    norm_roots = [normalize_posix_path(r) for r in allowed_roots]
    norm_paths = validate_paths_within_roots(paths, norm_roots)

    priv_key, pub_key = generate_ssh_keypair(key_type, comment=f"backup-svc@{host_id}")
    cfg = HostConfig(
        host_id=host_id,
        address=address,
        ssh_port=ssh_port,
        group_id=group_id,
        shard_id=shard_id,
        key_type=key_type,
        allowed_roots=norm_roots,
        paths=norm_paths,
        excludes=excludes or [],
        databases=databases or [],
        ssh_private_key=priv_key,
        ssh_public_key=pub_key,
    )

    enc_path = settings.config_dir / "hosts" / f"{host_id}.enc.yaml"
    encrypt_host_config(cfg, enc_path, settings.age_key_path)

    onboard_dir = settings.state_dir / "onboarding"
    onboard_dir.mkdir(parents=True, exist_ok=True)
    onboard_script = onboard_dir / f"onboard-{host_id}.sh"
    onboard_script.write_text(
        render_onboarding_script(settings, norm_roots, pub_key),
        encoding="utf-8",
    )
    os.chmod(onboard_script, 0o750)

    catalog.upsert_host_pending(
        host_id=host_id,
        address=address,
        ssh_port=ssh_port,
        group_id=group_id,
        shard_id=shard_id,
        allowed_roots=norm_roots,
        config_enc_path=str(enc_path),
    )
    return enc_path, onboard_script
