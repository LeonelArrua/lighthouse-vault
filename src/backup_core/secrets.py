"""SOPS + age secret management and ephemeral SSH key handling in /dev/shm."""

from __future__ import annotations

import os
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import yaml

from backup_core.config import HostConfig


def ensure_age_key(age_key_path: Path) -> str:
    """Generate an age identity keypair if missing and return its public recipient."""
    age_key_path.parent.mkdir(parents=True, exist_ok=True)
    if not age_key_path.exists():
        proc = subprocess.run(
            ["age-keygen", "-o", str(age_key_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        os.chmod(age_key_path, 0o600)
        _ = proc

    for line in age_key_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# public key:"):
            return line.split(":", 1)[1].strip()
    proc = subprocess.run(
        ["age-keygen", "-y", str(age_key_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _shm_dir() -> Path:
    shm = Path("/dev/shm")
    return shm if shm.is_dir() else Path(tempfile.gettempdir())


def _secure_wipe_and_unlink(path: Path) -> None:
    try:
        if path.exists():
            size = path.stat().st_size
            with path.open("r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
            path.unlink()
    except OSError:
        if path.exists():
            path.unlink(missing_ok=True)


def encrypt_host_config(cfg: HostConfig, out_path: Path, age_key_path: Path) -> None:
    """Encrypt a HostConfig to YAML using SOPS + age (only secrets encrypted for auditability)."""
    recipient = ensure_age_key(age_key_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False)

    fd, tmp_raw = tempfile.mkstemp(prefix="host_cfg_", suffix=".yaml", dir=str(_shm_dir()))
    tmp_path = Path(tmp_raw)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)

        proc = subprocess.run(
            [
                "sops",
                "--encrypt",
                "--age",
                recipient,
                "--encrypted-regex",
                "^(ssh_private_key|password)$",
                "--input-type",
                "yaml",
                "--output-type",
                "yaml",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out_path.write_text(proc.stdout, encoding="utf-8")
        os.chmod(out_path, 0o600)
    finally:
        _secure_wipe_and_unlink(tmp_path)


def decrypt_host_config(enc_path: Path, age_key_path: Path) -> HostConfig:
    """Decrypt a SOPS-encrypted HostConfig directly into memory."""
    if not enc_path.exists():
        raise FileNotFoundError(f"Encrypted host config not found: {enc_path}")
    if not age_key_path.exists():
        raise FileNotFoundError(f"age key not found: {age_key_path}")

    env = os.environ.copy()
    env["SOPS_AGE_KEY_FILE"] = str(age_key_path)
    proc = subprocess.run(
        [
            "sops",
            "--decrypt",
            "--input-type",
            "yaml",
            "--output-type",
            "yaml",
            str(enc_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    data = yaml.safe_load(proc.stdout)
    return HostConfig.model_validate(data)


@contextmanager
def ephemeral_ssh_key(private_key_pem: str) -> Iterator[Path]:
    """Write an SSH private key temporarily into /dev/shm (0600) and wipe it on exit."""
    fd, tmp_raw = tempfile.mkstemp(prefix="bkp_ssh_", suffix=".key", dir=str(_shm_dir()))
    tmp_path = Path(tmp_raw)
    try:
        os.chmod(tmp_path, 0o600)
        normalized = private_key_pem if private_key_pem.endswith("\n") else private_key_pem + "\n"
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(normalized)
        os.chmod(tmp_path, 0o600)
        yield tmp_path
    finally:
        _secure_wipe_and_unlink(tmp_path)
