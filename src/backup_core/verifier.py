"""Pull-based host verification: TOFU host key pinning, healthcheck, and negative security tests."""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from backup_core.catalog import CatalogDB
from backup_core.config import AppSettings, HostConfig
from backup_core.secrets import decrypt_host_config, ephemeral_ssh_key


@dataclass
class VerifyResult:
    host_id: str
    hostname: str
    os_info: str
    rsync_version: str
    db_clients: str
    allowed_roots: list[str]
    fingerprint: str
    negative_tests_passed: dict[str, bool]


def known_hosts_path(settings: AppSettings, host_id: str) -> Path:
    return settings.state_dir / "known_hosts" / f"{host_id}.known_hosts"


def _pin_host_key(settings: AppSettings, host: HostConfig) -> str:
    kh_path = known_hosts_path(settings, host.host_id)
    kh_path.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["ssh-keyscan", "-p", str(host.ssh_port), "-T", "5", host.address],
        capture_output=True,
        text=True,
        check=True,
    )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines:
        raise RuntimeError(f"ssh-keyscan returned no host keys for {host.address}:{host.ssh_port}")
    kh_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(kh_path, 0o600)

    fp_proc = subprocess.run(
        ["ssh-keygen", "-lf", str(kh_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    first_fp = fp_proc.stdout.strip().splitlines()[0]
    return first_fp


def _base_ssh_args(key_path: Path, kh_path: Path, ssh_port: int) -> list[str]:
    return [
        "ssh",
        "-i",
        str(key_path),
        "-p",
        str(ssh_port),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={kh_path}",
        "-o",
        "ConnectTimeout=10",
    ]


def _run_ssh_cmd(
    host: HostConfig,
    key_path: Path,
    kh_path: Path,
    remote_cmd: str | None,
) -> subprocess.CompletedProcess[str]:
    cmd = _base_ssh_args(key_path, kh_path, host.ssh_port)
    cmd.append(f"backup-svc@{host.address}")
    if remote_cmd is not None:
        cmd.append(remote_cmd)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)


def _run_rsync_probe(
    host: HostConfig,
    key_path: Path,
    kh_path: Path,
    src: str,
    dst: str,
) -> subprocess.CompletedProcess[str]:
    ssh_cmd = " ".join(_base_ssh_args(key_path, kh_path, host.ssh_port))
    return subprocess.run(
        ["rsync", "-e", ssh_cmd, src, dst],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def verify_host(settings: AppSettings, catalog: CatalogDB, host_id: str) -> VerifyResult:
    """Pin SSH host key, query healthcheck metadata, and assert negative security controls."""
    host_row = catalog.get_host(host_id)
    if not host_row:
        raise KeyError(f"Host not registered in catalog: {host_id}")

    cfg = decrypt_host_config(Path(host_row["config_enc_path"]), settings.age_key_path)
    fingerprint = _pin_host_key(settings, cfg)
    kh_path = known_hosts_path(settings, host_id)

    with ephemeral_ssh_key(cfg.ssh_private_key) as key_path:
        hc = _run_ssh_cmd(cfg, key_path, kh_path, "healthcheck")
        if hc.returncode != 0:
            raise RuntimeError(f"healthcheck failed ({hc.returncode}): {hc.stderr.strip()}")

        info: dict[str, str] = {}
        for line in hc.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k.strip()] = v.strip()

        # Negative security tests: ALL must be rejected (returncode != 0)
        neg_results: dict[str, bool] = {}

        # 1. Arbitrary command / interactive shell rejected
        shell_probe = _run_ssh_cmd(cfg, key_path, kh_path, "id")
        neg_results["arbitrary_command_denied"] = shell_probe.returncode != 0

        # 2. Write push via rsync into allowed_roots rejected
        with tempfile.TemporaryDirectory() as tmp:
            probe_file = Path(tmp) / "evil.txt"
            probe_file.write_text("should-be-denied", encoding="utf-8")
            write_probe = _run_rsync_probe(
                cfg,
                key_path,
                kh_path,
                str(probe_file),
                f"backup-svc@{cfg.address}:{cfg.allowed_roots[0].rstrip('/')}/evil.txt",
            )
            neg_results["rsync_write_denied"] = write_probe.returncode != 0

            # 3. Reading /etc/shadow rejected
            shadow_probe = _run_rsync_probe(
                cfg,
                key_path,
                kh_path,
                f"backup-svc@{cfg.address}:/etc/shadow",
                str(Path(tmp) / "shadow"),
            )
            neg_results["read_etc_shadow_denied"] = shadow_probe.returncode != 0

            # 4. Reading /root/secret.txt (outside allowed_roots) rejected
            secret_probe = _run_rsync_probe(
                cfg,
                key_path,
                kh_path,
                f"backup-svc@{cfg.address}:/root/secret.txt",
                str(Path(tmp) / "secret.txt"),
            )
            neg_results["read_outside_roots_denied"] = secret_probe.returncode != 0

    failed_probes = [name for name, passed in neg_results.items() if not passed]
    if failed_probes:
        raise RuntimeError(
            f"Security verification failed for {host_id}; probes were NOT denied: {failed_probes}"
        )

    roots_reported = [r for r in info.get("allowed_roots", "").split(",") if r]
    result = VerifyResult(
        host_id=host_id,
        hostname=info.get("hostname", cfg.host_id),
        os_info=info.get("os", "unknown"),
        rsync_version=info.get("rsync_version", "unknown"),
        db_clients=info.get("db_clients", "none"),
        allowed_roots=roots_reported or cfg.allowed_roots,
        fingerprint=fingerprint,
        negative_tests_passed=neg_results,
    )

    catalog.mark_host_active(
        host_id=host_id,
        hostname=result.hostname,
        os_info=result.os_info,
        rsync_version=result.rsync_version,
        db_clients=result.db_clients,
        allowed_roots=result.allowed_roots,
        host_key_fingerprint=result.fingerprint,
    )
    return result
