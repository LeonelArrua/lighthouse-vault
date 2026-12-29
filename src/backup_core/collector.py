"""Pull-based collector: rsync files and SSH-streamed database dumps into LocalSnapshotStore."""

from __future__ import annotations

import subprocess
from pathlib import Path

from backup_core.config import AppSettings, HostConfig
from backup_core.local_store import LocalSnapshotStore
from backup_core.secrets import ephemeral_ssh_key
from backup_core.verifier import known_hosts_path


def _ssh_transport(key_path: Path, kh_path: Path, ssh_port: int) -> list[str]:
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
        "ConnectTimeout=15",
    ]


def _dir_size_bytes(root: Path) -> int:
    total = 0
    for item in root.rglob("*"):
        if item.is_file() and not item.is_symlink():
            total += item.stat().st_size
    return total


DEFAULT_SENSITIVE_EXCLUDES: tuple[str, ...] = (
    ".ssh/",
    "shadow",
    "shadow-*",
    "gshadow",
    "gshadow-*",
)


def collect_host_backup(
    settings: AppSettings,
    store: LocalSnapshotStore,
    host: HostConfig,
    snapshot_id: str,
) -> tuple[Path, int]:
    """Pull configured file paths and DB dumps from a verified remote host."""
    kh_path = known_hosts_path(settings, host.host_id)
    if not kh_path.exists():
        raise RuntimeError(f"Missing pinned known_hosts for {host.host_id}; run verify-host first")

    staging_dir, link_dest = store.prepare_snapshot(host.host_id, snapshot_id)
    files_dir = staging_dir / "files"
    db_dir = staging_dir / "db"

    with ephemeral_ssh_key(host.ssh_private_key) as key_path:
        ssh_cmd = " ".join(_ssh_transport(key_path, kh_path, host.ssh_port))

        for remote_path in host.paths:
            cmd = ["rsync", "-a", "--numeric-ids", "--relative"]
            if store.uses_inplace:
                cmd.append("--inplace")
            elif link_dest is not None and (link_dest / "files").is_dir():
                cmd.append(f"--link-dest={link_dest / 'files'}")
            for pattern in DEFAULT_SENSITIVE_EXCLUDES:
                cmd.append(f"--exclude={pattern}")
            for pattern in host.excludes:
                if not pattern or pattern.startswith("-") or "\n" in pattern or "\r" in pattern:
                    raise ValueError(f"Unsafe exclude pattern for {host.host_id}: {pattern!r}")
                cmd.append(f"--exclude={pattern}")
            cmd.extend(["-e", ssh_cmd, f"backup-svc@{host.address}:{remote_path}", f"{files_dir}/"])

            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"rsync failed for {host.host_id}:{remote_path} (rc={proc.returncode}): {proc.stderr.strip()}"
                )

        for db in host.databases:
            dump_cmd = f"dump-{db.engine} {db.database}"
            out_file = db_dir / f"{db.engine}_{db.database}.sql"
            ssh_args = [*_ssh_transport(key_path, kh_path, host.ssh_port), f"backup-svc@{host.address}", dump_cmd]
            with out_file.open("wb") as out_fh:
                proc = subprocess.run(
                    ssh_args,
                    input=f"{db.password}\n".encode("utf-8"),
                    stdout=out_fh,
                    stderr=subprocess.PIPE,
                    check=False,
                )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"DB stream {dump_cmd} failed for {host.host_id} (rc={proc.returncode}): "
                    f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
                )
            if out_file.stat().st_size == 0:
                raise RuntimeError(f"DB stream {dump_cmd} produced empty SQL file for {host.host_id}")

    size_bytes = _dir_size_bytes(staging_dir)
    final_path = store.finalize_snapshot(host.host_id, snapshot_id)
    return final_path, size_bytes
