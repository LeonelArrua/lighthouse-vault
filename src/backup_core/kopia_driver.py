"""Decoupled wrapper around the official unmodified Kopia CLI binary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from backup_core.config import ShardConfig, validate_pin_label


class KopiaDriver:
    """Invokes `/usr/bin/kopia` via --config-file and --json without touching AWS Secrets Manager."""

    def __init__(self, kopia_bin: str = "kopia") -> None:
        self.kopia_bin = kopia_bin

    def _run(
        self,
        shard: ShardConfig,
        args: list[str],
        *,
        password: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["KOPIA_USE_KEYRING"] = "false"
        if shard.ca_cert_path and shard.ca_cert_path.exists():
            env["SSL_CERT_FILE"] = str(shard.ca_cert_path)
        if password is not None:
            env["KOPIA_PASSWORD"] = password
        shard.kopia_config_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [self.kopia_bin, *args, "--config-file", str(shard.kopia_config_path)]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"kopia {' '.join(args[:3])} failed (rc={proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()}"
            )
        return proc

    def _repo_backend_args(self, shard: ShardConfig, *, include_retention: bool = True) -> list[str]:
        if shard.backend == "s3":
            if not shard.bucket:
                raise ValueError(f"Shard {shard.shard_id} uses s3 backend but bucket is empty")
            args = [
                "s3",
                "--bucket",
                shard.bucket,
                "--region",
                shard.region,
            ]
            if shard.prefix:
                args.extend(["--prefix", shard.prefix.rstrip("/") + "/"])
            if shard.endpoint:
                clean_ep = shard.endpoint.removeprefix("https://").removeprefix("http://").rstrip("/")
                args.extend(["--endpoint", clean_ep])
            if include_retention and shard.retention_mode and shard.retention_days > 0:
                args.extend(
                    [
                        "--retention-mode",
                        shard.retention_mode,
                        "--retention-period",
                        f"{shard.retention_days * 24}h",
                    ]
                )
            return args

        if shard.backend == "filesystem":
            if not shard.filesystem_path:
                raise ValueError(f"Shard {shard.shard_id} uses filesystem backend but filesystem_path is empty")
            Path(shard.filesystem_path).mkdir(parents=True, exist_ok=True)
            return ["filesystem", "--path", shard.filesystem_path]

        raise ValueError(f"Unsupported Kopia backend: {shard.backend}")

    def init_shard(self, shard: ShardConfig, password: str) -> None:
        """Initialize a new Kopia repository for the given shard."""
        backend_args = self._repo_backend_args(shard, include_retention=True)
        self._run(
            shard,
            ["repository", "create", *backend_args, "--persist-credentials"],
            password=password,
        )
        if shard.backend == "s3" and shard.retention_mode and shard.retention_days > 0:
            self._run(shard, ["maintenance", "set", "--extend-object-locks=true"])

        policy_args = ["policy", "set", "--global"]
        if shard.compression:
            policy_args.extend(["--compression", shard.compression])
        if shard.keep_daily is not None:
            policy_args.extend(["--keep-daily", str(shard.keep_daily)])
        if shard.keep_weekly is not None:
            policy_args.extend(["--keep-weekly", str(shard.keep_weekly)])
        if shard.keep_monthly is not None:
            policy_args.extend(["--keep-monthly", str(shard.keep_monthly)])
        if len(policy_args) > 3:
            self._run(shard, policy_args)

    def connect_shard(self, shard: ShardConfig, password: str) -> None:
        """Connect to an existing Kopia repository (e.g. disaster recovery on clean central)."""
        backend_args = self._repo_backend_args(shard, include_retention=False)
        self._run(
            shard,
            ["repository", "connect", *backend_args, "--persist-credentials"],
            password=password,
        )

    def create_snapshot(
        self,
        shard: ShardConfig,
        source_path: Path,
        tags: dict[str, str] | None = None,
        *,
        override_source: str | None = None,
    ) -> str:
        """Snapshot a read-only local snapshot directory and return kopia_snapshot_id."""
        args = ["snapshot", "create", str(source_path), "--json"]
        if override_source:
            args.extend(["--override-source", override_source])
        if tags:
            for k, v in tags.items():
                args.extend(["--tags", f"{k}:{v}"])
        proc = self._run(shard, args)
        data = json.loads(proc.stdout)
        snap_id = data.get("id")
        if not snap_id:
            raise RuntimeError(f"Kopia snapshot output missing id: {proc.stdout}")
        return str(snap_id)

    def backup_inventory(self, shard: ShardConfig, hosts_dir: Path) -> str | None:
        """Snapshot encrypted host configs (.enc.yaml) to the shard repository for DR recovery."""
        if not hosts_dir.exists() or not any(hosts_dir.glob("*.enc.yaml")):
            return None
        return self.create_snapshot(
            shard,
            hosts_dir,
            tags={"kind": "inventory", "shard": shard.shard_id},
            override_source="backup-core@central:/inventory/hosts",
        )

    def restore_path(
        self,
        shard: ShardConfig,
        kopia_snapshot_id: str,
        rel_subpath: str,
        out_dir: Path,
    ) -> Path:
        """Restore a relative file or directory from a Kopia snapshot into out_dir."""
        clean_sub = rel_subpath.strip("/")
        target_spec = f"{kopia_snapshot_id}/{clean_sub}" if clean_sub else kopia_snapshot_id
        out_dir.mkdir(parents=True, exist_ok=True)
        dest = out_dir / Path(clean_sub).name if clean_sub else out_dir

        with tempfile.TemporaryDirectory(prefix="kopia_restore_") as tmp_dir:
            tmp_target = Path(tmp_dir) / (Path(clean_sub).name if clean_sub else "snapshot")
            self._run(
                shard,
                [
                    "restore",
                    target_spec,
                    str(tmp_target),
                    "--overwrite-files",
                    "--overwrite-directories",
                ],
            )
            if tmp_target.is_dir():
                if dest.exists():
                    shutil.rmtree(dest)
                shutil.copytree(tmp_target, dest)
            elif tmp_target.is_file():
                shutil.copy2(tmp_target, dest)
            else:
                raise FileNotFoundError(f"Restored path not found in Kopia output: {tmp_target}")
        return dest

    def list_snapshots(self, shard: ShardConfig) -> list[dict]:
        """List all Kopia snapshots directly from the repository (for DR discovery)."""
        proc = self._run(shard, ["snapshot", "list", "--all", "--json"])
        data = json.loads(proc.stdout or "[]")
        return list(data) if isinstance(data, list) else []

    def pin_snapshot(self, shard: ShardConfig, kopia_snapshot_id: str, pin_name: str) -> None:
        """Pin a Kopia snapshot so retention policies never remove it until unpinned."""
        safe_pin = validate_pin_label(pin_name)
        self._run(shard, ["snapshot", "pin", f"--add={safe_pin}", kopia_snapshot_id])

    def unpin_snapshot(self, shard: ShardConfig, kopia_snapshot_id: str, pin_name: str) -> None:
        """Remove a pin label from a Kopia snapshot."""
        safe_pin = validate_pin_label(pin_name)
        self._run(shard, ["snapshot", "pin", f"--remove={safe_pin}", kopia_snapshot_id])

    def run_maintenance(self, shard: ShardConfig) -> str:
        """Run full Kopia maintenance (extends retention locks on deduplicated blobs)."""
        proc = self._run(shard, ["maintenance", "run", "--full"])
        return (proc.stdout or proc.stderr or "maintenance completed").strip()
