"""Local incremental snapshot store abstraction (Hardlink lab store + ZFS prod store)."""

from __future__ import annotations

import os
import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path

from backup_core.config import AppSettings


class LocalSnapshotStore(ABC):
    """Interface for incremental local snapshots feeding Kopia and fast local restores."""

    @property
    @abstractmethod
    def uses_inplace(self) -> bool:
        """Whether rsync should update files in place (True for CoW ZFS, False for hardlink trees)."""

    @abstractmethod
    def prepare_snapshot(self, host_id: str, snapshot_id: str) -> tuple[Path, Path | None]:
        """Prepare staging directory and optional --link-dest path."""

    @abstractmethod
    def finalize_snapshot(self, host_id: str, snapshot_id: str) -> Path:
        """Seal snapshot as read-only and return its immutable local path."""

    @abstractmethod
    def list_snapshots(self, host_id: str) -> list[str]:
        """List existing local snapshot IDs for a host."""

    @abstractmethod
    def delete_snapshot(self, host_id: str, snapshot_id: str) -> None:
        """Remove a local snapshot (used during prune-local)."""


def _chmod_tree_readonly(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if not fpath.is_symlink():
                mode = fpath.stat().st_mode & 0o555
                os.chmod(fpath, mode)
    # Apply read-only on directories bottom-up so traversal works during file chmod
    for dirpath, _, _ in os.walk(root, topdown=False):
        dpath = Path(dirpath)
        mode = dpath.stat().st_mode & 0o555
        os.chmod(dpath, mode)


def _chmod_tree_writable(root: Path) -> None:
    for dirpath, _, filenames in os.walk(root):
        dpath = Path(dirpath)
        os.chmod(dpath, dpath.stat().st_mode | 0o700)
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if not fpath.is_symlink():
                os.chmod(fpath, fpath.stat().st_mode | 0o200)


class HardlinkSnapshotStore(LocalSnapshotStore):
    """Hardlink-based incremental snapshot store (rsync --link-dest) for Docker/ext4 labs."""

    def __init__(self, backups_dir: Path) -> None:
        self.backups_dir = backups_dir

    @property
    def uses_inplace(self) -> bool:
        return False

    def _host_root(self, host_id: str) -> Path:
        return self.backups_dir / host_id

    def _snapshots_dir(self, host_id: str) -> Path:
        return self._host_root(host_id) / "snapshots"

    def _tmp_dir(self, host_id: str, snapshot_id: str) -> Path:
        return self._snapshots_dir(host_id) / f".tmp-{snapshot_id}"

    def _final_dir(self, host_id: str, snapshot_id: str) -> Path:
        return self._snapshots_dir(host_id) / snapshot_id

    def prepare_snapshot(self, host_id: str, snapshot_id: str) -> tuple[Path, Path | None]:
        snaps_dir = self._snapshots_dir(host_id)
        snaps_dir.mkdir(parents=True, exist_ok=True)
        staging = self._tmp_dir(host_id, snapshot_id)
        if staging.exists():
            _chmod_tree_writable(staging)
            shutil.rmtree(staging)
        (staging / "files").mkdir(parents=True, exist_ok=True)
        (staging / "db").mkdir(parents=True, exist_ok=True)

        latest_link = self._host_root(host_id) / "latest"
        link_dest: Path | None = None
        if latest_link.is_symlink():
            resolved = latest_link.resolve()
            if resolved.is_dir():
                link_dest = resolved
        return staging, link_dest

    def finalize_snapshot(self, host_id: str, snapshot_id: str) -> Path:
        staging = self._tmp_dir(host_id, snapshot_id)
        final = self._final_dir(host_id, snapshot_id)
        if final.exists():
            raise FileExistsError(f"Snapshot already exists: {final}")
        staging.rename(final)
        _chmod_tree_readonly(final)

        latest_link = self._host_root(host_id) / "latest"
        tmp_link = self._host_root(host_id) / ".latest.tmp"
        if tmp_link.exists() or tmp_link.is_symlink():
            tmp_link.unlink()
        tmp_link.symlink_to(final)
        tmp_link.replace(latest_link)
        return final

    def list_snapshots(self, host_id: str) -> list[str]:
        snaps_dir = self._snapshots_dir(host_id)
        if not snaps_dir.exists():
            return []
        return sorted(
            p.name
            for p in snaps_dir.iterdir()
            if p.is_dir() and not p.name.startswith(".tmp-")
        )

    def delete_snapshot(self, host_id: str, snapshot_id: str) -> None:
        target = self._final_dir(host_id, snapshot_id)
        if not target.exists():
            return
        _chmod_tree_writable(target)
        shutil.rmtree(target)

        latest_link = self._host_root(host_id) / "latest"
        if latest_link.is_symlink() and latest_link.resolve() == target:
            remaining = self.list_snapshots(host_id)
            latest_link.unlink()
            if remaining:
                latest_link.symlink_to(self._final_dir(host_id, remaining[-1]))


class ZfsSnapshotStore(LocalSnapshotStore):
    """Production ZFS CoW snapshot store using rsync --inplace and zfs snapshot/destroy."""

    def __init__(self, pool_root: str, mount_root: Path) -> None:
        self.pool_root = pool_root.strip("/")
        self.mount_root = mount_root

    @property
    def uses_inplace(self) -> bool:
        return True

    def _dataset(self, host_id: str) -> str:
        return f"{self.pool_root}/{host_id}"

    def _mount_dir(self, host_id: str) -> Path:
        return self.mount_root / host_id

    def prepare_snapshot(self, host_id: str, snapshot_id: str) -> tuple[Path, Path | None]:
        dataset = self._dataset(host_id)
        mount_dir = self._mount_dir(host_id)
        exists = subprocess.run(
            ["zfs", "list", "-H", "-o", "name", dataset],
            capture_output=True,
            text=True,
            check=False,
        )
        if exists.returncode != 0:
            subprocess.run(
                [
                    "zfs",
                    "create",
                    "-p",
                    "-o",
                    "compression=zstd",
                    "-o",
                    f"mountpoint={mount_dir}",
                    dataset,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
        (mount_dir / "files").mkdir(parents=True, exist_ok=True)
        (mount_dir / "db").mkdir(parents=True, exist_ok=True)
        return mount_dir, None

    def finalize_snapshot(self, host_id: str, snapshot_id: str) -> Path:
        snap_spec = f"{self._dataset(host_id)}@{snapshot_id}"
        subprocess.run(["zfs", "snapshot", "-r", snap_spec], check=True, capture_output=True, text=True)
        return self._mount_dir(host_id) / ".zfs" / "snapshot" / snapshot_id

    def list_snapshots(self, host_id: str) -> list[str]:
        proc = subprocess.run(
            ["zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-r", self._dataset(host_id)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return []
        return [line.split("@", 1)[1] for line in proc.stdout.splitlines() if "@" in line]

    def delete_snapshot(self, host_id: str, snapshot_id: str) -> None:
        snap_spec = f"{self._dataset(host_id)}@{snapshot_id}"
        subprocess.run(["zfs", "destroy", snap_spec], check=True, capture_output=True, text=True)


def build_local_store(settings: AppSettings) -> LocalSnapshotStore:
    """Instantiate configured local snapshot store backend."""
    if settings.local_store_backend == "zfs":
        return ZfsSnapshotStore(settings.zfs_pool_root, settings.backups_dir)
    return HardlinkSnapshotStore(settings.backups_dir)
