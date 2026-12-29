"""FastAPI headless control plane API with SAML SSO, RBAC, CSRF/header guards, and audit logging."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from backup_core.alerts import log_event, read_recent_logs
from backup_core.api.rbac import (
    SESSION_COOKIE_NAME,
    SessionUser,
    get_catalog_dep,
    get_settings_dep,
    issue_session_token,
    require_role,
)
from backup_core.api.saml import make_saml_auth, process_acs_response
from backup_core.catalog import CatalogDB
from backup_core.cli import execute_host_backup, fetch_backup_subpath
from backup_core.config import (
    AppSettings,
    SamlConfig,
    load_saml_config,
    load_shard_config,
    validate_identifier,
    validate_paths_within_roots,
    validate_production_settings,
)
from backup_core.health import check_all_hosts_health, probe_host_health
from backup_core.kopia_driver import KopiaDriver
from backup_core.local_store import build_local_store
from backup_core.secrets import decrypt_host_config, encrypt_host_config

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class UpdateTargetsRequest(BaseModel):
    paths: list[str]
    excludes: list[str] | None = None


class FetchBackupRequest(BaseModel):
    subpath: str
    out_dir: str = Field(default="/tmp/api-restore")


class PruneLocalRequest(BaseModel):
    keep_last: int = Field(default=1, ge=0, le=1000)


def _is_safe_relative_redirect(target: str) -> bool:
    if not target or not target.startswith("/") or target.startswith("//"):
        return False
    if "\\" in target or any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        return False
    return True


def _validate_id_or_400(value: str, label: str) -> str:
    try:
        return validate_identifier(value, label=label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _validate_restore_subpath(subpath: str) -> str:
    if not subpath or any(ord(ch) < 32 or ord(ch) == 127 for ch in subpath):
        raise HTTPException(status_code=400, detail="Invalid restore subpath")
    if "\\" in subpath:
        raise HTTPException(status_code=400, detail="Backslashes are not allowed in subpath")
    parts = [p for p in subpath.strip("/").split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise HTTPException(status_code=400, detail="Invalid path traversal in restore subpath")
    return "/".join(parts)


def _validate_restore_out_dir(raw_out_dir: str, cfg: AppSettings) -> Path:
    if not raw_out_dir or not raw_out_dir.startswith("/"):
        raise HTTPException(status_code=400, detail="out_dir must be an absolute path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_out_dir) or "\\" in raw_out_dir:
        raise HTTPException(status_code=400, detail="Invalid characters in out_dir")
    resolved = Path(raw_out_dir).resolve(strict=False)
    allowed = [Path(r).resolve(strict=False) for r in cfg.restore_allowed_roots]
    if not any(resolved == root or root in resolved.parents for root in allowed):
        raise HTTPException(
            status_code=400,
            detail="out_dir is outside permitted restore directories",
        )
    return resolved


def _discover_shards(cfg: AppSettings) -> list[dict[str, Any]]:
    shards_dir = cfg.config_dir / "shards"
    if not shards_dir.exists():
        return []

    seen: set[str] = set()
    shard_ids: list[str] = []
    for path in sorted(shards_dir.glob("*.yaml")):
        if path.name.endswith(".example.yaml"):
            continue
        shard_id = path.name.removesuffix(".lab.yaml").removesuffix(".yaml")
        if shard_id not in seen:
            seen.add(shard_id)
            shard_ids.append(shard_id)

    shards: list[dict[str, Any]] = []
    for shard_id in shard_ids:
        try:
            sc = load_shard_config(cfg, shard_id)
        except Exception:  # noqa: BLE001
            continue
        shards.append(
            {
                "shard_id": sc.shard_id,
                "backend": sc.backend,
                "bucket": sc.bucket,
                "prefix": sc.prefix,
                "region": sc.region,
                "retention_mode": sc.retention_mode,
                "retention_days": sc.retention_days,
                "endpoint": sc.endpoint,
            }
        )
    return shards


def create_app(
    settings: AppSettings | None = None,
    saml_config: SamlConfig | None = None,
) -> FastAPI:
    app_settings = settings or AppSettings()
    validate_production_settings(app_settings)
    resolved_saml = saml_config or load_saml_config(app_settings)
    catalog = CatalogDB(app_settings.db_path)

    app = FastAPI(title="Lighthouse Vault Control Plane API", version="0.1.0")
    app.state.settings = app_settings
    app.state.saml_config = resolved_saml
    app.state.catalog = catalog

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        # CSRF Origin verification on browser state-changing /api/* requests
        if request.method in STATE_CHANGING_METHODS and request.url.path.startswith("/api/"):
            origin = request.headers.get("origin")
            if origin:
                origin_host = urlparse(origin).netloc.lower()
                request_host = (request.headers.get("host") or request.url.netloc).lower()
                if not origin_host or origin_host != request_host:
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Cross-origin state-changing request rejected"},
                    )

        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/saml/metadata")
    def saml_metadata(request: Request) -> Response:
        auth = make_saml_auth(request, request.app.state.saml_config)
        metadata_xml = auth.get_settings().get_sp_metadata()
        errors = auth.get_settings().validate_metadata(metadata_xml)
        if errors:
            raise HTTPException(status_code=500, detail=f"Invalid SP metadata: {errors}")
        return Response(content=metadata_xml, media_type="application/xml")

    @app.get("/saml/login")
    def saml_login(request: Request, return_to: str = "/api/hosts") -> RedirectResponse:
        safe_return = return_to if _is_safe_relative_redirect(return_to) else "/"
        auth = make_saml_auth(request, request.app.state.saml_config)
        sso_url = auth.login(return_to=safe_return)
        return RedirectResponse(url=sso_url, status_code=302)

    @app.post("/saml/acs")
    async def saml_acs(
        request: Request,
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> Response:
        form = dict(await request.form())
        principal = process_acs_response(request, request.app.state.saml_config, form)
        session_user = SessionUser(upn=principal.upn, oid=principal.oid, role=principal.role)
        token = issue_session_token(cfg, session_user)

        cat.record_audit(
            actor_upn=principal.upn,
            actor_oid=principal.oid,
            role=principal.role,
            action="SAML_LOGIN",
            target_id=None,
            result="OK",
            detail=f"roles={principal.raw_roles}",
        )

        accept = request.headers.get("accept", "")
        relay = str(form.get("RelayState") or "")
        resp: Response
        if "text/html" in accept.lower() and _is_safe_relative_redirect(relay):
            resp = RedirectResponse(url=relay, status_code=303)
        else:
            resp = JSONResponse(
                content={
                    "authenticated": True,
                    "upn": principal.upn,
                    "oid": principal.oid,
                    "role": principal.role,
                }
            )
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
            max_age=3600,
        )
        return resp

    @app.get("/api/me")
    def api_me(user: SessionUser = Depends(require_role("viewer"))) -> dict[str, str]:
        return {"upn": user.upn, "oid": user.oid, "role": user.role}

    @app.post("/api/logout")
    def api_logout(
        user: SessionUser = Depends(require_role("viewer")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> JSONResponse:
        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="LOGOUT",
            target_id=None,
            result="OK",
            detail="session cleared",
        )
        resp = JSONResponse(content={"logged_out": True})
        resp.delete_cookie(
            key=SESSION_COOKIE_NAME,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
        )
        return resp

    @app.get("/api/health/fleet")
    def api_fleet_health(
        max_age_hours: float = Query(24.0, gt=0.0, le=8760.0),
        skip_ssh: bool = False,
        user: SessionUser = Depends(require_role("viewer")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        summary = check_all_hosts_health(
            cfg,
            cat,
            max_backup_age_hours=max_age_hours,
            skip_ssh=skip_ssh,
        )
        summary["actor"] = user.upn
        return summary

    @app.post("/api/hosts/{host_id}/probe")
    def api_probe_host(
        host_id: str,
        max_age_hours: float = Query(24.0, gt=0.0, le=8760.0),
        skip_ssh: bool = False,
        user: SessionUser = Depends(require_role("viewer")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        _ = user
        safe_host_id = _validate_id_or_400(host_id, "host_id")
        try:
            res = probe_host_health(
                cfg,
                cat,
                safe_host_id,
                max_backup_age_hours=max_age_hours,
                skip_ssh=skip_ssh,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return res.to_dict()

    @app.post("/api/hosts/{host_id}/backup")
    def api_backup_host(
        host_id: str,
        user: SessionUser = Depends(require_role("operator")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        safe_host_id = _validate_id_or_400(host_id, "host_id")
        try:
            res = execute_host_backup(cfg, cat, safe_host_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RuntimeError as exc:
            cat.record_audit(
                actor_upn=user.upn,
                actor_oid=user.oid,
                role=user.role,
                action="RUN_BACKUP",
                target_id=safe_host_id,
                result="ERROR",
                detail=str(exc),
            )
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            log_event(
                cfg,
                level="ERROR",
                event="API_BACKUP_ERROR",
                message=str(exc),
                host_id=safe_host_id,
            )
            cat.record_audit(
                actor_upn=user.upn,
                actor_oid=user.oid,
                role=user.role,
                action="RUN_BACKUP",
                target_id=safe_host_id,
                result="ERROR",
                detail="internal error",
            )
            raise HTTPException(status_code=500, detail="Internal server error") from exc

        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="RUN_BACKUP",
            target_id=safe_host_id,
            result=str(res.get("status", "OK")),
            detail=f"backup_id={res.get('backup_id')} bytes={res.get('size_bytes')}",
        )
        return res

    @app.post("/api/hosts/{host_id}/prune")
    def api_prune_host(
        host_id: str,
        body: PruneLocalRequest,
        user: SessionUser = Depends(require_role("operator")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        safe_host_id = _validate_id_or_400(host_id, "host_id")
        row = cat.get_host(safe_host_id)
        if not row:
            raise HTTPException(status_code=404, detail=f"Host not found: {safe_host_id}")

        store = build_local_store(cfg)
        local_rows = cat.list_local_backups_for_host(safe_host_id)
        to_prune = local_rows[body.keep_last :]
        pruned_ids: list[str] = []
        for snap_row in to_prune:
            snap_id = snap_row["local_snapshot_id"]
            if snap_id:
                store.delete_snapshot(safe_host_id, snap_id)
            cat.mark_backup_cloud_only(snap_row["backup_id"])
            pruned_ids.append(snap_row["backup_id"])

        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="PRUNE_LOCAL",
            target_id=safe_host_id,
            result="OK",
            detail=f"keep_last={body.keep_last} pruned={len(pruned_ids)}",
        )
        return {"host_id": safe_host_id, "pruned_to_cloud_only": pruned_ids}

    @app.get("/api/logs")
    def api_logs(
        limit: int = Query(50, ge=1, le=500),
        host_id: str | None = None,
        level: str | None = None,
        user: SessionUser = Depends(require_role("viewer")),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        safe_host_id = _validate_id_or_400(host_id, "host_id") if host_id else None
        return {
            "actor": user.upn,
            "entries": read_recent_logs(cfg, limit=limit, host_id=safe_host_id, level=level),
        }

    @app.get("/api/shards")
    def api_shards(
        user: SessionUser = Depends(require_role("viewer")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        return {
            "actor": user.upn,
            "shards": _discover_shards(cfg),
            "maintenance_runs": cat.list_maintenance(limit=30),
        }

    @app.get("/api/hosts")
    def list_hosts(
        user: SessionUser = Depends(require_role("viewer")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        hosts = cat.list_hosts()
        sanitized: list[dict[str, Any]] = []
        for h in hosts:
            enc_path = Path(h["config_enc_path"])
            paths: list[str] = []
            excludes: list[str] = []
            if enc_path.exists() and cfg.age_key_path.exists():
                decrypted = decrypt_host_config(enc_path, cfg.age_key_path)
                paths = decrypted.paths
                excludes = decrypted.excludes
            sanitized.append(
                {
                    "host_id": h["host_id"],
                    "address": h["address"],
                    "ssh_port": h["ssh_port"],
                    "group_id": h["group_id"],
                    "shard_id": h["shard_id"],
                    "status": h["status"],
                    "hostname": h["hostname"],
                    "os_info": h["os_info"],
                    "allowed_roots": h["allowed_roots"],
                    "paths": paths,
                    "excludes": excludes,
                    "verified_at": h["verified_at"],
                }
            )
        return {"actor": user.upn, "role": user.role, "hosts": sanitized}

    @app.get("/api/backups")
    def list_backups(
        host_id: str | None = None,
        user: SessionUser = Depends(require_role("viewer")),
        cat: CatalogDB = Depends(get_catalog_dep),
    ) -> dict[str, Any]:
        safe_host_id = _validate_id_or_400(host_id, "host_id") if host_id else None
        return {"actor": user.upn, "backups": cat.list_backups(host_id=safe_host_id)}

    @app.put("/api/hosts/{host_id}/targets")
    def update_host_targets(
        host_id: str,
        body: UpdateTargetsRequest,
        user: SessionUser = Depends(require_role("operator")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        safe_host_id = _validate_id_or_400(host_id, "host_id")
        row = cat.get_host(safe_host_id)
        if not row:
            raise HTTPException(status_code=404, detail=f"Host not found: {safe_host_id}")

        enc_path = Path(row["config_enc_path"])
        host_cfg = decrypt_host_config(enc_path, cfg.age_key_path)
        try:
            validated_paths = validate_paths_within_roots(body.paths, host_cfg.allowed_roots)
        except ValueError as exc:
            cat.record_audit(
                actor_upn=user.upn,
                actor_oid=user.oid,
                role=user.role,
                action="UPDATE_TARGETS",
                target_id=safe_host_id,
                result="REJECTED_INVALID_PATH",
                detail=str(exc),
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if body.excludes is not None:
            for pattern in body.excludes:
                if not pattern or pattern.startswith("-") or "\n" in pattern or "\r" in pattern:
                    raise HTTPException(status_code=400, detail=f"Invalid exclude pattern: {pattern!r}")
            host_cfg.excludes = body.excludes

        host_cfg.paths = validated_paths
        encrypt_host_config(host_cfg, enc_path, cfg.age_key_path)

        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="UPDATE_TARGETS",
            target_id=safe_host_id,
            result="OK",
            detail=f"paths={host_cfg.paths}",
        )
        return {
            "host_id": safe_host_id,
            "paths": host_cfg.paths,
            "excludes": host_cfg.excludes,
            "updated_by": user.upn,
        }

    @app.post("/api/backups/{backup_id}/fetch")
    def api_fetch_backup(
        backup_id: str,
        body: FetchBackupRequest,
        user: SessionUser = Depends(require_role("operator")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        safe_backup_id = _validate_id_or_400(backup_id, "backup_id")
        safe_subpath = _validate_restore_subpath(body.subpath)
        safe_out_dir = _validate_restore_out_dir(body.out_dir, cfg)
        try:
            source, dest = fetch_backup_subpath(
                cfg, cat, safe_backup_id, safe_subpath, safe_out_dir
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            log_event(
                cfg,
                level="ERROR",
                event="API_FETCH_ERROR",
                message=str(exc),
                backup_id=safe_backup_id,
            )
            cat.record_audit(
                actor_upn=user.upn,
                actor_oid=user.oid,
                role=user.role,
                action="FETCH_BACKUP",
                target_id=safe_backup_id,
                result="ERROR",
                detail="restore failed",
            )
            raise HTTPException(status_code=500, detail="Restore failed") from exc

        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="FETCH_BACKUP",
            target_id=safe_backup_id,
            result="OK",
            detail=f"source={source} subpath={safe_subpath}",
        )
        return {"backup_id": safe_backup_id, "source": source, "restored_to": str(dest)}

    @app.post("/api/shards/{shard_id}/maintenance")
    def api_run_maintenance(
        shard_id: str,
        user: SessionUser = Depends(require_role("security_admin")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        safe_shard_id = _validate_id_or_400(shard_id, "shard_id")
        try:
            shard_cfg = load_shard_config(cfg, safe_shard_id)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        out = KopiaDriver().run_maintenance(shard_cfg)
        cat.record_maintenance(safe_shard_id, "OK", out)
        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="RUN_MAINTENANCE",
            target_id=safe_shard_id,
            result="OK",
            detail="kopia maintenance run --full",
        )
        return {"shard_id": safe_shard_id, "status": "OK", "output": out}

    @app.get("/api/audit")
    def api_list_audit(
        limit: int = Query(100, ge=1, le=500),
        user: SessionUser = Depends(require_role("security_admin")),
        cat: CatalogDB = Depends(get_catalog_dep),
    ) -> dict[str, Any]:
        _ = user
        return {"entries": cat.list_audit(limit=limit)}

    return app
