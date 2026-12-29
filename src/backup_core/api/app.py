"""FastAPI application with SAML SSO endpoints and RBAC-protected backup operations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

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
from backup_core.cli import fetch_backup_subpath
from backup_core.config import (
    AppSettings,
    SamlConfig,
    load_saml_config,
    load_shard_config,
    validate_paths_within_roots,
)
from backup_core.alerts import read_recent_logs
from backup_core.health import check_all_hosts_health
from backup_core.kopia_driver import KopiaDriver
from backup_core.secrets import decrypt_host_config, encrypt_host_config


class UpdateTargetsRequest(BaseModel):
    paths: list[str]
    excludes: list[str] | None = None


class FetchBackupRequest(BaseModel):
    subpath: str
    out_dir: str = Field(default="/tmp/api-restore")


def create_app(
    settings: AppSettings | None = None,
    saml_config: SamlConfig | None = None,
) -> FastAPI:
    app_settings = settings or AppSettings()
    resolved_saml = saml_config or load_saml_config(app_settings)
    catalog = CatalogDB(app_settings.db_path)

    app = FastAPI(title="backup-core Control Plane API", version="0.1.0")
    app.state.settings = app_settings
    app.state.saml_config = resolved_saml
    app.state.catalog = catalog

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/health/fleet")
    def api_fleet_health(
        max_age_hours: float = 24.0,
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

    @app.get("/api/logs")
    def api_logs(
        limit: int = 50,
        host_id: str | None = None,
        level: str | None = None,
        user: SessionUser = Depends(require_role("viewer")),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        return {
            "actor": user.upn,
            "entries": read_recent_logs(cfg, limit=limit, host_id=host_id, level=level),
        }

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard_page() -> str:
        return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>LIGHTHOUSE-VAULT // CONSOLE</title>
  <style>
    :root {
      --bg: #0c0f0d;
      --panel: #121714;
      --border: #4a3f28;
      --brass: #d8a64e;
      --brass-dim: #8c6b31;
      --green: #64e386;
      --amber: #f0b44c;
      --red: #ff6b61;
      --ink: #e9e2cf;
      --muted: #8b8673;
    }
    * { box-sizing: border-box; }
    body {
      font-family: "IBM Plex Mono", "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace;
      background: var(--bg);
      color: var(--ink);
      margin: 0;
      padding: 1.5rem;
      line-height: 1.4;
      font-size: 13px;
    }
    body::before {
      content: "";
      position: fixed;
      inset: 0;
      pointer-events: none;
      background: repeating-linear-gradient(
        to bottom,
        rgba(0, 0, 0, 0) 0px,
        rgba(0, 0, 0, 0) 2px,
        rgba(0, 0, 0, 0.14) 3px
      );
      z-index: 999;
    }
    .frame {
      max-width: 1180px;
      margin: 0 auto;
      border: 2px solid var(--brass-dim);
      background: var(--panel);
      box-shadow: 0 0 0 1px #000 inset, 0 0 28px rgba(216, 166, 78, 0.08);
    }
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
      padding: 0.9rem 1.25rem;
      background: #171c18;
      border-bottom: 2px solid var(--brass-dim);
    }
    .brand { display: flex; align-items: center; gap: 1rem; }
    .ascii { color: var(--brass); font-size: 10px; line-height: 1.05; margin: 0; white-space: pre; }
    h1 { margin: 0; font-size: 1.15rem; letter-spacing: 0.12em; color: var(--brass); text-transform: uppercase; }
    .sub { color: var(--muted); font-size: 11px; margin-top: 0.2rem; }
    .actions { display: flex; gap: 0.5rem; }
    button, a.btn {
      font-family: inherit;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      background: #1d221d;
      color: var(--brass);
      border: 1px solid var(--brass-dim);
      padding: 0.45rem 0.85rem;
      cursor: pointer;
      text-decoration: none;
    }
    button:hover, a.btn:hover { background: var(--brass); color: #0c0f0d; }
    .section { padding: 1.1rem 1.25rem; border-bottom: 1px solid #2b2920; }
    .section:last-child { border-bottom: 0; }
    .sec-title {
      font-size: 11px;
      letter-spacing: 0.14em;
      color: var(--brass);
      text-transform: uppercase;
      margin: 0 0 0.8rem;
    }
    .sec-title::before { content: "■ "; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 0.75rem; }
    .card {
      border: 1px solid var(--border);
      background: #0f1310;
      padding: 0.75rem 0.9rem;
    }
    .card .label { font-size: 10px; letter-spacing: 0.1em; color: var(--muted); text-transform: uppercase; }
    .card .val { font-size: 1.35rem; font-weight: 700; margin-top: 0.25rem; color: var(--ink); font-variant-numeric: tabular-nums; }
    .card.ok .val { color: var(--green); }
    .card.warn .val { color: var(--amber); }
    .card.err .val { color: var(--red); }
    table { width: 100%; border-collapse: collapse; border: 1px solid var(--border); background: #0f1310; }
    th, td { padding: 0.6rem 0.75rem; text-align: left; border-bottom: 1px solid #24231c; font-size: 12px; vertical-align: middle; }
    th { background: #171b16; color: var(--brass); font-size: 10px; letter-spacing: 0.1em; text-transform: uppercase; }
    tr:last-child td { border-bottom: 0; }
    .led { display: inline-block; width: 8px; height: 8px; margin-right: 0.45rem; }
    .led.HEALTHY, .led.INFO { background: var(--green); box-shadow: 0 0 6px var(--green); }
    .led.DEGRADED, .led.WARNING { background: var(--amber); box-shadow: 0 0 6px var(--amber); }
    .led.DOWN, .led.ERROR { background: var(--red); box-shadow: 0 0 6px var(--red); }
    .status-txt.HEALTHY, .status-txt.INFO { color: var(--green); }
    .status-txt.DEGRADED, .status-txt.WARNING { color: var(--amber); }
    .status-txt.DOWN, .status-txt.ERROR { color: var(--red); }
    .bar-wrap { width: 120px; height: 8px; border: 1px solid var(--border); background: #090b0a; margin-top: 0.25rem; }
    .bar { height: 100%; background: var(--brass); }
    .muted { color: var(--muted); font-size: 11px; }
    .footer { padding: 0.65rem 1.25rem; background: #0f1310; border-top: 1px solid #2b2920; color: var(--muted); font-size: 11px; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="frame">
    <div class="topbar">
      <div class="brand">
        <pre class="ascii">  /^\\
  |*|
 /___\\
 [===]</pre>
        <div>
          <h1>LIGHTHOUSE-VAULT // TELEMETRY CONSOLE</h1>
          <div class="sub" id="updated">Initializing probe bus…</div>
        </div>
      </div>
      <div class="actions">
        <a class="btn" href="/saml/login">SAML Login</a>
        <button onclick="loadHealth()">[ Run Probes ]</button>
      </div>
    </div>

    <div class="section">
      <div class="sec-title">Fleet Summary</div>
      <div class="cards" id="cards"></div>
    </div>

    <div class="section">
      <div class="sec-title">Monitored Systems &amp; Backed-Up Volume</div>
      <table>
        <thead>
          <tr><th>Node</th><th>State</th><th>SSH Link</th><th>Last Snapshot</th><th>Replication</th><th>Stored Data</th><th>Count</th><th>Notes</th></tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>

    <div class="section">
      <div class="sec-title">Event Log &amp; Alert Stream</div>
      <table>
        <thead>
          <tr><th>Timestamp (UTC)</th><th>Level</th><th>Event</th><th>Node</th><th>Message</th></tr>
        </thead>
        <tbody id="logs"></tbody>
      </table>
    </div>

    <div class="footer">
      <span>KOPIA // SOPS-AGE // S3 OBJECT LOCK</span>
      <span>SYS: BACKUP-CORE v0.1.0</span>
    </div>
  </div>
  <script>
    async function loadHealth() {
      const [res, logRes] = await Promise.all([
        fetch('/api/health/fleet'),
        fetch('/api/logs?limit=25'),
      ]);
      if (!res.ok) {
        document.getElementById('updated').textContent = 'AUTH REQUIRED — SIGN IN VIA /SAML/LOGIN (HTTP ' + res.status + ')';
        return;
      }
      const d = await res.json();
      const maxBytes = Math.max(1, ...d.hosts.map(h => h.total_backed_up_bytes || 0));
      document.getElementById('updated').textContent = 'LAST PROBE: ' + d.checked_at;
      document.getElementById('cards').innerHTML = `
        <div class="card"><div class="label">Total Nodes</div><div class="val">${d.total_hosts}</div></div>
        <div class="card ok"><div class="label">Healthy</div><div class="val">${d.healthy}</div></div>
        <div class="card warn"><div class="label">Degraded</div><div class="val">${d.degraded}</div></div>
        <div class="card err"><div class="label">Down</div><div class="val">${d.down}</div></div>
        <div class="card"><div class="label">Vault Volume</div><div class="val">${d.total_backed_up_human}</div></div>
      `;
      document.getElementById('rows').innerHTML = d.hosts.map(h => {
        const pct = Math.max(2, Math.round(((h.total_backed_up_bytes || 0) / maxBytes) * 100));
        return `
        <tr>
          <td><strong>${h.host_id}</strong><br><span class="muted">${h.address}</span></td>
          <td><span class="led ${h.health}"></span><span class="status-txt ${h.health}">${h.health}</span></td>
          <td>${h.ssh_up === true ? 'UP · ' + h.ssh_latency_ms + 'ms' : (h.ssh_up === false ? 'DOWN' : 'SKIPPED')}</td>
          <td>${h.last_backup_at ? h.last_backup_at + '<br><span class="muted">' + h.last_backup_age_hours + 'h ago</span>' : '—'}</td>
          <td>${h.last_backup_status || '—'}</td>
          <td><strong>${h.total_backed_up_human}</strong> <span class="muted">(${h.total_backed_up_gb} GB)</span><div class="bar-wrap"><div class="bar" style="width:${pct}%"></div></div></td>
          <td>${h.total_backups}</td>
          <td class="muted">${h.reasons.join('; ') || 'OK'}</td>
        </tr>`;
      }).join('');
      if (logRes.ok) {
        const ld = await logRes.json();
        document.getElementById('logs').innerHTML = ld.entries.map(e => `
          <tr>
            <td class="muted" style="white-space:nowrap;">${e.timestamp}</td>
            <td><span class="led ${e.level}"></span><span class="status-txt ${e.level}">${e.level}</span></td>
            <td>${e.event}</td>
            <td>${e.host_id || '—'}</td>
            <td>${e.message}</td>
          </tr>
        `).join('') || '<tr><td colspan="5" class="muted">No log entries recorded.</td></tr>';
      }
    }
    loadHealth();
  </script>
</body>
</html>"""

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
        auth = make_saml_auth(request, request.app.state.saml_config)
        sso_url = auth.login(return_to=return_to)
        return RedirectResponse(url=sso_url, status_code=302)

    @app.post("/saml/acs")
    async def saml_acs(
        request: Request,
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> JSONResponse:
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
            samesite="lax",
            max_age=3600,
        )
        return resp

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
        return {"actor": user.upn, "backups": cat.list_backups(host_id=host_id)}

    @app.put("/api/hosts/{host_id}/targets")
    def update_host_targets(
        host_id: str,
        body: UpdateTargetsRequest,
        user: SessionUser = Depends(require_role("operator")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        row = cat.get_host(host_id)
        if not row:
            raise HTTPException(status_code=404, detail=f"Host not found: {host_id}")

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
                target_id=host_id,
                result="REJECTED_INVALID_PATH",
                detail=str(exc),
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        host_cfg.paths = validated_paths
        if body.excludes is not None:
            host_cfg.excludes = body.excludes
        encrypt_host_config(host_cfg, enc_path, cfg.age_key_path)

        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="UPDATE_TARGETS",
            target_id=host_id,
            result="OK",
            detail=f"paths={host_cfg.paths}",
        )
        return {
            "host_id": host_id,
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
        try:
            source, dest = fetch_backup_subpath(
                cfg, cat, backup_id, body.subpath, Path(body.out_dir)
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            cat.record_audit(
                actor_upn=user.upn,
                actor_oid=user.oid,
                role=user.role,
                action="FETCH_BACKUP",
                target_id=backup_id,
                result="ERROR",
                detail=str(exc),
            )
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="FETCH_BACKUP",
            target_id=backup_id,
            result="OK",
            detail=f"source={source} subpath={body.subpath}",
        )
        return {"backup_id": backup_id, "source": source, "restored_to": str(dest)}

    @app.post("/api/shards/{shard_id}/maintenance")
    def api_run_maintenance(
        shard_id: str,
        user: SessionUser = Depends(require_role("security_admin")),
        cat: CatalogDB = Depends(get_catalog_dep),
        cfg: AppSettings = Depends(get_settings_dep),
    ) -> dict[str, Any]:
        shard_cfg = load_shard_config(cfg, shard_id)
        out = KopiaDriver().run_maintenance(shard_cfg)
        cat.record_maintenance(shard_id, "OK", out)
        cat.record_audit(
            actor_upn=user.upn,
            actor_oid=user.oid,
            role=user.role,
            action="RUN_MAINTENANCE",
            target_id=shard_id,
            result="OK",
            detail="kopia maintenance run --full",
        )
        return {"shard_id": shard_id, "status": "OK", "output": out}

    @app.get("/api/audit")
    def api_list_audit(
        limit: int = 100,
        user: SessionUser = Depends(require_role("security_admin")),
        cat: CatalogDB = Depends(get_catalog_dep),
    ) -> dict[str, Any]:
        _ = user
        return {"entries": cat.list_audit(limit=limit)}

    return app
