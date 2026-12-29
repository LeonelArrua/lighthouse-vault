(() => {
  "use strict";

  const ROLE_LEVEL = {
    viewer: 1,
    operator: 2,
    security_admin: 3,
  };

  const TAB_ORDER = ["overview", "hosts", "backups", "logs", "admin"];
  const VALID_TABS = new Set(TAB_ORDER);

  const state = {
    user: null,
    activeTab: "overview",
    fleet: null,
    hosts: [],
    backups: [],
    logs: [],
    shards: [],
    maintenanceRuns: [],
    auditEntries: [],
    sshCache: {},
    autoRefreshTimer: null,
    lastModalTrigger: null,
  };

  function escapeHtml(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function formatBytes(bytes) {
    let val = Math.max(Number(bytes) || 0, 0);
    const units = ["B", "KB", "MB", "GB", "TB"];
    for (let i = 0; i < units.length; i++) {
      if (val < 1024 || i === units.length - 1) {
        return i === 0 ? `${Math.round(val)} B` : `${val.toFixed(2)} ${units[i]}`;
      }
      val /= 1024;
    }
    return `${val.toFixed(2)} TB`;
  }

  function formatDateTime(iso) {
    if (!iso) return "Sin registro";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return new Intl.DateTimeFormat("es-AR", {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(d);
  }

  function formatRelativeTime(iso) {
    if (!iso) return "Nunca";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const diffSec = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    if (diffSec < 60) return "Hace instantes";
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `Hace ${diffMin} min`;
    const diffHours = Math.floor(diffMin / 60);
    if (diffHours < 24) return `Hace ${diffHours} h`;
    const diffDays = Math.floor(diffHours / 24);
    return `Hace ${diffDays} ${diffDays === 1 ? "día" : "días"}`;
  }

  function shortRef(backupId) {
    if (!backupId) return "—";
    const parts = String(backupId).split("-");
    return `#${parts[parts.length - 1]}`;
  }

  function parseRoots(raw) {
    if (Array.isArray(raw)) return raw;
    if (typeof raw === "string") {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      } catch (_e) {
        return raw.split(",").map((s) => s.trim()).filter(Boolean);
      }
    }
    return [];
  }

  function hasRole(minRole) {
    if (!state.user) return false;
    return (ROLE_LEVEL[state.user.role] || 0) >= (ROLE_LEVEL[minRole] || 99);
  }

  /* Semantic descriptions with non-color symbol differentiation (WCAG 1.4.1) */
  function describeHealth(health) {
    if (health === "HEALTHY") return { label: "Operativo", cls: "badge-ok", sym: "✓" };
    if (health === "DEGRADED") return { label: "Requiere atención", cls: "badge-warn", sym: "!" };
    if (health === "DOWN") return { label: "Sin conexión", cls: "badge-err", sym: "✕" };
    return { label: "Desconocido", cls: "badge-neutral", sym: "•" };
  }

  function describeHostStatus(status) {
    if (status === "ACTIVE") return { label: "Verificado y activo", cls: "badge-ok", sym: "✓" };
    if (status === "PENDING_ONBOARD") return { label: "Pendiente de activación", cls: "badge-warn", sym: "!" };
    return { label: status || "Sin estado", cls: "badge-neutral", sym: "•" };
  }

  function describeReplication(status) {
    if (status === "LOCAL_AND_CLOUD") return { label: "Local y nube", cls: "badge-ok", sym: "✓" };
    if (status === "CLOUD_ONLY") return { label: "Solo en la nube", cls: "badge-neutral", sym: "☁" };
    if (status === "LOCAL_ONLY_PENDING_CLOUD") return { label: "Pendiente subir a nube", cls: "badge-warn", sym: "!" };
    return { label: "Sin copias", cls: "badge-neutral", sym: "•" };
  }

  function describeReason(reason) {
    const r = String(reason || "");
    if (!r) return "";
    if (r.includes("no backups recorded")) return "Todavía no se realizó ninguna copia";
    if (r.includes("has not replicated to cloud")) return "La última copia aún no se sincronizó con la nube";
    if (r.includes("stale")) return "La última copia supera el tiempo máximo configurado";
    if (r.includes("ssh unreachable")) return "No se pudo establecer conexión SSH con el servidor";
    if (r.includes("PENDING_ONBOARD")) return "Falta completar la verificación inicial del equipo";
    return r;
  }

  function describeLogEvent(entry) {
    const ev = entry.event || "";
    if (ev === "BACKUP_STARTED") return "Respaldo iniciado";
    if (ev === "BACKUP_COMPLETED") return "Respaldo completado";
    if (ev === "ALERT") return "Alerta del sistema";
    if (ev === "ALERT_WEBHOOK_FAILED") return "Fallo al enviar notificación externa";
    if (ev === "ALERT_WEBHOOK_REJECTED") return "URL de notificación rechazada";
    if (ev === "API_BACKUP_ERROR") return "Error en respaldo solicitado";
    if (ev === "API_FETCH_ERROR") return "Error al restaurar archivos";
    return ev || "Evento";
  }

  function describeLogLevel(level) {
    if (level === "ERROR") return { label: "Error", cls: "badge-err", sym: "✕" };
    if (level === "WARNING") return { label: "Advertencia", cls: "badge-warn", sym: "!" };
    return { label: "Info", cls: "badge-ok", sym: "✓" };
  }

  function describeLogMessage(entry) {
    const msg = String(entry.message || "");
    if (entry.event === "BACKUP_STARTED" && entry.host_id) {
      return `Iniciando copia de seguridad de ${entry.host_id}.`;
    }
    if (entry.event === "BACKUP_COMPLETED") {
      const bytes = entry.extra && entry.extra.size_bytes !== undefined
        ? formatBytes(entry.extra.size_bytes)
        : null;
      return bytes
        ? `Copia finalizada (${bytes}) y sincronizada con el almacenamiento inmutable.`
        : "Copia finalizada y sincronizada con el almacenamiento inmutable.";
    }
    return msg;
  }

  function describeCloudWatchStorageType(st) {
    const map = {
      StandardStorage: "Standard",
      StandardIAStorage: "Standard-IA",
      OneZoneIAStorage: "One Zone-IA",
      GlacierInstantRetrievalStorage: "Glacier Instant Retrieval",
      GlacierStorage: "Glacier Flexible",
      DeepArchiveStorage: "Glacier Deep Archive",
      IntelligentTieringFAStorage: "Intelligent-Tiering FA",
      IntelligentTieringIAStorage: "Intelligent-Tiering IA",
    };
    return map[st] || st;
  }

  function describeStorageClass(sc) {
    const map = {
      STANDARD: "S3 Standard",
      STANDARD_IA: "S3 Standard-IA",
      ONEZONE_IA: "S3 One Zone-IA",
      INTELLIGENT_TIERING: "S3 Intelligent-Tiering",
      GLACIER_IR: "S3 Glacier Instant Retrieval",
      GLACIER: "S3 Glacier Flexible Retrieval",
      DEEP_ARCHIVE: "S3 Glacier Deep Archive",
    };
    return map[String(sc || "").toUpperCase()] || sc || "No especificada";
  }

  function describeAuditAction(action) {
    const map = {
      SAML_LOGIN: "Inicio de sesión SSO",
      LOGOUT: "Cierre de sesión",
      FETCH_BACKUP: "Restauración de archivos",
      UPDATE_TARGETS: "Actualización de rutas de respaldo",
      RUN_BACKUP: "Ejecución manual de respaldo",
      PRUNE_LOCAL: "Limpieza de caché local",
      PIN_BACKUP: "Copia congelada por incidente",
      UNPIN_BACKUP: "Congelamiento de copia removido",
      RUN_MAINTENANCE: "Mantenimiento de repositorio",
      ALERT: "Alerta registrada",
    };
    if (map[action]) return map[action];
    if (String(action || "").startsWith("HTTP_")) return "Acceso denegado a operación restringida";
    return action || "Operación";
  }

  function describeAuditDetail(entry) {
    const d = String(entry.detail || "");
    if (!d || entry.action === "SAML_LOGIN") return "Sesión autenticada correctamente.";
    if (entry.action === "LOGOUT") return "Sesión finalizada por el usuario.";
    if (entry.action === "FETCH_BACKUP") {
      const srcMatch = d.match(/source=(\S+)/);
      const subMatch = d.match(/subpath=(.+)$/);
      const srcTxt = srcMatch
        ? (srcMatch[1] === "LOCAL" ? "Caché local" : "Nube")
        : "Repositorio";
      return subMatch ? `Origen: ${srcTxt} · Archivo: ${subMatch[1]}` : `Origen: ${srcTxt}`;
    }
    if (entry.action === "PRUNE_LOCAL") {
      const keep = d.match(/keep_last=(\d+)/);
      const pruned = d.match(/pruned=(\d+)/);
      if (keep && pruned) {
        return `Copias liberadas de caché local: ${pruned[1]} (conservando las ${keep[1]} más recientes).`;
      }
    }
    if (entry.action === "RUN_MAINTENANCE") {
      return "Compactación completa y extensión de bloqueos de retención.";
    }
    if (d.startsWith("Required minimum role")) {
      return "Intento bloqueado por permisos insuficientes.";
    }
    return d;
  }

  function renderBadge(info) {
    const sym = info.sym || "•";
    return `<span class="badge ${escapeHtml(info.cls)}"><span class="badge-symbol" aria-hidden="true">${escapeHtml(sym)}</span><span>${escapeHtml(info.label)}</span></span>`;
  }

  function setBusy(containerId, busy, showSkeleton = false) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.setAttribute("aria-busy", busy ? "true" : "false");
    if (busy && showSkeleton && !el.children.length) {
      el.innerHTML = `<div class="loading-state" role="status">Cargando información…</div>`;
    }
  }

  function toast(message, kind = "ok") {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.setAttribute("role", kind === "err" ? "alert" : "status");
    el.textContent = message;
    container.appendChild(el);
    window.setTimeout(() => {
      el.remove();
    }, 5000);
  }

  function showAuthGate(statusMessage) {
    state.user = null;
    stopAutoRefresh();
    document.getElementById("console-app").classList.add("hidden");
    document.getElementById("auth-gate").classList.remove("hidden");
    const statusEl = document.getElementById("auth-status");
    if (statusEl) {
      if (statusMessage) {
        statusEl.textContent = statusMessage;
        statusEl.classList.remove("hidden");
      } else {
        statusEl.textContent = "";
        statusEl.classList.add("hidden");
      }
    }
  }

  function showConsole() {
    document.getElementById("auth-gate").classList.add("hidden");
    document.getElementById("console-app").classList.remove("hidden");
    const upn = state.user.upn || "";
    const emailEl = document.getElementById("operator-upn");
    emailEl.textContent = upn;
    document.getElementById("operator-initials").textContent = (upn[0] || "U").toUpperCase();
    document.getElementById("btn-logout").setAttribute("aria-label", `Cerrar sesión de ${upn}`);
    document.getElementById("session-subtitle").textContent = "Conectado";
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(url, Object.assign({}, options, { headers, credentials: "same-origin" }));
    if (res.status === 401) {
      showAuthGate(state.user ? "Tu sesión expiró. Volvé a iniciar sesión." : "");
      const err = new Error("Sesión requerida");
      err.status = 401;
      throw err;
    }
    if (res.status === 502 || res.status === 503 || res.status === 504) {
      showAuthGate("El servicio central no está disponible temporalmente.");
      const err = new Error("Servicio no disponible");
      err.status = res.status;
      throw err;
    }
    let data = null;
    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      data = await res.json();
    } else {
      const text = await res.text();
      data = text ? { detail: text } : null;
    }
    if (!res.ok) {
      const detail = (data && (data.detail || data.message)) || `Error HTTP ${res.status}`;
      const err = new Error(String(detail));
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function populateHostSelect(selectId, hostIds) {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    const current = sel.value;
    sel.innerHTML = `<option value="">Todos los equipos</option>` + hostIds
      .map((id) => `<option value="${escapeHtml(id)}">${escapeHtml(id)}</option>`)
      .join("");
    if (hostIds.includes(current)) {
      sel.value = current;
    }
  }

  function refreshHostDropdowns() {
    const ids = new Set();
    for (const h of state.hosts) ids.add(h.host_id);
    if (state.fleet && Array.isArray(state.fleet.hosts)) {
      for (const h of state.fleet.hosts) ids.add(h.host_id);
    }
    const sorted = Array.from(ids).sort();
    populateHostSelect("backup-filter-host", sorted);
    populateHostSelect("log-filter-host", sorted);
  }

  /* ==========================================================================
     TAB 1: Resumen
     ========================================================================== */
  async function loadOverview(skipSsh = true) {
    const maxAge = document.getElementById("select-max-age").value || "24";
    const btnLive = document.getElementById("btn-probe-live");
    const btnFast = document.getElementById("btn-probe-fast");
    btnLive.disabled = true;
    btnFast.disabled = true;
    setBusy("overview-cards", true, !state.fleet);
    const origLiveText = btnLive.textContent;
    if (!skipSsh) btnLive.textContent = "Verificando…";
    try {
      const d = await apiFetch(
        `/api/health/fleet?max_age_hours=${encodeURIComponent(maxAge)}&skip_ssh=${skipSsh ? "true" : "false"}`
      );
      for (const h of d.hosts || []) {
        if (h.ssh_up !== null && h.ssh_up !== undefined) {
          state.sshCache[h.host_id] = { ssh_up: h.ssh_up, ssh_latency_ms: h.ssh_latency_ms };
        } else if (state.sshCache[h.host_id]) {
          h.ssh_up = state.sshCache[h.host_id].ssh_up;
          h.ssh_latency_ms = state.sshCache[h.host_id].ssh_latency_ms;
        }
      }
      state.fleet = d;
      renderOverview();
      refreshHostDropdowns();
      if (!skipSsh) {
        toast(`Verificación completada: ${d.healthy} de ${d.total_hosts} equipos operativos.`, d.down > 0 ? "err" : (d.degraded > 0 ? "warn" : "ok"));
      }
    } catch (err) {
      if (err.status !== 401) toast(`No se pudo actualizar el estado: ${err.message}`, "err");
    } finally {
      setBusy("overview-cards", false);
      btnLive.textContent = origLiveText;
      btnLive.disabled = false;
      btnFast.disabled = false;
    }
  }

  function renderOverview() {
    const d = state.fleet;
    if (!d) return;

    document.getElementById("overview-checked-at").textContent =
      `Última actualización: ${formatDateTime(d.checked_at)}`;

    const banner = document.getElementById("fleet-banner");
    if (d.total_hosts === 0) {
      banner.className = "status-banner";
      banner.innerHTML = `
        <div>
          <div class="banner-title">No hay equipos registrados todavía</div>
          <div class="banner-sub">Registrá un servidor desde la herramienta de administración para comenzar a respaldar.</div>
        </div>
      `;
    } else if (d.down > 0) {
      banner.className = "status-banner banner-err";
      banner.innerHTML = `
        <div>
          <div class="banner-title">${escapeHtml(d.down)} ${d.down === 1 ? "equipo no responde" : "equipos no responden"}</div>
          <div class="banner-sub">Revisá la conectividad de red o el servicio SSH en los servidores marcados abajo.</div>
        </div>
        ${renderBadge({ label: "Atención prioritaria", cls: "badge-err", sym: "✕" })}
      `;
    } else if (d.degraded > 0) {
      banner.className = "status-banner banner-warn";
      banner.innerHTML = `
        <div>
          <div class="banner-title">${escapeHtml(d.degraded)} ${d.degraded === 1 ? "equipo requiere revisión" : "equipos requieren revisión"}</div>
          <div class="banner-sub">Todos los servidores están accesibles, pero hay copias pendientes o desactualizadas.</div>
        </div>
        ${renderBadge({ label: "Revisión sugerida", cls: "badge-warn", sym: "!" })}
      `;
    } else {
      banner.className = "status-banner banner-ok";
      banner.innerHTML = `
        <div>
          <div class="banner-title">Todos los equipos están protegidos y operativos</div>
          <div class="banner-sub">Las copias de seguridad están al día y sincronizadas con el almacenamiento inmutable.</div>
        </div>
        ${renderBadge({ label: "Protección activa", cls: "badge-ok", sym: "✓" })}
      `;
    }

    const totalSnapshots = d.hosts.reduce((acc, h) => acc + (Number(h.total_backups) || 0), 0);
    const issues = (Number(d.degraded) || 0) + (Number(d.down) || 0);

    document.getElementById("kpi-cards").innerHTML = `
      <div class="kpi-card">
        <span class="kpi-label">Equipos operativos</span>
        <span class="kpi-value tone-ok">${escapeHtml(d.healthy)} / ${escapeHtml(d.total_hosts)}</span>
        <span class="kpi-hint">Servidores monitoreados</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Volumen respaldado</span>
        <span class="kpi-value tone-brass">${escapeHtml(formatBytes(d.total_backed_up_bytes))}</span>
        <span class="kpi-hint">Espacio total protegido</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Puntos de recuperación</span>
        <span class="kpi-value">${escapeHtml(totalSnapshots)}</span>
        <span class="kpi-hint">${totalSnapshots === 1 ? "Copia catalogada" : "Copias catalogadas"}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Incidencias activas</span>
        <span class="kpi-value ${issues > 0 ? "tone-warn" : "tone-ok"}">${escapeHtml(issues)}</span>
        <span class="kpi-hint">${issues === 0 ? "Sin alertas pendientes" : "Equipos por revisar"}</span>
      </div>
    `;

    const hostInfoMap = new Map(state.hosts.map((item) => [item.host_id, item]));
    const container = document.getElementById("overview-cards");

    if (!d.hosts.length) {
      container.innerHTML = `<div class="empty-state">Aún no hay equipos registrados en el catálogo.</div>`;
      return;
    }

    const totalBytes = Math.max(1, Number(d.total_backed_up_bytes) || 0);
    const maxBytes = Math.max(1, ...d.hosts.map((h) => Number(h.total_backed_up_bytes) || 0));
    const canOperate = hasRole("operator");

    container.innerHTML = d.hosts.map((h) => {
      const extraHost = hostInfoMap.get(h.host_id) || {};
      const osInfo = extraHost.os_info || "Sistema Linux";
      const healthInfo = describeHealth(h.health);
      const replInfo = describeReplication(h.last_backup_status);
      const bytes = Number(h.total_backed_up_bytes) || 0;
      const sharePct = d.total_backed_up_bytes > 0 ? ((bytes / totalBytes) * 100).toFixed(1) : "0.0";
      const barPct = bytes > 0 ? Math.max(4, Math.round((bytes / maxBytes) * 100)) : 0;

      let sshLabel = "Pendiente de prueba";
      if (h.ssh_up === true) {
        sshLabel = `En línea (${h.ssh_latency_ms} ms)`;
      } else if (h.ssh_up === false) {
        sshLabel = "No responde";
      }

      const reasons = (h.reasons || []).map(describeReason).filter(Boolean);
      const noteText = reasons.length ? reasons.join(" · ") : "Respaldos verificados y al día.";

      return `
        <article class="entity-card" aria-label="Equipo ${escapeHtml(h.host_id)}">
          <div class="entity-top">
            <div class="entity-title-group">
              <h3 class="entity-title">${escapeHtml(h.host_id)}</h3>
              <div class="entity-sub">
                <span>${escapeHtml(h.address)}</span>
                <span aria-hidden="true">·</span>
                <span>${escapeHtml(osInfo)}</span>
              </div>
            </div>
            ${renderBadge(healthInfo)}
          </div>

          <div class="meter-block">
            <div class="meter-header">
              <span>Volumen respaldado: <strong>${escapeHtml(formatBytes(bytes))}</strong></span>
              <span class="kpi-hint">${escapeHtml(sharePct)}% del total · ${escapeHtml(h.total_backups)} ${Number(h.total_backups) === 1 ? "copia" : "copias"}</span>
            </div>
            <div class="meter-track" aria-hidden="true"><div class="meter-fill" style="width:${barPct}%"></div></div>
          </div>

          <div class="meta-grid">
            <div class="meta-item">
              <span class="meta-label">Conexión SSH</span>
              <span class="meta-val">${escapeHtml(sshLabel)}</span>
            </div>
            <div class="meta-item">
              <span class="meta-label">Última copia</span>
              <span class="meta-val">${escapeHtml(formatRelativeTime(h.last_backup_at))}</span>
              ${h.last_backup_at ? `<span class="meta-sub">${escapeHtml(formatDateTime(h.last_backup_at))}</span>` : ""}
            </div>
            <div class="meta-item">
              <span class="meta-label">Ubicación</span>
              <span class="meta-val">${escapeHtml(replInfo.label)}</span>
            </div>
          </div>

          <div class="card-footer">
            <span class="kpi-hint">${escapeHtml(noteText)}</span>
            <div class="action-group">
              <button type="button" class="btn btn-sm" data-action="probe" data-host="${escapeHtml(h.host_id)}" aria-label="Probar conexión SSH con ${escapeHtml(h.host_id)}">Probar conexión</button>
              ${canOperate ? `<button type="button" class="btn btn-primary btn-sm" data-action="backup" data-host="${escapeHtml(h.host_id)}" aria-label="Respaldar ahora ${escapeHtml(h.host_id)}">Respaldar ahora</button>` : ""}
            </div>
          </div>
        </article>
      `;
    }).join("");
  }

  async function probeSingleHost(hostId, btn) {
    const maxAge = document.getElementById("select-max-age").value || "24";
    const origText = btn ? btn.textContent : "";
    if (btn) {
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      btn.textContent = "Probando…";
    }
    try {
      const h = await apiFetch(
        `/api/hosts/${encodeURIComponent(hostId)}/probe?max_age_hours=${encodeURIComponent(maxAge)}&skip_ssh=false`,
        { method: "POST" }
      );
      state.sshCache[hostId] = { ssh_up: h.ssh_up, ssh_latency_ms: h.ssh_latency_ms };
      const info = describeHealth(h.health);
      const lat = h.ssh_latency_ms !== null ? ` (${h.ssh_latency_ms} ms)` : "";
      toast(`${hostId}: ${info.label}${lat}`, h.health === "HEALTHY" ? "ok" : "warn");
      await loadOverview(true);
    } catch (err) {
      if (err.status !== 401) toast(`No se pudo verificar ${hostId}: ${err.message}`, "err");
    } finally {
      if (btn) {
        btn.textContent = origText;
        btn.removeAttribute("aria-busy");
        btn.disabled = false;
      }
    }
  }

  async function pollJob(jobId, intervalMs = 1500, timeoutMs = 3600000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const job = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}`);
      if (job.status === "SUCCEEDED") return job.result || {};
      if (job.status === "FAILED") {
        throw new Error(job.error_message || "La operación falló");
      }
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
    throw new Error("Tiempo de espera agotado esperando la operación en segundo plano");
  }

  async function runBackupForHost(hostId, btn) {
    if (!hasRole("operator")) return;
    const origText = btn ? btn.textContent : "";
    if (btn) {
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      btn.textContent = "Respaldando…";
    }
    toast(`Iniciando copia de seguridad en ${hostId}…`, "ok");
    try {
      let res = await apiFetch(`/api/hosts/${encodeURIComponent(hostId)}/backup`, { method: "POST" });
      if (res && res.job_id) {
        res = await pollJob(res.job_id);
      }
      const kind = res.status === "LOCAL_AND_CLOUD" ? "ok" : "warn";
      toast(`Copia completada en ${hostId} (${formatBytes(res.size_bytes)}).`, kind);
      await Promise.all([loadOverview(true), loadBackups(), loadLogs()]);
    } catch (err) {
      if (err.status !== 401) toast(`Error al respaldar ${hostId}: ${err.message}`, "err");
    } finally {
      if (btn) {
        btn.textContent = origText;
        btn.removeAttribute("aria-busy");
        btn.disabled = false;
      }
    }
  }

  /* ==========================================================================
     TAB 2: Equipos y rutas
     ========================================================================== */
  async function loadHosts() {
    setBusy("hosts-list", true, !state.hosts.length);
    try {
      const d = await apiFetch("/api/hosts");
      state.hosts = d.hosts || [];
      renderHosts();
      if (state.fleet) renderOverview();
      refreshHostDropdowns();
    } catch (err) {
      if (err.status !== 401) toast(`No se pudo cargar la lista de equipos: ${err.message}`, "err");
    } finally {
      setBusy("hosts-list", false);
    }
  }

  function renderHosts() {
    const n = state.hosts.length;
    document.getElementById("hosts-count").textContent = `${n} ${n === 1 ? "equipo" : "equipos"}`;
    const container = document.getElementById("hosts-list");

    if (!n) {
      container.innerHTML = `<div class="empty-state">No hay servidores registrados actualmente.</div>`;
      return;
    }

    const canOperate = hasRole("operator");

    container.innerHTML = state.hosts.map((h) => {
      const statusInfo = describeHostStatus(h.status);
      const roots = parseRoots(h.allowed_roots);
      const paths = h.paths || [];
      const excludes = h.excludes || [];

      const rootsHtml = roots.length
        ? roots.map((r) => `<span class="path-chip">${escapeHtml(r)}</span>`).join("")
        : `<span class="kpi-hint">Sin definir</span>`;
      const pathsHtml = paths.length
        ? paths.map((p) => `<span class="path-chip">${escapeHtml(p)}</span>`).join("")
        : `<span class="kpi-hint">Sin rutas configuradas</span>`;
      const excludesHtml = excludes.length
        ? excludes.map((e) => `<span class="path-chip">${escapeHtml(e)}</span>`).join("")
        : `<span class="kpi-hint">Ninguna exclusión</span>`;

      return `
        <article class="entity-card" aria-label="Configuración de ${escapeHtml(h.host_id)}">
          <div class="entity-top">
            <div class="entity-title-group">
              <h2 class="entity-title">${escapeHtml(h.host_id)}</h2>
              <div class="entity-sub">
                <span>Dirección: ${escapeHtml(h.address)}:${escapeHtml(h.ssh_port)}</span>
                <span aria-hidden="true">·</span>
                <span>Sistema: ${escapeHtml(h.os_info || "Linux")}</span>
                <span aria-hidden="true">·</span>
                <span>Grupo: ${escapeHtml(h.group_id)}</span>
                <span aria-hidden="true">·</span>
                <span>Repositorio: ${escapeHtml(h.shard_id)}</span>
              </div>
            </div>
            ${renderBadge(statusInfo)}
          </div>

          <div class="meta-grid">
            <div class="meta-item">
              <span class="meta-label">Directorios raíz permitidos</span>
              <div class="chips-row">${rootsHtml}</div>
            </div>
            <div class="meta-item">
              <span class="meta-label">Carpetas respaldadas</span>
              <div class="chips-row">${pathsHtml}</div>
            </div>
            <div class="meta-item">
              <span class="meta-label">Exclusiones</span>
              <div class="chips-row">${excludesHtml}</div>
            </div>
          </div>

          <div class="card-footer">
            <span class="kpi-hint">Verificado: ${escapeHtml(formatDateTime(h.verified_at))}</span>
            ${canOperate ? `
              <div class="action-group">
                <button type="button" class="btn btn-sm" data-action="edit-targets" data-host="${escapeHtml(h.host_id)}" aria-label="Configurar rutas de ${escapeHtml(h.host_id)}">Configurar rutas</button>
                <button type="button" class="btn btn-sm" data-action="open-prune" data-host="${escapeHtml(h.host_id)}" aria-label="Liberar caché local de ${escapeHtml(h.host_id)}">Liberar caché local</button>
                <button type="button" class="btn btn-sm" data-action="open-manual-backup" data-host="${escapeHtml(h.host_id)}" aria-label="Copia manual o por incidente de ${escapeHtml(h.host_id)}">Copia manual / incidente</button>
                <button type="button" class="btn btn-primary btn-sm" data-action="backup" data-host="${escapeHtml(h.host_id)}" aria-label="Respaldar ahora ${escapeHtml(h.host_id)}">Respaldar ahora</button>
              </div>
            ` : ""}
          </div>
        </article>
      `;
    }).join("");
  }

  /* ==========================================================================
     TAB 3: Copias y restauración
     ========================================================================== */
  async function loadBackups() {
    const hostId = document.getElementById("backup-filter-host").value;
    const qs = hostId ? `?host_id=${encodeURIComponent(hostId)}` : "";
    setBusy("backups-list", true, !state.backups.length);
    try {
      const d = await apiFetch(`/api/backups${qs}`);
      state.backups = d.backups || [];
      renderBackups();
    } catch (err) {
      if (err.status !== 401) toast(`No se pudo cargar el catálogo de copias: ${err.message}`, "err");
    } finally {
      setBusy("backups-list", false);
    }
  }

  function renderBackups() {
    const statusFilter = document.getElementById("backup-filter-status").value;
    const search = document.getElementById("backup-filter-search").value.trim().toLowerCase();
    const filtered = state.backups.filter((b) => {
      if (statusFilter && b.status !== statusFilter) return false;
      if (search) {
        const hay = `${b.backup_id} ${b.host_id} ${b.shard_id} ${formatDateTime(b.finished_at || b.started_at)}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    const container = document.getElementById("backups-list");
    if (!filtered.length) {
      container.innerHTML = `<div class="empty-state">No se encontraron copias de seguridad con los filtros seleccionados.</div>`;
      return;
    }

    const canOperate = hasRole("operator");
    const canAdmin = hasRole("security_admin");
    container.innerHTML = filtered.map((b) => {
      const repl = describeReplication(b.status);
      const ts = b.finished_at || b.started_at;
      const ref = shortRef(b.backup_id);
      const isPinned = Boolean(b.pinned);
      const pinBadge = isPinned
        ? renderBadge({ label: "Congelada", cls: "badge-warn", sym: "★" })
        : "";
      const pinMeta = isPinned && b.pin_reason
        ? `<span aria-hidden="true">·</span><span>Motivo: <strong>${escapeHtml(b.pin_reason)}</strong></span>`
        : "";
      const pinAction = isPinned
        ? (canAdmin ? `<button type="button" class="btn btn-sm" data-action="unpin" data-backup="${escapeHtml(b.backup_id)}" aria-label="Quitar congelamiento de copia ${escapeHtml(ref)}">Quitar congelamiento</button>` : "")
        : (canOperate ? `<button type="button" class="btn btn-sm" data-action="open-pin" data-backup="${escapeHtml(b.backup_id)}" aria-label="Congelar copia ${escapeHtml(ref)} por incidente">Congelar</button>` : "");
      return `
        <article class="list-row">
          <div class="list-row-main">
            <div class="list-row-title">
              <span>${escapeHtml(b.host_id)}</span>
              <span class="ref-chip">Copia ${escapeHtml(ref)}</span>
              ${renderBadge(repl)}
              ${pinBadge}
            </div>
            <div class="list-row-meta">
              <span>${escapeHtml(formatRelativeTime(ts))} (${escapeHtml(formatDateTime(ts))})</span>
              <span aria-hidden="true">·</span>
              <span>Repositorio: ${escapeHtml(b.shard_id)}</span>
              ${pinMeta}
            </div>
          </div>
          <div class="list-row-right">
            <span class="size-pill">${escapeHtml(formatBytes(b.size_bytes))}</span>
            ${pinAction}
            ${canOperate ? `<button type="button" class="btn btn-primary btn-sm" data-action="open-restore" data-backup="${escapeHtml(b.backup_id)}" aria-label="Restaurar archivos de ${escapeHtml(b.host_id)} copia ${escapeHtml(ref)}">Restaurar archivos</button>` : ""}
          </div>
        </article>
      `;
    }).join("");
  }

  /* ==========================================================================
     TAB 4: Actividad y alertas
     ========================================================================== */
  async function loadLogs() {
    const hostId = document.getElementById("log-filter-host").value;
    const level = document.getElementById("log-filter-level").value;
    const limit = document.getElementById("log-filter-limit").value || "50";
    const params = new URLSearchParams({ limit });
    if (hostId) params.set("host_id", hostId);
    if (level) params.set("level", level);
    setBusy("logs-list", true, !state.logs.length);
    try {
      const d = await apiFetch(`/api/logs?${params.toString()}`);
      state.logs = d.entries || [];
      renderLogs();
    } catch (err) {
      if (err.status !== 401) toast(`No se pudo cargar la actividad: ${err.message}`, "err");
    } finally {
      setBusy("logs-list", false);
    }
  }

  function renderLogs() {
    const search = document.getElementById("log-filter-search").value.trim().toLowerCase();
    const filtered = state.logs.filter((e) => {
      if (!search) return true;
      const hay = `${describeLogEvent(e)} ${e.host_id || ""} ${describeLogMessage(e)}`.toLowerCase();
      return hay.includes(search);
    });

    const errCount = filtered.filter((e) => e.level === "ERROR").length;
    const warnCount = filtered.filter((e) => e.level === "WARNING").length;

    document.getElementById("log-summary-cards").innerHTML = `
      <div class="kpi-card">
        <span class="kpi-label">Eventos listados</span>
        <span class="kpi-value">${escapeHtml(filtered.length)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Advertencias</span>
        <span class="kpi-value ${warnCount > 0 ? "tone-warn" : "tone-ok"}">${escapeHtml(warnCount)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Errores</span>
        <span class="kpi-value ${errCount > 0 ? "tone-err" : "tone-ok"}">${escapeHtml(errCount)}</span>
      </div>
    `;

    const container = document.getElementById("logs-list");
    if (!filtered.length) {
      container.innerHTML = `<div class="empty-state">No hay eventos registrados para los filtros actuales.</div>`;
      return;
    }

    container.innerHTML = filtered.map((e) => {
      const lvl = describeLogLevel(e.level || "INFO");
      const title = describeLogEvent(e);
      const message = describeLogMessage(e);
      const hostTag = e.host_id ? `<span class="ref-chip">${escapeHtml(e.host_id)}</span>` : "";
      const refTag = e.backup_id ? `<span class="ref-chip">Copia ${escapeHtml(shortRef(e.backup_id))}</span>` : "";

      return `
        <article class="list-row">
          <div class="list-row-main">
            <div class="list-row-title">
              ${renderBadge(lvl)}
              <span>${escapeHtml(title)}</span>
              ${hostTag}
              ${refTag}
            </div>
            <div class="list-row-meta">
              <span>${escapeHtml(message)}</span>
            </div>
          </div>
          <div class="list-row-right">
            <span class="kpi-hint">${escapeHtml(formatDateTime(e.timestamp))}</span>
          </div>
        </article>
      `;
    }).join("");
  }

  /* ==========================================================================
     TAB 5: Almacenamiento y auditoría
     ========================================================================== */
  async function loadAdmin(refreshMetrics = false) {
    setBusy("shards-list", true, !state.shards.length);
    try {
      const qs = refreshMetrics ? "?refresh_metrics=true" : "";
      const shardData = await apiFetch(`/api/shards${qs}`);
      state.shards = shardData.shards || [];
      state.maintenanceRuns = shardData.maintenance_runs || [];
      renderShardsAndMaintenance();
    } catch (err) {
      if (err.status !== 401) toast(`No se pudieron cargar los repositorios: ${err.message}`, "err");
    } finally {
      setBusy("shards-list", false);
    }

    const auditSection = document.getElementById("audit-section");
    if (!hasRole("security_admin")) {
      auditSection.classList.add("hidden");
      return;
    }

    auditSection.classList.remove("hidden");
    try {
      const auditData = await apiFetch("/api/audit?limit=100");
      state.auditEntries = auditData.entries || [];
      renderAudit();
    } catch (err) {
      if (err.status === 403) {
        auditSection.classList.add("hidden");
      } else if (err.status !== 401) {
        toast(`No se pudo cargar la auditoría: ${err.message}`, "err");
      }
    }
  }

  function renderShardsAndMaintenance() {
    const canAdmin = hasRole("security_admin");

    const sContainer = document.getElementById("shards-list");
    if (!state.shards.length) {
      sContainer.innerHTML = `<div class="empty-state">No hay repositorios de almacenamiento configurados.</div>`;
    } else {
      sContainer.innerHTML = state.shards.map((s) => {
        const isImmutable = Boolean(
          s.immutable !== undefined ? s.immutable : (s.retention_mode && Number(s.retention_days) > 0)
        );
        const retMode = s.retention_mode === "COMPLIANCE"
          ? "Bloqueo estricto (Compliance)"
          : (s.retention_mode === "GOVERNANCE" ? "Bloqueo gobernado (Governance)" : "Estándar");
        const daysLabel = `${s.retention_days} ${Number(s.retention_days) === 1 ? "día" : "días"}`;
        const retentionText = isImmutable
          ? `${retMode} · ${daysLabel}`
          : "Sin bloqueo inmutable (borrable manualmente)";
        const bucketPath = s.bucket ? (s.prefix ? `${s.bucket}/${s.prefix}` : s.bucket) : "Almacenamiento local";
        const storageClassLabel = (s.backend || "").toLowerCase() === "s3"
          ? `${describeStorageClass(s.storage_class)} (solo lectura)`
          : "Almacenamiento local";

        let s3MetricsHtml = "";
        if ((s.backend || "").toLowerCase() === "s3" && s.s3_metrics) {
          const m = s.s3_metrics;
          if (m.available) {
            const breakdownEntries = Object.entries(m.storage_breakdown || {});
            const breakdownText = breakdownEntries.length
              ? breakdownEntries
                  .map(([k, v]) => `${describeCloudWatchStorageType(k)}: ${formatBytes(v)}`)
                  .join(" · ")
              : "";
            const sampleText = m.sampled_at ? ` · Muestra: ${formatDateTime(m.sampled_at)}` : "";
            const objLabel = m.object_count !== null && m.object_count !== undefined
              ? Number(m.object_count).toLocaleString("es-AR")
              : "—";
            s3MetricsHtml = `
              <div class="meta-item">
                <span class="meta-label">Uso real en AWS S3 (CloudWatch)</span>
                <span class="meta-val">${escapeHtml(m.size_human || "0 B")}</span>
                ${(breakdownText || sampleText) ? `<span class="kpi-hint">${escapeHtml(breakdownText + sampleText)}</span>` : ""}
              </div>
              <div class="meta-item">
                <span class="meta-label">Objetos en S3</span>
                <span class="meta-val">${escapeHtml(objLabel)}</span>
              </div>
            `;
          } else {
            const reasonMap = {
              disabled: "Desactivado en configuración",
              custom_endpoint: "No aplica (almacenamiento S3 local/custom)",
              no_datapoints: "Sin muestras recientes (AWS actualiza 1 vez/día)",
            };
            const msg = reasonMap[m.reason] || "No disponible (verificar permisos CloudWatch)";
            s3MetricsHtml = `
              <div class="meta-item">
                <span class="meta-label">Uso real en AWS S3 (CloudWatch)</span>
                <span class="meta-val">${escapeHtml(msg)}</span>
              </div>
            `;
          }
        }

        return `
          <article class="entity-card">
            <div class="entity-top">
              <div class="entity-title-group">
                <h3 class="entity-title">${escapeHtml(s.shard_id)}</h3>
                <div class="entity-sub">
                  <span>Tipo: ${escapeHtml((s.backend || "").toUpperCase())}</span>
                  <span aria-hidden="true">·</span>
                  <span>Región: ${escapeHtml(s.region || "—")}</span>
                </div>
              </div>
              ${renderBadge(isImmutable
                ? { label: "Inmutabilidad activa", cls: "badge-ok", sym: "✓" }
                : { label: "Sin bloqueo inmutable", cls: "badge-warn", sym: "!" })}
            </div>

            <div class="meta-grid">
              <div class="meta-item">
                <span class="meta-label">Contenedor / Prefijo</span>
                <span class="meta-val">${escapeHtml(bucketPath)}</span>
              </div>
              <div class="meta-item">
                <span class="meta-label">Política de retención</span>
                <span class="meta-val">${escapeHtml(retentionText)}</span>
              </div>
              <div class="meta-item">
                <span class="meta-label">Clase de almacenamiento S3</span>
                <span class="meta-val">${escapeHtml(storageClassLabel)}</span>
              </div>
              <div class="meta-item">
                <span class="meta-label">Servidor de almacenamiento</span>
                <span class="meta-val">${escapeHtml(s.endpoint || "AWS S3")}</span>
              </div>
              ${s3MetricsHtml}
            </div>

            ${canAdmin ? `
              <div class="card-footer">
                <span class="kpi-hint">Extiende los bloqueos de retención y compacta bloques antiguos.</span>
                <button type="button" class="btn btn-sm" data-action="maintenance" data-shard="${escapeHtml(s.shard_id)}" aria-label="Ejecutar mantenimiento en ${escapeHtml(s.shard_id)}">Ejecutar mantenimiento</button>
              </div>
            ` : ""}
          </article>
        `;
      }).join("");
    }

    const mContainer = document.getElementById("maintenance-list");
    if (!state.maintenanceRuns.length) {
      mContainer.innerHTML = `<div class="empty-state">Todavía no se registraron ejecuciones de mantenimiento.</div>`;
    } else {
      mContainer.innerHTML = state.maintenanceRuns.map((m) => {
        const ok = m.status === "OK";
        return `
          <article class="list-row">
            <div class="list-row-main">
              <div class="list-row-title">
                ${renderBadge(ok ? { label: "Completado", cls: "badge-ok", sym: "✓" } : { label: m.status, cls: "badge-warn", sym: "!" })}
                <span>Repositorio ${escapeHtml(m.shard_id)}</span>
              </div>
              <div class="list-row-meta">
                <span>Ejecutado: ${escapeHtml(formatDateTime(m.ran_at))}</span>
              </div>
              ${m.output ? `
                <details class="tech-details">
                  <summary>Ver detalle técnico de ejecución</summary>
                  <pre>${escapeHtml(m.output)}</pre>
                </details>
              ` : ""}
            </div>
          </article>
        `;
      }).join("");
    }
  }

  function renderAudit() {
    const container = document.getElementById("audit-list");
    if (!state.auditEntries.length) {
      container.innerHTML = `<div class="empty-state">No hay registros de auditoría disponibles.</div>`;
      return;
    }

    container.innerHTML = state.auditEntries.map((a) => {
      const isOk = a.result === "OK" || a.result === "LOCAL_AND_CLOUD";
      const isErr = String(a.result || "").includes("DENIED") || String(a.result || "").includes("ERROR") || String(a.result || "").includes("REJECTED");
      const badge = isOk
        ? { label: "Autorizado", cls: "badge-ok", sym: "✓" }
        : (isErr ? { label: "Bloqueado", cls: "badge-err", sym: "✕" } : { label: a.result || "Registrado", cls: "badge-warn", sym: "!" });

      return `
        <article class="list-row">
          <div class="list-row-main">
            <div class="list-row-title">
              ${renderBadge(badge)}
              <span>${escapeHtml(describeAuditAction(a.action))}</span>
              ${a.target_id ? `<span class="ref-chip">${escapeHtml(a.target_id)}</span>` : ""}
            </div>
            <div class="list-row-meta">
              <span>Usuario: <strong>${escapeHtml(a.actor_upn)}</strong></span>
              <span aria-hidden="true">·</span>
              <span>${escapeHtml(describeAuditDetail(a))}</span>
            </div>
          </div>
          <div class="list-row-right">
            <span class="kpi-hint">${escapeHtml(formatDateTime(a.created_at))}</span>
          </div>
        </article>
      `;
    }).join("");
  }

  async function runMaintenance(shardId, btn) {
    if (!hasRole("security_admin")) return;
    const origText = btn ? btn.textContent : "";
    if (btn) {
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      btn.textContent = "Ejecutando…";
    }
    toast(`Iniciando mantenimiento en ${shardId}…`, "ok");
    try {
      let res = await apiFetch(`/api/shards/${encodeURIComponent(shardId)}/maintenance`, { method: "POST" });
      if (res && res.job_id) {
        await pollJob(res.job_id);
      }
      toast(`Mantenimiento completado en ${shardId}.`, "ok");
      await loadAdmin();
    } catch (err) {
      if (err.status !== 401) toast(`Error en mantenimiento: ${err.message}`, "err");
    } finally {
      if (btn) {
        btn.textContent = origText;
        btn.removeAttribute("aria-busy");
        btn.disabled = false;
      }
    }
  }

  /* ==========================================================================
     Modals with Focus Restoration & Field Error Association
     ========================================================================== */
  function openModal(id, triggerEl) {
    state.lastModalTrigger = triggerEl || document.activeElement;
    const dlg = document.getElementById(id);
    if (dlg && typeof dlg.showModal === "function") {
      dlg.showModal();
    }
  }

  function closeModal(id) {
    const dlg = document.getElementById(id);
    if (dlg && dlg.open) {
      dlg.close();
    }
  }

  function restoreModalFocus() {
    if (state.lastModalTrigger && typeof state.lastModalTrigger.focus === "function") {
      state.lastModalTrigger.focus();
      state.lastModalTrigger = null;
    }
  }

  function setFieldError(inputIds, errorElId, message) {
    const errEl = document.getElementById(errorElId);
    const hasErr = Boolean(message);
    for (const id of inputIds) {
      const el = document.getElementById(id);
      if (el) {
        if (hasErr) el.setAttribute("aria-invalid", "true");
        else el.removeAttribute("aria-invalid");
      }
    }
    if (errEl) {
      if (hasErr) {
        errEl.textContent = `Error: ${message}`;
        errEl.classList.remove("hidden");
      } else {
        errEl.textContent = "";
        errEl.classList.add("hidden");
      }
    }
  }

  function openEditTargetsModal(hostId, triggerEl) {
    const host = state.hosts.find((h) => h.host_id === hostId);
    if (!host) return;
    document.getElementById("targets-host-label").textContent = hostId;
    document.getElementById("form-targets").dataset.hostId = hostId;
    document.getElementById("targets-allowed-roots").innerHTML =
      parseRoots(host.allowed_roots).map((r) => `<span class="path-chip">${escapeHtml(r)}</span>`).join("") || "—";
    document.getElementById("targets-paths").value = (host.paths || []).join("\n");
    document.getElementById("targets-excludes").value = (host.excludes || []).join("\n");
    setFieldError(["targets-paths", "targets-excludes"], "targets-error", "");
    openModal("modal-targets", triggerEl);
  }

  function openRestoreModal(backupId, triggerEl) {
    const b = state.backups.find((item) => item.backup_id === backupId);
    const label = b ? `${b.host_id} (${shortRef(backupId)})` : backupId;
    document.getElementById("restore-backup-label").textContent = label;
    document.getElementById("form-restore").dataset.backupId = backupId;
    document.getElementById("restore-subpath").value = "";
    document.getElementById("restore-outdir").value = "/tmp/api-restore";
    document.getElementById("restore-result").classList.add("hidden");
    setFieldError(["restore-subpath", "restore-outdir"], "restore-error", "");
    openModal("modal-restore", triggerEl);
  }

  function openPruneModal(hostId, triggerEl) {
    document.getElementById("prune-host-label").textContent = hostId;
    document.getElementById("form-prune").dataset.hostId = hostId;
    document.getElementById("prune-keep-last").value = "1";
    document.getElementById("prune-result").classList.add("hidden");
    setFieldError(["prune-keep-last"], "prune-error", "");
    openModal("modal-prune", triggerEl);
  }

  function openPinModal(backupId, triggerEl) {
    const b = state.backups.find((item) => item.backup_id === backupId);
    const label = b ? `${b.host_id} (${shortRef(backupId)})` : backupId;
    document.getElementById("pin-backup-label").textContent = label;
    document.getElementById("form-pin").dataset.backupId = backupId;
    document.getElementById("pin-reason").value = "";
    setFieldError(["pin-reason"], "pin-error", "");
    openModal("modal-pin", triggerEl);
  }

  async function unpinBackup(backupId, btn) {
    if (!hasRole("security_admin")) return;
    if (btn) btn.disabled = true;
    try {
      await apiFetch(`/api/backups/${encodeURIComponent(backupId)}/pin`, { method: "DELETE" });
      toast("Congelamiento removido de la copia.", "ok");
      await loadBackups();
    } catch (err) {
      if (err.status !== 401) toast(`No se pudo quitar el congelamiento: ${err.message}`, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function openManualBackupModal(hostId, triggerEl) {
    if (!state.shards.length) {
      try {
        const shardData = await apiFetch("/api/shards");
        state.shards = shardData.shards || [];
      } catch (err) {
        if (err.status !== 401) toast(`No se pudieron cargar los repositorios: ${err.message}`, "err");
        return;
      }
    }
    const host = state.hosts.find((h) => h.host_id === hostId);
    document.getElementById("manual-backup-host-label").textContent = hostId;
    document.getElementById("form-manual-backup").dataset.hostId = hostId;
    const selectEl = document.getElementById("manual-backup-shard");
    selectEl.innerHTML = state.shards.map((s) => {
      const isImmutable = Boolean(
        s.immutable !== undefined ? s.immutable : (s.retention_mode && Number(s.retention_days) > 0)
      );
      const tag = isImmutable ? `inmutable ${s.retention_days}d` : "sin bloqueo inmutable";
      const cls = (s.backend || "").toLowerCase() === "s3" ? describeStorageClass(s.storage_class) : "Local";
      const selected = host && host.shard_id === s.shard_id ? " selected" : "";
      return `<option value="${escapeHtml(s.shard_id)}"${selected}>${escapeHtml(s.shard_id)} — ${escapeHtml(cls)} (${escapeHtml(tag)})</option>`;
    }).join("");
    document.getElementById("manual-backup-pin").value = "";
    document.getElementById("manual-backup-result").classList.add("hidden");
    setFieldError(["manual-backup-shard", "manual-backup-pin"], "manual-backup-error", "");
    openModal("modal-manual-backup", triggerEl);
  }

  /* ==========================================================================
     Navigation (Roving Tabindex + Arrow Keys per WAI-ARIA Tabs Pattern)
     ========================================================================== */
  function stopAutoRefresh() {
    if (state.autoRefreshTimer !== null) {
      window.clearInterval(state.autoRefreshTimer);
      state.autoRefreshTimer = null;
    }
  }

  function configureAutoRefresh() {
    stopAutoRefresh();
    const sec = Number(document.getElementById("select-auto-refresh").value) || 0;
    if (sec > 0 && state.user) {
      state.autoRefreshTimer = window.setInterval(() => {
        if (state.activeTab === "overview") loadOverview(true);
        if (state.activeTab === "logs") loadLogs();
      }, sec * 1000);
    }
  }

  async function switchTab(tab, focusTabBtn = false) {
    const next = VALID_TABS.has(tab) ? tab : "overview";
    state.activeTab = next;
    if (window.location.hash !== `#${next}`) {
      window.history.replaceState(null, "", `#${next}`);
    }
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const isActive = btn.dataset.tab === next;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-selected", isActive ? "true" : "false");
      btn.setAttribute("tabindex", isActive ? "0" : "-1");
      if (isActive && focusTabBtn) {
        btn.focus();
      }
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${next}`);
    });

    if (!state.user) return;
    if (next === "overview") await loadOverview(true);
    if (next === "hosts") await loadHosts();
    if (next === "backups") await loadBackups();
    if (next === "logs") await loadLogs();
    if (next === "admin") await loadAdmin();
  }

  function bindEvents() {
    document.getElementById("btn-logout").addEventListener("click", async () => {
      try {
        await apiFetch("/api/logout", { method: "POST" });
      } catch (_e) {
        // Proceed to gate even if session already expired
      }
      showAuthGate("");
    });

    const tabListEl = document.querySelector('[role="tablist"]');
    tabListEl.addEventListener("keydown", (ev) => {
      const idx = TAB_ORDER.indexOf(state.activeTab);
      if (idx === -1) return;
      let nextIdx = null;
      if (ev.key === "ArrowDown" || ev.key === "ArrowRight") {
        nextIdx = (idx + 1) % TAB_ORDER.length;
      } else if (ev.key === "ArrowUp" || ev.key === "ArrowLeft") {
        nextIdx = (idx - 1 + TAB_ORDER.length) % TAB_ORDER.length;
      } else if (ev.key === "Home") {
        nextIdx = 0;
      } else if (ev.key === "End") {
        nextIdx = TAB_ORDER.length - 1;
      }
      if (nextIdx !== null) {
        ev.preventDefault();
        switchTab(TAB_ORDER[nextIdx], true);
      }
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll("dialog.modal").forEach((dlg) => {
      dlg.addEventListener("close", restoreModalFocus);
    });

    document.getElementById("btn-probe-live").addEventListener("click", () => loadOverview(false));
    document.getElementById("btn-probe-fast").addEventListener("click", () => loadOverview(true));
    document.getElementById("select-max-age").addEventListener("change", () => loadOverview(true));
    document.getElementById("select-auto-refresh").addEventListener("change", configureAutoRefresh);

    document.getElementById("btn-refresh-hosts").addEventListener("click", loadHosts);
    document.getElementById("btn-refresh-backups").addEventListener("click", loadBackups);
    document.getElementById("backup-filter-host").addEventListener("change", loadBackups);
    document.getElementById("backup-filter-status").addEventListener("change", renderBackups);
    document.getElementById("backup-filter-search").addEventListener("input", renderBackups);

    document.getElementById("btn-refresh-logs").addEventListener("click", loadLogs);
    document.getElementById("log-filter-host").addEventListener("change", loadLogs);
    document.getElementById("log-filter-level").addEventListener("change", loadLogs);
    document.getElementById("log-filter-limit").addEventListener("change", loadLogs);
    document.getElementById("log-filter-search").addEventListener("input", renderLogs);

    document.getElementById("btn-refresh-admin").addEventListener("click", () => loadAdmin(true));

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
    });

    document.getElementById("console-app").addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-action]");
      if (!btn || btn.disabled) return;
      const action = btn.dataset.action;
      if (action === "probe") probeSingleHost(btn.dataset.host, btn);
      if (action === "backup") runBackupForHost(btn.dataset.host, btn);
      if (action === "edit-targets") openEditTargetsModal(btn.dataset.host, btn);
      if (action === "open-prune") openPruneModal(btn.dataset.host, btn);
      if (action === "open-manual-backup") openManualBackupModal(btn.dataset.host, btn);
      if (action === "open-pin") openPinModal(btn.dataset.backup, btn);
      if (action === "unpin") unpinBackup(btn.dataset.backup, btn);
      if (action === "open-restore") openRestoreModal(btn.dataset.backup, btn);
      if (action === "maintenance") runMaintenance(btn.dataset.shard, btn);
    });

    document.getElementById("form-targets").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const hostId = ev.currentTarget.dataset.hostId;
      const submitBtn = document.getElementById("btn-save-targets");
      setFieldError(["targets-paths", "targets-excludes"], "targets-error", "");
      const paths = document.getElementById("targets-paths").value
        .split("\n").map((s) => s.trim()).filter(Boolean);
      const excludes = document.getElementById("targets-excludes").value
        .split("\n").map((s) => s.trim()).filter(Boolean);
      if (!paths.length) {
        setFieldError(["targets-paths"], "targets-error", "Ingresá al menos una ruta absoluta a respaldar.");
        document.getElementById("targets-paths").focus();
        return;
      }
      submitBtn.disabled = true;
      try {
        await apiFetch(`/api/hosts/${encodeURIComponent(hostId)}/targets`, {
          method: "PUT",
          body: JSON.stringify({ paths, excludes }),
        });
        toast(`Rutas actualizadas para ${hostId}.`, "ok");
        closeModal("modal-targets");
        await loadHosts();
      } catch (err) {
        setFieldError(["targets-paths", "targets-excludes"], "targets-error", err.message);
      } finally {
        submitBtn.disabled = false;
      }
    });

    document.getElementById("form-restore").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const backupId = ev.currentTarget.dataset.backupId;
      const submitBtn = document.getElementById("btn-submit-restore");
      const resEl = document.getElementById("restore-result");
      resEl.classList.add("hidden");
      setFieldError(["restore-subpath", "restore-outdir"], "restore-error", "");
      const subpath = document.getElementById("restore-subpath").value.trim();
      const outDir = document.getElementById("restore-outdir").value.trim();
      if (!subpath) {
        setFieldError(["restore-subpath"], "restore-error", "Indicá la ruta interna del archivo o carpeta.");
        document.getElementById("restore-subpath").focus();
        return;
      }
      if (!outDir) {
        setFieldError(["restore-outdir"], "restore-error", "Indicá la carpeta de destino en el servidor central.");
        document.getElementById("restore-outdir").focus();
        return;
      }
      submitBtn.disabled = true;
      try {
        let res = await apiFetch(`/api/backups/${encodeURIComponent(backupId)}/fetch`, {
          method: "POST",
          body: JSON.stringify({ subpath, out_dir: outDir }),
        });
        if (res && res.job_id) {
          res = await pollJob(res.job_id);
        }
        const srcLabel = res.source === "LOCAL" ? "caché local (sin costo de descarga)" : "almacenamiento en la nube";
        resEl.textContent = `Completado: archivo recuperado desde ${srcLabel} en ${res.restored_to}`;
        resEl.classList.remove("hidden");
        toast("Restauración completada con éxito.", "ok");
      } catch (err) {
        setFieldError(["restore-subpath", "restore-outdir"], "restore-error", err.message);
      } finally {
        submitBtn.disabled = false;
      }
    });

    document.getElementById("form-prune").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const hostId = ev.currentTarget.dataset.hostId;
      const submitBtn = document.getElementById("btn-submit-prune");
      const resEl = document.getElementById("prune-result");
      resEl.classList.add("hidden");
      setFieldError(["prune-keep-last"], "prune-error", "");
      const rawVal = document.getElementById("prune-keep-last").value;
      const keepLast = Number(rawVal);
      if (rawVal === "" || Number.isNaN(keepLast) || keepLast < 0) {
        setFieldError(["prune-keep-last"], "prune-error", "Ingresá un número entero mayor o igual a 0.");
        document.getElementById("prune-keep-last").focus();
        return;
      }
      submitBtn.disabled = true;
      try {
        const res = await apiFetch(`/api/hosts/${encodeURIComponent(hostId)}/prune`, {
          method: "POST",
          body: JSON.stringify({ keep_last: keepLast }),
        });
        const count = (res.pruned_to_cloud_only || []).length;
        resEl.textContent = count
          ? `Completado: se liberaron ${count} copia(s) del disco local (permanecen protegidas en la nube).`
          : `Sin cambios: no había copias antiguas para liberar (se conservan las ${keepLast} más recientes).`;
        resEl.classList.remove("hidden");
        toast(`Limpieza local completada en ${hostId}.`, "ok");
        await Promise.all([loadOverview(true), loadBackups()]);
      } catch (err) {
        setFieldError(["prune-keep-last"], "prune-error", err.message);
      } finally {
        submitBtn.disabled = false;
      }
    });

    document.getElementById("form-pin").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const backupId = ev.currentTarget.dataset.backupId;
      const submitBtn = document.getElementById("btn-submit-pin");
      setFieldError(["pin-reason"], "pin-error", "");
      const reason = document.getElementById("pin-reason").value.trim();
      if (!reason) {
        setFieldError(["pin-reason"], "pin-error", "Ingresá una etiqueta o motivo.");
        document.getElementById("pin-reason").focus();
        return;
      }
      submitBtn.disabled = true;
      try {
        await apiFetch(`/api/backups/${encodeURIComponent(backupId)}/pin`, {
          method: "POST",
          body: JSON.stringify({ reason }),
        });
        toast(`Copia congelada (${reason}).`, "ok");
        closeModal("modal-pin");
        await loadBackups();
      } catch (err) {
        setFieldError(["pin-reason"], "pin-error", err.message);
      } finally {
        submitBtn.disabled = false;
      }
    });

    document.getElementById("form-manual-backup").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const hostId = ev.currentTarget.dataset.hostId;
      const submitBtn = document.getElementById("btn-submit-manual-backup");
      const resEl = document.getElementById("manual-backup-result");
      resEl.classList.add("hidden");
      setFieldError(["manual-backup-shard", "manual-backup-pin"], "manual-backup-error", "");
      const shardId = document.getElementById("manual-backup-shard").value;
      const pinReason = document.getElementById("manual-backup-pin").value.trim();
      const payload = { shard_id: shardId || null, pin_reason: pinReason || null };
      submitBtn.disabled = true;
      try {
        let res = await apiFetch(`/api/hosts/${encodeURIComponent(hostId)}/backup`, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        if (res && res.job_id) {
          res = await pollJob(res.job_id);
        }
        const pinText = res.pinned ? ` y congelada (${res.pin_reason})` : "";
        resEl.textContent = `Completado en ${res.shard_id || shardId} (${formatBytes(res.size_bytes)})${pinText}.`;
        resEl.classList.remove("hidden");
        toast(`Copia manual completada en ${hostId}.`, res.status === "LOCAL_AND_CLOUD" ? "ok" : "warn");
        await Promise.all([loadOverview(true), loadBackups(), loadLogs()]);
      } catch (err) {
        setFieldError(["manual-backup-shard", "manual-backup-pin"], "manual-backup-error", err.message);
      } finally {
        submitBtn.disabled = false;
      }
    });

    window.addEventListener("hashchange", () => {
      const hashTab = window.location.hash.replace(/^#/, "");
      if (VALID_TABS.has(hashTab) && hashTab !== state.activeTab) {
        switchTab(hashTab);
      }
    });
  }

  async function bootstrap() {
    bindEvents();
    try {
      state.user = await apiFetch("/api/me");
      showConsole();
      const initialTab = window.location.hash.replace(/^#/, "");
      await Promise.all([
        loadHosts(),
        loadOverview(true),
      ]);
      if (VALID_TABS.has(initialTab) && initialTab !== "overview") {
        await switchTab(initialTab);
      }
      configureAutoRefresh();
    } catch (_err) {
      // Auth gate already displayed on 401
    }
  }

  bootstrap();
})();
