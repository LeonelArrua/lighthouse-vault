# Production Readiness Plan & Security Hardening Status

This document tracks what **Lighthouse Vault (`backup-core`)** needed to move from a working lab prototype to serious production-grade software, what has already been implemented and verified locally, and the remaining operational infrastructure steps before live production rollout.

---

## Implemented & Verified

### 1. Decoupled Fault-Isolated Architecture
- **Headless Core API (`src/backup_core/api/app.py`)**: FastAPI serves only JSON/SAML endpoints with zero HTML or static assets coupled into the backend process.
- **Standalone Frontend Microservice (`frontend/`)**: Independent `nginx:1.27-alpine` container (`lighthouse-frontend`) with its own `/healthz` liveness probe, dynamic DNS resolution (`resolver`), and clean `502`/`503`/`504` handling so frontend restarts or failures never affect `backup-central`, Kopia, or scheduled backups.
- **Zero Info Disclosure Login Gate**: Unauthenticated view displays only the Lighthouse Vault emblem, title, and `Sign In` CTA — no role names, no system descriptions, no SP metadata link, and no technology stack disclosure. Internal role names are never rendered in the authenticated UI.

### 2. Application Security Hardening
- **Production Config Enforcement (`src/backup_core/config.py`)**: `BACKUP_CORE_ENVIRONMENT=production` refuses to boot with the default dev session secret, secrets shorter than 32 characters, or `BACKUP_CORE_COOKIE_SECURE=false`.
- **CSRF & Origin Protection (`src/backup_core/api/app.py`)**: Middleware validates `Origin` against `Host` on all state-changing `/api/*` requests (`POST`/`PUT`/`PATCH`/`DELETE`), returning `403` on cross-origin attempts, alongside `HttpOnly` + `SameSite=Lax` (+ `Secure` in prod) cookies.
- **Strict Security Headers**:
  - Frontend Nginx: `server_tokens off`, `Content-Security-Policy` (`script-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`.
  - Backend FastAPI: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on all `/api/*` responses.
- **Path Traversal & Arbitrary Write Prevention**: `POST /api/backups/{backup_id}/fetch` strictly validates `subpath` against `..`/backslashes/control chars and restricts `out_dir` inside `BACKUP_CORE_RESTORE_ALLOWED_ROOTS` (default `/tmp`).
- **Identifier & Flag-Injection Guards**: `validate_identifier()` constrains `host_id`, `shard_id`, `group_id`, and `backup_id` across API routes and `backup-core add-host`. Exclude patterns starting with `-` or containing newlines are rejected in both API and collector.
- **SAML Open-Redirect Protection**: `return_to` and `RelayState` redirects strictly permit clean relative paths (`/` prefix, rejecting `//`, `\`, and control chars).
- **Safe Structured Logging & Alerting (`src/backup_core/alerts.py`)**: Thread-safe JSONL writer, `0600` file permissions, automatic 10 MiB size rotation, query limit clamping (`1..500`), and webhook URL validation (allows `https://` or `localhost` `http://`, blocks `file://` and metadata IPs).
- **Generic 500 Responses**: Unexpected backend failures are logged internally without leaking stack traces or filesystem paths to API clients.
- **Container Least Privilege (`docker/docker-compose.yml`)**: `lighthouse-frontend` runs with `no-new-privileges:true` and `cap_drop: [ALL]` with only minimal Nginx capabilities re-added.

---

## Remaining Infrastructure Steps for Live Production

1. **TLS Termination**: Place an HTTPS reverse proxy (Caddy/Traefik/ALB/Nginx with ACME or corporate CA certs) in front of `lighthouse-frontend`, set `BACKUP_CORE_COOKIE_SECURE=true`, and tighten CSP `form-action` to `'self' https:`.
2. **External Secret Custody**: Manage `BACKUP_CORE_SESSION_SECRET`, `KOPIA_PASSWORD`, and AWS credentials via AWS Secrets Manager / HashiCorp Vault; keep an offline encrypted escrow copy of `age.key` (and test decryption quarterly).
3. **Real Cloud Storage & IAM**: Provision AWS S3 with Versioning + Object Lock (`COMPLIANCE`), enforce the least-privilege IAM policy documented in `README.md`, and enable S3 Cross-Region Replication for regional DR.
4. **Database & HA Scaling**: Migrate the SQLite catalog (`CatalogDB`) to PostgreSQL if running multiple active control-plane replicas, and run automated backups of `catalog.db` + `config/hosts/*.enc.yaml`.
5. **Scheduling & External Alerting**: Install systemd timers or Kubernetes CronJobs for `backup-core run-backup --all`, `backup-core check-health --alert`, and `backup-core maintenance --shard <id>`, wired to a real Slack/PagerDuty/Teams HTTPS webhook (`BACKUP_CORE_ALERT_WEBHOOK_URL`).
6. **Observability**: Export Prometheus metrics (`/metrics` behind internal auth) for backup duration, bytes transferred, snapshot age, and probe failures.
7. **Continuous Security Gates**: Add CI workflows (GitHub Actions) running `pytest`, `shellcheck`, `bandit`/`ruff`, and container image scanning (`trivy`) on every PR, plus pin base image digests in `Dockerfile`s.
8. **Automated Retention & Restore Drills**: Schedule periodic automated restore verification (`fetch` + checksum) so backups are proven recoverable rather than assumed valid.
