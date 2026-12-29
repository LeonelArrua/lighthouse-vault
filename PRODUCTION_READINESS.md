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

### 3. Fleet Scale & Operational Hardening
- **Stable Kopia Sources & Object Lock Extension (`kopia_driver.py`, `cli.py`, `config.py`)**: Per-host snapshots use `--override-source backup-core@<host_id>:/` (preserving incremental file caching and retention expiry at 200+ hosts), `init-shard` enables `maintenance set --extend-object-locks=true` for S3 Object Lock shards plus configurable global compression/retention policy, and `run-backup --all` snapshots inventory once per shard.
- **SQLite-Backed Host Targets (`catalog.py`, `onboarding.py`, `api/app.py`)**: `paths` and `excludes` are persisted in SQLite (`hosts` table with idempotent migration), eliminating per-host `sops` decryption loops in `GET /api/hosts`.
- **Async Job Plane (`catalog.py`, `api/app.py`, `frontend/app.js`)**: Backup, restore (`fetch`), and shard maintenance endpoints return `202 Accepted` with a `job_id` backed by a persistent `jobs` table and bounded executor (with `?wait=true` opt-in for synchronous CLI/automation), avoiding HTTP `504` timeouts behind Nginx.
- **SAML 2.0 Reverse-Proxy Support (`cli.py`, `api/saml.py`, `frontend/nginx.conf.template`)**: Uvicorn trusts `BACKUP_CORE_TRUSTED_PROXY_IPS`, Nginx preserves incoming `X-Forwarded-Proto` via `map`, and `prepare_saml_request()` derives scheme/host/port accurately behind TLS termination.
- **DB Policy & Server-Side Sensitive Exclusions (`onboarding.py`, `onboard.sh.tmpl`, `dispatch.sh`, `ro-rsync.sh`, `collector.py`)**: PostgreSQL/MySQL host, port, and user are validated and written to `policy.conf` (keeping least-privilege fixed flags in `dispatch.sh`), and `.ssh/`, `shadow*`, and `gshadow*` are excluded both client-side and server-side inside `ro-rsync.sh`.
- **Incident Preservation & Read-Only Storage Class Visibility (`kopia_driver.py`, `catalog.py`, `cli.py`, `api/app.py`, `frontend/`)**: Operators can pin individual snapshots indefinitely (`kopia snapshot pin --add=...`, protected from `prune-local`, unpin restricted to `security_admin`) and run manual ad-hoc backups targeting alternate/non-locked shards (`shard-incidentes.example.yaml`, optional auto-pin). Shards expose read-only `storage_class` and `immutable` metadata in the panel without granting S3 bucket-lifecycle write permissions.
- **Read-Only CloudWatch S3 Bucket Metrics (`cloudwatch_metrics.py`, `config.py`, `api/app.py`, `frontend/app.js`)**: Opt-in (`BACKUP_CORE_CLOUDWATCH_S3_METRICS_ENABLED=true`) daily `AWS/S3` `BucketSizeBytes` (broken down by storage type) and `NumberOfObjects` fetched read-only via `cloudwatch:ListMetrics` + `cloudwatch:GetMetricStatistics` with in-memory TTL caching (`BACKUP_CORE_CLOUDWATCH_S3_CACHE_TTL_SECONDS`, default `3600s`), custom-endpoint skip, and graceful degradation.

---

## Production Environment & IAM Reference

| Environment Variable | Default | Production Guidance |
| :--- | :--- | :--- |
| `BACKUP_CORE_ENVIRONMENT` | `lab` | Set to `production` to enforce secret/cookie startup checks |
| `BACKUP_CORE_SESSION_SECRET` | dev default | Required random string (32+ chars) from Secrets Manager/Vault |
| `BACKUP_CORE_COOKIE_SECURE` | `false` | Required `true` (HTTPS-only session cookies) |
| `BACKUP_CORE_TRUSTED_PROXY_IPS` | `127.0.0.1` | Set to the IP(s) of the TLS reverse proxy / frontend container |
| `BACKUP_CORE_RESTORE_ALLOWED_ROOTS` | `["/tmp"]` | Restrict to dedicated staging directory (e.g. `["/var/restore-staging"]`) |
| `BACKUP_CORE_LOCAL_STORE_BACKEND` | `hardlink` | Use `zfs` for large local CoW snapshot pools |
| `BACKUP_CORE_MAX_CONCURRENT_JOBS` | `4` | Tune for central CPU/RAM/network bandwidth |
| `BACKUP_CORE_MAX_PER_GROUP` | `2` | Cap concurrent pulls per hypervisor/failure domain |
| `BACKUP_CORE_ALERT_WEBHOOK_URL` | unset | Validated `https://` webhook for health/failure alerts |
| `BACKUP_CORE_CLOUDWATCH_S3_METRICS_ENABLED` | `false` | Set `true` to show daily `AWS/S3` size and object count in panel |
| `BACKUP_CORE_CLOUDWATCH_S3_CACHE_TTL_SECONDS` | `3600` | TTL cache for CloudWatch S3 metric lookups (`60..86400`) |

**IAM Boundaries:**
- **S3 operational writer** (allow only what Kopia needs: `s3:PutObject`, `s3:GetObject`, `s3:ListBucket`, `s3:DeleteObject` for session markers, `s3:PutObjectRetention` / `s3:GetObjectRetention` as required by Object Lock). **Deny:** `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention`, `s3:PutBucketObjectLockConfiguration`, `s3:PutLifecycleConfiguration`, `s3:DeleteBucket`, `secretsmanager:*`.
- **CloudWatch S3 metrics (optional, read-only):** `cloudwatch:ListMetrics` and `cloudwatch:GetMetricStatistics` only (no write/alarm permissions required on the orchestrator).

---

## Remaining Infrastructure Steps for Live Production

1. **TLS Termination**: Place an HTTPS reverse proxy (Caddy/Traefik/ALB/Nginx with ACME or corporate CA certs) in front of `lighthouse-frontend`, set `BACKUP_CORE_COOKIE_SECURE=true` and `BACKUP_CORE_TRUSTED_PROXY_IPS`, and tighten CSP `form-action` to `'self' https:`.
2. **External Secret Custody**: Manage `BACKUP_CORE_SESSION_SECRET`, `KOPIA_PASSWORD`, and AWS credentials via AWS Secrets Manager / HashiCorp Vault; keep an offline encrypted escrow copy of `age.key` (and test decryption quarterly).
3. **Real Cloud Storage & IAM**: Provision AWS S3 with Versioning + Object Lock (`COMPLIANCE`), configure S3 Lifecycle Rules for `STANDARD_IA` / `GLACIER_IR` transitions (matching each shard's read-only `storage_class` hint), optionally create a separate non-locked bucket for `shard-incidentes`, enforce the IAM boundaries above, and enable S3 Cross-Region Replication for regional DR.
4. **Database & HA Scaling**: Migrate the SQLite catalog (`CatalogDB`) to PostgreSQL if running multiple active control-plane replicas, and run automated backups of `catalog.db` + `config/hosts/*.enc.yaml`.
5. **Scheduling & External Alerting**: Install systemd timers or Kubernetes CronJobs for `backup-core run-backup --all`, `backup-core check-health --alert`, and `backup-core maintenance --shard <id>`, wired to a real Slack/PagerDuty/Teams HTTPS webhook (`BACKUP_CORE_ALERT_WEBHOOK_URL`).
6. **Observability**: Export Prometheus metrics (`/metrics` behind internal auth) for backup duration, bytes transferred, snapshot age, and probe failures.
7. **Continuous Security Gates**: Add CI workflows (GitHub Actions) running `pytest`, `shellcheck`, `bandit`/`ruff`, and container image scanning (`trivy`) on every PR, plus pin base image digests in `Dockerfile`s.
8. **Automated Retention & Restore Drills**: Schedule periodic automated restore verification (`fetch` + checksum) so backups are proven recoverable rather than assumed valid.
