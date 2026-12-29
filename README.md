# Lighthouse Vault

**Agentless immutable backup orchestrator** built on Python 3.12, the official [Kopia](https://kopia.io/) CLI, [SOPS](https://github.com/getsops/sops)/`age`, AWS S3 Object Lock, SAML 2.0 SSO/RBAC (Microsoft Entra ID), and a fault-isolated web console microservice.

> Package / CLI command: `backup-core`

---

## Key Features

- **Agentless target onboarding**: A single standalone POSIX `/bin/sh` script works across Debian, Ubuntu, and minimal Alpine hosts (no Python or Bash required on targets).
- **Least-privilege SSH pull architecture**: Targets expose only a restricted `backup-svc` user with forced command dispatch (`dispatch.sh`), `from="<CENTRAL_IP>"`, no forwarding/PTY, strict `ALLOWED_ROOTS` and `HARD_DENY` policy enforcement, mandatory server-side exclusions (`.ssh/`, `shadow*`, `gshadow*`) in `ro-rsync.sh`, validated per-host DB connection parameters (`PG_*`/`MYSQL_*`) in `policy.conf`, and `visudo`-validated sudoers rules.
- **Immutable cloud storage & fleet-scale Kopia**: Sharded Kopia repositories backed by S3 Versioning + Object Lock (`COMPLIANCE` or `GOVERNANCE`) use stable per-host `--override-source` paths (preserving incremental caching and retention expiry), automatically enable `maintenance set --extend-object-locks=true` plus global compression/retention policies during `init-shard`, and snapshot encrypted host inventory once per shard on `run-backup --all`.
- **Incident preservation & ad-hoc copies**: Freeze individual snapshots indefinitely (`pin-backup` / `unpin-backup`, protected from `prune-local`, with RBAC split `operator` to pin / `security_admin` to unpin) or run manual backups to alternate/non-locked shards (see [config/shards/shard-incidentes.example.yaml](config/shards/shard-incidentes.example.yaml)) with optional auto-pinning (`--shard`, `--pin-reason`).
- **Read-only S3 visibility & CloudWatch metrics**: Repositories display read-only `storage_class` and immutability status (actual class transitions stay strictly in AWS S3 Lifecycle Rules), plus opt-in daily `AWS/S3` `BucketSizeBytes` and `NumberOfObjects` metrics via read-only CloudWatch calls with in-memory TTL caching.
- **Fast local restores (`$0` egress)**: Keeps recent incremental snapshots locally for instant recovery and automatically transitions older snapshots to `CLOUD_ONLY` in Kopia S3.
- **Fleet health probes, structured logs & webhook alerts**: Live SSH reachability/latency probes, backup freshness checks, per-host backed-up volume metrics, `0600` rotated JSONL event logs, and validated HTTPS webhook notifications (`BACKUP_CORE_ALERT_WEBHOOK_URL`).
- **Decoupled, accessible web console (`frontend/`)**: Standalone `nginx:1.27-alpine` microservice (WCAG 2.2 AA accessible, responsive from `320px`, strict CSP and security headers, `X-Forwarded-Proto` preservation) completely isolated from the core backup engine so UI failures or restarts never affect backup execution.
- **Headless async control plane & RBAC**: FastAPI API with Microsoft Entra ID SAML 2.0 SSO (reverse-proxy aware via `BACKUP_CORE_TRUSTED_PROXY_IPS`), role-based access (`viewer`, `operator`, `security_admin`), SQLite-backed host target listings (no SOPS decryption loops on `GET /api/hosts`), `202 Accepted` async jobs (`/api/jobs`) for backup/restore/maintenance, CSRF `Origin` enforcement, restore-directory sandboxing, and audit logging.
- **Encrypted inventory & secret hygiene**: Host configs and exclusive SSH keys are encrypted at rest with SOPS/`age` (`config/hosts/<host_id>.enc.yaml`); `KOPIA_PASSWORD` is supplied manually and never stored in the repo.
- **AI-CLI ready**: Ships with [AGENTS.md](AGENTS.md), [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md), and a portable deployment skill at [skills/deploy-backup-system/SKILL.md](skills/deploy-backup-system/SKILL.md).

---

## Architecture

```text
  [Operators / Web Browser]
        │  HTTPS -> SAML 2.0 SSO + Cookie Session (HttpOnly, SameSite=Lax, CSRF Origin Guard)
        ▼
  [lighthouse-frontend]  (Standalone nginx:1.27-alpine microservice, /healthz, CSP, fault-isolated)
        │  Reverse proxy (/api/*, /saml/* -> BACKEND_URL)
        ▼
  [backup-central]  (Headless FastAPI API + backup-core CLI + Kopia + SOPS/age)
        ├── Pull SSH collector ──▶ [Target Hosts: Ubuntu / Debian / Alpine]
        ├── Local snapshot store (fast restores, bounded concurrency scheduler)
        ├── SQLite catalog, rotated JSONL logs & encrypted host configs
        └── Immutable Kopia shard ──▶ [AWS S3 Bucket (Versioning + Object Lock)]
```

---

## Requirements

On the `backup-central` orchestrator:
- Python 3.12+
- `kopia`, `sops`, `age`, `rsync`, and `ssh` in `PATH`

On each target host (one-time root access for onboarding):
- POSIX `/bin/sh`, `sshd`, `rsync`, `sudo`, and `visudo`

Verify the orchestrator toolchain at any time:

```bash
backup-core doctor
```

---

## Production Deployment

### 1. Prepare Immutable S3 Storage

1. Create an S3 bucket with **Versioning** and **Object Lock** enabled.
2. Create a **least-privilege IAM writer user** with `s3:PutObject` and `s3:DeleteObject` (needed only for Kopia session markers), **without**:
   - `s3:DeleteObjectVersion`
   - `s3:BypassGovernanceRetention`
   - `s3:PutBucketObjectLockConfiguration`
   - `s3:PutLifecycleConfiguration`
   - `s3:DeleteBucket`
   - `secretsmanager:*`
3. *(Optional, for panel S3 usage metrics)* Grant read-only `cloudwatch:ListMetrics` and `cloudwatch:GetMetricStatistics` on the `AWS/S3` namespace and set `BACKUP_CORE_CLOUDWATCH_S3_METRICS_ENABLED=true`.
4. Store `KOPIA_PASSWORD` outside the repository (e.g., AWS Secrets Manager + offline vault).

### 2. Configure & Initialize a Kopia Shard

Copy [config/shards/shard-01.example.yaml](config/shards/shard-01.example.yaml) to `config/shards/shard-01.yaml` (gitignored), set your bucket, region, `storage_class` (display-only hint; configure actual `STANDARD_IA` / `GLACIER_IR` transitions with AWS S3 Lifecycle Rules), and optional global policy (`compression`, `keep_daily`, `keep_weekly`, `keep_monthly`). Export AWS credentials (`AWS_PROFILE` or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`), and initialize:

```bash
backup-core init-shard --shard shard-01
```

On S3 shards with `retention_mode` and `retention_days > 0`, `init-shard` automatically runs `kopia maintenance set --extend-object-locks=true` and applies the configured global Kopia policy.

For manual ad-hoc incident copies without Object Lock (`retention_mode: null`, `retention_days: 0`), optionally copy [config/shards/shard-incidentes.example.yaml](config/shards/shard-incidentes.example.yaml) to `config/shards/shard-incidentes.yaml` pointing to a separate bucket without Object Lock and initialize it the same way.

To reconnect an existing shard during disaster recovery:

```bash
backup-core connect-shard --shard shard-01
```

### 3. Onboard Target Hosts

Register the host, generate an exclusive SSH keypair, encrypt the config, and emit a standalone onboarding script:

```bash
backup-core add-host \
  --host-id web-01 \
  --address 10.0.1.21 \
  --allowed-roots "/srv/app,/etc/nginx" \
  --paths "/srv/app/uploads,/etc/nginx" \
  --excludes "*.tmp,*.log" \
  --shard-id shard-01 \
  --key-type ed25519
```

For PostgreSQL or MySQL targets, include `--databases '[{"engine":"pg","database":"app_db","host":"127.0.0.1","port":5432,"user":"backup_ro","password":"<db-password>"}]'` (`host`, `port`, and `user` are optional and written validated to `/etc/backup-svc/policy.conf` on the target). Use `--key-type rsa4096` only for legacy targets without `ed25519` support.

Copy and execute the generated onboarding script as `root` on the target:

```bash
scp <state_dir>/onboarding/onboard-web-01.sh root@10.0.1.21:/tmp/onboard.sh
ssh root@10.0.1.21 "sh /tmp/onboard.sh && sh /tmp/onboard.sh --verify && rm -f /tmp/onboard.sh"
```

Run verification and negative security probes from `backup-central` to pin the SSH host key and promote the host from `PENDING_ONBOARD` to `ACTIVE`:

```bash
backup-core verify-host web-01
```

### 4. Operate Backups, Health Probes, Restores & Maintenance

```bash
# Run a backup for one host or all ACTIVE hosts (inventory snapshotted once per shard on --all)
backup-core run-backup --host web-01
backup-core run-backup --all

# Manual ad-hoc / incident copy to an alternate shard with optional indefinite freeze pin
backup-core run-backup --host web-01 --shard shard-incidentes --pin-reason incidente-2026-01

# Freeze or unfreeze an existing snapshot (prevents retention expiry and prune-local removal)
backup-core pin-backup <backup_id> --reason incidente-2026-01
backup-core unpin-backup <backup_id>

# Check SSH uptime, backup freshness, and storage volume (optionally emit alerts)
backup-core check-health
backup-core check-health --alert --max-age-hours 24

# Inspect recent structured JSONL logs and alerts
backup-core logs --limit 50

# List cataloged backups and replication state
backup-core list-backups --host web-01

# Restore a file or directory (uses local snapshot if present, else Kopia S3)
backup-core fetch <backup_id> --path files/srv/app/uploads/example.txt --out /tmp/restore

# Prune older local snapshots (skips pinned backups; retains cloud copies as CLOUD_ONLY)
backup-core prune-local --host web-01 --keep-last 1

# Run full Kopia maintenance to extend retention locks
backup-core maintenance --shard shard-01
```

### 5. Headless Control Plane API & Decoupled Frontend Console

1. Copy [config/saml.example.yaml](config/saml.example.yaml) to `config/saml.yaml` (gitignored) with your Microsoft Entra ID Federation Metadata URL, `acs_url`, and App Role mappings.
2. Start the headless control plane API with production security guards enabled:
   ```bash
   export BACKUP_CORE_ENVIRONMENT=production
   export BACKUP_CORE_SESSION_SECRET="<random-32+-char-secret>"
   export BACKUP_CORE_COOKIE_SECURE=true
   export BACKUP_CORE_TRUSTED_PROXY_IPS="<reverse-proxy-ip>"
   export BACKUP_CORE_RESTORE_ALLOWED_ROOTS='["/var/restore-staging"]'
   # Optional HTTPS webhook for failure/health alerts:
   export BACKUP_CORE_ALERT_WEBHOOK_URL="https://hooks.example.com/services/..."
   # Optional read-only AWS CloudWatch S3 storage metrics on the Repositories tab:
   export BACKUP_CORE_CLOUDWATCH_S3_METRICS_ENABLED=true
   export BACKUP_CORE_CLOUDWATCH_S3_CACHE_TTL_SECONDS=3600

   backup-core serve-api --host 127.0.0.1 --port 8000
   ```
   Backup, restore (`fetch`), and shard maintenance endpoints run asynchronously (`202 Accepted` with `job_id`, polled via `GET /api/jobs/{job_id}`; pass `?wait=true` for synchronous calls).
3. Build and run the standalone frontend container ([frontend/Dockerfile](frontend/Dockerfile)), pointing `BACKEND_URL` at the headless API behind your TLS reverse proxy:
   ```bash
   docker build -t lighthouse-vault-frontend ./frontend
   docker run -d --name lighthouse-frontend \
     -e BACKEND_URL="http://backup-central:8000" \
     -e NGINX_RESOLVER="127.0.0.11" \
     -p 127.0.0.1:8088:8080 \
     lighthouse-vault-frontend
   ```

See [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) for the full security hardening checklist and operational roadmap.

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `backup-core doctor` | Verify required external binaries (`kopia`, `sops`, `age`, `rsync`, `ssh`) |
| `backup-core init-shard --shard <id>` | Initialize a new Kopia shard repository |
| `backup-core connect-shard --shard <id>` | Reconnect to an existing Kopia shard (disaster recovery) |
| `backup-core add-host ...` | Register host, encrypt config, and generate POSIX `sh` onboard script |
| `backup-core verify-host <host_id>` | Pin SSH host key, run probes, and promote host to `ACTIVE` |
| `backup-core check-health [--host <id>] [--alert]` | Probe SSH reachability/latency, backup freshness, and backed-up storage totals |
| `backup-core run-backup --host <id>` / `--all` | Execute pull backups with bounded concurrency (`--shard` and `--pin-reason` for single-host incident copies) |
| `backup-core pin-backup <backup_id> --reason <label>` | Freeze a snapshot indefinitely in Kopia and SQLite (protected from retention and `prune-local`) |
| `backup-core unpin-backup <backup_id>` | Remove an indefinite freeze pin from a backup |
| `backup-core list-backups [--host <id>]` | Show cataloged backups (`LOCAL_AND_CLOUD` / `CLOUD_ONLY`) and pin state |
| `backup-core logs [--limit <n>] [--host <id>]` | Display recent structured JSON backup and alert logs |
| `backup-core fetch <backup_id> --path <p> --out <d>` | Restore a subpath from local cache or Kopia S3 |
| `backup-core prune-local --host <id> --keep-last <n>` | Prune older unpinned local snapshots while preserving pinned and cloud copies |
| `backup-core maintenance --shard <id>` | Extend Kopia retention locks and run shard maintenance |
| `backup-core serve-api` | Start the headless FastAPI + SAML 2.0 RBAC API |

---

## Local Validation Lab (Optional)

The repository includes a self-contained Docker Compose lab (`backup-central`, `lighthouse-frontend` on `http://127.0.0.1:8088`, RustFS S3 with TLS + Object Lock, mock Entra SAML IdP, Ubuntu 24.04, Debian Bookworm + PostgreSQL 16, and Alpine 3.20 targets) to validate changes end-to-end before production rollout:

```bash
docker compose -f docker/docker-compose.yml up -d --build --wait
./tests/run_e2e.sh
docker compose -f docker/docker-compose.yml exec -T backup-central pytest -v /app/tests/test_frontend_api.py
```

To run the full disaster-recovery drill (including destroying and recovering `backup-central` strictly from S3):

```bash
./tests/run_full_drill.sh
```

> **Note:** Re-creating the lab with a fresh S3 volume (`docker compose down -v`) resets the `COMPLIANCE 1d` Object Lock retention window if older lab snapshots have already expired.
