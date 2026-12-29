# Lighthouse Vault

**Agentless immutable backup orchestrator** built on Python 3.12, the official [Kopia](https://kopia.io/) CLI, [SOPS](https://github.com/getsops/sops)/`age`, AWS S3 Object Lock, SAML 2.0 SSO/RBAC (Microsoft Entra ID), and a fault-isolated web console microservice.

> Package / CLI command: `backup-core`

---

## Key Features

- **Agentless target onboarding**: A single standalone POSIX `/bin/sh` script works across Debian, Ubuntu, and minimal Alpine hosts (no Python or Bash required on targets).
- **Least-privilege SSH pull architecture**: Targets expose only a restricted `backup-svc` user with forced command dispatch (`dispatch.sh`), `from="<CENTRAL_IP>"`, no forwarding/PTY, strict `ALLOWED_ROOTS` and `HARD_DENY` policy enforcement, and `visudo`-validated sudoers rules.
- **Immutable cloud storage**: Kopia repositories backed by S3 Versioning + Object Lock (`COMPLIANCE` or `GOVERNANCE`) protect snapshots even against compromised credentials.
- **Fast local restores (`$0` egress)**: Keeps recent incremental snapshots locally for instant recovery and automatically transitions older snapshots to `CLOUD_ONLY` in Kopia S3.
- **Fleet health probes, structured logs & webhook alerts**: Live SSH reachability/latency probes, backup freshness checks, per-host backed-up volume metrics, `0600` rotated JSONL event logs, and validated HTTPS webhook notifications (`BACKUP_CORE_ALERT_WEBHOOK_URL`).
- **Decoupled, accessible web console (`frontend/`)**: Standalone `nginx:1.27-alpine` microservice (WCAG 2.2 AA accessible, responsive from `320px`, strict CSP and security headers) completely isolated from the core backup engine so UI failures or restarts never affect backup execution.
- **Headless control plane & RBAC**: FastAPI API with Microsoft Entra ID SAML 2.0 SSO, role-based access (`viewer`, `operator`, `security_admin`), CSRF `Origin` enforcement, restore-directory sandboxing, and audit logging.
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
   - `s3:DeleteBucket`
   - `secretsmanager:*`
3. Store `KOPIA_PASSWORD` outside the repository (e.g., AWS Secrets Manager + offline vault).

### 2. Configure & Initialize a Kopia Shard

Copy [config/shards/shard-01.example.yaml](config/shards/shard-01.example.yaml) to `config/shards/shard-01.yaml` (gitignored), set your bucket and region, export AWS credentials (`AWS_PROFILE` or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`), and initialize:

```bash
backup-core init-shard --shard shard-01
```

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

For PostgreSQL targets, include `--databases '[{"engine":"pg","database":"app_db","password":"<db-password>"}]'`. Use `--key-type rsa4096` only for legacy targets without `ed25519` support.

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
# Run a backup for one host or all ACTIVE hosts
backup-core run-backup --host web-01
backup-core run-backup --all

# Check SSH uptime, backup freshness, and storage volume (optionally emit alerts)
backup-core check-health
backup-core check-health --alert --max-age-hours 24

# Inspect recent structured JSONL logs and alerts
backup-core logs --limit 50

# List cataloged backups and replication state
backup-core list-backups --host web-01

# Restore a file or directory (uses local snapshot if present, else Kopia S3)
backup-core fetch <backup_id> --path files/srv/app/uploads/example.txt --out /tmp/restore

# Prune older local snapshots (retains immutable cloud copies as CLOUD_ONLY)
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
   export BACKUP_CORE_RESTORE_ALLOWED_ROOTS='["/var/restore-staging"]'
   # Optional HTTPS webhook for failure/health alerts:
   export BACKUP_CORE_ALERT_WEBHOOK_URL="https://hooks.example.com/services/..."

   backup-core serve-api --host 127.0.0.1 --port 8000
   ```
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
| `backup-core run-backup --host <id>` / `--all` | Execute pull backups with bounded concurrency |
| `backup-core list-backups [--host <id>]` | Show cataloged backups (`LOCAL_AND_CLOUD` / `CLOUD_ONLY`) |
| `backup-core logs [--limit <n>] [--host <id>]` | Display recent structured JSON backup and alert logs |
| `backup-core fetch <backup_id> --path <p> --out <d>` | Restore a subpath from local cache or Kopia S3 |
| `backup-core prune-local --host <id> --keep-last <n>` | Prune older local snapshots while preserving cloud copies |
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
