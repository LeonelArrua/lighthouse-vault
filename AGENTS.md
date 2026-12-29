# AGENTS.md — Deployment & Operations Guide for AI CLIs

This file guides AI CLI agents (`agy`, Claude Code, Codex, etc.) deploying, operating, or onboarding new systems into **backup-core** (an agentless immutable backup orchestrator using Python 3.12, the official Kopia CLI, SOPS/`age`, S3 Object Lock, and SAML 2.0 RBAC).

For step-by-step onboarding of a new host or full instance deployment, read [skills/deploy-backup-system/SKILL.md](skills/deploy-backup-system/SKILL.md).

## Core Architecture

- **Control plane (`backup-central`)**: Runs `backup-core` CLI and headless FastAPI SAML RBAC API (`serve-api`, async `202` jobs via `/api/jobs`, reverse-proxy aware via `BACKUP_CORE_TRUSTED_PROXY_IPS`). Holds the `age` private key, encrypted host configs (`config/hosts/<host_id>.enc.yaml`), local snapshot store, SQLite catalog (including cached `paths`/`excludes`, `jobs`, and snapshot `pin` state), rotated JSONL logs, and Kopia shard state.
- **Frontend console (`frontend/`)**: Decoupled `nginx:1.27-alpine` microservice proxying `/api/*` and `/saml/*` to `backup-central` while preserving `X-Forwarded-Proto`. Displays read-only S3 `storage_class`, immutability state, and optional CloudWatch `AWS/S3` metrics (`BucketSizeBytes` / `NumberOfObjects`).
- **Target hosts**: Agentless Linux hosts (Debian/Ubuntu/Alpine, `/bin/sh` compatible — no Python or Bash required on targets). Onboarded with a single rendered POSIX `sh` script that creates a restricted `backup-svc` user, installs `dispatch.sh` + `ro-rsync.sh` (with mandatory server-side exclusions for `.ssh/`, `shadow*`, `gshadow*`), enforces `policy.conf` (`ALLOWED_ROOTS`, `HARD_DENY`, and validated `PG_*`/`MYSQL_*` params), and adds a narrow `sudoers` rule.
- **Immutable storage (`shard-*`)**: Kopia repository backed by S3 with Versioning + Object Lock (`COMPLIANCE` or `GOVERNANCE`). Per-host snapshots use stable `--override-source backup-core@<host_id>:/`, and `init-shard` enables `maintenance set --extend-object-locks=true` plus global compression/retention policies. Optional non-locked shards (e.g. `shard-incidentes.example.yaml` with `retention_mode: null`, `retention_days: 0`) support ad-hoc incident backups.

## Non-Negotiable Security Rules

1. **Never commit or print secrets**: Keep `.env*`, `*.key`, `age.key`, `config/saml.yaml`, unencrypted `config/hosts/*.yaml`, and `config/shards/*.yaml` (non-example) out of Git. Never log `KOPIA_PASSWORD`, DB passwords, or SSH private keys.
2. **Preserve least-privilege IAM**: The operational S3 writer user must **not** have `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention`, `s3:PutBucketObjectLockConfiguration`, `s3:PutLifecycleConfiguration`, `s3:DeleteBucket`, or `secretsmanager:*`. Optional CloudWatch metrics permissions must be strictly read-only (`cloudwatch:ListMetrics`, `cloudwatch:GetMetricStatistics`).
3. **Pass Kopia passwords via stdin/prompt only**: Use `backup-core init-shard --shard <id> --password-stdin` or interactive prompt; do not hardcode passwords in repo files or compose YAML.
4. **Always run `verify-host` before backups**: Backups refuse to run until `verify-host` pins the SSH host key, passes healthcheck, and passes negative security probes (promoting `PENDING_ONBOARD` -> `ACTIVE`).
5. **Never bypass `ALLOWED_ROOTS`, `HARD_DENY`, or sensitive excludes**: Always validate target `--paths` are within `--allowed-roots`, keep `.ssh/`/`shadow*`/`gshadow*` excluded server-side in `ro-rsync.sh`, and keep `unpin` restricted to `security_admin` while `operator` may pin.
6. **Lock down proxy trust in production**: Restrict `BACKUP_CORE_TRUSTED_PROXY_IPS` to the actual TLS reverse proxy / frontend IP(s) rather than wildcard `*`.

## CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| `backup-core doctor` | Verify `kopia`, `sops`, `age`, `rsync`, and `ssh` are in `PATH` |
| `backup-core init-shard --shard <id> [--password-stdin]` | Initialize a new Kopia shard repository |
| `backup-core connect-shard --shard <id> [--password-stdin]` | Reconnect to an existing shard (disaster recovery) |
| `backup-core add-host --host-id <id> --address <ip/host> --allowed-roots <csv> --paths <csv> [...]` | Register host, generate exclusive SSH key, encrypt config, emit `onboard-<host_id>.sh` |
| `backup-core verify-host <host_id>` | Pin SSH host key, run healthcheck & negative security probes, mark `ACTIVE` |
| `backup-core run-backup --host <id>` or `--all` | Run pull backup (`--shard <id>` and `--pin-reason <label>` for single-host incident copies; `--all` snapshots inventory once per shard) |
| `backup-core pin-backup <backup_id> --reason <label>` | Freeze a snapshot indefinitely in Kopia and SQLite (protected from retention and `prune-local`) |
| `backup-core unpin-backup <backup_id>` | Remove an indefinite freeze pin from a backup |
| `backup-core check-health [--host <id>] [--alert]` | Probe SSH reachability/latency, backup freshness, and backed-up storage totals |
| `backup-core logs [--limit <n>] [--host <id>]` | Display recent structured JSON backup and alert logs |
| `backup-core list-backups [--host <id>]` | Inspect cataloged backups, replication status, and pin state |
| `backup-core fetch <backup_id> --path <subpath> --out <dir>` | Restore a subpath from local snapshot (if present) or cloud Kopia |
| `backup-core prune-local --host <id> --keep-last <n>` | Prune older unpinned local snapshots (skips pinned backups; transitions pruned copies to `CLOUD_ONLY`) |
| `backup-core maintenance --shard <id>` | Run full Kopia maintenance to extend retention locks |
| `backup-core serve-api [--host 127.0.0.1] [--port 8000]` | Start FastAPI + SAML 2.0 RBAC control plane API |

## Deployment Workflows

### A. Local Lab (Docker Compose + Verification)

```bash
docker compose -f docker/docker-compose.yml up -d --build --wait
./tests/run_e2e.sh
# Full disaster-recovery drill (destroys & recovers backup-central from S3):
./tests/run_full_drill.sh
```

### B. Production Central Setup

1. Create an S3 bucket with Versioning + Object Lock enabled, configure AWS S3 Lifecycle Rules for storage class transitions (e.g. `STANDARD_IA` / `GLACIER_IR`), and create a least-privilege IAM writer user (plus optional read-only `cloudwatch:ListMetrics` / `cloudwatch:GetMetricStatistics`).
2. Store `KOPIA_PASSWORD` securely (e.g., AWS Secrets Manager + offline vault).
3. Copy `config/shards/shard-01.example.yaml` to `config/shards/shard-01.yaml` (gitignored), set bucket/region/`storage_class` (omit lab `endpoint` and `ca_cert_path`), and optional `compression`/`keep_*`. Optionally copy `config/shards/shard-incidentes.example.yaml` for ad-hoc non-locked incident copies.
4. Export AWS credentials (`AWS_PROFILE` or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`) and run:
   ```bash
   backup-core doctor
   backup-core init-shard --shard shard-01
   ```
   (`init-shard` enables `maintenance set --extend-object-locks=true` automatically on S3 shards with Object Lock.)
5. Optional SSO/RBAC & frontend: copy `config/saml.example.yaml` to `config/saml.yaml` with your Microsoft Entra ID Federation Metadata URL and App Role mappings, set `BACKUP_CORE_ENVIRONMENT=production`, `BACKUP_CORE_SESSION_SECRET`, `BACKUP_CORE_COOKIE_SECURE=true`, `BACKUP_CORE_TRUSTED_PROXY_IPS`, and optionally `BACKUP_CORE_CLOUDWATCH_S3_METRICS_ENABLED=true`, then run `backup-core serve-api`.

### C. Onboarding a New Target Host

Follow [skills/deploy-backup-system/SKILL.md](skills/deploy-backup-system/SKILL.md).
