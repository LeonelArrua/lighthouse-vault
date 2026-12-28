# AGENTS.md — Deployment & Operations Guide for AI CLIs

This file guides AI CLI agents (`agy`, Claude Code, Codex, etc.) deploying, operating, or onboarding new systems into **backup-core** (an agentless immutable backup orchestrator using Python 3.12, the official Kopia CLI, SOPS/`age`, S3 Object Lock, and SAML 2.0 RBAC).

For step-by-step onboarding of a new host or full instance deployment, read [skills/deploy-backup-system/SKILL.md](skills/deploy-backup-system/SKILL.md).

## Core Architecture

- **Control plane (`backup-central`)**: Runs `backup-core` CLI and FastAPI SAML RBAC API (`serve-api`). Holds the `age` private key, encrypted host configs (`config/hosts/<host_id>.enc.yaml`), local snapshot store, SQLite catalog, and Kopia shard state.
- **Target hosts**: Agentless Linux hosts (Debian/Ubuntu/Alpine, `/bin/sh` compatible — no Python or Bash required on targets). Onboarded with a single rendered POSIX `sh` script that creates a restricted `backup-svc` user, installs `dispatch.sh` + `ro-rsync.sh`, enforces `policy.conf` (`ALLOWED_ROOTS` + `HARD_DENY`), and adds a narrow `sudoers` rule.
- **Immutable storage (`shard-*`)**: Kopia repository backed by S3 with Versioning + Object Lock (`COMPLIANCE` or `GOVERNANCE`).

## Non-Negotiable Security Rules

1. **Never commit or print secrets**: Keep `.env*`, `*.key`, `age.key`, `config/saml.yaml`, unencrypted `config/hosts/*.yaml`, and `config/shards/*.yaml` (non-example) out of Git. Never log `KOPIA_PASSWORD`, DB passwords, or SSH private keys.
2. **Preserve least-privilege IAM**: The operational S3 writer user must **not** have `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention`, `s3:PutBucketObjectLockConfiguration`, `s3:DeleteBucket`, or `secretsmanager:*`.
3. **Pass Kopia passwords via stdin/prompt only**: Use `backup-core init-shard --shard <id> --password-stdin` or interactive prompt; do not hardcode passwords in repo files or compose YAML.
4. **Always run `verify-host` before backups**: Backups refuse to run until `verify-host` pins the SSH host key, passes healthcheck, and passes negative security probes (promoting `PENDING_ONBOARD` -> `ACTIVE`).
5. **Never bypass `ALLOWED_ROOTS` / `HARD_DENY`**: Always validate target `--paths` are within `--allowed-roots`.

## CLI Command Reference

| Command | Purpose |
| :--- | :--- |
| `backup-core doctor` | Verify `kopia`, `sops`, `age`, `rsync`, and `ssh` are in `PATH` |
| `backup-core init-shard --shard <id> [--password-stdin]` | Initialize a new Kopia shard repository |
| `backup-core connect-shard --shard <id> [--password-stdin]` | Reconnect to an existing shard (disaster recovery) |
| `backup-core add-host --host-id <id> --address <ip/host> --allowed-roots <csv> --paths <csv> [...]` | Register host, generate exclusive SSH key, encrypt config, emit `onboard-<host_id>.sh` |
| `backup-core verify-host <host_id>` | Pin SSH host key, run healthcheck & negative security probes, mark `ACTIVE` |
| `backup-core run-backup --host <id>` or `--all` | Run pull backup (local snapshot -> Kopia cloud -> catalog) |
| `backup-core list-backups [--host <id>]` | Inspect cataloged backups and replication status |
| `backup-core fetch <backup_id> --path <subpath> --out <dir>` | Restore a subpath from local snapshot (if present) or cloud Kopia |
| `backup-core prune-local --host <id> --keep-last <n>` | Prune older local snapshots (transitions them to `CLOUD_ONLY`) |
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

1. Create an S3 bucket with Versioning + Object Lock enabled and a least-privilege IAM writer user.
2. Store `KOPIA_PASSWORD` securely (e.g., AWS Secrets Manager + offline vault).
3. Copy `config/shards/shard-01.example.yaml` to `config/shards/shard-01.yaml` (gitignored), set bucket/region (omit lab `endpoint` and `ca_cert_path`).
4. Export AWS credentials (`AWS_PROFILE` or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`) and run:
   ```bash
   backup-core doctor
   backup-core init-shard --shard shard-01
   ```
5. Optional SSO/RBAC: copy `config/saml.example.yaml` to `config/saml.yaml` with your Microsoft Entra ID Federation Metadata URL and App Role mappings, then run `backup-core serve-api`.

### C. Onboarding a New Target Host

Follow [skills/deploy-backup-system/SKILL.md](skills/deploy-backup-system/SKILL.md).
