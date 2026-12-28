# Lighthouse Vault

**Agentless immutable backup orchestrator** built on Python 3.12, the official [Kopia](https://kopia.io/) CLI, [SOPS](https://github.com/getsops/sops)/`age`, AWS S3 Object Lock, and SAML 2.0 SSO/RBAC (Microsoft Entra ID).

> Package / CLI command: `backup-core`

---

## Key Features

- **Agentless target onboarding**: A single standalone POSIX `/bin/sh` script works across Debian, Ubuntu, and minimal Alpine hosts (no Python or Bash required on targets).
- **Least-privilege SSH pull architecture**: Targets expose only a restricted `backup-svc` user with forced command dispatch (`dispatch.sh`), `from="<CENTRAL_IP>"`, no forwarding/PTY, strict `ALLOWED_ROOTS` and `HARD_DENY` policy enforcement, and `visudo`-validated sudoers rules.
- **Immutable cloud storage**: Kopia repositories backed by S3 Versioning + Object Lock (`COMPLIANCE` or `GOVERNANCE`) protect snapshots even against compromised credentials.
- **Fast local restores (`$0` egress)**: Keeps recent incremental snapshots locally for instant recovery and automatically transitions older snapshots to `CLOUD_ONLY` in Kopia S3.
- **Encrypted inventory & secret hygiene**: Host configs and exclusive SSH keys are encrypted at rest with SOPS/`age` (`config/hosts/<host_id>.enc.yaml`); `KOPIA_PASSWORD` is supplied manually and never stored in the repo.
- **Control plane & RBAC**: FastAPI API with Microsoft Entra ID SAML 2.0 SSO and role-based access (`viewer`, `operator`, `security_admin`).
- **AI-CLI ready**: Ships with [AGENTS.md](AGENTS.md) and a portable deployment skill at [skills/deploy-backup-system/SKILL.md](skills/deploy-backup-system/SKILL.md).

---

## Architecture

```text
  [Target Hosts: Ubuntu / Debian / Alpine]
        ▲  SSH pull (forced dispatch.sh + ro-rsync.sh, least-privilege)
        │
  [backup-central]  (Python 3.12 + backup-core CLI + Kopia + SOPS/age + FastAPI SAML)
        ├── Local snapshot store (fast restores, bounded concurrency scheduler)
        ├── SQLite catalog & encrypted host configs (config/hosts/*.enc.yaml)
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

### 4. Operate Backups, Restores & Maintenance

```bash
# Run a backup for one host or all ACTIVE hosts
backup-core run-backup --host web-01
backup-core run-backup --all

# List cataloged backups and replication state
backup-core list-backups --host web-01

# Restore a file or directory (uses local snapshot if present, else Kopia S3)
backup-core fetch <backup_id> --path files/srv/app/uploads/example.txt --out /tmp/restore

# Prune older local snapshots (retains immutable cloud copies as CLOUD_ONLY)
backup-core prune-local --host web-01 --keep-last 1

# Run full Kopia maintenance to extend retention locks
backup-core maintenance --shard shard-01
```

### 5. Optional: SAML 2.0 SSO & RBAC API

Copy [config/saml.example.yaml](config/saml.example.yaml) to `config/saml.yaml` (gitignored) with your Microsoft Entra ID Federation Metadata URL and App Role mappings, then start the control plane API:

```bash
backup-core serve-api --host 127.0.0.1 --port 8000
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `backup-core doctor` | Verify required external binaries (`kopia`, `sops`, `age`, `rsync`, `ssh`) |
| `backup-core init-shard --shard <id>` | Initialize a new Kopia shard repository |
| `backup-core connect-shard --shard <id>` | Reconnect to an existing Kopia shard (disaster recovery) |
| `backup-core add-host ...` | Register host, encrypt config, and generate POSIX `sh` onboard script |
| `backup-core verify-host <host_id>` | Pin SSH host key, run probes, and promote host to `ACTIVE` |
| `backup-core run-backup --host <id>` / `--all` | Execute pull backups with bounded concurrency |
| `backup-core list-backups [--host <id>]` | Show cataloged backups (`LOCAL_AND_CLOUD` / `CLOUD_ONLY`) |
| `backup-core fetch <backup_id> --path <p> --out <d>` | Restore a subpath from local cache or Kopia S3 |
| `backup-core prune-local --host <id> --keep-last <n>` | Prune older local snapshots while preserving cloud copies |
| `backup-core maintenance --shard <id>` | Extend Kopia retention locks and run shard maintenance |
| `backup-core serve-api` | Start the FastAPI + SAML 2.0 RBAC API |

---

## Local Validation Lab (Optional)

The repository includes a self-contained Docker Compose lab (`backup-central`, RustFS S3 with TLS + Object Lock, mock Entra SAML IdP, Ubuntu 24.04, Debian Bookworm + PostgreSQL 16, and Alpine 3.20 targets) to validate changes end-to-end before production rollout:

```bash
docker compose -f docker/docker-compose.yml up -d --build --wait
./tests/run_e2e.sh
```

To run the full disaster-recovery drill (including destroying and recovering `backup-central` strictly from S3):

```bash
./tests/run_full_drill.sh
```

> **Note:** Re-creating the lab with a fresh S3 volume resets the `COMPLIANCE 1d` Object Lock retention window if older lab snapshots have already expired.
