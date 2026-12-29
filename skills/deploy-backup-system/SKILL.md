---
name: deploy-backup-system
description: Deploy a backup-core central instance or onboard a new target host into Kopia immutable backups (add-host, POSIX sh onboarding, verify-host security probes, first backup, and restore verification).
---

# Deploy Backup System (`backup-core` / Kopia)

Use this skill when deploying a new `backup-core` environment (lab or production) or onboarding a new Linux target system into immutable Kopia backups.

## 1. Preflight Checks

Run these checks on the `backup-central` orchestrator before registering any host:

1. Verify required binaries (`kopia`, `sops`, `age`, `rsync`, `ssh`):
   ```bash
   backup-core doctor
   ```
2. Confirm the shard configuration exists at `config/shards/<shard_id>.yaml` (set read-only `storage_class` hint matching your AWS S3 Lifecycle Rules, plus optional `compression` / `keep_daily` / `keep_weekly` / `keep_monthly`) and that `backup-core init-shard` (or `connect-shard` for recovery) has already been completed against the target S3 bucket. `init-shard` automatically runs `kopia maintenance set --extend-object-locks=true` on S3 Object Lock shards.
   - Optional: copy `config/shards/shard-incidentes.example.yaml` to `config/shards/shard-incidentes.yaml` for manual ad-hoc copies without Object Lock (`retention_mode: null`, `retention_days: 0`).
   - Optional: set `BACKUP_CORE_CLOUDWATCH_S3_METRICS_ENABLED=true` (and grant read-only `cloudwatch:ListMetrics` / `cloudwatch:GetMetricStatistics`) to display real daily S3 size and object counts in the console.
3. Confirm `settings.central_ip` (configured for `backup-central`) matches the source IP the target host will see over SSH—the generated `authorized_keys` restricts login with `from="<CENTRAL_IP>"`.
4. Confirm the target host has:
   - `root` access (one-time) to run the onboarding script
   - `rsync`, `sudo`, `visudo`, and `sshd` installed
   - POSIX `/bin/sh` (Python and Bash are **not** required)

## 2. Register the Target Host

Run `backup-core add-host` to generate an exclusive SSH keypair, encrypt the host configuration with SOPS/`age` to `config/hosts/<host_id>.enc.yaml`, and render the standalone onboarding script to `<state_dir>/onboarding/onboard-<host_id>.sh`:

```bash
backup-core add-host \
  --host-id <host_id> \
  --address <ip-or-fqdn> \
  --allowed-roots "/srv/app,/etc/nginx" \
  --paths "/srv/app/uploads,/etc/nginx" \
  --excludes "*.tmp,*.log" \
  --ssh-port 22 \
  --group-id default \
  --shard-id shard-01 \
  --key-type ed25519
```

For database targets (PostgreSQL or MySQL), add `--databases` (`host`, `port`, and `user` are optional and default to `127.0.0.1`, `5432`/`3306`, `backup_ro`):

```bash
--databases '[{"engine":"pg","database":"erp_db","host":"127.0.0.1","port":5432,"user":"backup_ro","password":"<db-password>"}]'
```

- Use `--key-type rsa4096` only if the legacy target does not support `ed25519`.
- Keep all `--paths` strictly inside `--allowed-roots`.
- The host is created in status `PENDING_ONBOARD`.

## 3. Deploy the Onboarding Script to the Target

Copy and execute the generated script as `root` on the target host:

```bash
scp <state_dir>/onboarding/onboard-<host_id>.sh root@<address>:/tmp/onboard.sh
ssh root@<address> "sh /tmp/onboard.sh && sh /tmp/onboard.sh --verify && rm -f /tmp/onboard.sh"
```

What the script configures on the target:
- System user `backup-svc` with home `/var/lib/backup-svc` and locked-safe shadow handling for Alpine `sshd` without PAM.
- Restricted `/var/lib/backup-svc/.ssh/authorized_keys` (`command=".../dispatch.sh"`, `from="<CENTRAL_IP>"`, no port/X11/agent forwarding, no PTY).
- Root-owned `/usr/local/lib/backup-svc/dispatch.sh` and `ro-rsync.sh`.
- Policy file `/etc/backup-svc/policy.conf` enforcing `ALLOWED_ROOTS`, `HARD_DENY="/etc/shadow /etc/gshadow /proc /sys /dev /run"`, and validated `PG_HOST`/`PG_PORT`/`PG_USER` and `MYSQL_HOST`/`MYSQL_PORT`/`MYSQL_USER` defaults.
- Mandatory server-side exclusions (`.ssh/`, `shadow`, `shadow-*`, `gshadow`, `gshadow-*`) injected by `ro-rsync.sh` so sensitive subpaths inside allowed roots cannot be pulled.
- Validated `/etc/sudoers.d/backup-svc` via `visudo -cf` (auto-rolls back on failure).

To cleanly remove onboarding from a target later, run `sh onboard-<host_id>.sh --uninstall` as `root`.

## 4. Verify & Promote Host to `ACTIVE`

Back on `backup-central`, pin the SSH host key, run the healthcheck, and execute negative security probes:

```bash
backup-core verify-host <host_id>
```

Expected result: JSON output with all probes passing and the host promoted from `PENDING_ONBOARD` to `ACTIVE`. If verification fails, **do not** run backups yet—inspect the failing probe (commonly `CENTRAL_IP` mismatch in `from="..."`, missing `rsync`/`sudo`, or SSH firewall rules).

## 5. Run First Backup & Verify Cloud Replication

```bash
backup-core run-backup --host <host_id>
backup-core list-backups --host <host_id>
```

- Exit code `0` with `"status": "LOCAL_AND_CLOUD"` confirms both local snapshot and immutable Kopia S3 upload succeeded.
- Exit code `2` with `"status": "LOCAL_ONLY_PENDING_CLOUD"` means the local snapshot succeeded but cloud upload failed—check AWS credentials, S3 Object Lock bucket config, TLS/CA cert, and network egress.

## 6. Post-Deploy Validation & Operations

- **Smoke-test restore**:
  ```bash
  backup-core fetch <backup_id> --path files/<relative-path> --out /tmp/restore-test
  ```
- **Run Kopia maintenance** (extends retention locks on the shard):
  ```bash
  backup-core maintenance --shard shard-01
  ```
- **Prune old local snapshots** (skips pinned backups; retains cloud copies as `CLOUD_ONLY`):
  ```bash
  backup-core prune-local --host <host_id> --keep-last 1
  ```
- **Incident preservation & ad-hoc copies**:
  ```bash
  # Freeze an existing snapshot indefinitely (protected from retention and prune-local)
  backup-core pin-backup <backup_id> --reason incidente-2026-01
  # Remove freeze pin later (security_admin only via API)
  backup-core unpin-backup <backup_id>
  # Run a manual copy to an alternate / non-locked shard with optional auto-pin
  backup-core run-backup --host <host_id> --shard shard-incidentes --pin-reason incidente-2026-01
  ```
- **Control plane production checklist** (when running `backup-core serve-api` behind TLS + `lighthouse-frontend`):
  - `BACKUP_CORE_ENVIRONMENT=production`
  - `BACKUP_CORE_SESSION_SECRET` (random 32+ chars)
  - `BACKUP_CORE_COOKIE_SECURE=true`
  - `BACKUP_CORE_TRUSTED_PROXY_IPS=<reverse-proxy-ip>` (ensures SAML sees `https://` behind TLS termination)
  - `BACKUP_CORE_RESTORE_ALLOWED_ROOTS='["/var/restore-staging"]'`
  - Optional: `BACKUP_CORE_CLOUDWATCH_S3_METRICS_ENABLED=true` and `BACKUP_CORE_ALERT_WEBHOOK_URL=https://...`

## Safety Guardrails

- Never print, log, or commit `age.key`, `KOPIA_PASSWORD`, DB passwords, or unencrypted host/shard YAML files.
- Never grant the S3 writer IAM user `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention`, `s3:PutBucketObjectLockConfiguration`, `s3:PutLifecycleConfiguration`, or `s3:DeleteBucket`.
- If enabling CloudWatch S3 metrics, grant strictly read-only `cloudwatch:ListMetrics` and `cloudwatch:GetMetricStatistics`.
- Never manually weaken `/etc/backup-svc/policy.conf` or `/etc/sudoers.d/backup-svc` on a target host.
