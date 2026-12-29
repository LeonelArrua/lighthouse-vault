#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/../docker/docker-compose.yml"
COMPOSE="docker compose -f ${COMPOSE_FILE}"
KOPIA_PASS="${E2E_KOPIA_PASSWORD:-lab-kopia-escrow-password-01}"

restore_app_fixture() {
  $COMPOSE exec -T target-app sh -c \
    "printf 'Factura #001 - Cliente PyME S.A. - Total: 1500.00\n' > /srv/app/uploads/factura-001.txt && rm -rf /srv/app/uploads/.ssh"
}
trap restore_app_fixture EXIT

echo "=== 1. Reset clean lab state (preserving S3 Object Lock bucket) ==="
restore_app_fixture
$COMPOSE exec -T backup-central sh -c '
set -e
for d in /data/backups /data/state/kopia /data/state/onboarding /data/state/known_hosts; do
  if [ -d "$d" ]; then
    chmod -R u+rwX "$d" 2>/dev/null || true
    rm -rf "${d:?}"/*
  fi
done
rm -f /data/state/catalog.db*
mkdir -p /data/backups /data/state
'

echo "=== 2. Init or Connect Kopia S3 shard (manual password stdin) ==="
if ! printf '%s\n' "$KOPIA_PASS" | $COMPOSE exec -T backup-central backup-core init-shard --shard shard-01 --password-stdin 2>/dev/null; then
  printf '%s\n' "$KOPIA_PASS" | $COMPOSE exec -T backup-central backup-core connect-shard --shard shard-01 --password-stdin
fi

echo "=== 3. Register, onboard, and verify-host all 3 targets ==="
$COMPOSE exec -T backup-central sh -c '
set -e
backup-core add-host --host-id target-app --address 172.28.0.21 --group-id hv-01 --allowed-roots "/srv/app,/etc/nginx" --paths "/srv/app/uploads,/etc/nginx/sites-enabled"
backup-core add-host --host-id target-db --address 172.28.0.22 --group-id hv-01 --allowed-roots "/srv/db-notes" --paths "/srv/db-notes" --databases '\''[{"engine":"pg","database":"erp_db","password":"lab_backup_ro_pass"}]'\''
backup-core add-host --host-id target-legacy --address 172.28.0.23 --group-id hv-02 --key-type rsa4096 --allowed-roots "/srv/legacy" --paths "/srv/legacy"
'

for h in target-app target-db target-legacy; do
  $COMPOSE exec -T backup-central cat "/data/state/onboarding/onboard-${h}.sh" | $COMPOSE exec -T "$h" sh -s -- --uninstall >/dev/null 2>&1 || true
  $COMPOSE exec -T backup-central cat "/data/state/onboarding/onboard-${h}.sh" | $COMPOSE exec -T "$h" sh -s
  $COMPOSE exec -T backup-central cat "/data/state/onboarding/onboard-${h}.sh" | $COMPOSE exec -T "$h" sh -s -- --verify
  $COMPOSE exec -T backup-central backup-core verify-host "$h"
done

echo "=== 4. Take clean Backup #1 of target-app ==="
CLEAN_SHA="$($COMPOSE exec -T target-app sha256sum /srv/app/uploads/factura-001.txt | awk '{print $1}')"
CLEAN_BACKUP_JSON="$($COMPOSE exec -T backup-central backup-core run-backup --host target-app)"
CLEAN_BACKUP_ID="$(printf '%s' "$CLEAN_BACKUP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["backup_id"])')"
echo "Clean Backup #1: id=${CLEAN_BACKUP_ID} sha256=${CLEAN_SHA}"

echo "=== 5. Simulate ransomware on target-app ==="
$COMPOSE exec -T target-app sh -c \
  "printf 'ENCRYPTED_BY_RANSOMWARE_XXX\n' > /srv/app/uploads/factura-001.txt"

echo "=== 6. Run pytest E2E suite (Scenarios 0-9, S3 Object Lock active) ==="
$COMPOSE exec -T target-app sh -c \
  "mkdir -p /srv/app/uploads/.ssh && printf 'PRIVATE_KEY_FIXTURE\n' > /srv/app/uploads/.ssh/id_rsa"
$COMPOSE exec -T \
  -e "E2E_CLEAN_APP_BACKUP_ID=${CLEAN_BACKUP_ID}" \
  -e "E2E_CLEAN_FACTURA_SHA256=${CLEAN_SHA}" \
  -e "E2E_KOPIA_PASSWORD=${KOPIA_PASS}" \
  -e "E2E_SSH_EXCLUDE_FIXTURE=1" \
  backup-central pytest -v /app/tests/e2e_verify.py
