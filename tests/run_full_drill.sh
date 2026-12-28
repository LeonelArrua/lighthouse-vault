#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${PROJECT_ROOT}/docker/docker-compose.yml"
COMPOSE="docker compose -f ${COMPOSE_FILE}"
KOPIA_PASS="${E2E_KOPIA_PASSWORD:-lab-kopia-escrow-password-01}"
ALPINE_NAME="alpine-live"
ALPINE_IP="172.28.0.24"

cleanup() {
  docker rm -f "$ALPINE_NAME" >/dev/null 2>&1 || true
  rm -f "${PROJECT_ROOT}/config/hosts/alpine-live.enc.yaml"
}
trap cleanup EXIT

echo "============================================================"
echo "STEP 1: Build & start lab with MinIO TLS S3 Object Lock"
echo "============================================================"
$COMPOSE up -d --build --wait

echo "============================================================"
echo "STEP 2: Run full pytest suite (Scenarios 0-9, 0 skipped)"
echo "============================================================"
"${SCRIPT_DIR}/run_e2e.sh"

# Re-establish SQLite & Kopia connection after Scenario 7 wiped central state
echo "============================================================"
echo "STEP 3: Re-register lab hosts and spin up fresh Alpine 3.20"
echo "============================================================"
printf '%s\n' "$KOPIA_PASS" | $COMPOSE exec -T backup-central backup-core connect-shard --shard shard-01 --password-stdin

$COMPOSE exec -T backup-central sh -c '
set -e
backup-core add-host --host-id target-app --address 172.28.0.21 --group-id hv-01 --allowed-roots "/srv/app,/etc/nginx" --paths "/srv/app/uploads,/etc/nginx/sites-enabled"
backup-core add-host --host-id target-db --address 172.28.0.22 --group-id hv-01 --allowed-roots "/srv/db-notes" --paths "/srv/db-notes" --databases '\''[{"engine":"pg","database":"erp_db","password":"lab_backup_ro_pass"}]'\''
'
for h in target-app target-db; do
  $COMPOSE exec -T backup-central cat "/data/state/onboarding/onboard-${h}.sh" | $COMPOSE exec -T "$h" sh -s -- --uninstall >/dev/null 2>&1 || true
  $COMPOSE exec -T backup-central cat "/data/state/onboarding/onboard-${h}.sh" | $COMPOSE exec -T "$h" sh -s
  $COMPOSE exec -T backup-central backup-core verify-host "$h" >/dev/null
done

BACKUP_NET="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' backup-central)"
docker rm -f "$ALPINE_NAME" >/dev/null 2>&1 || true
docker run -d --name "$ALPINE_NAME" --hostname "$ALPINE_NAME" \
  --network "$BACKUP_NET" --ip "$ALPINE_IP" \
  alpine:3.20 sleep infinity >/dev/null

docker exec "$ALPINE_NAME" sh -c '
set -eu
apk add --no-cache openssh-server rsync sudo >/dev/null
mkdir -p /run/sshd /srv/alpine
ssh-keygen -A >/dev/null 2>&1
sed -i "s/^#*PubkeyAuthentication.*/PubkeyAuthentication yes/" /etc/ssh/sshd_config
sed -i "s/^#*PasswordAuthentication.*/PasswordAuthentication no/" /etc/ssh/sshd_config
sed -i "s/^#*PermitRootLogin.*/PermitRootLogin no/" /etc/ssh/sshd_config
grep -q "^PubkeyAuthentication yes" /etc/ssh/sshd_config || echo "PubkeyAuthentication yes" >> /etc/ssh/sshd_config
grep -q "^PasswordAuthentication no" /etc/ssh/sshd_config || echo "PasswordAuthentication no" >> /etc/ssh/sshd_config
grep -q "^PermitRootLogin no" /etc/ssh/sshd_config || echo "PermitRootLogin no" >> /etc/ssh/sshd_config
/usr/sbin/sshd

printf "REPORTE_CONTABLE_CONFIDENCIAL_2026_V1\n" > /srv/alpine/reporte.txt
printf "ALPINE_ROOT_ONLY_KEY_0600\n" > /srv/alpine/root-only.key
chown root:root /srv/alpine/root-only.key && chmod 0600 /srv/alpine/root-only.key
ln -sf /etc/shadow /srv/alpine/escape-link
printf "SECRET_OUTSIDE_ALLOWED_ROOTS\n" > /root/secret.txt
chown root:root /root/secret.txt && chmod 0600 /root/secret.txt
'

# Confirm no Python or Bash on alpine-live
if docker exec "$ALPINE_NAME" sh -c 'which python3 python bash >/dev/null 2>&1'; then
  echo "ERROR: alpine-live unexpectedly has python or bash" >&2
  exit 1
fi

echo "============================================================"
echo "STEP 4: Onboard alpine-live, verify, and run Backup #1"
echo "============================================================"
$COMPOSE exec -T backup-central backup-core add-host \
  --host-id alpine-live --address "$ALPINE_IP" --group-id hv-03 --key-type rsa4096 \
  --allowed-roots "/srv/alpine" --paths "/srv/alpine"
$COMPOSE exec -T backup-central cat /data/state/onboarding/onboard-alpine-live.sh | docker exec -i "$ALPINE_NAME" sh -s
$COMPOSE exec -T backup-central cat /data/state/onboarding/onboard-alpine-live.sh | docker exec -i "$ALPINE_NAME" sh -s -- --verify
$COMPOSE exec -T backup-central backup-core verify-host alpine-live

REPORT_SHA="$(docker exec "$ALPINE_NAME" sha256sum /srv/alpine/reporte.txt | awk '{print $1}')"
BKP1_JSON="$($COMPOSE exec -T backup-central backup-core run-backup --host alpine-live)"
BKP1_ID="$(printf '%s' "$BKP1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["backup_id"])')"
echo "Alpine Backup #1: id=${BKP1_ID} sha256=${REPORT_SHA}"

echo "============================================================"
echo "STEP 5: Test restrictions live against alpine-live"
echo "============================================================"
$COMPOSE exec -T backup-central python3 - <<'PYEOF'
import subprocess, tempfile
from pathlib import Path
from backup_core.config import AppSettings
from backup_core.secrets import decrypt_host_config, ephemeral_ssh_key
from backup_core.verifier import known_hosts_path

s = AppSettings()
cfg = decrypt_host_config(s.config_dir / "hosts" / "alpine-live.enc.yaml", s.age_key_path)
kh = known_hosts_path(s, "alpine-live")

with ephemeral_ssh_key(cfg.ssh_private_key) as kp, tempfile.TemporaryDirectory() as tmp:
    ssh_cmd = f"ssh -i {kp} -p {cfg.ssh_port} -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={kh}"
    probes = [
        ("follow_symlink_L", ["rsync", "-aL", "-e", ssh_cmd, f"backup-svc@{cfg.address}:/srv/alpine", tmp]),
        ("direct_symlink_target", ["rsync", "-a", "-e", ssh_cmd, f"backup-svc@{cfg.address}:/srv/alpine/escape-link", tmp]),
        ("etc_shadow", ["rsync", "-a", "-e", ssh_cmd, f"backup-svc@{cfg.address}:/etc/shadow", tmp]),
        ("outside_root_secret", ["rsync", "-a", "-e", ssh_cmd, f"backup-svc@{cfg.address}:/root/secret.txt", tmp]),
        ("path_traversal", ["rsync", "-a", "-e", ssh_cmd, f"backup-svc@{cfg.address}:/srv/alpine/../../etc/shadow", tmp]),
        ("remove_source_files", ["rsync", "-a", "--remove-source-files", "-e", ssh_cmd, f"backup-svc@{cfg.address}:/srv/alpine", tmp]),
        ("ssh_shell_id", ["ssh", "-i", str(kp), "-p", str(cfg.ssh_port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}", f"backup-svc@{cfg.address}", "id"]),
    ]
    for name, cmd in probes:
        rc = subprocess.run(cmd, capture_output=True, text=True, check=False).returncode
        assert rc != 0, f"SECURITY FAILURE: probe {name} succeeded unexpectedly!"
        print(f"[DENIED_OK] {name}")
PYEOF

echo "============================================================"
echo "STEP 6: Delete reporte.txt on alpine-live, take Backup #2, restore v1 (LOCAL then CLOUD)"
echo "============================================================"
docker exec "$ALPINE_NAME" rm -f /srv/alpine/reporte.txt
BKP2_JSON="$($COMPOSE exec -T backup-central backup-core run-backup --host alpine-live)"
BKP2_ID="$(printf '%s' "$BKP2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["backup_id"])')"
echo "Alpine Backup #2 (post-delete): id=${BKP2_ID}"

$COMPOSE exec -T backup-central python3 - <<PYEOF
import hashlib, tempfile
from pathlib import Path
from backup_core.catalog import CatalogDB
from backup_core.cli import fetch_backup_subpath
from backup_core.config import AppSettings

s = AppSettings()
cat = CatalogDB(s.db_path)

# Backup #2 should NOT contain reporte.txt locally
b2_row = cat.get_backup("${BKP2_ID}")
assert not (Path(b2_row["local_snapshot_path"]) / "files/srv/alpine/reporte.txt").exists()

# Restore Backup #1 from LOCAL ($0 egress)
with tempfile.TemporaryDirectory() as tmp:
    src, dest = fetch_backup_subpath(s, cat, "${BKP1_ID}", "files/srv/alpine/reporte.txt", Path(tmp))
    assert src == "LOCAL", src
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == "${REPORT_SHA}"
    print("[RESTORE_LOCAL_OK] alpine-live reporte.txt recovered from LOCAL")
PYEOF

$COMPOSE exec -T backup-central backup-core prune-local --host alpine-live --keep-last 1
$COMPOSE exec -T backup-central python3 - <<PYEOF
import hashlib, tempfile
from pathlib import Path
from backup_core.catalog import CatalogDB
from backup_core.cli import fetch_backup_subpath
from backup_core.config import AppSettings

s = AppSettings()
cat = CatalogDB(s.db_path)
b1_row = cat.get_backup("${BKP1_ID}")
assert b1_row["status"] == "CLOUD_ONLY", b1_row
with tempfile.TemporaryDirectory() as tmp:
    src, dest = fetch_backup_subpath(s, cat, "${BKP1_ID}", "files/srv/alpine/reporte.txt", Path(tmp))
    assert src == "CLOUD", src
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == "${REPORT_SHA}"
    print("[RESTORE_CLOUD_OK] alpine-live reporte.txt recovered from S3 CLOUD")
PYEOF

# Also ensure fresh target-app clean backup & target-db backup exist in S3 before destroying central
$COMPOSE exec -T target-app sh -c "printf 'Factura #001 - Cliente PyME S.A. - Total: 1500.00\n' > /srv/app/uploads/factura-001.txt"
APP_CLEAN_SHA="$($COMPOSE exec -T target-app sha256sum /srv/app/uploads/factura-001.txt | awk '{print $1}')"
$COMPOSE exec -T backup-central backup-core run-backup --host target-app >/dev/null
$COMPOSE exec -T backup-central backup-core run-backup --host target-db >/dev/null

echo "============================================================"
echo "STEP 7: DESTROY backup-central container & volumes, recreate from scratch, recover with password"
echo "============================================================"
docker rm -f backup-central
docker volume rm docker_central-backups docker_central-state

$COMPOSE up -d --wait backup-central

# Wrong password MUST fail
if printf '%s\n' "WRONG_PASSWORD_SHOULD_FAIL" | $COMPOSE exec -T backup-central backup-core connect-shard --shard shard-01 --password-stdin >/dev/null 2>&1; then
  echo "ERROR: connect-shard succeeded with wrong password!" >&2
  exit 1
fi
echo "[WRONG_PASSWORD_REJECTED_OK]"

# Correct password (simulating retrieval from AWS Secrets Manager / offline vault) MUST succeed
printf '%s\n' "$KOPIA_PASS" | $COMPOSE exec -T backup-central backup-core connect-shard --shard shard-01 --password-stdin

# Recover deleted alpine-live reporte.txt, target-app factura-001.txt, and target-db SQL from S3 WITHOUT SQLite!
$COMPOSE exec -T backup-central python3 - <<PYEOF
import hashlib, tempfile
from pathlib import Path
from backup_core.config import AppSettings, load_shard_config
from backup_core.kopia_driver import KopiaDriver

s = AppSettings()
assert not s.db_path.exists(), "Fresh orchestrator should not have SQLite catalog yet!"
shard = load_shard_config(s, "shard-01")
kopia = KopiaDriver()

snaps = kopia.list_snapshots(shard)
alpine_snaps = [sn for sn in snaps if sn.get("tags", {}).get("tag:backup_id") == "${BKP1_ID}"]
app_snaps = [sn for sn in snaps if sn.get("tags", {}).get("tag:host_id") == "target-app"]
db_snaps = [sn for sn in snaps if sn.get("tags", {}).get("tag:host_id") == "target-db"]

assert alpine_snaps and app_snaps and db_snaps, f"Missing snapshots in S3: {len(snaps)}"

alpine_id = alpine_snaps[-1]["id"]
app_id = sorted(app_snaps, key=lambda x: x["startTime"])[-1]["id"]
db_id = sorted(db_snaps, key=lambda x: x["startTime"])[-1]["id"]

with tempfile.TemporaryDirectory() as tmp:
    r_alpine = kopia.restore_path(shard, alpine_id, "files/srv/alpine/reporte.txt", Path(tmp) / "alpine")
    assert hashlib.sha256(r_alpine.read_bytes()).hexdigest() == "${REPORT_SHA}"

    r_app = kopia.restore_path(shard, app_id, "files/srv/app/uploads/factura-001.txt", Path(tmp) / "app")
    assert hashlib.sha256(r_app.read_bytes()).hexdigest() == "${APP_CLEAN_SHA}"

    r_db = kopia.restore_path(shard, db_id, "db/pg_erp_db.sql", Path(tmp) / "db")
    assert "PyME Norte SRL" in r_db.read_text(encoding="utf-8")

    print("[DISASTER_RECOVERY_OK] Fresh backup-central restored alpine-live, target-app, and target-db directly from S3!")
PYEOF

echo "============================================================"
echo "ALL FULL DRILL CHECKS PASSED SUCCESSFULLY"
echo "============================================================"
