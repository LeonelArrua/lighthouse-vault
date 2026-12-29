#!/bin/sh
set -eu
set -f

POLICY_FILE="/etc/backup-svc/policy.conf"
RO_RSYNC="/usr/local/lib/backup-svc/ro-rsync.sh"

deny() {
    msg="$1"
    if command -v logger >/dev/null 2>&1; then
        logger -t backup-svc-dispatch "DENIED: $msg" 2>/dev/null || true
    fi
    printf 'DENIED: %s\n' "$msg" >&2
    exit 1
}

[ -r "$POLICY_FILE" ] || deny "missing policy file"
# shellcheck disable=SC1090
. "$POLICY_FILE"

cmd="${SSH_ORIGINAL_COMMAND:-}"
[ -n "$cmd" ] || deny "interactive shell not permitted"

case "$cmd" in
    healthcheck)
        host_name=$(hostname 2>/dev/null || uname -n)
        if [ -r /etc/os-release ]; then
            os_name=$(awk -F= '$1=="PRETTY_NAME"{gsub(/"/,"",$2); print $2}' /etc/os-release)
        else
            os_name=$(uname -sr)
        fi
        rsync_ver=$(rsync --version 2>/dev/null | head -n 1 || printf 'unknown')
        db_clients=""
        if command -v pg_dump >/dev/null 2>&1; then
            db_clients="pg_dump"
        fi
        if command -v mysqldump >/dev/null 2>&1; then
            if [ -n "$db_clients" ]; then
                db_clients="${db_clients},mysqldump"
            else
                db_clients="mysqldump"
            fi
        fi
        [ -n "$db_clients" ] || db_clients="none"
        printf 'hostname=%s\n' "$host_name"
        printf 'os=%s\n' "$os_name"
        printf 'rsync_version=%s\n' "$rsync_ver"
        printf 'db_clients=%s\n' "$db_clients"
        printf 'allowed_roots=%s\n' "${ALLOWED_ROOTS:-}"
        exit 0
        ;;
    "rsync --server --sender "*)
        exec sudo -n "$RO_RSYNC"
        ;;
    "dump-pg "*)
        db_name="${cmd#dump-pg }"
        case "$db_name" in
            ""|*[!A-Za-z0-9_-]*)
                deny "invalid database name"
                ;;
        esac
        command -v pg_dump >/dev/null 2>&1 || deny "pg_dump not installed"
        IFS= read -r PGPASSWORD || deny "missing db password on stdin"
        export PGPASSWORD
        exec pg_dump -h "${PG_HOST:-127.0.0.1}" -p "${PG_PORT:-5432}" -U "${PG_USER:-backup_ro}" --no-owner --no-acl "$db_name"
        ;;
    "dump-mysql "*)
        db_name="${cmd#dump-mysql }"
        case "$db_name" in
            ""|*[!A-Za-z0-9_-]*)
                deny "invalid database name"
                ;;
        esac
        command -v mysqldump >/dev/null 2>&1 || deny "mysqldump not installed"
        IFS= read -r MYSQL_PWD || deny "missing db password on stdin"
        export MYSQL_PWD
        exec mysqldump -h "${MYSQL_HOST:-127.0.0.1}" -P "${MYSQL_PORT:-3306}" -u "${MYSQL_USER:-backup_ro}" --single-transaction --quick "$db_name"
        ;;
    *)
        deny "command not in whitelist"
        ;;
esac
