#!/usr/bin/env bash
set -euo pipefail

mkdir -p /run/sshd
chmod 0755 /run/sshd
/usr/sbin/sshd

exec docker-entrypoint.sh postgres
