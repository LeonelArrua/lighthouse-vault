# backup-core

Orquestador de backups inmutables agentless en Python 3.12 + Kopia CLI oficial + SOPS/`age` + Snapshots locales incrementales + S3 Object Lock + SSO SAML 2.0 (Microsoft Entra ID) + RBAC.

## Topología del Laboratorio (`backup-net` — `172.28.0.0/24`)

| Servicio | IP | Sistema Base | Rol en el laboratorio |
| :--- | :--- | :--- | :--- |
| `backup-central` | `172.28.0.10` | Python 3.12 (Debian Bookworm) | Orquestador central (`kopia`, `sops`, `age`, `rsync`, `ssh`, FastAPI SAML). Sin puertos expuestos. |
| `target-app` | `172.28.0.21` | Ubuntu 24.04 | Target de archivos (`/srv/app/uploads`, `/etc/nginx`, fixture `0600` y señuelo `/root/secret.txt`). |
| `target-db` | `172.28.0.22` | PostgreSQL 16 (Bookworm) | Target con base `erp_db` y rol `backup_ro` de solo lectura. |
| `target-legacy` | `172.28.0.23` | Alpine 3.20 | Target mínimo sin Python ni Bash (`/bin/sh` puro + `sshd` + `rsync` + `sudo`). |
| `idp-saml-lab` | `172.28.0.30` | Python 3.12 | IdP SAML 2.0 de pruebas que emite claims compatibles con Microsoft Entra ID. |
| `s3-lab` | `172.28.0.40` | RustFS (`rustfs/rustfs`) | Servidor S3 local con TLS, Object Lock (`COMPLIANCE 1d`) y usuario IAM restringido (`kopia-lab-writer`). |

## Levantar y ejecutar la batería completa

Suite `pytest` (Escenarios 0 a 9 contra S3 Object Lock local):

```bash
docker compose -f docker/docker-compose.yml up -d --build --wait
./tests/run_e2e.sh
```

Drill completo (incluye `run_e2e.sh`, contenedor Alpine efímero nuevo con pruebas de restricciones + borrado/recuperación y destrucción real del contenedor/volúmenes de `backup-central` con recuperación desde S3):

```bash
./tests/run_full_drill.sh
```

## Conectar contra AWS S3 real y Microsoft Entra ID real

1. Crear el bucket S3 con Versioning + Object Lock habilitados y el usuario IAM operativo de mínimos privilegios (`s3:PutObject`, `s3:DeleteObject` para marcadores de sesión de Kopia, pero **sin** `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention`, `s3:PutBucketObjectLockConfiguration`, `s3:DeleteBucket` ni permisos sobre `secretsmanager:*`).
2. Custodiar `KOPIA_PASSWORD` manualmente en AWS Secrets Manager + bóveda offline.
3. Copiar [shard-01.example.yaml](config/shards/shard-01.example.yaml) a `config/shards/shard-01.yaml` (ignorado por Git) con tu bucket/región (sin `endpoint` ni `ca_cert_path`) y exportar `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (o `AWS_PROFILE`) antes de inicializar con `backup-core init-shard --shard shard-01`.
4. Para usar tu tenant real de Microsoft Entra ID, copiar [saml.example.yaml](config/saml.example.yaml) a `config/saml.yaml` con la URL de Federation Metadata XML y los App Roles configurados.
