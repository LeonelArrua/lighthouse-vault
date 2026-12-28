#!/bin/sh
set -eu

rc alias set --ca-bundle /certs/ca.crt lab https://172.28.0.40:9000 lab-s3-admin lab-s3-admin-secret-pass
rc mb --with-lock --with-versioning --ignore-existing lab/kopia-immutable-lab
rc retention set --default compliance 1d lab/kopia-immutable-lab

cat <<'EOF' > /tmp/kopia-policy.json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:GetBucketLocation",
        "s3:GetBucketObjectLockConfiguration",
        "s3:ListBucketVersions",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:GetObjectRetention",
        "s3:PutObjectRetention"
      ],
      "Resource": [
        "arn:aws:s3:::kopia-immutable-lab",
        "arn:aws:s3:::kopia-immutable-lab/*"
      ]
    },
    {
      "Effect": "Deny",
      "Action": [
        "s3:DeleteObjectVersion",
        "s3:BypassGovernanceRetention",
        "s3:PutBucketObjectLockConfiguration",
        "s3:DeleteBucket"
      ],
      "Resource": [
        "arn:aws:s3:::kopia-immutable-lab",
        "arn:aws:s3:::kopia-immutable-lab/*"
      ]
    }
  ]
}
EOF

rc admin policy detach lab kopia-immutable-writer --user kopia-lab-writer >/dev/null 2>&1 || true
rc admin policy rm lab kopia-immutable-writer >/dev/null 2>&1 || true
rc admin policy create lab kopia-immutable-writer /tmp/kopia-policy.json
if ! rc admin user info lab kopia-lab-writer >/dev/null 2>&1; then
    rc admin user add lab kopia-lab-writer kopia-lab-writer-secret-pass
fi
rc admin policy attach lab kopia-immutable-writer --user kopia-lab-writer
echo "Initialized RustFS s3-lab bucket kopia-immutable-lab (COMPLIANCE 1d) and IAM user kopia-lab-writer"
