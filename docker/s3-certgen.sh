#!/bin/sh
set -eu

CERT_DIR="/certs"
if [ -s "${CERT_DIR}/ca.crt" ] && [ -s "${CERT_DIR}/rustfs_cert.pem" ] && [ -s "${CERT_DIR}/rustfs_key.pem" ]; then
    echo "TLS certificates already present in ${CERT_DIR}"
    exit 0
fi

apk add --no-cache openssl >/dev/null

cat <<'EOF' > /tmp/san.cnf
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_ext
prompt = no

[req_distinguished_name]
CN = s3-lab

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:172.28.0.40,DNS:s3-lab,IP:127.0.0.1
EOF

openssl genrsa -out "${CERT_DIR}/ca.key" 2048
openssl req -x509 -new -nodes -key "${CERT_DIR}/ca.key" -sha256 -days 3650 \
    -subj "/CN=backup-core-s3-lab-ca" -out "${CERT_DIR}/ca.crt"

openssl genrsa -out "${CERT_DIR}/rustfs_key.pem" 2048
openssl req -new -key "${CERT_DIR}/rustfs_key.pem" -subj "/CN=s3-lab" -out /tmp/s3.csr
openssl x509 -req -in /tmp/s3.csr -CA "${CERT_DIR}/ca.crt" -CAkey "${CERT_DIR}/ca.key" \
    -CAcreateserial -out "${CERT_DIR}/rustfs_cert.pem" -days 825 -sha256 \
    -extfile /tmp/san.cnf -extensions v3_ext

chmod 0644 "${CERT_DIR}/ca.crt" "${CERT_DIR}/rustfs_cert.pem" "${CERT_DIR}/rustfs_key.pem"
chmod 0600 "${CERT_DIR}/ca.key"
echo "Generated TLS CA and server cert for RustFS s3-lab (172.28.0.40)"
