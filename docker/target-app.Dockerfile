FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    rsync \
    sudo \
    ca-certificates \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/sshd \
    && ssh-keygen -A \
    && printf '%s\n' \
        'PubkeyAuthentication yes' \
        'PasswordAuthentication no' \
        'PermitRootLogin no' \
        'ChallengeResponseAuthentication no' \
        'UsePAM yes' \
        > /etc/ssh/sshd_config.d/99-backup-lab.conf

RUN mkdir -p /srv/app/uploads /etc/nginx/sites-enabled \
    && printf 'Factura #001 - Cliente PyME S.A. - Total: 1500.00\n' > /srv/app/uploads/factura-001.txt \
    && dd if=/dev/urandom of=/srv/app/uploads/contrato.bin bs=1M count=1 status=none \
    && printf 'APP_INTERNAL_SECRET=lab-app-0600-fixture\n' > /srv/app/uploads/root-only.secret \
    && chown root:root /srv/app/uploads/root-only.secret \
    && chmod 0600 /srv/app/uploads/root-only.secret \
    && printf 'server {\n    listen 80;\n    server_name erp.local;\n    root /srv/app;\n}\n' > /etc/nginx/sites-enabled/erp.conf \
    && printf 'TOP_SECRET_OUTSIDE_ALLOWED_ROOTS\n' > /root/secret.txt \
    && chown root:root /root/secret.txt \
    && chmod 0600 /root/secret.txt

HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD ss -tln | grep -q ':22 ' || exit 1

CMD ["/usr/sbin/sshd", "-D", "-e"]
