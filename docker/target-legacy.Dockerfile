FROM alpine:3.20

RUN apk add --no-cache \
    openssh-server \
    rsync \
    sudo

# Note: Alpine sshd runs without PAM by default; in Phase 2 onboarding will set
# '*' in /etc/shadow for passwordless service accounts so pubkey auth is allowed.
RUN mkdir -p /run/sshd \
    && ssh-keygen -A \
    && sed -i 's/^#*PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config \
    && sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && grep -q '^PubkeyAuthentication yes' /etc/ssh/sshd_config || echo 'PubkeyAuthentication yes' >> /etc/ssh/sshd_config \
    && grep -q '^PasswordAuthentication no' /etc/ssh/sshd_config || echo 'PasswordAuthentication no' >> /etc/ssh/sshd_config \
    && grep -q '^PermitRootLogin no' /etc/ssh/sshd_config || echo 'PermitRootLogin no' >> /etc/ssh/sshd_config

RUN mkdir -p /srv/legacy \
    && printf 'fecha,comprobante,monto\n2019-03-14,FC-0001,950.00\n2019-04-02,FC-0002,1420.50\n' > /srv/legacy/contabilidad-2019.csv \
    && printf 'LEGACY_ROOT_ONLY_DATA\n' > /srv/legacy/root-only.dat \
    && chown root:root /srv/legacy/root-only.dat \
    && chmod 0600 /srv/legacy/root-only.dat \
    && printf 'LEGACY_SECRET_OUTSIDE_ALLOWED_ROOTS\n' > /root/secret.txt \
    && chown root:root /root/secret.txt \
    && chmod 0600 /root/secret.txt

HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD nc -z 127.0.0.1 22 || exit 1

CMD ["/usr/sbin/sshd", "-D", "-e"]
