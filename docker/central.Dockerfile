FROM python:3.12-slim-bookworm

ARG SOPS_VERSION=v3.9.4

RUN apt-get update && apt-get install -y --no-install-recommends \
    rsync \
    openssh-client \
    sqlite3 \
    ca-certificates \
    curl \
    gnupg \
    age \
    shellcheck \
    iproute2 \
    tzdata \
    pkg-config \
    gcc \
    libxml2-dev \
    libxmlsec1-dev \
    libxmlsec1-openssl \
    libxml2-utils \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://kopia.io/signing-key | gpg --dearmor -o /etc/apt/keyrings/kopia-keyring.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/kopia-keyring.gpg] http://packages.kopia.io/apt/ stable main" > /etc/apt/sources.list.d/kopia.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends kopia \
    && rm -rf /var/lib/apt/lists/*

RUN ARCH="$(dpkg --print-architecture)" \
    && curl -fsSL "https://github.com/getsops/sops/releases/download/${SOPS_VERSION}/sops-${SOPS_VERSION}.linux.${ARCH}" -o /usr/local/bin/sops \
    && chmod 0755 /usr/local/bin/sops

WORKDIR /app

COPY pyproject.toml /app/pyproject.toml
COPY src /app/src

RUN pip install --no-cache-dir -e .

RUN mkdir -p /data/backups /data/state

HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD backup-core doctor || exit 1

CMD ["sleep", "infinity"]
