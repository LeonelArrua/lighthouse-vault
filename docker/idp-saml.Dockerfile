FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    gcc \
    libxml2-dev \
    libxmlsec1-dev \
    libxmlsec1-openssl \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    fastapi>=0.115 \
    uvicorn>=0.30 \
    python-multipart>=0.0.9 \
    lxml>=5.2 \
    xmlsec>=1.3.14 \
    cryptography>=42.0

WORKDIR /app
COPY idp_saml_app.py /app/idp_saml_app.py

HEALTHCHECK --interval=10s --timeout=5s --retries=3 CMD curl -fsS http://127.0.0.1:8080/health || exit 1

CMD ["uvicorn", "idp_saml_app:app", "--host", "0.0.0.0", "--port", "8080"]
