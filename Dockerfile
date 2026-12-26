FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/app/data/home \
    TMPDIR=/app/data/tmp \
    XDG_CACHE_HOME=/app/data/cache/xdg \
    XDG_CONFIG_HOME=/app/data/cache/config \
    XDG_DATA_HOME=/app/data/cache/data \
    PIP_CACHE_DIR=/app/data/cache/pip \
    GOPATH=/app/data/cache/go \
    GOMODCACHE=/app/data/cache/go/pkg/mod \
    GOCACHE=/app/data/cache/go-build \
    OSINT_IN_DOCKER=1 \
    OSINT_PORT=8787

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        golang-go \
        perl \
        fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 1000 osint \
    && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /app/data/home --shell /usr/sbin/nologin osint

WORKDIR /app

COPY app/ /app/app/
COPY web/ /app/web/
COPY run.py pyproject.toml README.md LICENSE /app/

RUN chmod -R a+rX /app/app /app/web /app/run.py /app/pyproject.toml /app/README.md /app/LICENSE \
    && mkdir -p /app/data/home /app/data/tmp /app/data/cache \
    && chown -R 1000:1000 /app/data

USER 1000:1000

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; p = os.environ.get('OSINT_PORT', '8787'); urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://127.0.0.1:{p}/api/health', timeout=3).read()"]

CMD ["python", "run.py", "--host", "0.0.0.0", "--port", "8787", "--no-browser"]
