# AnyDirectory: a small, non-root image. No secrets, database, keys or certificates
# are copied in (see .dockerignore); they live in the /data and /certs volumes and
# the SECRETS_KEY is given at run time.
# Pinned to a Debian release so a rebuild never changes it silently. Get its
# security updates with: docker compose build --pull && docker compose up -d
FROM python:3.12-slim-trixie AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    ANYDIRECTORY_DATA_DIR=/data \
    ANYDIRECTORY_CERT_DIR=/certs \
    ANYDIRECTORY_HOST=0.0.0.0 \
    ANYDIRECTORY_PORT=4443 \
    RESET_PORTAL_PORT=8443 \
    USE_HTTPS=true

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && groupadd --system --gid 10001 anydirectory \
 && useradd --system --uid 10001 --gid anydirectory --home-dir /app --shell /usr/sbin/nologin anydirectory \
 && mkdir -p /data /certs \
 && chown anydirectory:anydirectory /data /certs

COPY --chown=root:root . .
RUN chmod 0755 docker/entrypoint.sh docker/healthcheck.py \
 && python -m compileall -q /app

USER anydirectory

# 4443: admin app (HTTPS). 8443: self-service password reset portal (HTTPS only).
EXPOSE 4443 8443
VOLUME ["/data", "/certs"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python", "/app/docker/healthcheck.py"]

ENTRYPOINT ["/app/docker/entrypoint.sh"]
# gunicorn (production server): the admin app and the reset page, one process, see wsgi.py
CMD ["gunicorn", "-c", "/app/docker/gunicorn.conf.py", "wsgi:application"]
