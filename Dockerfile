FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OVERLORD_DB=/srv/overlord/data/overlord.db

WORKDIR /srv/overlord

RUN groupadd --gid 10001 overlord \
    && useradd --uid 10001 --gid 10001 --home-dir /srv/overlord --shell /usr/sbin/nologin overlord

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY --chown=overlord:overlord app ./app
RUN mkdir -p /srv/overlord/data \
    && chown -R overlord:overlord /srv/overlord/data \
    && chmod 750 /srv/overlord/data

USER overlord

EXPOSE 8282

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8282/healthz', timeout=3).status == 200 else 1)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8282", "--no-server-header"]
