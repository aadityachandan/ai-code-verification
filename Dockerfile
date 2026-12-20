# aiverify API image
#   docker build -t aiverify .
#   docker run --rm -p 8000:8000 aiverify
# The CLI is available too:
#   docker run --rm -v "$PWD:/src" aiverify aiverify /src --scan-only
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AIVERIFY_DB=/data/aiverify.db \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

# Dependencies first for better layer caching
COPY pyproject.toml README.md ./
COPY app.py ./
COPY analyzer ./analyzer
COPY detectors ./detectors
COPY repair ./repair
COPY verifier ./verifier
COPY utils ./utils
COPY api ./api
COPY triage ./triage
RUN pip install ".[ai,api]"

# Run as an unprivileged user; scan history lives in a volume
RUN useradd --create-home --uid 10001 aiverify \
    && mkdir -p /data && chown aiverify /data
USER aiverify
VOLUME ["/data"]

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status == 200 else 1)"

CMD ["aiverify-api"]
