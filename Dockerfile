FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    DRILL_DATA_DIR=/data/drill \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

# Install dependencies first for better layer caching.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Application package (templates and static assets live inside the package).
COPY drill /app/drill

RUN mkdir -p /data/drill

EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=3s --start-period=8s --retries=12 \
    CMD python -c "import urllib.request,sys; r=urllib.request.urlopen('http://127.0.0.1:8000/api/healthz', timeout=2); sys.exit(0 if r.status==200 else 1)"

# Single-process threaded Flask server; the four mTLS nodes run as real TLS
# listeners inside this process.
CMD ["python", "-m", "drill.web"]
