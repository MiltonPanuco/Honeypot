FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/data \
    SSH_PORT=2222 \
    WEB_PORT=8000

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY static ./static
COPY scripts ./scripts

# Usuario sin privilegios (uid fijo para dar permisos al volumen ./data en el host).
RUN groupadd --system --gid 10001 flytrap \
 && useradd --system --uid 10001 --gid flytrap --no-create-home --shell /usr/sbin/nologin flytrap \
 && mkdir -p /data && chown flytrap:flytrap /data

USER flytrap
VOLUME ["/data"]
EXPOSE 2222 2323 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=4)" || exit 1

CMD ["python", "-m", "app.main"]
