FROM python:3.12-slim

LABEL maintainer="WebVulnScan"
LABEL description="Production-grade web vulnerability scanner (authorized use only)"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libxml2-dev libxslt-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt pyproject.toml README.md ./
COPY config ./config
COPY data ./data
COPY src ./src

RUN pip install --no-cache-dir -e .

RUN useradd -m -u 1000 scanner && \
    mkdir -p /app/reports /app/history /app/logs && \
    chown -R scanner:scanner /app

USER scanner

ENV WVS_LOG_LEVEL=INFO
ENV WVS_REPORTS_DIR=/app/reports
ENV WVS_HISTORY_DIR=/app/history

ENTRYPOINT ["webvulnscan"]
CMD ["--help"]
