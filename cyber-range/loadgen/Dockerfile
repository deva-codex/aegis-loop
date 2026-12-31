FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 aegis && \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin aegis && \
    mkdir -p /app && chown -R aegis:aegis /app

WORKDIR /app
COPY benign_loadgen.py /app/benign_loadgen.py

USER 10001:10001
ENTRYPOINT ["python3", "/app/benign_loadgen.py"]
