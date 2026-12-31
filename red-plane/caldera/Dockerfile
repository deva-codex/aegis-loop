FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 aegis && \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin aegis && \
    mkdir -p /app && chown -R aegis:aegis /app

WORKDIR /app
COPY exfil_sink.py /app/exfil_sink.py

USER 10001:10001
EXPOSE 8443
CMD ["python3", "/app/exfil_sink.py"]
