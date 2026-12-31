FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 aegis && \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin aegis && \
    mkdir -p /app /srv/fixture && \
    chown -R aegis:aegis /app /srv/fixture

WORKDIR /app
COPY target_api.py /app/target_api.py

USER 10001:10001
EXPOSE 8080
CMD ["python3", "/app/target_api.py"]
