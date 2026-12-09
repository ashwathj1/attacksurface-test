FROM python:3.12-slim

WORKDIR /app

COPY db/ /app/db/
COPY metadata_db/ /app/metadata_db/

ENV PYTHONUNBUFFERED=1
ENV CVE_DB_SEED_PATH=/app/db/cve_kev_metadata.json
ENV METADATA_DB_PATH=/data/vulnforge.db
ENV METADATA_DB_PORT=8001

RUN mkdir -p /data

EXPOSE 8001

CMD ["python", "-m", "metadata_db.server"]
