FROM python:3.12-slim

WORKDIR /app

COPY config/ /app/config/
COPY db/ /app/db/
COPY shared/ /app/shared/
COPY metadata_db/ /app/metadata_db/
COPY backend/ /app/backend/

ENV PYTHONUNBUFFERED=1
ENV BACKEND_PORT=8000
ENV SCENARIOS_CONFIG_PATH=/app/config/scenarios.json
ENV METADATA_DB_URL=http://metadata-db:8001

EXPOSE 8000

CMD ["python", "-m", "backend.server"]
