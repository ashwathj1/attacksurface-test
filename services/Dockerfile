FROM python:3.12-slim

WORKDIR /app

COPY config/ /app/config/
COPY shared/ /app/shared/
COPY services/ /app/services/

ENV PYTHONUNBUFFERED=1
ENV SCENARIOS_CONFIG_PATH=/app/config/scenarios.json

EXPOSE 2121 2222 2525 5432 6379 8081 9090 9200

CMD ["python", "-m", "services.server"]
