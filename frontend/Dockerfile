FROM python:3.12-slim

WORKDIR /app

COPY config/ /app/config/
COPY shared/ /app/shared/
COPY frontend/ /app/frontend/

ENV PYTHONUNBUFFERED=1
ENV FRONTEND_PORT=3000
ENV SCENARIOS_CONFIG_PATH=/app/config/scenarios.json

EXPOSE 3000

CMD ["python", "-m", "frontend.server"]
