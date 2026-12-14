FROM python:3.12-slim

WORKDIR /app

COPY config/ /app/config/
COPY shared/ /app/shared/
COPY services/ /app/services/

ENV PYTHONUNBUFFERED=1
ENV SCENARIOS_CONFIG_PATH=/app/config/scenarios.json

EXPOSE 2121 2222 2323 2375 2525 3306 4848 5000 5432 5601 6379 7001 8081 8082 8088 8848 8983 9000 9001 9090 9200 11211 15672 27017 61616

CMD ["python", "-m", "services.server"]
