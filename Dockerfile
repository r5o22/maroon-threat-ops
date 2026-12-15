# Maroon Threat Ops // Toolkit — container image (stdlib only, no deps)
FROM python:3.12-slim

WORKDIR /app
COPY app.py index.html ./
COPY vendor/ ./vendor/

# SQLite data lives in a mounted volume so team-added tools survive restarts
ENV MTO_HOST=0.0.0.0 \
    MTO_PORT=9400 \
    MTO_DB=/data/toolkit.db

RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 9400

CMD ["python3", "app.py"]
