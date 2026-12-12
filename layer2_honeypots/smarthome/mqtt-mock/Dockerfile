FROM python:3.12-slim

WORKDIR /app

COPY broker.py /app/broker.py

# Run as an unprivileged user; the broker only needs to write its JSONL log.
RUN useradd --create-home --uid 10001 honeypot \
    && mkdir -p /logs/mqtt \
    && chown -R honeypot:honeypot /logs /app

USER honeypot

EXPOSE 1883

CMD ["python3", "/app/broker.py", "--host", "0.0.0.0", "--port", "1883", "--log", "/logs/mqtt/mqtt.jsonl"]
