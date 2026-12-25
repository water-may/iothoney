FROM python:3.12-slim

WORKDIR /app

COPY app.py /app/app.py

# Run as an unprivileged user; the honeypot does not need any privileges.
RUN useradd --create-home --uid 10001 honeypot \
    && mkdir -p /logs/dionaea /quarantine/dionaea \
    && chown -R honeypot:honeypot /logs /quarantine /app

USER honeypot

EXPOSE 80

CMD ["python3", "/app/app.py", "--host", "0.0.0.0", "--port", "80", "--log", "/logs/dionaea/requests.jsonl", "--quarantine", "/quarantine/dionaea"]
