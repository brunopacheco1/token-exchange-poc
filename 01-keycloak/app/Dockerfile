# One small image for all helper services: trust-sync, app backend, egress, gateway, service, tests.
FROM docker.io/library/python:3.15-slim
WORKDIR /app
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py /app/
ENV PYTHONUNBUFFERED=1
