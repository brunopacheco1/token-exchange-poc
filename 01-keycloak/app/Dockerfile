# One small image for all helper services: trust-sync, app backend, egress, gateway, service, tests.
FROM docker.io/library/python:3.12-slim
RUN pip install --no-cache-dir "pyjwt[crypto]==2.10.1" "requests==2.32.3"
WORKDIR /app
COPY *.py /app/
ENV PYTHONUNBUFFERED=1
