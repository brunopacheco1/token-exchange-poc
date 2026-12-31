# One small image for all helper services: trust-sync, app backend, egress, gateway, service, tests.
FROM docker.io/library/python:3.15-slim
WORKDIR /app
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py /app/
ENV PYTHONUNBUFFERED=1
# Outgoing HTTPS: trust the test CA (volume "ca") and no other. First line: requests, others: urllib.
ENV REQUESTS_CA_BUNDLE=/ca/ca.pem \
    SSL_CERT_FILE=/ca/ca.pem SSL_CERT_DIR=/ca
