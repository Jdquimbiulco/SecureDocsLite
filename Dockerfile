FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_HOST=0.0.0.0 \
    FLASK_PORT=5000

WORKDIR /app

# OpenSSL es necesario para scripts/gen_cert.sh (certificado TLS autofirmado)
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chmod +x scripts/gen_cert.sh scripts/docker-entrypoint.sh

EXPOSE 5000

CMD ["bash", "scripts/docker-entrypoint.sh"]
