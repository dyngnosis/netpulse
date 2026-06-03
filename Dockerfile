FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        dnsutils \
        iputils-ping \
        traceroute \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /data/exports

ENV PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/data/netpulse.db \
    EXPORT_DIR=/data/exports

EXPOSE 8080

CMD ["python", "app.py"]
