FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    STATE_FILE=/data/tor_matrix_state.json

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       tor iproute2 curl ca-certificates procps \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/tor /var/lib/tor /data

COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY app.py README.md ./

EXPOSE 5050 10000-65000

CMD ["python", "app.py"]
