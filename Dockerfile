FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       3proxy iproute2 iptables curl wget ca-certificates procps net-tools \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/3proxy/logs /data

COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY app.py README.md ./

EXPOSE 88 2000-65000

CMD ["python", "app.py"]
