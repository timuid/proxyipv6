#!/usr/bin/env sh
set -eu

if command -v python3 >/dev/null 2>&1 && python3 -m pip --version >/dev/null 2>&1; then
  echo "Python3 và pip đã sẵn sàng."
  exit 0
fi

if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y
  apt-get install -y python3 python3-venv python3-pip
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y python3 python3-pip
elif command -v yum >/dev/null 2>&1; then
  yum install -y python3 python3-pip
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache python3 py3-pip py3-virtualenv
else
  echo "Không nhận diện được package manager. Hãy cài python3 + pip thủ công." >&2
  exit 1
fi

python3 -m pip --version
