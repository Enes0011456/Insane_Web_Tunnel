#!/usr/bin/env bash
# api_baslat.sh — FastAPI sunucusunu proje içi sanal ortamda çalıştırır.
# İlk çalıştırmada .venv oluşturur ve gerekli paketleri kurar.
# Kullanım: ./api_baslat.sh [--host 0.0.0.0] [--port 8787] [--show-key]

set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x ".venv/bin/python" ]; then
    echo "  Sanal ortam oluşturuluyor: .venv"
    python3 -m venv .venv
    .venv/bin/python -m pip install --quiet --upgrade pip
    echo "  Paketler kuruluyor: fastapi uvicorn cryptography"
    .venv/bin/python -m pip install --quiet fastapi uvicorn cryptography
fi

exec .venv/bin/python api_server.py "$@"
