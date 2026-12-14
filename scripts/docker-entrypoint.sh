#!/usr/bin/env bash
set -euo pipefail

# Inicialización idempotente en cada arranque del contenedor
python scripts/init_db.py
python scripts/init_keys.py
bash scripts/gen_cert.sh
python scripts/seed.py

exec python run.py
