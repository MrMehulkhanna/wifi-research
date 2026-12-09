#!/usr/bin/env bash
set -euo pipefail
cd /home/mk/wifi-research
exec uvicorn app.main:app --host 127.0.0.1 --port 8788
