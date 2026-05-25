#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "Creating virtual environment..."
python3 -m venv .venv
# shellcheck source=/dev/null
source .venv/bin/activate

echo "Installing dependencies..."
pip install --upgrade pip
pip install -e ".[dev]"

echo "Creating directories..."
mkdir -p reports history logs

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env from .env.example"
fi

chmod +x scripts/setup.sh
echo "Setup complete. Activate with: source .venv/bin/activate"
echo "Run: webvulnscan scan -u https://your-authorized-target.com"
