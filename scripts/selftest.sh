#!/usr/bin/env bash
# Local self-test entry point for the mTLS root-rotation drill.
# In a normal environment (Docker image or a venv with requirements.txt
# installed) just run:  scripts/selftest.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"

# This sandbox bootstrapped Flask/cryptography into /tmp/pylibs; use it when
# present so the same suite runs without a system pip.
if [ -d /tmp/pylibs ]; then
  export PYTHONPATH="/tmp/pylibs:$PYTHONPATH"
fi

echo "== syntax check =="
python3 -m py_compile drill/*.py tests/selftest.py scripts/http_smoke.py
if command -v node >/dev/null 2>&1; then
  node --check drill/static/app.js && echo "app.js syntax OK"
fi

echo "== self-test suite =="
python3 tests/selftest.py "$@"
