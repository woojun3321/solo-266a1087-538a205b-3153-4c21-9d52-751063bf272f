#!/usr/bin/env bash
# Volume rebuild + material-corruption end-to-end check.
#
# Launches the real ``python -m drill.web`` entrypoint several times against
# directories that stand in for the Docker named volume and verifies:
#   * empty-volume initialization,
#   * preserved-volume rebuild with identical CA/leaf fingerprints and reuse,
#   * old-version volume migration (adopt round-end NEW live leaves),
#   * fatal CA corruption naming the generation with files preserved,
#   * single-leaf repair + real mTLS after repair.
#
# Run:  scripts/volume_rebuild.sh [--port 18120] [--keep]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"

# This sandbox bootstrapped Flask/cryptography into /tmp/pylibs; use it when
# present so the checker runs without a system pip.  In a normal environment
# `pip install -r requirements.txt` provides the packages.
if [ -d /tmp/pylibs ]; then
  export PYTHONPATH="/tmp/pylibs:$PYTHONPATH"
fi

exec python3 scripts/volume_rebuild_check.py "$@"
