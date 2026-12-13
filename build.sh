#!/usr/bin/env bash
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

python3 - "${ROOT_DIR}/src" <<'PY'
import ast, pathlib, sys
src = pathlib.Path(sys.argv[1])
for p in sorted(src.glob("*.py")):
    ast.parse(p.read_text(encoding="utf-8"), filename=p.name)
PY

python3 -B "${ROOT_DIR}/scripts/pack.py"
