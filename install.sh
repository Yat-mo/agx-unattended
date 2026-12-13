#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${PREFIX:-$HOME/.local/bin}"
CONFIG_DIR="${AGX_HOME:-${XDG_CONFIG_HOME:-$HOME/.config}/agx}"

if [ ! -x "${ROOT_DIR}/bin/agx" ]; then
  "${ROOT_DIR}/build.sh"
fi

mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}" 2>/dev/null || true

install -m 0755 "${ROOT_DIR}/bin/agx" "${INSTALL_DIR}/agx"

echo "Installed single-file executable:"
echo "  ${INSTALL_DIR}/agx"
echo "Config directory (0700):"
echo "  ${CONFIG_DIR}"
