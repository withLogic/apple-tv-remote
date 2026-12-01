#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export VITASDK="${VITASDK:-/usr/local/vitasdk}"
python3 scripts/generate-button-icons.py
cmake -S . -B build-vita -DCMAKE_TOOLCHAIN_FILE="$VITASDK/share/vita.toolchain.cmake" -DCMAKE_BUILD_TYPE=Release -DATV_DEBUG_SYMBOLS="${ATV_DEBUG_SYMBOLS:-OFF}"
cmake --build build-vita -j4
python3 scripts/verify-livearea.py build-vita/apple-tv-remote.vpk
