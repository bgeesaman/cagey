#!/usr/bin/env bash
# Build release binaries, install to PREFIX/bin, and detach `cagey daemon restart`
# so callers running inside `request_host_command` return cleanly before SIGTERM stops the old daemon.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ -w /opt/homebrew/bin ]]; then
  PREFIX="${PREFIX:-/opt/homebrew}"
elif [[ -w /usr/local/bin ]]; then
  PREFIX="${PREFIX:-/usr/local}"
else
  PREFIX="${PREFIX:-${HOME}/.local}"
fi

make PREFIX="${PREFIX}" install-local

CAGEY_BIN="${PREFIX}/bin/cagey"
if [[ -x "${CAGEY_BIN}" ]]; then
  (sleep 0.25 && "${CAGEY_BIN}" daemon restart) >/dev/null 2>&1 </dev/null &
  echo "Scheduled background daemon & UI restart via ${CAGEY_BIN}"
fi
