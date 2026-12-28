#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export UV_CACHE_DIR=$PWD/gapreview/.cache/uv
export CARGO_HOME=$PWD/gapreview/.cache/agt/cargo
mkdir -p gapreview/.cache/logs
log=$(mktemp "$PWD/gapreview/.cache/logs/runner.XXXXXX")
status=0
uv run --script gapreview/harness.py "$@" 2>"$log" || status=$?
if [ "$status" -ne 0 ]; then
    cat "$log"
    printf 'Runner log: gapreview/.cache/logs/%s\n' "${log##*/}"
fi
exit "$status"
