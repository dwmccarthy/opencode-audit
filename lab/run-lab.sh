#!/usr/bin/env bash
# Runs OpenCode headless against a mock OpenAI-compatible endpoint and a local OTLP sink.
# Usage: bash lab/run-lab.sh <out-dir> [sink=on|off] [VAR=value ...]
#   OPENCODE_BIN   path to the opencode binary (default: opencode on PATH)
#   LAB_SCENARIO   set to "subagent" to make the mock delegate to a subagent first
# Extra VAR=value arguments are passed to OpenCode, for example OPENCODE_AUDIT_FAIL_CLOSED=1.
set -u
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"; SINKMODE="${2:-on}"; shift; shift || true
rm -f "$OUT"/*
export HOME="${LAB_HOME:-$LAB/.home}" NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
mkdir -p "$HOME"
[ -d "$LAB/project/.git" ] || git -C "$LAB/project" init -q
node "$LAB/mock-llm.mjs" "$OUT" > "$OUT/mock.log" 2>&1 &
MOCK=$!
SINK=""
if [ "$SINKMODE" = "on" ]; then node "$LAB/otlp-sink.mjs" "$OUT" > "$OUT/sink.log" 2>&1 & SINK=$!; fi
sleep 1
( cd "$LAB/project" && env LAB_API_KEY=lab-key OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 "$@" \
    timeout 100 "${OPENCODE_BIN:-opencode}" run --standalone --auto --model lab/glimmer \
    "Run the shell command: echo audit-lab" > "$OUT/run.stdout" 2> "$OUT/run.stderr"; echo "opencode exit=$?" )
sleep 3
kill $MOCK $SINK 2>/dev/null
wait 2>/dev/null
node "$LAB/analyze.mjs" "$OUT"
