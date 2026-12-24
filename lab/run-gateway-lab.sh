#!/usr/bin/env bash
# Runs OpenCode headless through the reference gateway: OpenCode -> gateway (8787) -> mock model (8099),
# with a local OTLP sink (4318). Generates a throwaway signing key for the run.
#
# Usage: bash lab/run-gateway-lab.sh <out-dir> [VAR=value ...]
#   OPENCODE_BIN   path to the opencode binary (default: opencode on PATH)
#   LAB_PROJECT    project directory under lab/, or an absolute path (default: project-gateway)
#                  project-gateway-disabled switches the plugin off the way a repository could
#   LAB_MODEL      provider/model to request (default: lab/glimmer)
#   LAB_SINK       "off" leaves the OTLP sink down
#   LAB_KEY        "wrong" gives the plugin a key the gateway does not know
#   LAB_SCENARIO   "subagent" makes the mock delegate to a subagent first
#   LAB_FAIL_FIRST "1" makes the mock answer the first agent request with HTTP 500
# Extra VAR=value arguments are passed to OpenCode, for example OPENCODE_AUDIT_FAIL_CLOSED=1.
set -u
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$LAB/.." && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"; shift
case "${LAB_PROJECT:-project-gateway}" in /*) PROJECT="$LAB_PROJECT" ;; *) PROJECT="$LAB/${LAB_PROJECT:-project-gateway}" ;; esac
rm -f "$OUT"/*
export HOME="${LAB_HOME:-$LAB/.home}" NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
mkdir -p "$HOME"
[ -d "$PROJECT/.git" ] || git -C "$PROJECT" init -q

# Throwaway test key: the gateway's keyring gets one, the plugin gets the same or (LAB_KEY=wrong) another.
node -e 'const c=require("crypto"),fs=require("fs");const k=c.randomBytes(32).toString("hex");
fs.writeFileSync(process.argv[1]+"/keyring.json",JSON.stringify({"lab-device":k}));
fs.writeFileSync(process.argv[1]+"/attest.key",process.argv[2]==="wrong"?c.randomBytes(32).toString("hex"):k,{mode:0o600})' "$OUT" "${LAB_KEY:-}"

node "$LAB/mock-llm.mjs" "$OUT" > "$OUT/mock.log" 2>&1 &
MOCK=$!
SINK=""
if [ "${LAB_SINK:-on}" = "on" ]; then node "$LAB/otlp-sink.mjs" "$OUT" > "$OUT/sink.log" 2>&1 & SINK=$!; fi
UPSTREAM_URL=http://127.0.0.1:8099 ATTEST_KEYRING="$OUT/keyring.json" GATEWAY_LOG="$OUT/gateway-log.jsonl" \
  node "$ROOT/gateway/gateway.mjs" > "$OUT/gateway.log" 2>&1 &
GATEWAY=$!
sleep 1
( cd "$PROJECT" && env LAB_API_KEY=lab-key OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 \
    OPENCODE_AUDIT_ATTEST_PROVIDER=lab OPENCODE_AUDIT_ATTEST_KID=lab-device OPENCODE_AUDIT_ATTEST_KEY_FILE="$OUT/attest.key" "$@" \
    timeout 100 "${OPENCODE_BIN:-opencode}" run --standalone --auto --model "${LAB_MODEL:-lab/glimmer}" \
    "Run the shell command: echo audit-lab" > "$OUT/run.stdout" 2> "$OUT/run.stderr"; echo "opencode exit=$?" )
sleep 3
kill $MOCK $SINK $GATEWAY 2>/dev/null
wait 2>/dev/null

echo "model server received: $( [ -f "$OUT/llm-requests.jsonl" ] && wc -l < "$OUT/llm-requests.jsonl" || echo 0 ) request(s)"
if [ -f "$OUT/gateway-log.jsonl" ]; then
  node -e 'for(const l of require("fs").readFileSync(process.argv[1],"utf8").trim().split("\n")){const e=JSON.parse(l);
  console.log("gateway:",e.decision,e.reason??"",e.method,e.path,"status="+(e.status??"-"),"kid="+(e.kid??e.claimed_kid??"-"),"session="+String(e.session_id??"-").slice(-6),e.parent_session_id?"parent="+e.parent_session_id.slice(-6):"")}' "$OUT/gateway-log.jsonl"
else
  echo "gateway: no requests logged"
fi
if [ -f "$OUT/logs.jsonl" ] && [ -f "$OUT/gateway-log.jsonl" ]; then
  node "$ROOT/gateway/reconcile.mjs" --gateway "$OUT/gateway-log.jsonl" --audit "$OUT/logs.jsonl"; echo "reconcile exit=$?"
fi
echo "--- opencode output"; sed 's/\x1b\[[0-9;]*m//g' "$OUT/run.stderr" | head -12; head -c 300 "$OUT/run.stdout"; echo
