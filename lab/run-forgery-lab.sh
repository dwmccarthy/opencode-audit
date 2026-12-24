#!/usr/bin/env bash
# Sends hand-made requests straight to the gateway, the way someone bypassing the plugin would.
# No OpenCode involved. Expected: four refusals, one unattested GET, and one forged request that the
# gateway accepts (the forger holds the key) and reconcile.mjs then flags.
#
# Usage: bash lab/run-forgery-lab.sh <out-dir>
set -u
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$LAB/.." && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
rm -f "$OUT"/*
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
node -e 'const c=require("crypto"),fs=require("fs");const k=c.randomBytes(32).toString("hex");
fs.writeFileSync(process.argv[1]+"/keyring.json",JSON.stringify({"lab-device":k}));fs.writeFileSync(process.argv[1]+"/attest.key",k,{mode:0o600})' "$OUT"
: > "$OUT/logs.jsonl" # no audit records exist: nothing here came from the plugin

node "$LAB/mock-llm.mjs" "$OUT" > "$OUT/mock.log" 2>&1 &
MOCK=$!
UPSTREAM_URL=http://127.0.0.1:8099 ATTEST_KEYRING="$OUT/keyring.json" GATEWAY_LOG="$OUT/gateway-log.jsonl" \
  node "$ROOT/gateway/gateway.mjs" > "$OUT/gateway.log" 2>&1 &
GATEWAY=$!
sleep 1

node --input-type=module - "$OUT" <<'EOF'
import { createHash, createHmac } from "node:crypto"
import { readFileSync } from "node:fs"
const key = Buffer.from(readFileSync(`${process.argv[2]}/attest.key`, "utf8").trim(), "hex")
const url = "http://127.0.0.1:8787/v1/chat/completions"
const body = JSON.stringify({ model: "glimmer", stream: false, messages: [{ role: "user", content: "forged" }] })
const sha = (text) => createHash("sha256").update(text).digest("hex")
const sign = ({ ts = Date.now(), sid = "ses_forged", rec = sha(`forged ${Math.random()}`), bodySha = sha(body) } = {}) => {
  const fields = `v1;kid=lab-device;ts=${ts};sid=${sid};rec=${rec};body=${bodySha}`
  return `${fields};sig=${createHmac("sha256", key).update(fields).digest("hex")}`
}
const post = async (label, expect, headers, payload = body) => {
  const response = await fetch(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: payload })
  await response.text()
  console.log(`${response.status === expect ? "ok  " : "FAIL"} ${label}: HTTP ${response.status} (expected ${expect})`)
}
await post("no attestation header", 401, {})
await post("signature from a key the gateway does not hold", 401, { "x-opencode-audit-attestation": sign().replace(/sig=.*/, "sig=" + "0".repeat(64)) })
await post("timestamp ten minutes old", 401, { "x-opencode-audit-attestation": sign({ ts: Date.now() - 600_000 }) })
await post("valid header, different body", 401, { "x-opencode-audit-attestation": sign() }, body.replace("forged", "tampered"))
const forged = sign()
await post("forged with the real key", 200, { "x-opencode-audit-attestation": forged, "x-opencode-session-id": "ses_forged" })
await post("same header presented again", 401, { "x-opencode-audit-attestation": forged, "x-opencode-session-id": "ses_forged" })
const models = await fetch("http://127.0.0.1:8787/v1/models")
console.log(`${models.status === 200 ? "ok  " : "FAIL"} GET /v1/models without attestation: HTTP ${models.status} (expected 200)`)
EOF

sleep 1
kill $MOCK $GATEWAY 2>/dev/null
wait 2>/dev/null
node -e 'for(const l of require("fs").readFileSync(process.argv[1],"utf8").trim().split("\n")){const e=JSON.parse(l);console.log("gateway:",e.decision,e.reason??"",e.method,e.path)}' "$OUT/gateway-log.jsonl"
node "$ROOT/gateway/reconcile.mjs" --gateway "$OUT/gateway-log.jsonl" --audit "$OUT/logs.jsonl"; echo "reconcile exit=$? (1 expected: the forged request has no audit record)"
