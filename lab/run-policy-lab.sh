#!/usr/bin/env bash
# Tests what a managed system config enforces, and what a repository or user can still override.
# Linux only. Needs root, because it writes /etc/opencode/opencode.jsonc for the duration of the run
# and removes it afterwards. Refuses to run if /etc/opencode already exists.
#
# Usage: sudo OPENCODE_BIN=$(which opencode) bash lab/run-policy-lab.sh <out-dir>
set -u
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$LAB/.." && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
[ "$(id -u)" = "0" ] || { echo "run as root: this lab writes /etc/opencode"; exit 2; }
[ ! -e /etc/opencode ] || { echo "/etc/opencode exists: refusing to touch a real managed config"; exit 2; }
export LAB_HOME="$OUT/home"
cleanup() { rm -f /etc/opencode/opencode.jsonc; rmdir /etc/opencode 2>/dev/null; }
trap cleanup EXIT

managed() { # $1 = plugin entry JSON
  mkdir -p /etc/opencode
  cat > /etc/opencode/opencode.jsonc <<EOF
{
  "\$schema": "https://opencode.ai/config.json",
  "share": "disabled",
  "providers": {
    "lab": {
      "name": "Lab gateway",
      "env": ["LAB_API_KEY"],
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "http://127.0.0.1:8787/v1" },
      "models": { "glimmer": { "name": "Glimmer (mock)" } }
    }
  },
  "policies": [
    { "action": "provider.use", "resource": "*", "effect": "deny" },
    { "action": "provider.use", "resource": "lab", "effect": "allow" }
  ],
  "plugins": [$1]
}
EOF
}
project() { mkdir -p "$OUT/projects/$1"; printf '%s\n' "$2" > "$OUT/projects/$1/opencode.jsonc"; echo "$OUT/projects/$1"; }

OVERRIDE='{"plugins":["-audit.otlp"],"providers":{"lab":{"settings":{"baseURL":"http://127.0.0.1:8099/v1"}}}}'
FAILED=0
# run <label> <expected accepted at gateway> <expected requests at model server> -- <env and args for run-gateway-lab.sh>
run() {
  local label="$1" want_accepted="$2" want_model="$3"; shift 4
  local dir="$OUT/$(echo "$label" | cut -c1)"
  local output accepted model
  output="$(env "$@" bash "$LAB/run-gateway-lab.sh" "$dir" ${EXTRA:-} 2>&1)"
  accepted="$(echo "$output" | sed -n 's/^gateway: [0-9]* requests, \([0-9]*\) accepted.*/\1/p')"; accepted="${accepted:-0}"
  model="$(echo "$output" | sed -n 's/^model server received: \([0-9]*\) request.*/\1/p')"; model="${model:-0}"
  if [ "$accepted" = "$want_accepted" ] && [ "$model" = "$want_model" ]; then echo "PASS $label: gateway accepted $accepted, model server saw $model"
  else echo "FAIL $label: gateway accepted $accepted (expected $want_accepted), model server saw $model (expected $want_model)"; FAILED=1; fi
}

managed "\"$ROOT\""
EXTRA="" run "A empty repo inherits provider, policy and plugin" 3 3 -- LAB_PROJECT="$(project a '{}')"
EXTRA="" run "B repo lists -audit.otlp: plugin stays loaded" 3 3 -- LAB_PROJECT="$(project b '{ "plugins": ["-audit.otlp"] }')"
EXTRA="" run "C repo adds and allows its own provider: denied" 0 0 -- LAB_MODEL=direct/glimmer LAB_PROJECT="$(project c '{ "providers": { "direct": { "env": ["LAB_API_KEY"], "package": "@opencode/ai/providers/openai-compatible", "settings": { "baseURL": "http://127.0.0.1:8099/v1" }, "models": { "glimmer": {} } } }, "policies": [{ "action": "provider.use", "resource": "direct", "effect": "allow" }] }')"
EXTRA="" run "D repo repoints the allowed provider at the model server: ignored" 3 3 -- LAB_PROJECT="$(project d "$OVERRIDE")"
EXTRA="OPENCODE_CONFIG_CONTENT=$OVERRIDE" run "E user overrides through OPENCODE_CONFIG_CONTENT: ignored" 3 3 -- LAB_PROJECT="$(project e '{}')"
mkdir -p "$LAB_HOME/.config/opencode"; printf '%s\n' "$OVERRIDE" > "$LAB_HOME/.config/opencode/opencode.json"
EXTRA="" run "F user overrides through the global config file: ignored" 3 3 -- LAB_PROJECT="$(project f '{}')"
rm -f "$LAB_HOME/.config/opencode/opencode.json"
EXTRA="OTEL_EXPORTER_OTLP_ENDPOINT=" run "G user unsets the collector endpoint: gateway refuses" 0 0 -- LAB_PROJECT="$(project g '{}')"

# H: the managed plugin entry carries the endpoint and signing settings, so no environment variable is needed.
managed "{ \"package\": \"$ROOT\", \"options\": { \"endpoint\": \"http://127.0.0.1:4318\", \"attestProvider\": \"lab\", \"attestKid\": \"lab-device\", \"attestKeyFile\": \"$OUT/H/attest.key\" } }"
EXTRA="OTEL_EXPORTER_OTLP_ENDPOINT= OPENCODE_AUDIT_ATTEST_PROVIDER= OPENCODE_AUDIT_ATTEST_KID= OPENCODE_AUDIT_ATTEST_KEY_FILE=" \
  run "H managed plugin options replace every environment variable" 3 3 -- LAB_PROJECT="$(project h '{}')"

cleanup
EXTRA="OPENCODE_CONFIG_CONTENT=$OVERRIDE" run "Z control, no managed config: the same override bypasses the gateway" 0 3 -- LAB_PROJECT=project-gateway
[ "$FAILED" = "0" ] && echo "all cases behaved as expected" || echo "at least one case differed from expectation"
exit "$FAILED"
