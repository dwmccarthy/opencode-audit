# opencode-audit

Audit and enforcement for OpenCode V2 without a fork. The repository holds six pieces:

- `index.ts`: a server plugin that posts audit records to an OpenTelemetry collector as OTLP/HTTP JSON logs and signs each model request. No runtime dependencies.
- `gateway/`: a reference gateway that refuses model requests lacking a valid signature, plus the verifier as a standalone module with tests.
- `gateway/reconcile.mjs`: a check that every request the gateway accepted has its audit record.
- `policy/opencode.managed.jsonc`: a managed config that pins OpenCode to the gateway and loads the plugin.
- `collector/otel-collector.yaml`: an example OpenTelemetry Collector config that routes audit records and operational telemetry to separate pipelines. It parses as YAML and has not been run on a collector.
- `lab/`: the mock model server, OTLP sink and launcher scripts that produced the results under "Verified".

OpenCode core already exports traces and logs when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. The plugin adds the records those spans lack: hashes of every tool input and output, permission decisions, parent-session lineage for subagents, a hash of every model request body, and a hash chain.

## How enforcement works

1. The managed config is the system config, which OpenCode ranks above user and project files. It allows one provider (the gateway) and lists the plugin with its options.
2. The plugin writes an audit record for each HTTP request to the model provider, then signs a header that names that record and the request body's hash.
3. The gateway verifies the header and refuses the request with HTTP 401 if any check fails.
4. `reconcile.mjs` compares the gateway log with the audit stream and reports accepted requests that have no audit record.

`lab/run-policy-lab.sh` measured these outcomes on OpenCode 2.6.7 (Linux x64) with the managed config installed:

| Attempt | Outcome |
| --- | --- |
| Repository config lists `-audit.otlp` | Plugin stays loaded |
| Repository adds its own provider and a policy allowing it | `Model unavailable`, no request leaves |
| Repository repoints the allowed provider ID at the model server | Ignored, requests still go to the gateway |
| User sets `OPENCODE_CONFIG_CONTENT` with both overrides | Ignored |
| User puts both overrides in `~/.config/opencode/opencode.json` | Ignored |
| User unsets `OTEL_EXPORTER_OTLP_ENDPOINT`, plugin options not managed | Plugin idles, gateway refuses every request |
| Managed plugin options set, every environment variable unset | Works, requests accepted |
| Control: no managed config, same `OPENCODE_CONFIG_CONTENT` override | Bypass succeeds: plugin removed, requests reach the model server directly |

The control row is why the model server must accept connections from the gateway only. Managed config stops OpenCode from being reconfigured. It does not stop another client.

## Records

Every record carries `session.id`, `opencode.session.parent_id` when the session is a subagent's, `opencode.audit.seq`, `opencode.audit.prev_sha256` and `opencode.audit.sha256`.

| Event name | Emitted when | Key attributes |
| --- | --- | --- |
| `opencode.audit.plugin.loaded` | The plugin starts | `opencode.audit.capture_content`, `opencode.audit.fail_closed`, `opencode.audit.attest` (`on`, `off` or `misconfigured`) |
| `opencode.audit.model.request` | OpenCode sends an HTTP request to a model provider, each retry included | `gen_ai.provider.name`, `gen_ai.request.model`, `opencode.request.kind`, `server.address`, `url.path`, `opencode.request.body.sha256`, `opencode.audit.attested` |
| `opencode.audit.tool.started` | A tool call is about to run | `gen_ai.tool.name`, `gen_ai.tool.call.id`, `opencode.tool.input.sha256` |
| `opencode.audit.tool.completed` | A tool call returned | the same, plus `opencode.tool.output.sha256` |
| `opencode.audit.tool.failed` | A tool call errored | the same, plus `error.type` |
| `opencode.audit.permission.evaluated` | Permission rules resolved to `allow` or `ask` | `opencode.permission.action`, `opencode.permission.effect`, `opencode.permission.resources.sha256` |
| `opencode.audit.permission.asked` | OpenCode prompts a person | `opencode.permission.request_id`, `opencode.permission.action` |
| `opencode.audit.permission.replied` | The person answers | `opencode.permission.request_id`, `opencode.permission.reply` |

Join these to core's spans on `session.id` and `gen_ai.tool.call.id`. Core puts both on its `Tool.execute` span.

## Install

For enforcement, copy the plugin to a path users cannot write (the example uses `/opt/opencode-audit`), fill in `policy/opencode.managed.jsonc`, and install it as the system config:

| Platform | Path | Tested |
| --- | --- | --- |
| Linux | `/etc/opencode/opencode.jsonc` | Yes |
| macOS | `/Library/Application Support/opencode/opencode.jsonc` | No, path from OpenCode's docs |
| Windows | `%ProgramData%\opencode\opencode.jsonc` | No, path from OpenCode's docs |

For a trial without enforcement, list the directory in any `opencode.jsonc` and set the environment variables. OpenCode's background service does not inherit your shell, so set them on the service:

```bash
opencode service set env OTEL_EXPORTER_OTLP_ENDPOINT http://localhost:4318
opencode service set env OTEL_RESOURCE_ATTRIBUTES "enduser.id=<user>,ticket.id=<ticket>"
opencode service start
```

## Options

An option set in the plugin entry wins over its environment variable.

| Option | Environment variable | Default | Effect |
| --- | --- | --- | --- |
| `endpoint` | `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | Collector base URL. Records go to `<endpoint>/v1/logs`. Unset turns the plugin off, signing included. |
| `headers` | `OTEL_EXPORTER_OTLP_HEADERS` | none | Headers sent with every export. |
| `resource` | `OTEL_RESOURCE_ATTRIBUTES` | none | Resource attributes on every record. |
| `captureContent` | `OPENCODE_AUDIT_CAPTURE_CONTENT=1` | off | Adds tool input, tool output, error text and permission resources. Off sends hashes only. |
| `failClosed` | `OPENCODE_AUDIT_FAIL_CLOSED=1` | off | While the collector is unreachable, refuses each tool call and withholds the signature. |
| `attestProvider` | `OPENCODE_AUDIT_ATTEST_PROVIDER` | unset | Provider ID whose requests get signed. Unset turns signing off. No other provider receives the header. |
| `attestKid` | `OPENCODE_AUDIT_ATTEST_KID` | unset | Key ID the gateway looks up. Letters, digits, `.`, `_`, `-`, up to 64 characters. |
| `attestKeyFile` | `OPENCODE_AUDIT_ATTEST_KEY_FILE` | unset | File holding the hex key, 32 bytes or more. |
| none | `OPENCODE_AUDIT_ATTEST_KEY` | unset | The hex key itself. The file takes precedence. Plugin options never carry the key. |
| `maxQueue` | none | 2048 | Records held while the collector is down. The oldest drop past this and are counted in `opencode.audit.dropped`. |
| `flushMs` | none | 2000 | Export interval in milliseconds. |

## Attestation header

```text
x-opencode-audit-attestation: v1;kid=<key id>;ts=<unix ms>;sid=<session id>;rec=<sha256>;body=<sha256>;sig=<hex>
```

`rec` is the chain hash of the `opencode.audit.model.request` record written for this request. `body` is the SHA-256 of the request body. `sig` is HMAC-SHA256, keyed by the key for `kid`, over every character before `;sig=`.

The gateway accepts a request when all of these hold:

- the signature verifies against the keyring entry for `kid`
- `ts` is within `ATTEST_MAX_SKEW_MS` of the gateway's clock (default 5 minutes)
- `body` equals the SHA-256 of the bytes received
- `sid` equals the `x-opencode-session-id` header, when OpenCode sent one
- `rec` has not been presented before (single use)

Every failure returns the same HTTP 401 body. The specific reason goes to the gateway log only.

## Gateway

`gateway/gateway.mjs` is a reference implementation: one Node process, no dependencies, no TLS. Use it to test, then port `gateway/attest.mjs` to the gateway you run in production.

```bash
UPSTREAM_URL=http://127.0.0.1:8000 \
ATTEST_KEYRING=/etc/opencode-gateway/keyring.json \
GATEWAY_LISTEN=0.0.0.0:8787 \
GATEWAY_LOG=/var/log/opencode-gateway/requests.jsonl \
node gateway/gateway.mjs
```

The keyring is a JSON object of `"<kid>": "<hex key>"`. The gateway re-reads it on every request, so deleting an entry revokes that key at once. Other settings are listed at the top of `gateway.mjs`.

Each request writes one JSON line: decision, reason, key ID, session and parent session IDs, `traceparent`, model, request and response hashes and sizes, status and duration, plus the request and response bodies when `GATEWAY_CAPTURE_BODIES=1` is set.

`GET` and `HEAD` requests pass without a signature and are logged as `passed_unattested`, because model discovery happens outside a session.

## Reconciliation

```bash
node gateway/reconcile.mjs --gateway requests.jsonl --audit otlp-logs.jsonl
```

The audit file holds one OTLP/JSON logs export per line, the format the collector's `file` exporter writes. Exit status is 0 when clean, 1 on any error finding.

| Finding | Severity | Meaning |
| --- | --- | --- |
| `attested_request_without_audit_record` | error | The gateway accepted a signed request and the collector holds no such record. A forged header or a lost export. |
| `body_hash_differs_from_audit_record` | error | The gateway and the plugin hashed different bodies for one record. |
| `session_differs_from_audit_record` | error | The session header and the audit record disagree. |
| `audit_chain_gap`, `audit_chain_out_of_sequence` | error | Records are missing from a process's chain or arrived with a broken sequence. |
| `signed_request_missing_from_gateway_log` | warn | The plugin signed a request the gateway never logged. |
| `plugin_reported_dropped_records` | warn | The plugin's queue overflowed while the collector was down. |

## Failure behavior

- Collector down, `failClosed` off: records queue up to `maxQueue`, then the oldest drop. Tool calls and model requests proceed.
- Collector down, `failClosed` on: each tool call fails with `audit collector unreachable: tool call refused`, and model requests go out unsigned, so the gateway refuses them.
- Plugin not loaded, endpoint unset, key missing or unknown to the gateway: the gateway refuses every model request. OpenCode shows `audit attestation required`.
- OpenCode restarts: the hash chain starts over with a new genesis value. Each start emits `opencode.audit.plugin.loaded` with `seq` 1.

## Verified

Measured on OpenCode 2.6.7, Linux x64, `opencode run --standalone --auto`, against the mock model in `lab/`.

Plugin alone (`lab/run-lab.sh`):

- Single tool call: 7 records, sequence contiguous, both tool records match the `Tool.execute` span's call ID.
- Subagent: 13 records. The child session's tool calls are recorded and carry the parent session ID.
- `captureContent`: tool input, output and permission resources appear.
- `failClosed` with no collector: the shell call is refused and never runs.
- The plugin loads from a directory with no `node_modules`. OpenCode supplies `@opencode/plugin`.

Through the gateway (`lab/run-gateway-lab.sh`):

- Accept path: 3 of 3 requests accepted, reconciliation clean.
- Subagent: 6 of 6 accepted, parent session ID in the gateway log, reconciliation clean.
- Upstream HTTP 500: OpenCode retried, the retry carried a fresh signature, 4 of 4 accepted.
- Plugin switched off by the repository, a key the gateway does not hold, and `failClosed` with no collector: every request refused, zero reached the model server.

Direct requests (`lab/run-forgery-lab.sh`): missing header, wrong signature, 10-minute-old timestamp, altered body and a replayed header were each refused. A header forged with the real key was accepted, and reconciliation flagged it.

Managed config (`lab/run-policy-lab.sh`): the eight attempts and the control in the table above, 9 of 9 as expected.

Verifier unit tests: 13 of 13 pass (`node --test gateway/attest.test.mjs`). The plugin typechecks with `tsc --noEmit` against `@opencode/plugin` 2.6.7.

Not tested: the background service, interactive permission prompts (the `asked` and `replied` records), a configured `deny` rule, MCP tools, code mode, plugin reload, macOS, Windows, a real collector, a real model server, and the gateway under concurrent load.

## Known limits

- The signing key must be readable by the user's OpenCode process, so that user can copy it. Someone who copies the key and also posts fabricated audit records to the collector defeats reconciliation. The scheme stops reconfiguration and other clients, and it turns a bypass into deliberate forgery tied to one key ID. It does not stop a determined insider. A key the user's processes cannot read (OS keychain, TPM, or a root-owned signing service) would close that gap and is not built here.
- Give each device or user its own key ID and its own collector credential, so forged requests and fabricated records are attributable.
- Providers that stream over WebSocket bypass the `http.request` hook. An OpenAI-compatible HTTP endpoint is unaffected.
- The reference gateway buffers each request body in memory (64 MB cap) and has no TLS, rate limiting or clustering.
- A configured `deny` never reaches the `evaluate` hook, per OpenCode's docs. Untested expectation: a `tool.failed` record with no `permission.evaluated` record.
- `opencode.tool.output.sha256` covers the whole result object, metadata included. The same command hashed differently across runs in testing.
- The hash chain detects gaps and reordering inside one process. Tamper evidence at rest is the collector's job.

## Reproduce

```bash
export OPENCODE_BIN=$(which opencode)

# Plugin alone
bash lab/run-lab.sh lab/out-default on
LAB_SCENARIO=subagent bash lab/run-lab.sh lab/out-subagent on
bash lab/run-lab.sh lab/out-content on OPENCODE_AUDIT_CAPTURE_CONTENT=1
bash lab/run-lab.sh lab/out-closed off OPENCODE_AUDIT_FAIL_CLOSED=1

# Through the gateway
bash lab/run-gateway-lab.sh lab/out-gw
LAB_SCENARIO=subagent bash lab/run-gateway-lab.sh lab/out-gw-subagent
LAB_FAIL_FIRST=1 bash lab/run-gateway-lab.sh lab/out-gw-retry
LAB_PROJECT=project-gateway-disabled bash lab/run-gateway-lab.sh lab/out-gw-disabled
LAB_KEY=wrong bash lab/run-gateway-lab.sh lab/out-gw-wrongkey
LAB_SINK=off bash lab/run-gateway-lab.sh lab/out-gw-closed OPENCODE_AUDIT_FAIL_CLOSED=1

# Forged requests, no OpenCode needed
bash lab/run-forgery-lab.sh lab/out-forgery

# Managed config. Linux, root, writes and removes /etc/opencode
sudo OPENCODE_BIN=$OPENCODE_BIN bash lab/run-policy-lab.sh lab/out-policy

node --test gateway/attest.test.mjs
```

The launchers use ports 8099, 8787 and 4318 and an isolated `HOME` under `lab/.home`. Each gateway run generates a throwaway signing key in its output directory.
