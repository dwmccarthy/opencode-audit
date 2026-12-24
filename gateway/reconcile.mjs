#!/usr/bin/env node
// Reconciles the gateway's request log against opencode-audit records.
// A valid attestation proves the caller held a signing key. This check proves the audit record exists too,
// which is how a forged header (key copied out of the plugin's reach) or a lost export gets caught.
//
// Usage: node gateway/reconcile.mjs --gateway <gateway-log.jsonl> --audit <otlp-logs.jsonl> [--audit <more>] [--json]
// Audit files hold one OTLP/JSON logs export per line, as the collector's file exporter writes them.
// Exit status: 0 clean, 1 findings, 2 usage or read error.

import { readFileSync } from "node:fs"

const args = process.argv.slice(2)
const values = (flag) => args.flatMap((arg, index) => (arg === flag && args[index + 1] ? [args[index + 1]] : []))
const gatewayFiles = values("--gateway")
const auditFiles = values("--audit")
if (gatewayFiles.length === 0 || auditFiles.length === 0) {
  console.error("usage: reconcile.mjs --gateway <gateway-log.jsonl> --audit <otlp-logs.jsonl> [--json]")
  process.exit(2)
}

const lines = (file) => readFileSync(file, "utf8").split("\n").filter((line) => line.trim().length > 0).map((line) => JSON.parse(line))
const scalar = (value) => value.stringValue ?? (value.intValue !== undefined ? Number(value.intValue) : undefined) ?? value.doubleValue ?? value.boolValue
const attributes = (list = []) => Object.fromEntries(list.map((entry) => [entry.key, scalar(entry.value)]))

let gateway
const audit = []
try {
  gateway = gatewayFiles.flatMap(lines)
  for (const line of auditFiles.flatMap(lines)) {
    // Accept a bare export, or the lab sink's {body: "<export>"} wrapper.
    const batch = typeof line.body === "string" ? JSON.parse(line.body) : line
    for (const resource of batch.resourceLogs ?? []) {
      for (const scope of resource.scopeLogs ?? []) {
        if (scope.scope?.name !== "opencode.audit") continue
        for (const record of scope.logRecords ?? []) audit.push(attributes(record.attributes))
      }
    }
  }
} catch (error) {
  console.error(`cannot read input: ${error.message}`)
  process.exit(2)
}

const bySha = new Map(audit.map((record) => [record["opencode.audit.sha256"], record]))
const findings = []
const add = (severity, code, detail) => findings.push({ severity, code, ...detail })

// 1. Every request the gateway accepted must have its audit record, with the same body and session.
const accepted = gateway.filter((entry) => entry.decision === "accepted")
const presented = new Set()
for (const entry of accepted) {
  const sha = entry.audit_record_sha256
  presented.add(sha)
  const record = bySha.get(sha)
  if (!record) {
    add("error", "attested_request_without_audit_record", { time: entry.time, kid: entry.kid, session_id: entry.session_id, audit_record_sha256: sha })
    continue
  }
  if (record["opencode.request.body.sha256"] !== entry.request_sha256) {
    add("error", "body_hash_differs_from_audit_record", { time: entry.time, kid: entry.kid, session_id: entry.session_id, audit_record_sha256: sha })
  }
  if (entry.session_id !== undefined && record["session.id"] !== entry.session_id) {
    add("error", "session_differs_from_audit_record", { time: entry.time, kid: entry.kid, session_id: entry.session_id, audit_record_sha256: sha })
  }
}

// 2. Every request the plugin signed should have reached the gateway.
const claimed = new Set(gateway.map((entry) => entry.claimed_audit_record_sha256).filter(Boolean))
for (const record of audit) {
  if (record["event.name"] !== "opencode.audit.model.request" || record["opencode.audit.attested"] !== true) continue
  const sha = record["opencode.audit.sha256"]
  if (!presented.has(sha) && !claimed.has(sha)) {
    add("warn", "signed_request_missing_from_gateway_log", { session_id: record["session.id"], audit_record_sha256: sha })
  }
}

// 3. Each process's chain must be contiguous from its first record.
const byPrev = new Map(audit.map((record) => [record["opencode.audit.prev_sha256"], record]))
let chains = 0
for (const record of audit) {
  if (bySha.has(record["opencode.audit.prev_sha256"])) continue
  chains += 1
  if (record["opencode.audit.seq"] !== 1) {
    add("error", "audit_chain_gap", { first_seq_seen: record["opencode.audit.seq"], audit_record_sha256: record["opencode.audit.sha256"] })
  }
  let cursor = record
  for (let next = byPrev.get(cursor["opencode.audit.sha256"]); next; next = byPrev.get(cursor["opencode.audit.sha256"])) {
    if (next["opencode.audit.seq"] !== cursor["opencode.audit.seq"] + 1) {
      add("error", "audit_chain_out_of_sequence", { after_seq: cursor["opencode.audit.seq"], found_seq: next["opencode.audit.seq"] })
    }
    cursor = next
  }
}
const dropped = audit.filter((record) => record["opencode.audit.dropped"] > 0).length
if (dropped > 0) add("warn", "plugin_reported_dropped_records", { records_reporting_drops: dropped })

// 4. Rejections are evidence too: who was refused, and why.
const rejected = gateway.filter((entry) => entry.decision === "rejected")
const rejectedByReason = {}
for (const entry of rejected) rejectedByReason[entry.reason] = (rejectedByReason[entry.reason] ?? 0) + 1

const summary = {
  gateway_requests: gateway.length,
  accepted: accepted.length,
  rejected: rejected.length,
  rejected_by_reason: rejectedByReason,
  passed_unattested: gateway.filter((entry) => entry.decision === "passed_unattested").length,
  audit_records: audit.length,
  audit_chains: chains,
  errors: findings.filter((finding) => finding.severity === "error").length,
  warnings: findings.filter((finding) => finding.severity === "warn").length,
}

if (args.includes("--json")) {
  console.log(JSON.stringify({ summary, findings }, null, 2))
} else {
  console.log(`gateway: ${summary.gateway_requests} requests, ${summary.accepted} accepted, ${summary.rejected} rejected ${JSON.stringify(rejectedByReason)}, ${summary.passed_unattested} unattested GET`)
  console.log(`audit:   ${summary.audit_records} records in ${summary.audit_chains} chain(s)`)
  for (const finding of findings) console.log(`${finding.severity.toUpperCase()} ${finding.code} ${JSON.stringify({ ...finding, severity: undefined, code: undefined })}`)
  console.log(findings.length === 0 ? "reconciled: every accepted request has its audit record" : `findings: ${summary.errors} error(s), ${summary.warnings} warning(s)`)
}
process.exit(findings.some((finding) => finding.severity === "error") ? 1 : 0)
