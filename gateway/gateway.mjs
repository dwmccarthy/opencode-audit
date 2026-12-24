#!/usr/bin/env node
// Reference gateway for an OpenAI-compatible model endpoint (for example vLLM).
// It refuses inference requests that lack a valid opencode-audit attestation, forwards the rest,
// and writes one JSON line per request. No dependencies. Node 20 or newer.
//
// Environment:
//   UPSTREAM_URL                 base URL of the model server, for example http://127.0.0.1:8000  (required)
//   ATTEST_KEYRING               path to a JSON file {"<kid>": "<hex key, 32+ bytes>"}            (required)
//   GATEWAY_LISTEN               host:port to bind, default 127.0.0.1:8787
//   GATEWAY_LOG                  path of the JSONL request log, default ./gateway-log.jsonl
//   UPSTREAM_API_KEY             sent upstream as a bearer token in place of the client's Authorization
//   ATTEST_MAX_SKEW_MS           accepted clock distance, default 300000
//   ATTEST_SINGLE_USE            "0" allows one attestation to be presented twice, default single use
//   GATEWAY_MAX_BODY_BYTES       default 67108864
//   GATEWAY_CAPTURE_BODIES       "1" adds request and response text to the log. Default logs hashes only.
//
// Requests with a body (POST, PUT, PATCH) must be attested. GET and HEAD pass through and are logged,
// because model discovery (GET /v1/models) happens outside any session.

import { createHash } from "node:crypto"
import { appendFileSync, readFileSync } from "node:fs"
import http from "node:http"
import { Readable } from "node:stream"
import { ATTEST_HEADER, createSeenCache, verifyAttestation } from "./attest.mjs"

const env = process.env
const upstream = (env.UPSTREAM_URL ?? "").replace(/\/+$/, "")
if (!upstream) throw new Error("UPSTREAM_URL is required")
if (!env.ATTEST_KEYRING) throw new Error("ATTEST_KEYRING is required")
const keyringPath = env.ATTEST_KEYRING
const [host, port] = (env.GATEWAY_LISTEN ?? "127.0.0.1:8787").split(":")
const logPath = env.GATEWAY_LOG ?? "./gateway-log.jsonl"
const maxSkewMs = Number(env.ATTEST_MAX_SKEW_MS ?? 300_000)
const maxBody = Number(env.GATEWAY_MAX_BODY_BYTES ?? 64 * 1024 * 1024)
const captureBodies = env.GATEWAY_CAPTURE_BODIES === "1"
const seen = env.ATTEST_SINGLE_USE === "0" ? undefined : createSeenCache(maxSkewMs)

// Re-read on every request so a revoked kid stops working without a restart.
const loadKeyring = () => JSON.parse(readFileSync(keyringPath, "utf8"))
loadKeyring()

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex")
const log = (entry) => appendFileSync(logPath, JSON.stringify({ time: new Date().toISOString(), ...entry }) + "\n")
const one = (value) => (Array.isArray(value) ? value[0] : value)

// Hop-by-hop headers, plus the ones this gateway owns.
const DROP_REQUEST = new Set(["host", "connection", "content-length", "transfer-encoding", "keep-alive", "upgrade", "te", "trailer", "proxy-authorization", "accept-encoding", ATTEST_HEADER])
const DROP_RESPONSE = new Set(["connection", "content-length", "content-encoding", "transfer-encoding", "keep-alive"])

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on("data", (chunk) => {
      size += chunk.length
      if (size > maxBody) {
        reject(Object.assign(new Error("request body too large"), { status: 413 }))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => resolve(Buffer.concat(chunks)))
    req.on("error", reject)
  })
}

function refuse(res, status, code, message) {
  res.writeHead(status, { "content-type": "application/json" })
  res.end(JSON.stringify({ error: { message, type: "audit_attestation", code } }))
}

const server = http.createServer(async (req, res) => {
  const started = Date.now()
  const base = {
    method: req.method,
    path: req.url,
    session_id: one(req.headers["x-opencode-session-id"]),
    parent_session_id: one(req.headers["x-opencode-parent-session-id"]),
    traceparent: one(req.headers["traceparent"]),
    client: one(req.headers["user-agent"]),
  }
  try {
    const body = await readBody(req)
    const hasBody = !["GET", "HEAD", "OPTIONS"].includes(req.method ?? "")
    let attested
    if (hasBody) {
      const result = verifyAttestation({
        header: one(req.headers[ATTEST_HEADER]),
        body,
        sessionHeader: base.session_id,
        keyring: loadKeyring(),
        maxSkewMs,
        seen,
      })
      if (!result.ok) {
        log({ ...base, decision: "rejected", reason: result.reason, claimed_kid: result.kid, claimed_session_id: result.sid, claimed_audit_record_sha256: result.rec, request_sha256: sha256(body), request_bytes: body.length })
        // One message for every failure, so a caller learns nothing about which check failed.
        return refuse(res, 401, "attestation_required", "audit attestation required: this endpoint only serves OpenCode sessions running the opencode-audit plugin")
      }
      attested = result
    }

    let model
    if (hasBody) {
      try {
        model = JSON.parse(body.toString("utf8")).model
      } catch {
        // Not JSON: forwarded as is.
      }
    }

    const headers = {}
    for (const [name, value] of Object.entries(req.headers)) {
      if (!DROP_REQUEST.has(name) && value !== undefined) headers[name] = Array.isArray(value) ? value.join(", ") : value
    }
    if (env.UPSTREAM_API_KEY) headers.authorization = `Bearer ${env.UPSTREAM_API_KEY}`

    const response = await fetch(upstream + req.url, { method: req.method, headers, body: hasBody ? body : undefined, redirect: "manual" })
    const outHeaders = {}
    for (const [name, value] of response.headers) if (!DROP_RESPONSE.has(name)) outHeaders[name] = value
    res.writeHead(response.status, outHeaders)

    const hash = createHash("sha256")
    let bytes = 0
    const captured = []
    if (response.body) {
      for await (const chunk of Readable.fromWeb(response.body)) {
        hash.update(chunk)
        bytes += chunk.length
        if (captureBodies) captured.push(chunk)
        if (!res.write(chunk)) await new Promise((resolve) => res.once("drain", resolve))
      }
    }
    res.end()
    log({
      ...base,
      decision: hasBody ? "accepted" : "passed_unattested",
      kid: attested?.kid,
      audit_record_sha256: attested?.rec,
      attested_at: attested?.ts,
      model,
      request_sha256: hasBody ? sha256(body) : undefined,
      request_bytes: body.length,
      status: response.status,
      response_sha256: hash.digest("hex"),
      response_bytes: bytes,
      duration_ms: Date.now() - started,
      ...(captureBodies ? { request_body: body.toString("utf8"), response_body: Buffer.concat(captured).toString("utf8") } : {}),
    })
  } catch (error) {
    const status = error?.status ?? 502
    log({ ...base, decision: "error", status, error: String(error?.message ?? error), duration_ms: Date.now() - started })
    if (!res.headersSent) refuse(res, status, status === 413 ? "request_too_large" : "upstream_unreachable", status === 413 ? "request body too large" : "model endpoint unreachable")
    else res.destroy()
  }
})

server.listen(Number(port), host, () => console.log(`opencode-audit gateway on ${host}:${port} -> ${upstream}`))
