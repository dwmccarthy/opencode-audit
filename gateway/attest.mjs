// Verifies the attestation header that opencode-audit signs on each model request.
// Pure functions with no dependencies, so the checks port to any gateway.
//
// Header: x-opencode-audit-attestation: v1;kid=<id>;ts=<unix ms>;sid=<session>;rec=<sha256>;body=<sha256>;sig=<hex>
// sig is HMAC-SHA256, keyed per kid, over every character before ";sig=".

import { createHash, createHmac, timingSafeEqual } from "node:crypto"

export const ATTEST_HEADER = "x-opencode-audit-attestation"

const HEX64 = /^[0-9a-f]{64}$/

/** @returns {{ok: true, fields: Record<string, string>} | {ok: false, reason: string}} */
export function parseAttestation(header) {
  if (typeof header !== "string" || header.length === 0) return { ok: false, reason: "missing" }
  if (header.length > 1024) return { ok: false, reason: "malformed" }
  const cut = header.lastIndexOf(";sig=")
  if (cut < 0) return { ok: false, reason: "malformed" }
  const signed = header.slice(0, cut)
  const sig = header.slice(cut + 5)
  const [version, ...pairs] = signed.split(";")
  if (version !== "v1") return { ok: false, reason: "unsupported_version" }
  const fields = {}
  for (const pair of pairs) {
    const index = pair.indexOf("=")
    if (index < 1) return { ok: false, reason: "malformed" }
    fields[pair.slice(0, index)] = pair.slice(index + 1)
  }
  for (const name of ["kid", "ts", "sid", "rec", "body"]) {
    if (typeof fields[name] !== "string" || fields[name].length === 0) return { ok: false, reason: "malformed" }
  }
  if (!/^\d{10,16}$/.test(fields.ts) || !HEX64.test(fields.rec) || !HEX64.test(fields.body) || !HEX64.test(sig)) {
    return { ok: false, reason: "malformed" }
  }
  return { ok: true, fields: { ...fields, sig, signed } }
}

/**
 * @param {object} input
 * @param {string | undefined} input.header      value of x-opencode-audit-attestation
 * @param {Uint8Array} input.body                exact request body bytes received
 * @param {string | undefined} input.sessionHeader value of x-opencode-session-id, when the client sent one
 * @param {Record<string, string>} input.keyring kid -> hex key
 * @param {number} [input.now]                   unix ms
 * @param {number} [input.maxSkewMs]             accepted distance between ts and now
 * @param {{has(rec: string): boolean, add(rec: string, ts: number): void}} [input.seen] single-use cache
 * @returns {{ok: true, kid: string, sid: string, rec: string, body: string, ts: number} | {ok: false, reason: string, kid?: string, sid?: string, rec?: string}}
 * On failure, kid, sid and rec are the caller's unverified claims. Log them; never trust them.
 */
export function verifyAttestation({ header, body, sessionHeader, keyring, now = Date.now(), maxSkewMs = 300_000, seen }) {
  const parsed = parseAttestation(header)
  if (!parsed.ok) return parsed
  const { kid, sid, rec, sig, signed } = parsed.fields
  const ts = Number(parsed.fields.ts)
  const key = Object.hasOwn(keyring, kid) ? keyring[kid] : undefined
  if (typeof key !== "string" || !/^(?:[0-9a-f]{2}){32,}$/i.test(key)) return { ok: false, reason: "unknown_kid", kid, sid, rec }
  const expected = createHmac("sha256", Buffer.from(key, "hex")).update(signed).digest()
  if (!timingSafeEqual(expected, Buffer.from(sig, "hex"))) return { ok: false, reason: "bad_signature", kid, sid, rec }
  // Everything below is checked only after the signature holds, so reasons never leak to an unsigned caller.
  if (Math.abs(now - ts) > maxSkewMs) return { ok: false, reason: "stale", kid, sid, rec }
  if (createHash("sha256").update(body).digest("hex") !== parsed.fields.body) return { ok: false, reason: "body_mismatch", kid, sid, rec }
  if (sessionHeader !== undefined && sessionHeader !== sid) return { ok: false, reason: "session_mismatch", kid, sid, rec }
  if (seen) {
    if (seen.has(rec)) return { ok: false, reason: "replayed", kid, sid, rec }
    seen.add(rec, ts)
  }
  return { ok: true, kid, sid, rec, body: parsed.fields.body, ts }
}

/** Remembers record hashes for as long as their timestamps could still pass the skew check. */
export function createSeenCache(maxSkewMs = 300_000, maxEntries = 100_000) {
  const entries = new Map()
  return {
    has: (rec) => entries.has(rec),
    add(rec, ts) {
      entries.set(rec, ts)
      if (entries.size <= maxEntries && entries.size % 256 !== 0) return
      const floor = Date.now() - 2 * maxSkewMs
      for (const [key, value] of entries) {
        if (value < floor || entries.size > maxEntries) entries.delete(key)
        else break
      }
    },
  }
}
