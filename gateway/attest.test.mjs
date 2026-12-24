// Run: node --test gateway/attest.test.mjs
import assert from "node:assert/strict"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { test } from "node:test"
import { createSeenCache, parseAttestation, verifyAttestation } from "./attest.mjs"

const key = randomBytes(32).toString("hex")
const keyring = { "dev-1": key }
const body = Buffer.from(JSON.stringify({ model: "glimmer", messages: [{ role: "user", content: "hi" }] }))
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex")
const rec = "a".repeat(64)
const now = 1_800_000_000_000

function sign({ kid = "dev-1", ts = now, sid = "ses_abc", record = rec, bodySha = sha(body), signingKey = key } = {}) {
  const fields = `v1;kid=${kid};ts=${ts};sid=${sid};rec=${record};body=${bodySha}`
  return `${fields};sig=${createHmac("sha256", Buffer.from(signingKey, "hex")).update(fields).digest("hex")}`
}
const verify = (overrides) => verifyAttestation({ header: sign(), body, sessionHeader: "ses_abc", keyring, now, ...overrides })

test("accepts a valid attestation", () => {
  assert.deepEqual(verify(), { ok: true, kid: "dev-1", sid: "ses_abc", rec, body: sha(body), ts: now })
})

test("accepts when the client sent no session header", () => {
  assert.equal(verify({ sessionHeader: undefined }).ok, true)
})

test("rejects a missing header", () => {
  assert.deepEqual(verify({ header: undefined }), { ok: false, reason: "missing" })
  assert.deepEqual(verify({ header: "" }), { ok: false, reason: "missing" })
})

test("rejects malformed headers", () => {
  for (const header of ["v1", "v1;kid=dev-1;sig=00", sign().replace(/;rec=[0-9a-f]+/, ";rec=zz"), "x".repeat(2000)]) {
    assert.equal(verify({ header }).reason, "malformed", header.slice(0, 40))
  }
  assert.equal(verify({ header: sign().replace(/^v1/, "v2") }).reason, "unsupported_version")
  assert.equal(verify({ header: "garbage;sig=" + "0".repeat(64) }).reason, "unsupported_version")
})

test("rejects an unknown key ID, including prototype names", () => {
  assert.equal(verify({ header: sign({ kid: "dev-2" }) }).reason, "unknown_kid")
  assert.equal(verify({ header: sign({ kid: "constructor" }) }).reason, "unknown_kid")
  assert.equal(verify({ header: sign({ kid: "__proto__" }) }).reason, "unknown_kid")
})

test("rejects a signature made with another key", () => {
  assert.equal(verify({ header: sign({ signingKey: randomBytes(32).toString("hex") }) }).reason, "bad_signature")
})

test("rejects any edited field", () => {
  const good = sign()
  assert.equal(verify({ header: good.replace("sid=ses_abc", "sid=ses_xyz"), sessionHeader: "ses_xyz" }).reason, "bad_signature")
  assert.equal(verify({ header: good.replace(`ts=${now}`, `ts=${now + 1}`) }).reason, "bad_signature")
  assert.equal(verify({ header: good.replace(`rec=${rec}`, `rec=${"b".repeat(64)}`) }).reason, "bad_signature")
})

test("rejects a stale or future timestamp", () => {
  assert.equal(verify({ header: sign({ ts: now - 300_001 }) }).reason, "stale")
  assert.equal(verify({ header: sign({ ts: now + 300_001 }) }).reason, "stale")
  assert.equal(verify({ header: sign({ ts: now - 299_999 }) }).ok, true)
})

test("rejects a body that differs from the signed hash", () => {
  assert.equal(verify({ body: Buffer.from("tampered") }).reason, "body_mismatch")
})

test("rejects a session header that differs from the signed session", () => {
  assert.equal(verify({ sessionHeader: "ses_other" }).reason, "session_mismatch")
})

test("single-use cache rejects a second presentation", () => {
  const seen = createSeenCache()
  assert.equal(verify({ seen }).ok, true)
  assert.equal(verify({ seen }).reason, "replayed")
  assert.equal(verify({ seen, header: sign({ record: "c".repeat(64) }) }).ok, true)
})

test("a failed check does not consume the record", () => {
  const seen = createSeenCache()
  assert.equal(verify({ seen, body: Buffer.from("tampered") }).reason, "body_mismatch")
  assert.equal(verify({ seen }).ok, true)
})

test("parseAttestation exposes the signed prefix", () => {
  const parsed = parseAttestation(sign())
  assert.equal(parsed.ok, true)
  assert.equal(parsed.fields.signed.startsWith("v1;kid=dev-1;ts="), true)
})
