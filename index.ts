import { createHash, createHmac } from "node:crypto"
import { readFileSync } from "node:fs"
import { Plugin } from "@opencode/plugin"

/**
 * opencode-audit
 *
 * OpenCode V2 already exports traces and logs over OTLP/HTTP when
 * OTEL_EXPORTER_OTLP_ENDPOINT is set. Measured on 2.6.7: `SessionStep.attempt`
 * spans carry model, agent, token usage and cost; `Tool.execute` spans carry
 * tool name and call ID; `Shell.*` spans carry the command text; and every
 * model request already sends `traceparent` and `x-opencode-session-id`.
 *
 * This plugin adds the records an audit trail needs and those spans lack:
 *
 *   - tool call start and end, with input and output hashes for every tool
 *   - permission evaluations, prompts and human replies
 *   - every HTTP request to a model provider, with a hash of the request body
 *   - an optional signed attestation header on those requests, so a gateway
 *     can refuse traffic from an OpenCode process that is not running this
 *     plugin (see gateway/ and README "Attestation")
 *   - a per-process sequence number and hash chain, so a collector can detect
 *     dropped or reordered records
 *   - an optional fail-closed mode that refuses tool calls while the collector
 *     is unreachable
 *
 * Records join core's spans on `session.id` and `gen_ai.tool.call.id`.
 * No runtime dependencies: records are posted as OTLP/HTTP JSON with fetch.
 */

const SCOPE = { name: "opencode.audit", version: "0.2.0" }

type AttrValue = string | number | boolean | ReadonlyArray<string> | undefined
type Attrs = Record<string, AttrValue>

interface Config {
  readonly endpoint: string | undefined
  readonly headers: Record<string, string>
  readonly resource: Record<string, string>
  /** Include tool input, tool output and error text in records. Off by default: hashes only. */
  readonly captureContent: boolean
  /** Refuse tool calls while the collector is unreachable. Off by default: export is best-effort. */
  readonly failClosed: boolean
  readonly maxQueue: number
  readonly flushMs: number
}

/** Signing material for the attestation header. The key never appears in config files or records. */
interface Attest {
  readonly provider: string
  readonly kid: string
  readonly key: Buffer
}

export const ATTEST_HEADER = "x-opencode-audit-attestation"

function parsePairs(value: string | undefined, decode: boolean): Record<string, string> {
  if (!value) return {}
  const out: Record<string, string> = {}
  for (const entry of value.split(",")) {
    const index = entry.indexOf("=")
    if (index < 1) continue
    const key = entry.slice(0, index).trim()
    const raw = entry.slice(index + 1).trim()
    try {
      out[decode ? decodeURIComponent(key) : key] = decode ? decodeURIComponent(raw) : raw
    } catch {
      // A malformed escape drops that entry only.
    }
  }
  return out
}

function flag(option: unknown, env: string | undefined): boolean {
  if (typeof option === "boolean") return option
  return env === "1" || env === "true"
}

function stringRecord(value: unknown): Record<string, string> {
  if (typeof value !== "object" || value === null) return {}
  const out: Record<string, string> = {}
  for (const [key, entry] of Object.entries(value)) if (typeof entry === "string") out[key] = entry
  return out
}

function readConfig(options: Readonly<Record<string, unknown>>, version: string): Config {
  const env = process.env
  const endpoint = typeof options.endpoint === "string" ? options.endpoint : env.OTEL_EXPORTER_OTLP_ENDPOINT
  return {
    endpoint: endpoint?.replace(/\/+$/, ""),
    headers: { ...parsePairs(env.OTEL_EXPORTER_OTLP_HEADERS, false), ...stringRecord(options.headers) },
    resource: {
      ...parsePairs(env.OTEL_RESOURCE_ATTRIBUTES, true),
      ...stringRecord(options.resource),
      "service.name": "opencode",
      "service.version": version,
    },
    captureContent: flag(options.captureContent, env.OPENCODE_AUDIT_CAPTURE_CONTENT),
    failClosed: flag(options.failClosed, env.OPENCODE_AUDIT_FAIL_CLOSED),
    maxQueue: typeof options.maxQueue === "number" ? options.maxQueue : 2048,
    flushMs: typeof options.flushMs === "number" ? options.flushMs : 2000,
  }
}

/**
 * Attestation is on when a provider ID, a key ID and a hex key of at least 32 bytes are all present.
 * The key comes from a file (preferred) or an environment variable, never from plugin options.
 */
function readAttest(options: Readonly<Record<string, unknown>>): Attest | "off" | "misconfigured" {
  const env = process.env
  const provider = typeof options.attestProvider === "string" ? options.attestProvider : env.OPENCODE_AUDIT_ATTEST_PROVIDER
  if (!provider) return "off"
  const kid = typeof options.attestKid === "string" ? options.attestKid : env.OPENCODE_AUDIT_ATTEST_KID
  const file = typeof options.attestKeyFile === "string" ? options.attestKeyFile : env.OPENCODE_AUDIT_ATTEST_KEY_FILE
  let hex = env.OPENCODE_AUDIT_ATTEST_KEY
  if (file) {
    try {
      hex = readFileSync(file, "utf8").trim()
    } catch {
      hex = undefined
    }
  }
  if (!kid || !/^[A-Za-z0-9._-]{1,64}$/.test(kid)) return "misconfigured"
  if (!hex || !/^(?:[0-9a-f]{2}){32,}$/i.test(hex)) return "misconfigured"
  return { provider, kid, key: Buffer.from(hex, "hex") }
}

/** `v1;kid=..;ts=..;sid=..;rec=..;body=..;sig=..` where sig is HMAC-SHA256 over everything before `;sig=`. */
function attestation(attest: Attest, sessionID: string, record: string, body: string): string {
  const fields = `v1;kid=${attest.kid};ts=${Date.now()};sid=${sessionID};rec=${record};body=${body}`
  return `${fields};sig=${createHmac("sha256", attest.key).update(fields).digest("hex")}`
}

/** JSON with sorted keys, so equal values hash equally. */
function stable(value: unknown): string {
  if (value === undefined) return "null"
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null"
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entry]) => entry !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${stable(entry)}`).join(",")}}`
}

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex")

function otlpValue(value: Exclude<AttrValue, undefined>) {
  if (typeof value === "string") return { stringValue: value }
  if (typeof value === "boolean") return { boolValue: value }
  if (typeof value === "number")
    return Number.isInteger(value) ? { intValue: String(value) } : { doubleValue: value }
  return { arrayValue: { values: value.map((entry) => ({ stringValue: entry })) } }
}

function otlpAttributes(attrs: Attrs) {
  return Object.entries(attrs).flatMap(([key, value]) =>
    value === undefined ? [] : [{ key, value: otlpValue(value) }],
  )
}

interface LogRecord {
  readonly timeUnixNano: string
  readonly observedTimeUnixNano: string
  readonly severityNumber: number
  readonly severityText: string
  readonly eventName: string
  readonly body: { readonly stringValue: string }
  readonly attributes: ReturnType<typeof otlpAttributes>
}

function createSink(config: Config & { readonly endpoint: string }) {
  const queue: Array<LogRecord> = []
  let seq = 0
  let prev = sha256(`opencode.audit:${process.pid}:${Date.now()}`)
  let dropped = 0
  let healthy = true
  let flushing: Promise<void> | undefined

  /** Queues one record and returns its chain hash. */
  const emit = (name: string, attrs: Attrs): string => {
    const now = String(BigInt(Date.now()) * 1_000_000n)
    seq += 1
    const hash = sha256(`${prev}\n${seq}\n${name}\n${stable(attrs)}`)
    const record: LogRecord = {
      timeUnixNano: now,
      observedTimeUnixNano: now,
      severityNumber: 9,
      severityText: "INFO",
      eventName: name,
      body: { stringValue: name },
      attributes: otlpAttributes({
        ...attrs,
        "event.name": name,
        "opencode.audit.seq": seq,
        "opencode.audit.prev_sha256": prev,
        "opencode.audit.sha256": hash,
        ...(dropped > 0 ? { "opencode.audit.dropped": dropped } : {}),
      }),
    }
    prev = hash
    queue.push(record)
    if (queue.length > config.maxQueue) {
      queue.shift()
      dropped += 1
    }
    if (queue.length >= 64) void flush()
    return hash
  }

  const send = async () => {
    while (queue.length > 0) {
      const batch = queue.slice(0, 256)
      const response = await fetch(`${config.endpoint}/v1/logs`, {
        method: "POST",
        headers: { "content-type": "application/json", ...config.headers },
        body: JSON.stringify({
          resourceLogs: [
            {
              resource: { attributes: otlpAttributes(config.resource) },
              scopeLogs: [{ scope: SCOPE, logRecords: batch }],
            },
          ],
        }),
        signal: AbortSignal.timeout(5000),
      })
      if (!response.ok) throw new Error(`OTLP logs export failed: HTTP ${response.status}`)
      // Records leave the queue only after the collector accepts them.
      queue.splice(0, batch.length)
    }
  }

  const flush = (): Promise<void> => {
    flushing ??= send()
      .then(() => {
        healthy = true
      })
      .catch(() => {
        healthy = false
      })
      .finally(() => {
        flushing = undefined
      })
    return flushing
  }

  const timer = setInterval(() => void flush(), config.flushMs)
  timer.unref?.()

  return {
    emit,
    flush,
    get healthy() {
      return healthy
    },
    stop: async () => {
      clearInterval(timer)
      await flush()
    },
  }
}

export default Plugin.define({
  id: "audit.otlp",
  async setup(ctx) {
    const config = readConfig(ctx.options, ctx.app.version)
    const endpoint = config.endpoint
    if (!endpoint) return
    const sink = createSink({ ...config, endpoint })
    const abort = new AbortController()
    const attest = readAttest(ctx.options)

    const content = (key: string, value: unknown): Attrs =>
      config.captureContent ? { [key]: stable(value).slice(0, 60_000) } : {}

    // Permission resources are content: for the shell tool they are the command text.
    const resources = (values: ReadonlyArray<string>): Attrs => ({
      "opencode.permission.resources.count": values.length,
      "opencode.permission.resources.sha256": sha256(stable(values)),
      ...(config.captureContent ? { "opencode.permission.resources": values.map(String) } : {}),
    })

    // Core's spans do not link a subagent's session to its parent, so resolve it once per session.
    const parents = new Map<string, Promise<string | undefined>>()
    const lineage = async (sessionID: string): Promise<Attrs> => {
      let parent = parents.get(sessionID)
      if (!parent) {
        parent = ctx.session
          .get({ sessionID })
          .then((info) => (info.parentID === undefined ? undefined : String(info.parentID)))
          .catch(() => undefined)
        parents.set(sessionID, parent)
      }
      return { "session.id": sessionID, "opencode.session.parent_id": await parent }
    }

    sink.emit("opencode.audit.plugin.loaded", {
      "opencode.audit.capture_content": config.captureContent,
      "opencode.audit.fail_closed": config.failClosed,
      "opencode.audit.attest": typeof attest === "string" ? attest : "on",
      "opencode.audit.attest.provider": typeof attest === "string" ? undefined : attest.provider,
      "opencode.audit.attest.kid": typeof attest === "string" ? undefined : attest.kid,
    })
    // Flush once now so `healthy` reflects the collector before the first tool call.
    await sink.flush()

    const before = await ctx.tool.hook("execute.before", async (event) => {
      // A rejection here fails this one tool call. That is the only fail-closed lever a plugin has.
      if (config.failClosed && !sink.healthy) throw new Error("audit collector unreachable: tool call refused")
      sink.emit("opencode.audit.tool.started", {
        ...(await lineage(String(event.sessionID))),
        "gen_ai.agent.name": String(event.agent),
        "gen_ai.tool.name": event.tool,
        "gen_ai.tool.call.id": String(event.id),
        "opencode.message.id": String(event.messageID),
        "opencode.tool.codemode": event.codemode,
        "opencode.tool.input.sha256": sha256(stable(event.input)),
        ...content("opencode.tool.input", event.input),
      })
    })

    const after = await ctx.tool.hook("execute.after", async (event) => {
      const base: Attrs = {
        ...(await lineage(String(event.sessionID))),
        "gen_ai.agent.name": String(event.agent),
        "gen_ai.tool.name": event.tool,
        "gen_ai.tool.call.id": String(event.id),
        "opencode.message.id": String(event.messageID),
        "opencode.tool.input.sha256": sha256(stable(event.input)),
      }
      if (event.status === "completed") {
        sink.emit("opencode.audit.tool.completed", {
          ...base,
          "opencode.tool.output.sha256": sha256(stable(event.result)),
          ...content("opencode.tool.output", event.result),
        })
        return
      }
      sink.emit("opencode.audit.tool.failed", {
        ...base,
        "error.type": "tool_error",
        ...content("error.message", event.error.message),
      })
    })

    // Sees `allow` and `ask` outcomes. A configured `deny` never reaches this hook.
    const evaluate = await ctx.permission.hook("evaluate", async (event) => {
      sink.emit("opencode.audit.permission.evaluated", {
        ...(await lineage(String(event.sessionID))),
        "gen_ai.agent.name": event.agent === undefined ? undefined : String(event.agent),
        "opencode.permission.action": event.action,
        ...resources(event.resources),
        "opencode.permission.effect": String(event.effect),
        "opencode.permission.source": event.source === undefined ? undefined : stable(event.source),
      })
    })

    // Runs for every HTTP request to a model provider, retries included. WebSocket transports bypass it.
    const request = await ctx.session.hook("http.request", async (event) => {
      const sessionID = String(event.sessionID)
      const provider = String(event.model.providerID)
      const url = new URL(event.request.url)
      const body = createHash("sha256")
        .update(new Uint8Array(await event.request.clone().arrayBuffer()))
        .digest("hex")
      // With failClosed on, an unreachable collector also withholds the signature, so the gateway refuses the request.
      const sign = typeof attest !== "string" && provider === attest.provider && !(config.failClosed && !sink.healthy)
      const record = sink.emit("opencode.audit.model.request", {
        ...(await lineage(sessionID)),
        "gen_ai.agent.name": String(event.agent),
        "gen_ai.provider.name": provider,
        "gen_ai.request.model": String(event.model.id),
        "opencode.request.kind": String(event.kind),
        "http.request.method": event.request.method,
        "server.address": url.host,
        "url.path": url.pathname,
        "opencode.request.body.sha256": body,
        "opencode.audit.attested": sign,
      })
      if (sign) event.request.headers.set(ATTEST_HEADER, attestation(attest, sessionID, record, body))
    })

    // Human decisions arrive as events, after the evaluate hook has returned `ask`.
    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({
          types: ["permission.asked", "permission.replied"],
          signal: abort.signal,
        })) {
          if (event.type === "permission.replied") {
            sink.emit("opencode.audit.permission.replied", {
              "session.id": String(event.data.sessionID),
              "opencode.permission.request_id": String(event.data.requestID),
              "opencode.permission.reply": event.data.reply,
            })
            continue
          }
          sink.emit("opencode.audit.permission.asked", {
            "session.id": String(event.data.sessionID),
            "opencode.permission.request_id": String(event.data.id),
            "opencode.permission.action": event.data.action,
            ...resources(event.data.resources),
          })
        }
      } catch {
        // The stream ends when the plugin unloads.
      }
    })()

    return async () => {
      abort.abort()
      for (const registration of [before, after, evaluate, request]) await registration.dispose()
      await sink.stop()
    }
  },
})
