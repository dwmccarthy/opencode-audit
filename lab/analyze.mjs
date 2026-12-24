import fs from "node:fs"
const dir = process.argv[2]
const lines = (f) => fs.existsSync(`${dir}/${f}`) ? fs.readFileSync(`${dir}/${f}`, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []
const val = (v) => v.stringValue ?? v.intValue ?? v.doubleValue ?? v.boolValue ?? (v.arrayValue ? JSON.stringify(v.arrayValue.values.map(val)) : JSON.stringify(v))
const attrs = (a = []) => Object.fromEntries(a.map((x) => [x.key, val(x.value)]))
console.log("== model requests seen by the gateway mock")
for (const r of lines("llm-requests.jsonl")) {
  const h = Object.fromEntries(Object.entries(r.headers).filter(([k]) => /^x-|traceparent|tracestate|authorization|user-agent/.test(k)))
  console.log(r.n, r.url, "stream=" + r.stream, "tools=" + r.tools.length, "toolResult=" + r.hasToolResult, JSON.stringify(h))
}
if (!fs.existsSync(`${dir}/traces.jsonl`)) { console.log("\nno OTLP sink output (collector was off)\n-- stderr:\n" + fs.readFileSync(`${dir}/run.stderr`, "utf8").replace(/\u001b\[[0-9;]*m/g, "")); process.exit(0) }
const spans = []
let resource
for (const l of lines("traces.jsonl")) for (const rs of JSON.parse(l.body).resourceSpans ?? []) { resource ??= attrs(rs.resource?.attributes); for (const ss of rs.scopeSpans ?? []) for (const s of ss.spans ?? []) spans.push(s) }
console.log("\n== traces: content-type", lines("traces.jsonl")[0]?.ct, "| export batches", lines("traces.jsonl").length, "| spans", spans.length, "| distinct traces", new Set(spans.map((s) => s.traceId)).size)
console.log("resource:", JSON.stringify(resource))
const counts = {}
for (const s of spans) counts[s.name] = (counts[s.name] ?? 0) + 1
console.log("top span names:", Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 14).map(([k, v]) => `${k}×${v}`).join(", "))
for (const name of ["LLM.stream", "Tool.execute", "Permission.assert", "Permission.ask"]) {
  const s = spans.find((x) => x.name === name)
  console.log(`\n-- ${name}:`, s ? JSON.stringify(attrs(s.attributes)) : "NOT PRESENT", s ? `kind=${s.kind} parent=${s.parentSpanId ? "yes" : "root"}` : "")
}
const withGenAi = spans.filter((s) => (s.attributes ?? []).some((a) => a.key.startsWith("gen_ai.")))
console.log("\nspans carrying gen_ai.*:", [...new Set(withGenAi.map((s) => s.name))].join(", "))
const keys = new Set(); for (const s of spans) for (const a of s.attributes ?? []) keys.add(a.key)
console.log("identity/audit keys on any span:", [...keys].filter((k) => /user|enduser|permission|session\.id|ticket|command|input|output|prompt/.test(k)).join(", ") || "none")
const logs = []
for (const l of lines("logs.jsonl")) for (const rl of JSON.parse(l.body).resourceLogs ?? []) for (const sl of rl.scopeLogs ?? []) for (const r of sl.logRecords ?? []) logs.push({ scope: sl.scope?.name ?? "(core)", r, res: attrs(rl.resource?.attributes) })
const byScope = {}
for (const l of logs) byScope[l.scope] = (byScope[l.scope] ?? 0) + 1
console.log("\n== logs: records by scope", JSON.stringify(byScope))
console.log("sample core log:", JSON.stringify({ body: logs.find((l) => l.scope !== "opencode.audit")?.r.body, attrs: attrs(logs.find((l) => l.scope !== "opencode.audit")?.r.attributes) }).slice(0, 400))
console.log("\n== audit records")
for (const l of logs.filter((l) => l.scope === "opencode.audit")) { const a = attrs(l.r.attributes); for (const k of ["opencode.audit.prev_sha256", "opencode.audit.sha256", "opencode.tool.input.sha256", "opencode.tool.output.sha256"]) if (a[k]) a[k] = a[k].slice(0, 10) + "…"; console.log(JSON.stringify(a)) }
console.log("audit resource:", JSON.stringify(logs.find((l) => l.scope === "opencode.audit")?.res))
const tool = spans.find((s) => s.name === "Tool.execute"); const callId = tool && attrs(tool.attributes)["gen_ai.tool.call.id"]
const joined = logs.filter((l) => l.scope === "opencode.audit" && attrs(l.r.attributes)["gen_ai.tool.call.id"] === callId).length
console.log(`\njoin check: Tool.execute span call id ${callId} matches ${joined} audit records`)
