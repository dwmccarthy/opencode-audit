// Minimal OpenAI-compatible chat server for the lab. First agent turn: one shell tool call. After a tool result: final text.
import http from "node:http"
import fs from "node:fs"
const out = process.argv[2]
let n = 0
const sse = (res, chunks) => {
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" })
  for (const c of chunks) res.write(`data: ${typeof c === "string" ? c : JSON.stringify(c)}\n\n`)
  res.end()
}
const chunk = (delta, finish = null) => ({
  id: "chatcmpl-lab", object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000), model: "glimmer",
  choices: [{ index: 0, delta, finish_reason: finish }],
})
const usage = { id: "chatcmpl-lab", object: "chat.completion.chunk", created: 0, model: "glimmer", choices: [], usage: { prompt_tokens: 120, completion_tokens: 12, total_tokens: 132 } }
http.createServer((req, res) => {
  let body = ""
  req.on("data", (d) => (body += d))
  req.on("end", () => {
    n += 1
    let json = {}
    try { json = JSON.parse(body || "{}") } catch {}
    const tools = (json.tools ?? []).map((t) => t.function?.name ?? t.name)
    const hasToolResult = (json.messages ?? []).some((m) => m.role === "tool")
    fs.appendFileSync(`${out}/llm-requests.jsonl`, JSON.stringify({ n, url: req.url, headers: req.headers, stream: json.stream, tools, hasToolResult, messageRoles: (json.messages ?? []).map((m) => m.role) }) + "\n")
    if (json.tools && !fs.existsSync(`${out}/tools-schema.json`)) fs.writeFileSync(`${out}/tools-schema.json`, JSON.stringify(json.tools, null, 1))
    if (req.url.endsWith("/models")) { res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify({ object: "list", data: [{ id: "glimmer", object: "model", owned_by: "lab" }] })) }
    if (process.env.LAB_FAIL_FIRST === "1" && json.tools && !globalThis.failedOnce) {
      globalThis.failedOnce = true
      res.writeHead(500, { "content-type": "application/json" })
      return res.end(JSON.stringify({ error: { message: "lab injected failure", type: "server_error" } }))
    }
    const session = req.headers["x-opencode-session-id"]
    const sub = (json.tools ?? []).find((t) => /^(subagent|task)$/i.test(t.function?.name ?? ""))
    if (process.env.LAB_SCENARIO === "subagent" && json.tools && json.stream && sub && !hasToolResult && (globalThis.parent ??= session) === session) {
      const args = {}
      const props = sub.function.parameters?.properties ?? {}
      for (const p of sub.function.parameters?.required ?? Object.keys(props)) {
        const def = props[p] ?? {}
        args[p] = p === "agent" ? "general" : def.enum ? def.enum[0] : def.type === "boolean" ? false : def.type === "number" ? 1 : /prompt|task|instruction|description/i.test(p) ? "Run the shell command: echo audit-lab" : "lab"
      }
      return sse(res, [chunk({ role: "assistant", content: "" }), chunk({ tool_calls: [{ index: 0, id: "call_lab_sub1", type: "function", function: { name: sub.function.name, arguments: JSON.stringify(args) } }] }), chunk({}, "tool_calls"), usage, "[DONE]"])
    }
    const shell = (json.tools ?? []).find((t) => /shell|bash/i.test(t.function?.name ?? ""))
    const wantTool = shell && !hasToolResult
    const text = wantTool ? null : (json.tools ? "Done: the command printed audit-lab." : "Lab run")
    if (!json.stream) {
      res.writeHead(200, { "content-type": "application/json" })
      return res.end(JSON.stringify({ id: "chatcmpl-lab", object: "chat.completion", created: 0, model: "glimmer", choices: [{ index: 0, message: { role: "assistant", content: text ?? "" }, finish_reason: "stop" }], usage: usage.usage }))
    }
    if (wantTool) {
      const props = Object.keys(shell.function.parameters?.properties ?? {})
      const args = {}
      for (const p of shell.function.parameters?.required ?? []) args[p] = p === "command" ? "echo audit-lab" : "lab"
      if (!("command" in args) && props.includes("command")) args.command = "echo audit-lab"
      return sse(res, [
        chunk({ role: "assistant", content: "" }),
        chunk({ tool_calls: [{ index: 0, id: `call_lab_${String(n).padStart(4, "0")}`, type: "function", function: { name: shell.function.name, arguments: JSON.stringify(args) } }] }),
        chunk({}, "tool_calls"), usage, "[DONE]",
      ])
    }
    sse(res, [chunk({ role: "assistant", content: "" }), chunk({ content: text }), chunk({}, "stop"), usage, "[DONE]"])
  })
}).listen(8099, "127.0.0.1", () => console.log("mock-llm on 8099"))
