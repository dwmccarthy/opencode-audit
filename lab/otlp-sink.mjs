// Minimal OTLP/HTTP JSON sink: appends each POST body to out/<signal>.jsonl
import http from "node:http"
import fs from "node:fs"
const out = process.argv[2]
http.createServer((req, res) => {
  const chunks = []
  req.on("data", (d) => chunks.push(d))
  req.on("end", () => {
    const signal = req.url.split("/").pop()
    fs.appendFileSync(`${out}/${signal}.jsonl`, JSON.stringify({ ct: req.headers["content-type"], auth: req.headers["authorization"] ?? null, body: Buffer.concat(chunks).toString("utf8") }) + "\n")
    res.writeHead(200, { "content-type": "application/json" }); res.end("{}")
  })
}).listen(4318, "127.0.0.1", () => console.log("otlp-sink on 4318"))
