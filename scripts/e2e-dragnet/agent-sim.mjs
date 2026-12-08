// A simulated coding agent for the handoff tests. The fake `claude` shim (bin/claude) calls runAgent():
// it talks to the REAL `sentinel-vantage mcp` server over stdio JSON-RPC, parses the finding table
// out of the prompt it was given, and acts like a careful agent would:
//   debug_artifact  remove the console.log line at the reported location, then verify_fix (no build: expects closed_source_only)
//   first prompt_leak or endpoint_map  dismiss_finding with a reason (a false positive)
//   everything else  nothing
// It edits files only under its cwd. Each step waits STEP_DELAY_MS first.
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'

export const STEP_DELAY_MS = 1500
const REQUEST_TIMEOUT_MS = 30000
const DISMISS_REASON =
  'Searched the folder for the prompt and endpoint text; the file is a fixture that does not ship, so it holds no rule.'

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/** Newline-delimited JSON-RPC 2.0 over the stdio of one `sentinel-vantage mcp` process. */
export class McpClient {
  constructor({ command, args, env, cwd }) {
    this.nextId = 1
    this.pending = new Map()
    this.stderr = ''
    this.proc = spawn(command, args, { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] })
    this.proc.stderr.setEncoding('utf8')
    this.proc.stderr.on('data', (d) => {
      this.stderr += d
    })
    this.proc.stdout.setEncoding('utf8')
    let buf = ''
    this.proc.stdout.on('data', (chunk) => {
      buf += chunk
      let nl
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (!line) continue
        let msg
        try {
          msg = JSON.parse(line)
        } catch {
          continue
        }
        const waiter = msg.id != null && this.pending.get(msg.id)
        if (!waiter) continue
        this.pending.delete(msg.id)
        clearTimeout(waiter.timer)
        if (msg.error) waiter.reject(new Error(`${msg.error.message ?? 'rpc error'}`))
        else waiter.resolve(msg.result)
      }
    })
    this.proc.on('exit', () => {
      for (const [id, waiter] of this.pending) {
        clearTimeout(waiter.timer)
        waiter.reject(new Error(`mcp server exited before answering ${id}: ${this.stderr.trim()}`))
      }
      this.pending.clear()
    })
  }

  request(method, params) {
    const id = this.nextId++
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new Error(`mcp ${method} timed out`))
      }, REQUEST_TIMEOUT_MS)
      this.pending.set(id, { resolve, reject, timer })
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
    })
  }

  notify(method, params = {}) {
    this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n')
  }

  async initialize() {
    await this.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'e2e-agent-sim', version: '1' },
    })
    this.notify('notifications/initialized')
  }

  /** tools/call → { isError, structured, text }. A tool error is a result, not a throw. */
  async call(name, args) {
    const res = await this.request('tools/call', { name, arguments: args })
    return {
      isError: res.isError === true,
      structured: res.structuredContent ?? null,
      text: res.content?.[0]?.text ?? '',
    }
  }

  close() {
    this.proc.stdin.end()
    this.proc.kill()
  }
}

/** The shim's argv: claude [--model M] "<prompt>" [--mcp-config FILE]. The prompt is the first positional. */
export function parseAgentArgs(argv) {
  const takesValue = new Set(['--model', '--mcp-config', '--system-prompt', '--append-system-prompt', '--permission-mode'])
  let prompt = null
  let mcpConfig = null
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a.startsWith('-')) {
      if (a === '--mcp-config') mcpConfig = argv[++i]
      else if (takesValue.has(a)) i++
      continue
    }
    if (prompt === null) prompt = a
  }
  return { prompt: prompt ?? '', mcpConfig }
}

/**
 * Finding records from the handoff prompt. Single and batch prompts both carry
 * `- Item:`, `- Category:` and `- Location:` lines per finding; the batch table adds nothing we need.
 */
export function parseFindings(prompt) {
  const recs = []
  let cur = null
  for (const raw of prompt.split('\n')) {
    const line = raw.trim()
    let m
    if ((m = /^- Item: (\S+)$/.exec(line))) {
      cur = { item: m[1] }
      recs.push(cur)
    } else if (cur && (m = /^- Category: (\S+)$/.exec(line))) {
      cur.category = m[1]
    } else if (cur && (m = /^- Location: (.+)$/.exec(line))) {
      cur.location = m[1]
    }
  }
  return recs.filter((r) => r.category && r.location)
}

/** Removes the console.log at file:line (or the first console.log in the file). Returns the removed line number, or 0. */
export function removeConsoleLog(cwd, relFile, line) {
  const abs = path.resolve(cwd, relFile)
  if (!abs.startsWith(path.resolve(cwd) + path.sep)) throw new Error(`refusing to edit outside the folder: ${relFile}`)
  const lines = fs.readFileSync(abs, 'utf8').split('\n')
  const isLog = (s) => /console\.log\(/.test(s)
  let idx = line - 1
  if (!(idx >= 0 && idx < lines.length && isLog(lines[idx]))) idx = lines.findIndex(isLog)
  if (idx < 0) return 0
  lines.splice(idx, 1)
  fs.writeFileSync(abs, lines.join('\n'))
  return idx + 1
}

/** Splits `file:line` at the last colon. */
function splitLocation(loc) {
  const i = loc.lastIndexOf(':')
  if (i < 0) return { file: loc, line: 0 }
  const line = Number(loc.slice(i + 1))
  return Number.isInteger(line) ? { file: loc.slice(0, i), line } : { file: loc, line: 0 }
}

function cell(s, n) {
  const t = String(s ?? '')
  return t.length > n ? t.slice(0, n - 1) + '…' : t
}

/**
 * Runs the simulated agent for one handoff. Returns the process exit code: 0 when every step ran,
 * 1 when any MCP call failed (the summary still prints). Logs go to stdout.
 */
export async function runAgent({ argv, cwd, env, svBin }) {
  const { prompt, mcpConfig } = parseAgentArgs(argv)
  const appId = Number(/appId (\d+)/.exec(prompt)?.[1])
  const recs = parseFindings(prompt)

  let command = svBin
  let args = ['mcp', '--write', cwd]
  let extraEnv = {}
  if (mcpConfig && fs.existsSync(mcpConfig)) {
    const server = JSON.parse(fs.readFileSync(mcpConfig, 'utf8')).mcpServers.sentinel
    command = server.command
    args = server.args
    extraEnv = server.env ?? {}
  }

  const rows = []
  let failed = false
  let dismissedOne = false
  const client = new McpClient({ command, args, env: { ...env, ...extraEnv }, cwd })
  try {
    await client.initialize()
    for (const rec of recs) {
      const row = { item: rec.item, category: rec.category, location: rec.location, action: 'none', result: '' }
      rows.push(row)
      try {
        if (rec.category === 'debug_artifact') {
          await sleep(STEP_DELAY_MS)
          const { file, line } = splitLocation(rec.location)
          const removed = removeConsoleLog(cwd, file, line)
          if (!removed) {
            row.action = 'no console.log found'
            continue
          }
          row.action = `removed console.log at line ${removed}`
          await sleep(STEP_DELAY_MS)
          const v = await client.call('verify_fix', { appId, itemId: rec.item })
          row.result = v.isError ? `error ${v.text}` : `verdict ${v.structured?.verdict ?? '?'}`
          failed ||= v.isError
        } else if (!dismissedOne && (rec.category === 'prompt_leak' || rec.category === 'endpoint_map')) {
          dismissedOne = true
          await sleep(STEP_DELAY_MS)
          const d = await client.call('dismiss_finding', { appId, itemId: rec.item, reason: DISMISS_REASON })
          row.action = 'dismiss_finding'
          row.result = d.isError ? `error ${d.text}` : 'dismissed'
          failed ||= d.isError
        }
      } catch (err) {
        row.result = `error ${err.message}`
        failed = true
      }
    }
  } catch (err) {
    failed = true
    process.stdout.write(`agent-sim: ${err.message}\n`)
  } finally {
    client.close()
  }

  const table = [
    `agent-sim: appId ${appId}, ${recs.length} finding(s)`,
    `${'item'.padEnd(14)} ${'category'.padEnd(18)} ${'location'.padEnd(28)} ${'action'.padEnd(30)} result`,
    ...rows.map(
      (r) =>
        `${cell(r.item, 14).padEnd(14)} ${cell(r.category, 18).padEnd(18)} ${cell(r.location, 28).padEnd(28)} ${cell(r.action, 30).padEnd(30)} ${r.result}`,
    ),
  ]
  process.stdout.write(table.join('\n') + '\n')
  return failed ? 1 : 0
}
