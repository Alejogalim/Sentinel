// Shared helpers for the Apps + Dragnet end-to-end suites (api.mjs and ui.mjs).
// run.sh builds the world and passes it as JSON in E2E_CTX (see ctx below).
import fs from 'node:fs'

/**
 * ctx, as written by run.sh:
 *  core        base URL of the isolated core, e.g. http://127.0.0.1:17720 (it also serves the UI, same origin)
 *  sv          absolute path of the built sentinel-vantage binary
 *  env         environment object to spawn `sv mcp` with (SENTINEL_DB, SENTINEL_VAULT_DIR, SENTINEL_MCP_AUDIT, HOME...)
 *  fixtures    { studyforge, tradequote, noise }  absolute paths of throwaway git repos, FRESH for this suite
 *  sites       { leaky, spa, envleak }  base URLs of local fixture web servers (see run.sh)
 *  artifacts   directory for screenshots and logs
 *  chromium    path of the chromium binary
 *  agentArgv   file the fake `claude` shim writes its argv to
 *  termLog     file the fake terminal appends its command line to
 *  playwright  path of the playwright-core module
 */
export const ctx = JSON.parse(process.env.E2E_CTX ?? '{}')

let pass = 0
let fail = 0
const failures = []

export function section(title) {
  console.log(`\n== ${title}`)
}

/** One assertion: prints PASS/FAIL with the observed detail, never throws. */
export function check(name, ok, detail = '') {
  if (ok) {
    pass++
    console.log(`PASS  ${name.padEnd(64)} ${detail}`)
  } else {
    fail++
    failures.push(`${name} :: ${detail}`)
    console.log(`FAIL  ${name.padEnd(64)} ${detail}`)
  }
}

export const eq = (name, want, got) =>
  check(name, JSON.stringify(want) === JSON.stringify(got), `want ${JSON.stringify(want)}, got ${JSON.stringify(got)}`)

/** JSON call to the core. Returns { status, json, text }. */
export async function api(method, path, body) {
  const res = await fetch(ctx.core + path, {
    method,
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await res.text()
  let json = null
  try {
    json = JSON.parse(text)
  } catch {
    /* not JSON */
  }
  return { status: res.status, json, text }
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

/** Poll fn until it returns a truthy value or the time runs out. */
export async function waitFor(fn, ms = 15000, step = 250) {
  const end = Date.now() + ms
  for (;;) {
    const v = await fn()
    if (v) return v
    if (Date.now() > end) return null
    await sleep(step)
  }
}

export function readFile(p) {
  return fs.readFileSync(p, 'utf8')
}

/** Print the summary and exit non-zero when anything failed. */
export function done() {
  console.log(`\n${pass} passed, ${fail} failed`)
  for (const f of failures) console.log(`  FAILED: ${f}`)
  process.exit(fail > 0 ? 1 : 0)
}
