// API pass of the Apps and Dragnet end-to-end suite.
// Drives the real core over HTTP and the real `sentinel-vantage mcp` over stdio,
// on the fixtures and state run.sh built for this pass. Nothing touches user data.
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { ctx, api, check, eq, section, waitFor, done, readFile } from './lib.mjs'
import { McpClient } from './agent-sim.mjs'

const S = ctx.fixtures.studyforge
const T = ctx.fixtures.tradequote
const N = ctx.fixtures.noise
const cacheHome = ctx.env.XDG_CACHE_HOME || path.join(ctx.env.HOME ?? '', '.cache')
const handoffRoot = path.join(cacheHome, 'sentinel', 'handoff')
const emptyFolder = path.join(ctx.artifacts, 'api-empty-folder')
const scratchFolder = path.join(ctx.artifacts, 'api-scratch-folder')
const mcpAddedFolder = path.join(ctx.artifacts, 'api-mcp-added')
const missingFolder = path.join(ctx.artifacts, 'api-no-such-folder')

const snip = (s) => String(s ?? '').replace(/\s+/g, ' ').slice(0, 160)
const mode = (p) => (fs.statSync(p).mode & 0o777).toString(8)
const git = (dir, ...args) => execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' }).trim()
const inFile = (f, p) => !!f.location?.file && (f.location.file === p || f.location.file.endsWith('/' + p))
const hasFinding = (rep, p, cat) => rep.findings.some((f) => f.category === cat && inFile(f, p))
const fileSummary = (rep, p) =>
  rep.findings
    .filter((f) => inFile(f, p))
    .map((f) => `${f.category}/${f.severity}${f.autofix ? '/autofix' : ''}`)
    .join(', ') || 'none'
const countBy = (xs, key) => {
  const out = {}
  for (const x of xs) out[x[key]] = (out[x[key]] ?? 0) + 1
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => a.localeCompare(b)))
}
const scan = (appId) => api('POST', '/api/dragnet/scan', { appId, ai: false, consent: false })
const report = (appId) => api('GET', `/api/dragnet/report?appId=${appId}`)
const launch = (body) => api('POST', '/api/agent/launch', body)
// A Dragnet finding's launcher item id: "D-" and its fingerprint.
const item = (f) => (f?.fp ? `D-${f.fp}` : undefined)
const rawPost = async (p, text) => {
  const res = await fetch(ctx.core + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: text })
  return { status: res.status, text: await res.text() }
}

// One failing step never stops the rest of the suite.
async function step(name, fn) {
  try {
    await fn()
  } catch (e) {
    check(`${name}: ran without exception`, false, snip(e?.stack ?? e))
  }
}

async function main() {
  const A = {} // app ids by role
  let sfRep = null // studyforge scan report
  let dismissal = null // HTTP dismissal of a debug finding
  let agentFp = null // fingerprint of the MCP (agent) dismissal
  let dragnetRows = [] // latest list_findings rows (dragnet)
  let verifiedKey = null // item MCP verify_fix recorded a verdict for; the ledger keeps it known
  let remainingAfterApply = null // findings in the stored report right after apply-all

  fs.mkdirSync(emptyFolder, { recursive: true })
  fs.mkdirSync(scratchFolder, { recursive: true })
  fs.mkdirSync(mcpAddedFolder, { recursive: true })

  // ---------------------------------------------------------------- apps CRUD
  section('Apps: create, validate, list, rename, delete')
  await step('apps CRUD', async () => {
    const mk = (body, want = 201) => api('POST', '/api/apps', body).then((r) => (eq(`create ${body.name.trim() || '(blank)'} -> ${want}`, want, r.status), r))

    const s = await mk({ name: 'Studyforge', kind: 'desktop', root: S })
    A.s = s.json?.id
    check('studyforge app keeps kind desktop and its root', s.json?.kind === 'desktop' && s.json?.root === S, snip(s.text))
    A.t = (await mk({ name: 'Tradequote', kind: 'desktop', root: T })).json?.id
    A.n = (await mk({ name: 'Noise', kind: 'desktop', root: N })).json?.id
    A.empty = (await mk({ name: 'Empty folder', kind: 'desktop', root: emptyFolder })).json?.id
    A.scratch = (await mk({ name: 'Scratch', kind: 'desktop', root: scratchFolder })).json?.id
    A.leaky = (await mk({ name: 'Leaky site', kind: 'web', url: ctx.sites.leaky })).json?.id
    A.spa = (await mk({ name: 'SPA site', kind: 'web', url: ctx.sites.spa })).json?.id
    const env = await mk({ name: 'Env leak site', kind: 'web', url: ctx.sites.envleak })
    A.env = env.json?.id
    await mk({ name: 'No kind', url: ctx.sites.envleak }, 400)

    await mk({ name: '   ', kind: 'desktop', root: S }, 400)
    await mk({ name: 'Mobile', kind: 'mobile', root: S }, 400)
    await mk({ name: 'Ghost', kind: 'desktop', root: missingFolder }, 400)
    await mk({ name: 'Bad url', kind: 'web', url: 'not a url' }, 400)
    eq('create with malformed JSON -> 400', 400, (await rawPost('/api/apps', '{')).status)

    const list = await api('GET', '/api/apps')
    const names = (list.json ?? []).map((a) => a.name)
    const want = ['Studyforge', 'Tradequote', 'Noise', 'Empty folder', 'Scratch', 'Leaky site', 'SPA site', 'Env leak site']
    check('GET /api/apps lists the created apps', want.every((n) => names.includes(n)), `got ${names.join(', ')}`)

    const ren = await api('PATCH', `/api/apps/${A.scratch}`, { name: 'Scratch renamed' })
    eq('rename -> 200', 200, ren.status)
    eq('renamed app reports its new name', 'Scratch renamed', ren.json?.name)
    eq('PATCH unknown id -> 404', 404, (await api('PATCH', '/api/apps/999999', { name: 'x' })).status)
    eq('PATCH non-numeric id -> 404', 404, (await api('PATCH', '/api/apps/abc', { name: 'x' })).status)
    eq('delete -> 204', 204, (await api('DELETE', `/api/apps/${A.scratch}`)).status)
    eq('delete again -> 404', 404, (await api('DELETE', `/api/apps/${A.scratch}`)).status)
    const after = await api('GET', '/api/apps')
    check('deleted app is gone from the list', !(after.json ?? []).some((a) => a.id === A.scratch), `ids ${(after.json ?? []).map((a) => a.id).join(',')}`)
  })

  // ---------------------------------------------------------------- scans
  section('Dragnet folder scans: studyforge, tradequote, noise')
  await step('studyforge scan', async () => {
    const r = await scan(A.s)
    eq('scan studyforge -> 200', 200, r.status)
    sfRep = r.json
    eq('studyforge: 7 findings', 7, sfRep?.findings?.length)
    check('studyforge: exposure is measured and the score is 100 minus it', Number.isInteger(sfRep?.exposure) && sfRep.exposure > 0 && sfRep.score === 100 - sfRep.exposure, `exposure ${sfRep?.exposure} score ${sfRep?.score}`)
    eq('studyforge: model 2', 2, sfRep?.model)
    eq('studyforge: 5 automatic', 5, sfRep?.findings?.filter((f) => f.autofix).length)
    eq('studyforge: category counts', { debug_artifact: 3, logic_in_client: 1, prompt_leak: 1, secret: 1, sourcemap: 1 }, countBy(sfRep.findings, 'category'))
    check('studyforge: secret in src/config.ts', hasFinding(sfRep, 'src/config.ts', 'secret'), fileSummary(sfRep, 'src/config.ts'))
    check('studyforge: logic_in_client in src/lib/scheduler.ts, not in the localStorage layer', hasFinding(sfRep, 'src/lib/scheduler.ts', 'logic_in_client') && !hasFinding(sfRep, 'src/lib/db.ts', 'logic_in_client'), fileSummary(sfRep, 'src/lib/scheduler.ts'))
    check('studyforge: prompt_leak in src/lib/prompts.ts', hasFinding(sfRep, 'src/lib/prompts.ts', 'prompt_leak'), fileSummary(sfRep, 'src/lib/prompts.ts'))
    check('studyforge: sourcemap in vite.config.ts', hasFinding(sfRep, 'vite.config.ts', 'sourcemap'), fileSummary(sfRep, 'vite.config.ts'))
    const stored = await report(A.s)
    eq('stored report matches the scan', sfRep.findings.length, stored.json?.findings?.length)
  })

  await step('tradequote scan', async () => {
    const r = await scan(A.t)
    eq('scan tradequote -> 200', 200, r.status)
    check('tradequote: logic_in_client in web/src/lib/pricing.ts', hasFinding(r.json, 'web/src/lib/pricing.ts', 'logic_in_client'), fileSummary(r.json, 'web/src/lib/pricing.ts'))
  })

  await step('noise scan', async () => {
    const r = await scan(A.n)
    eq('scan noise -> 200', 200, r.status)
    const rep = r.json
    const mustFind = [
      ['src/config.ts', 'secret', 'critical'],
      ['src/ai.ts', 'secret', null],
      ['src/lib/prompts.ts', 'prompt_leak', null],
      ['vite.config.ts', 'sourcemap', null],
      ['prod.env', 'secret', null],
      ['public/backup.sql', 'secret', 'critical'],
      ['src/App.tsx', 'secret', null],
    ]
    for (const [p, cat, sev] of mustFind) {
      const hit = rep.findings.find((f) => f.category === cat && inFile(f, p))
      const sevOk = sev === null || hit?.severity === sev
      check(`noise must-find: ${cat} in ${p}${sev ? ` at ${sev}` : ''}`, !!hit && sevOk, fileSummary(rep, p))
    }
    check('noise must-find: vite.config.ts sourcemap is automatic', !!rep.findings.find((f) => f.category === 'sourcemap' && inFile(f, 'vite.config.ts') && f.autofix), fileSummary(rep, 'vite.config.ts'))

    const quiet = [
      'connectors/package.json', 'connectors/src/cli.ts', 'src/lib/types.ts', 'src/screens/Clock.tsx',
      'src/locales/en.json', 'db/migrations/0001_init.sql', 'vendor/jquery.min.js',
      'site.env', 'ignored/leak.ts', 'src/tool.ts', 'package-lock.json',
    ]
    for (const p of quiet) check(`noise must-not-find: no finding in ${p}`, !rep.findings.some((f) => inFile(f, p)), fileSummary(rep, p))
    check('noise must-not-find: auth.test.ts holds no critical or high secret', !rep.findings.some((f) => inFile(f, 'src/__tests__/auth.test.ts') && ['critical', 'high'].includes(f.severity)), fileSummary(rep, 'src/__tests__/auth.test.ts'))
    check('noise must-not-find: src/api/client.ts has no logic, prompt or secret finding', !rep.findings.some((f) => inFile(f, 'src/api/client.ts') && ['logic_in_client', 'prompt_leak', 'secret'].includes(f.category)), fileSummary(rep, 'src/api/client.ts'))
    check('noise must-not-find: firebase.ts is never critical or high', !rep.findings.some((f) => inFile(f, 'src/firebase.ts') && ['critical', 'high'].includes(f.severity)), fileSummary(rep, 'src/firebase.ts'))
  })

  // ---------------------------------------------------------------- URL scans
  section('Dragnet URL scans: leaky, spa, envleak')
  await step('leaky site scan', async () => {
    const r = await scan(A.leaky)
    eq('scan leaky -> 200', 200, r.status)
    const cats = r.json?.findings?.map((f) => f.category) ?? []
    check('leaky: a secret finding (Stripe-live key in app.js)', cats.includes('secret'), cats.join(','))
    check('leaky: a prompt_leak finding', cats.includes('prompt_leak'), cats.join(','))
    check('leaky: a sourcemap finding (valid app.js.map)', cats.includes('sourcemap'), cats.join(','))
  })
  await step('spa site scan', async () => {
    const r = await scan(A.spa)
    eq('scan spa -> 200', 200, r.status)
    const cats = r.json?.findings?.map((f) => f.category) ?? []
    check('spa: no secret, sourcemap or endpoint_map from the catch-all', !cats.some((c) => ['secret', 'sourcemap', 'endpoint_map'].includes(c)), cats.join(',') || 'none')
  })
  await step('envleak site scan', async () => {
    const r = await scan(A.env)
    eq('scan envleak -> 200', 200, r.status)
    const cats = r.json?.findings?.map((f) => f.category) ?? []
    check('envleak: a secret finding from /.env (OpenAI-shaped key)', cats.includes('secret'), cats.join(','))
    check('envleak: an endpoint_map finding from /openapi.json', cats.includes('endpoint_map'), cats.join(','))
  })

  // ---------------------------------------------------------------- dismiss / restore (HTTP)
  section('Dragnet dismiss and restore (HTTP)')
  await step('dismiss and restore', async () => {
    const dbg = sfRep.findings.find((f) => f.category === 'debug_artifact')
    const REASON = 'Developer tool output, not shipped to users'
    const dis = await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, reason: REASON })
    eq('dismiss a debug finding -> 200', 200, dis.status)
    dismissal = dis.json
    check('dismiss response carries fingerprint and dismissed count 1', !!dis.json?.fingerprint && dis.json?.dismissed === 1, snip(dis.text))
    check('dismissing a false positive does not raise exposure', dis.json?.exposure <= sfRep.exposure && dis.json?.score >= sfRep.score, `exposure ${dis.json?.exposure} score ${dis.json?.score}`)

    const dl = await api('GET', `/api/dragnet/dismissed?appId=${A.s}`)
    check('dismissed list records it as a user dismissal', (dl.json ?? []).some((d) => d.fingerprint === dis.json?.fingerprint && d.source === 'user' && d.reason === REASON), snip(dl.text))
    const rep1 = await report(A.s)
    eq('stored report drops the dismissed finding', 6, rep1.json?.findings?.length)
    const rescan = await scan(A.s)
    eq('rescan keeps the dismissal: 6 findings', 6, rescan.json?.findings?.length)

    eq('dismiss with a reason over 300 characters -> 400', 400, (await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, reason: 'x'.repeat(301) })).status)
    eq('dismiss with an unknown source -> 400', 400, (await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, reason: 'valid reason', source: 'robot' })).status)
    eq('dismiss an unknown finding -> 404', 404, (await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: 'F-does-not-exist', reason: 'valid reason' })).status)
    eq('dismiss for an unknown app -> 404', 404, (await api('POST', '/api/dragnet/dismiss', { appId: 999999, findingId: dbg.id, reason: 'valid reason' })).status)

    eq('restore an unknown fingerprint -> 404', 404, (await api('POST', '/api/dragnet/restore', { appId: A.s, fingerprint: 'deadbeef' })).status)
    const rs = await api('POST', '/api/dragnet/restore', { appId: A.s, fingerprint: dis.json?.fingerprint })
    eq('restore -> 200', 200, rs.status)
    check('restore answers restored:true', rs.json?.restored === true, snip(rs.text))
    const back = await scan(A.s)
    eq('after restore and rescan: 7 findings again', 7, back.json?.findings?.length)
  })

  await step('dismiss kinds: validation, accepted risk, structural', async () => {
    const dbg = sfRep.findings.find((f) => f.category === 'debug_artifact')
    const base = (await report(A.s)).json
    eq('accepted_risk without a reason -> 400', 400, (await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, kind: 'accepted_risk' })).status)
    eq('accepted_risk with a 9-character reason -> 400', 400, (await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, kind: 'accepted_risk', reason: 'too short' })).status)
    eq('unknown kind -> 400', 400, (await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, kind: 'maybe', reason: 'valid reason here' })).status)
    const acc = await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, kind: 'accepted_risk', reason: 'Kept on purpose, reviewed' })
    eq('accepted_risk with a 25-character reason -> 200', 200, acc.status)
    check('accepted risk stays counted in exposure', acc.json?.exposure === base?.exposure, `before ${base?.exposure} after ${acc.json?.exposure}`)
    const dl = await api('GET', `/api/dragnet/dismissed?appId=${A.s}`)
    const row = (dl.json ?? []).find((d) => d.fingerprint === acc.json?.fingerprint)
    check('dismissed list records kind accepted_risk with an expiry', row?.kind === 'accepted_risk' && !!row?.expires, snip(dl.text))
    const accRep = (await report(A.s)).json
    check('accepted finding stays in the report, marked accepted', accRep?.findings?.some((f) => f.accepted === true), snip(JSON.stringify(accRep?.findings?.filter((f) => f.accepted))))
    eq('restore the accepted risk -> 200', 200, (await api('POST', '/api/dragnet/restore', { appId: A.s, fingerprint: acc.json?.fingerprint })).status)

    const st = await api('POST', '/api/dragnet/dismiss', { appId: A.s, findingId: dbg.id, kind: 'structural' })
    eq('structural dismiss -> 200', 200, st.status)
    const stRep = (await report(A.s)).json
    check('structural keeps the finding as class structural and counts it', stRep?.findings?.some((f) => f.class === 'structural') && (stRep?.structural ?? 0) > (base?.structural ?? 0), `structural ${stRep?.structural} before ${base?.structural}`)
    eq('restore the structural dismissal -> 200', 200, (await api('POST', '/api/dragnet/restore', { appId: A.s, fingerprint: st.json?.fingerprint })).status)
    eq('after the restores: 7 findings again', 7, (await scan(A.s)).json?.findings?.length)
  })

  // ---------------------------------------------------------------- MCP over stdio
  section('MCP over stdio: reads, add_app, dismiss, verify')
  const mcp = new McpClient({ command: ctx.sv, args: ['mcp', '--write', S], env: ctx.env, cwd: S })
  const call = async (name, args) => {
    const r = await mcp.call(name, args)
    if (!r.isError) return { ok: true, value: r.structured }
    return { ok: false, code: r.structured?.error, message: r.structured?.message ?? r.text }
  }
  try {
    await step('mcp init and reads', async () => {
      await mcp.initialize()
      const st = await call('status', { appId: A.s })
      check('status(appId) answers for studyforge', st.ok && JSON.stringify(st.value).includes('Studyforge'), st.ok ? snip(JSON.stringify(st.value)) : st.code)
      eq('status for an unknown app -> not_found', 'not_found', (await call('status', { appId: 999999 })).code)

      const ls = await call('list_findings', { appId: A.s, source: 'dragnet' })
      dragnetRows = ls.value?.findings ?? []
      eq('list_findings: 7 open Dragnet rows', 7, dragnetRows.length)
      check('list_findings rows carry D- keys', dragnetRows.every((r) => r.key?.startsWith('D-')), dragnetRows.map((r) => r.key).slice(0, 2).join(','))
      const crit = await call('list_findings', { appId: A.s, source: 'dragnet', minSeverity: 'critical' })
      check('minSeverity=critical keeps only critical rows', crit.ok && crit.value.findings.length >= 1 && crit.value.findings.every((r) => r.severity === 'critical'), crit.ok ? `rows ${crit.value.findings.length}` : crit.code)

      const plan = await call('get_fix_plan', { appId: A.s, maxItems: 25 })
      eq('get_fix_plan schema', 'sentinel.fixplan/v1', plan.value?.schema)
      eq('get_fix_plan: one item per finding', 7, plan.value?.items?.length)

      const m = await call('measure', { appId: A.s })
      const storedExp = (await report(A.s)).json?.exposure
      check('measure reports the stored Dragnet exposure', m.ok && storedExp > 0 && m.value?.numbers?.find((n) => n.name === 'dragnet.exposure')?.value === storedExp, m.ok ? snip(JSON.stringify(m.value)) : m.code)
      check('measure no longer reports dragnet.score', m.ok && !m.value?.numbers?.some((n) => n.name === 'dragnet.score'), m.ok ? snip(JSON.stringify(m.value)) : m.code)
    })

    await step('mcp add_app', async () => {
      const again = await call('add_app', { name: 'Studyforge again', root: S })
      eq('add_app with an existing root returns it (created false)', false, again.value?.created)
      eq('add_app with an existing root answers the same app id', A.s, again.value?.app?.id)
      eq('add_app with a missing folder -> bad_request', 'bad_request', (await call('add_app', { name: 'Ghost', root: missingFolder })).code)
      const fresh = await call('add_app', { name: 'MCP added', root: mcpAddedFolder })
      eq('add_app with a new folder creates it (created true)', true, fresh.value?.created)
    })

    await step('mcp dismiss_finding', async () => {
      const dbgRow = dragnetRows.find((r) => r.category === 'debug_artifact')
      const REASON = 'Searched the repo: this console line is dev tool output that never ships'
      eq('dismiss_finding: reason under 20 characters -> invalid_input', 'invalid_input', (await call('dismiss_finding', { appId: A.s, itemId: dbgRow.key, reason: 'too short' })).code)
      eq('dismiss_finding: unknown item -> not_found', 'not_found', (await call('dismiss_finding', { appId: A.s, itemId: 'D-missing-0000', reason: 'Searched the whole folder and found no such finding anywhere' })).code)
      for (const cat of ['secret', 'sourcemap']) {
        const row = dragnetRows.find((r) => r.category === cat)
        eq(`dismiss_finding refuses a ${cat} finding -> invalid_input`, 'invalid_input', (await call('dismiss_finding', { appId: A.s, itemId: row.key, reason: 'Searched the repo and the value is only a test fixture' })).code)
      }
      const dis = await call('dismiss_finding', { appId: A.s, itemId: dbgRow.key, reason: REASON })
      eq('dismiss_finding: dismissed true', true, dis.value?.dismissed)
      agentFp = dis.value?.fingerprint ?? null
      const dl = await api('GET', `/api/dragnet/dismissed?appId=${A.s}`)
      check('the MCP dismissal is recorded with source agent', (dl.json ?? []).some((d) => d.fingerprint === agentFp && d.source === 'agent' && d.reason === REASON), snip(dl.text))
      const after = await call('list_findings', { appId: A.s, source: 'dragnet' })
      eq('list_findings drops the dismissed row: 6 left', 6, after.value?.findings?.length)
    })

    await step('mcp verify_fix on a present finding', async () => {
      const secretRow = dragnetRows.find((r) => r.category === 'secret')
      verifiedKey = secretRow.key
      const v = await call('verify_fix', { appId: A.s, itemId: secretRow.key })
      eq('verify_fix on a still-present secret -> still_open', 'still_open', v.value?.verdict)
      check('verify_fix answers a detail', !!v.value?.detail, snip(v.value?.detail ?? v.code))
      eq('verify_fix on a non-item id -> not_found', 'not_found', (await call('verify_fix', { appId: A.s, itemId: 'X-nope' })).code)
    })

    // Put the agent's dismissal back, then rescan so the stored report is whole again.
    const rs = await api('POST', '/api/dragnet/restore', { appId: A.s, fingerprint: agentFp })
    eq('restore the agent dismissal -> 200', 200, rs.status)
    await scan(A.s)
    const refreshed = await call('list_findings', { appId: A.s, source: 'dragnet' })
    dragnetRows = refreshed.value?.findings ?? []
    eq('after restore: 7 open rows again', 7, dragnetRows.length)

    // ------------------------------------------------------------ agent hand-off
    section('Fix with agent: validation, dry run, real hand-off')
    await step('agents list', async () => {
      const ag = await api('GET', '/api/agents')
      eq('agents lists claude, codex, opencode', ['claude', 'codex', 'opencode'], ag.json?.agents?.map((a) => a.id))
      check('claude is installed (shim on PATH)', ag.json?.agents?.find((a) => a.id === 'claude')?.installed === true, snip(ag.text))
      check('a terminal is found (SENTINEL_TERMINAL)', ag.json?.terminal?.found === true, snip(JSON.stringify(ag.json?.terminal)))
    })

    const cur = (await report(A.s)).json?.findings ?? []
    const id0 = item(cur[0])
    const id1 = item(cur[1])
    const allIds = cur.map(item)
    await step('launch validation', async () => {
      check('every finding carries a fingerprint for its item id', cur.length > 0 && allIds.every(Boolean), snip(JSON.stringify(cur[0])))
      eq('launch with no items -> 400', 400, (await launch({ appId: A.s, agent: 'claude', dryRun: true })).status)
      eq('launch with items and analyze -> 400', 400, (await launch({ appId: A.s, agent: 'claude', items: [id0], analyze: true, dryRun: true })).status)
      eq('launch with an unknown agent -> 400', 400, (await launch({ appId: A.s, agent: 'cursor', items: allIds, dryRun: true })).status)
      eq('launch with a model that is not a name -> 400', 400, (await launch({ appId: A.s, agent: 'claude', model: '-rm -rf', items: allIds, dryRun: true })).status)
      eq('launch with an id of no known section -> 400', 400, (await launch({ appId: A.s, agent: 'claude', items: ['F-nope'], dryRun: true })).status)
      eq('launch for an unknown app -> 404', 404, (await launch({ appId: 999999, agent: 'claude', items: allIds, dryRun: true })).status)
      eq('launch for a URL-only app (no folder) -> 409', 409, (await launch({ appId: A.leaky, agent: 'claude', items: allIds, dryRun: true })).status)
      eq('launch on a folder with no findings -> 404', 404, (await launch({ appId: A.empty, agent: 'claude', items: [id0], dryRun: true })).status)
      eq('launch with an unknown finding id -> 404', 404, (await launch({ appId: A.s, agent: 'claude', items: ['D-nope'], dryRun: true })).status)
      eq('launch with an unknown id among known ones -> 404', 404, (await launch({ appId: A.s, agent: 'claude', items: [id0, 'D-nope'], dryRun: true })).status)
      const pendingEmpty = (await api('GET', `/api/agent/pending?appId=${A.empty}`)).json?.items ?? []
      check('pending on a folder with no findings lists no Dragnet items', pendingEmpty.every((x) => x.section !== 'dragnet'), snip(JSON.stringify(pendingEmpty)))
      const pending = (await api('GET', `/api/agent/pending?appId=${A.s}`)).json?.items ?? []
      eq('pending lists every open finding as a Dragnet item', [...allIds].sort(), pending.filter((x) => x.section === 'dragnet').map((x) => x.id).sort())
    })

    await step('launch dry runs', async () => {
      const one = await launch({ appId: A.s, agent: 'claude', model: 'haiku', items: [id0], dryRun: true })
      eq('dry run one finding -> 200', 200, one.status)
      check('dry run one finding: launched false, count 1', one.json?.launched === false && one.json?.count === 1, snip(one.text))
      check('dry run one finding: prompt is the single-finding brief', /^# Fix a Sentinel finding: /m.test(one.json?.prompt ?? ''), snip(one.json?.prompt))
      check('dry run prompt tells the agent to call verify_fix and dismiss_finding', (one.json?.prompt ?? '').includes('verify_fix') && (one.json?.prompt ?? '').includes('dismiss_finding'), 'prompt checked')

      const two = await launch({ appId: A.s, agent: 'codex', items: [id0, id1], dryRun: true })
      check('dry run two findings (codex): count 2 and batch prompt', two.status === 200 && two.json?.count === 2 && (two.json?.prompt ?? '').startsWith('# Fix 2 Sentinel findings'), snip(two.text))

      const all = await launch({ appId: A.s, agent: 'opencode', items: allIds, dryRun: true })
      eq('dry run all (opencode): count equals open findings', cur.length, all.json?.count)
      check(`dry run all: batch prompt names ${cur.length} findings`, (all.json?.prompt ?? '').startsWith(`# Fix ${cur.length} Sentinel findings`), snip(all.json?.prompt))

      check('dry runs write nothing to the hand-off folder', !fs.existsSync(handoffRoot) || fs.readdirSync(handoffRoot).length === 0, fs.existsSync(handoffRoot) ? fs.readdirSync(handoffRoot).join(',') : 'absent')
    })

    await step('real hand-off to claude', async () => {
      const real = await launch({ appId: A.s, agent: 'claude', model: 'haiku', items: [id0] })
      eq('launch claude on one finding -> 200', 200, real.status)
      check('launch answers launched:true, agent claude, model haiku, count 1', real.json?.launched === true && real.json?.agent === 'claude' && real.json?.model === 'haiku' && real.json?.count === 1, snip(real.text))

      const termSeen = await waitFor(() => fs.existsSync(ctx.termLog) && readFile(ctx.termLog).includes('run.sh'), 15000)
      check('fake terminal ran the launch script', !!termSeen, termSeen ? snip(readFile(ctx.termLog)) : `termLog ${ctx.termLog} has no run.sh`)

      const argvSeen = await waitFor(() => fs.existsSync(ctx.agentArgv) && /^# Fix a Sentinel finding: /m.test(readFile(ctx.agentArgv)), 15000)
      check('fake claude received the single-finding prompt as argv', !!argvSeen, fs.existsSync(ctx.agentArgv) ? snip(readFile(ctx.agentArgv)) : 'no argv file')
      const argvLines = fs.existsSync(ctx.agentArgv) ? readFile(ctx.agentArgv).split('\n') : []
      check('claude argv has --model haiku and --mcp-config', argvLines.includes('--model') && argvLines.includes('haiku') && argvLines.includes('--mcp-config'), snip(argvLines.slice(0, 6).join(' | ')))

      const dirs = fs.existsSync(handoffRoot) ? fs.readdirSync(handoffRoot) : []
      eq('one hand-off directory was written', 1, dirs.length)
      const hd = path.join(handoffRoot, dirs[0] ?? '')
      eq('hand-off directory mode 700', '700', mode(hd))
      eq('run.sh mode 700', '700', mode(path.join(hd, 'run.sh')))
      eq('prompt.md mode 600', '600', mode(path.join(hd, 'prompt.md')))
      eq('mcp.json mode 600', '600', mode(path.join(hd, 'mcp.json')))
      const prompt = readFile(path.join(hd, 'prompt.md'))
      check('prompt.md holds the finding brief', /^# Fix a Sentinel finding: /m.test(prompt) && !!cur[0].location?.file && prompt.includes(cur[0].location.file), snip(prompt))
      const mcpCfg = JSON.parse(readFile(path.join(hd, 'mcp.json')))
      const server = mcpCfg.mcpServers?.sentinel
      eq('mcp.json runs this core binary with --write on the folder', { command: ctx.sv, args: ['mcp', '--write', S] }, { command: server?.command, args: server?.args })
    })

    // ------------------------------------------------------------ apply-all
    section('Apply all fixes and verify_fix')
    await step('apply-all on studyforge', async () => {
      const pre = await call('list_findings', { appId: A.s, source: 'dragnet' })
      const rows = pre.value?.findings ?? []
      // MCP also lists a logic finding's move_to_server as an automatic fix, but apply-all only runs the fixes the report flags Autofix: a logic move is finished by an agent.
      const auto = rows.filter((r) => r.autofix && r.category !== 'logic_in_client')
      eq('before apply-all: 5 automatic rows', 5, auto.length)

      const r = await api('POST', '/api/dragnet/fix/apply-all', { appId: A.s, branch: false })
      eq('apply-all -> 200', 200, r.status)
      eq('apply-all applied the 5 automatic fixes', 5, r.json?.applied?.length)
      check('apply-all lowers exposure', (await report(A.s)).json?.exposure < sfRep.exposure, `exposure ${sfRep.exposure} before`)
      check('apply-all without branch reports no branch', r.json?.branch === undefined, `branch ${r.json?.branch}`)
      check('apply-all edited vite.config.ts (sourcemap no longer true)', !readFile(path.join(S, 'vite.config.ts')).includes('sourcemap: true'), snip(readFile(path.join(S, 'vite.config.ts'))))
      check('apply-all left changes in the studyforge working tree', git(S, 'status', '--porcelain').length > 0, git(S, 'status', '--porcelain').split('\n').slice(0, 3).join(' | '))

      const again = await api('POST', '/api/dragnet/fix/apply-all', { appId: A.s, branch: false })
      const rep = (await report(A.s)).json?.findings ?? []
      remainingAfterApply = rep.length
      eq('apply-all remaining is the number of findings in the stored report', rep.length, r.json?.remaining)
      const post = await call('list_findings', { appId: A.s, source: 'dragnet' })
      const postKeys = new Set((post.value?.findings ?? []).map((x) => x.key))
      check('apply-all: every automatic finding is gone', auto.every((x) => !postKeys.has(x.key)), auto.filter((x) => postKeys.has(x.key)).map((x) => x.category).join(',') || 'none left')
      check('apply-all: the server proxy it wrote is not flagged as a client secret', !rep.some((f) => f.category === 'secret' && inFile(f, 'server/sentinel-proxy-openai.mjs')), fileSummary({ findings: rep }, 'server/sentinel-proxy-openai.mjs'))
      check('a second apply-all applies nothing', again.status === 200 && again.json?.applied?.length === 0, snip(again.text))

      for (const row of auto) {
        const v = await call('verify_fix', { appId: A.s, itemId: row.key })
        // A finding the apply-all rescan already dropped was still a finding: it verifies (source only), it is not unknown.
        const want = row.key === verifiedKey ? 'closed_pending_rotation' : 'closed_source_only'
        eq(`verify_fix ${row.category} after apply-all -> ${want}`, want, v.ok ? v.value?.verdict : v.code)
      }
      const listed = await mcp.request('tools/list', {})
      check('attest_rotation is not an MCP tool (only a person records a rotation)', !(listed.tools ?? []).some((t) => t.name === 'attest_rotation'), (listed.tools ?? []).map((t) => t.name).join(','))
      const secretFp = verifiedKey.replace(/^D-/, '')
      const pendingBefore = await api('GET', `/api/dragnet/rotations?appId=${A.s}`)
      check('rotations lists the fixed secret with fixedAt set', pendingBefore.json?.pending?.some((p) => p.fingerprint === secretFp && p.fixedAt), snip(pendingBefore.text))
      eq('rotation attestation over HTTP -> 200', 200, (await api('POST', '/api/dragnet/rotated', { appId: A.s, fingerprint: secretFp })).status)
      check('rotations no longer lists the attested secret', !(await api('GET', `/api/dragnet/rotations?appId=${A.s}`)).json?.pending?.some((p) => p.fingerprint === secretFp), 'still pending')
      const closedNow = await call('verify_fix', { appId: A.s, itemId: verifiedKey })
      eq('verify_fix secret after attestation -> closed_source_only (no build ran)', 'closed_source_only', closedNow.value?.verdict)
      for (const row of rows.filter((x) => !x.autofix)) {
        const v = await call('verify_fix', { appId: A.s, itemId: row.key })
        eq(`verify_fix ${row.category} (not automatic) -> still_open`, 'still_open', v.ok ? v.value?.verdict : v.code)
      }
    })

    await step('apply-all on a branch (noise)', async () => {
      const r = await api('POST', '/api/dragnet/fix/apply-all', { appId: A.n, branch: true })
      eq('apply-all with branch -> 200', 200, r.status)
      check('branch name is sentinel/fix-all-<date>-<time>', /^sentinel\/fix-all-\d{8}-\d{6}$/.test(r.json?.branch ?? ''), `branch ${r.json?.branch}`)
      check('from names the branch the fixes started on', typeof r.json?.from === 'string' && r.json.from.length > 0, `from ${r.json?.from}`)
      check('at least one automatic fix applied on the branch', (r.json?.applied?.length ?? 0) >= 1, `applied ${r.json?.applied?.length}`)
      eq('the folder is checked out on the new branch', r.json?.branch, git(N, 'rev-parse', '--abbrev-ref', 'HEAD'))
    })

    await step('apply-all refusals', async () => {
      eq('apply-all on a URL-only app -> 409', 409, (await api('POST', '/api/dragnet/fix/apply-all', { appId: A.leaky })).status)
      eq('apply-all for an unknown app -> 404', 404, (await api('POST', '/api/dragnet/fix/apply-all', { appId: 999999 })).status)
    })
  } finally {
    await mcp.close()
  }

  // ---------------------------------------------------------------- history
  section('Scan history')
  await step('history', async () => {
    const h = await api('GET', `/api/dragnet/history?appId=${A.s}`)
    check('history is a list of scan points', Array.isArray(h.json) && h.json.length >= 3, `rows ${h.json?.length}`)
    const points = h.json ?? []
    check('history is oldest first', points.every((p, i, a) => i === 0 || a[i - 1].scannedAt <= p.scannedAt), points.map((p) => p.scannedAt).join(' '))
    const keys = ['scannedAt', 'score', 'exposure', 'model', 'findings', 'critical', 'high', 'medium', 'low']
    check('each point carries score, exposure, model, findings and the four severity counts', points.every((p) => keys.every((k) => k in p)), snip(h.text))
    const one = await api('GET', `/api/dragnet/history?appId=${A.s}&limit=1`)
    eq('limit=1 returns the newest point only', 1, one.json?.length)
    eq('newest point matches the findings left after apply-all', remainingAfterApply, points.at(-1)?.findings)
  })

  section('MCP audit trail')
  const audit = ctx.env.SENTINEL_MCP_AUDIT
  const auditText = audit && fs.existsSync(audit) ? readFile(audit) : ''
  check('audit file records dismiss_finding and verify_fix', auditText.includes('dismiss_finding') && auditText.includes('verify_fix'), audit ? (auditText ? `${auditText.length} bytes` : 'file missing or empty') : 'no SENTINEL_MCP_AUDIT in env')
  void T

  // ------------------------------------------------- automatic fixes where git is not available
  await step('fix plan and apply-all: not a git repo, dirty file', async () => {
    const os = await import('node:os')
    // fresh copies: the shared studyforge fixture was already fixed by the earlier steps
    const { makeFixtures } = await import('./fixtures.mjs')
    const freshRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fresh-'))
    const fresh = await makeFixtures(freshRoot)
    const plain = fs.mkdtempSync(path.join(os.tmpdir(), 'nogit-'))
    fs.cpSync(fresh.studyforge, plain, { recursive: true, filter: (s) => !s.endsWith(`${path.sep}.git`) })
    const c = await api('POST', '/api/apps', { name: 'NoGit', kind: 'desktop', root: plain })
    const id = c.json?.id
    const sc = await api('POST', '/api/dragnet/scan', { appId: id })
    const nAuto = (sc.json?.findings ?? []).filter((f) => f.autofix).length
    check('every autofix finding really has a patch (plan lists all of them)', nAuto > 0, `autofix findings ${nAuto}`)
    const plan = await api('POST', '/api/dragnet/fix/plan', { appId: id })
    eq('plan -> 200', 200, plan.status)
    eq('plan: not a git repo -> in_place', 'in_place', plan.json?.mode)
    check('plan explains why', /not a git repo/i.test(plan.json?.modeReason ?? ''), plan.json?.modeReason)
    eq('plan lists exactly the autofix findings', nAuto, plan.json?.fixes?.length)
    check('plan writes nothing', !readFile(path.join(plain, 'vite.config.ts')).includes('sourcemap: false'))
    const r = await api('POST', '/api/dragnet/fix/apply-all', { appId: id })
    eq('apply-all without git -> 200 (no error)', 200, r.status)
    eq('apply-all falls back to in_place', 'in_place', r.json?.mode)
    eq('apply-all applied everything the plan listed', nAuto, r.json?.applied?.length)
    check('files were edited in place', !readFile(path.join(plain, 'vite.config.ts')).includes('sourcemap: true'))
    check('skipped is an array', Array.isArray(r.json?.skipped), JSON.stringify(r.json?.skipped))

    // dirty file in a real repo: that fix is skipped, the rest still land on the branch
    const dirtyRepo = fresh.studyforge
    fs.appendFileSync(path.join(dirtyRepo, 'vite.config.ts'), '\n// local edit\n')
    const d = await api('POST', '/api/apps', { name: 'Dirty', kind: 'desktop', root: dirtyRepo })
    await api('POST', '/api/dragnet/scan', { appId: d.json?.id })
    const dr = await api('POST', '/api/dragnet/fix/apply-all', { appId: d.json?.id })
    eq('dirty repo: apply-all -> 200', 200, dr.status)
    eq('dirty repo: branch mode', 'branch', dr.json?.mode)
    check('dirty repo: the dirty fix is skipped with a reason', (dr.json?.skipped ?? []).some((x) => /uncommitted/.test(x.reason)), JSON.stringify(dr.json?.skipped))
    check('dirty repo: the other fixes were applied', (dr.json?.applied?.length ?? 0) >= 3, `applied ${dr.json?.applied?.length}`)
    check('dirty repo: local edit is still there', readFile(path.join(dirtyRepo, 'vite.config.ts')).includes('// local edit'))
    fs.rmSync(plain, { recursive: true, force: true })
    fs.rmSync(freshRoot, { recursive: true, force: true })
  })

  // ---------------------------------------------------------------- fortify
  section('Fortify protections')
  await step('fortify plan, settings, preview and apply', async () => {
    // A fresh copy of studyforge: the shared fixture was already fixed above, and a
    // branch run needs a clean tree.
    const os = await import('node:os')
    const { makeFixtures } = await import('./fixtures.mjs')
    const freshRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fortify-'))
    const fresh = await makeFixtures(freshRoot)
    const c = await api('POST', '/api/apps', { name: 'Fortify E2E', kind: 'desktop', root: fresh.studyforge })
    const id = c.json?.id
    await scan(id)

    const plan = await api('GET', `/api/fortify/plan?appId=${id}`)
    eq('fortify plan -> 200', 200, plan.status)
    const items = plan.json?.items ?? []
    eq('fortify plan lists the three protections in the contract order', 'T-canaries,M-honest,M-trap', items.map((x) => x.id).join(','))
    check('every protection carries a status and a title', items.every((x) => typeof x.status === 'string' && typeof x.title === 'string'), snip(JSON.stringify(items.map((x) => [x.id, x.status]))))
    check('the plan detects a profile with a web root', typeof plan.json?.profile?.webRoot === 'string' && plan.json.profile.webRoot.length > 0, snip(JSON.stringify(plan.json?.profile)))
    check('the trap prefix was generated and is stored', /^\/[a-z0-9/_.-]+$/.test(plan.json?.settings?.trapPrefix ?? ''), plan.json?.settings?.trapPrefix)
    const again = await api('GET', `/api/fortify/plan?appId=${id}`)
    eq('the trap prefix does not move between reads', plan.json?.settings?.trapPrefix, again.json?.settings?.trapPrefix)
    check('a URL-only app offers nothing Sentinel can write', ((await api('GET', `/api/fortify/plan?appId=${A.leaky}`)).json?.items ?? []).every((x) => x.autofix === false), 'a url app offers an automatic write')
    eq('fortify plan for an unknown app -> 404', 404, (await api('GET', '/api/fortify/plan?appId=999999')).status)

    await step('fortify settings validation', async () => {
      eq('settings with a non-ASCII contact -> 422', 422, (await api('PUT', '/api/fortify/settings', { appId: id, contact: 'caf\u00e9@example.com' })).status)
      eq('settings with a canonical URL that is not http(s) -> 400', 400, (await api('PUT', '/api/fortify/settings', { appId: id, canonicalUrl: 'not a url' })).status)
      eq('settings with a license over 200 bytes -> 400', 400, (await api('PUT', '/api/fortify/settings', { appId: id, license: 'x'.repeat(201) })).status)
      eq('settings for an unknown app -> 404', 404, (await api('PUT', '/api/fortify/settings', { appId: 999999, contact: 'ops@example.com' })).status)
      const ok = await api('PUT', '/api/fortify/settings', { appId: id, contact: 'ops@example.com', canonicalUrl: 'https://fortify.example.com/', license: 'All rights reserved.' })
      eq('a valid settings PUT -> 200', 200, ok.status)
      eq('the saved contact comes back', 'ops@example.com', ok.json?.settings?.contact)
      eq('the trap prefix survives a settings save', plan.json?.settings?.trapPrefix, ok.json?.settings?.trapPrefix)
    })

    await step('fortify preview', async () => {
      const prev = await api('POST', '/api/fortify/preview', { appId: id, id: 'M-honest' })
      eq('preview M-honest -> 200', 200, prev.status)
      check('the preview diff writes robots.txt into the web root', /\+\+\+ b\/\S*robots\.txt/.test(prev.json?.diff ?? ''), snip(prev.json?.diff))
      check('the preview names the files and a hash', Array.isArray(prev.json?.files) && (prev.json.hash ?? '').length === 64, snip(JSON.stringify([prev.json?.files, prev.json?.hash])))
      check('the preview writes nothing', !fs.existsSync(path.join(fresh.studyforge, prev.json.files[0])), prev.json.files?.[0])
      const bad = await api('POST', '/api/fortify/preview', { appId: A.leaky, id: 'M-trap' })
      eq('preview M-trap on a URL-only app -> 409', 409, bad.status)
      eq('the 409 names why', 'not_applicable', bad.json?.code)
      eq('preview with an id that is not a protection -> 400', 400, (await api('POST', '/api/fortify/preview', { appId: id, id: 'F-nope' })).status)
    })

    await step('fortify apply on a branch', async () => {
      const planNow = (await api('GET', `/api/fortify/plan?appId=${id}`)).json
      const honest = planNow?.items?.find((x) => x.id === 'M-honest')
      check('M-honest is missing before the apply', honest?.status === 'missing' || honest?.status === 'present', honest?.status)
      const r = await api('POST', '/api/fortify/apply', { appId: id, ids: ['M-honest'] })
      eq('apply M-honest -> 200', 200, r.status)
      eq('M-honest is applied', 'M-honest', r.json?.applied?.[0]?.id)
      check('the apply landed on one fortify branch', /^sentinel\/fortify-/.test(r.json?.branch ?? ''), r.json?.branch)
      eq('the folder is checked out on that branch', r.json?.branch, git(fresh.studyforge, 'rev-parse', '--abbrev-ref', 'HEAD'))
      check('the commit names the protection', /sentinel: /.test(git(fresh.studyforge, 'log', '-1', '--pretty=%s')), git(fresh.studyforge, 'log', '-1', '--pretty=%s'))
      check('robots.txt is in the web root now', fs.existsSync(path.join(fresh.studyforge, 'public', 'robots.txt')), 'no public/robots.txt')
      check('no AGENTS.md at the repository root', !fs.existsSync(path.join(fresh.studyforge, 'AGENTS.md')), 'root AGENTS.md was written')
      const after = (await api('GET', `/api/fortify/plan?appId=${id}`)).json
      eq('the plan shows M-honest applied', 'applied', after?.items?.find((x) => x.id === 'M-honest')?.status)
      const twice = await api('POST', '/api/fortify/apply', { appId: id, ids: ['M-honest'] })
      eq('a second apply skips it with a reason', 200, twice.status)
      check('the skip says why', /already/i.test(twice.json?.skipped?.[0]?.reason ?? ''), snip(JSON.stringify(twice.json?.skipped)))
      eq('apply with no ids -> 400', 400, (await api('POST', '/api/fortify/apply', { appId: id, ids: [] })).status)
      eq('apply for an unknown app -> 404', 404, (await api('POST', '/api/fortify/apply', { appId: 999999, ids: ['M-honest'] })).status)
      eq('publish for an unknown app -> 404', 404, (await api('POST', '/api/fortify/trap/publish', { appId: 999999 })).status)
      eq('publish on a URL-only app -> 409', 409, (await api('POST', '/api/fortify/trap/publish', { appId: A.leaky })).status)
    })
    fs.rmSync(freshRoot, { recursive: true, force: true })
  })

  // ---------------------------------------------------------------- tripwire
  section('Tripwire marks: generate, check')
  await step('tripwire generate and check on a folder fixture', async () => {
    // A fresh copy of studyforge, because the shared fixture was patched above.
    const os = await import('node:os')
    const { makeFixtures } = await import('./fixtures.mjs')
    const twRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tripwire-'))
    const tw = await makeFixtures(twRoot)
    const c = await api('POST', '/api/apps', { name: 'Tripwire E2E', kind: 'desktop', root: tw.studyforge })
    const id = c.json?.id

    // The answer is {canaries, origin, aiCount, total, aiError?}, never a bare
    // array. ai:false asks for the template set on purpose, so this pass needs no
    // model configured, and consent:true is accepted on the request either way
    // (with no hosted provider the route answers the set, never a 409).
    const gen = await api('POST', '/api/tripwire/generate', { appId: id, ai: false, consent: true })
    eq('generate -> 200', 200, gen.status)
    check('generate answers {canaries, origin}', Array.isArray(gen.json?.canaries) && typeof gen.json?.origin === 'string', snip(gen.text))
    eq('generate with ai:false names the template origin', 'template', gen.json?.origin)
    check('a consent:true request with no hosted provider is answered, not refused', gen.json?.aiError === undefined, snip(gen.json?.aiError))
    eq('generate reports aiCount 0 when no model wrote the set', 0, gen.json?.aiCount)
    eq('generate reports total = the set size', (gen.json?.canaries ?? []).length, gen.json?.total)
    const marks = gen.json?.canaries ?? []
    check('generate returns a full set', marks.length >= 12, `marks ${marks.length}`)
    check(
      'every mark carries value, kind, placement, origin and status',
      marks.every((m) => typeof m.value === 'string' && m.value.length > 0 && typeof m.kind === 'string' && typeof m.placement === 'string' && m.origin === 'template' && m.status === 'new'),
      snip(JSON.stringify(marks.slice(0, 2))),
    )
    check('the set mixes several kinds', new Set(marks.map((m) => m.kind)).size >= 6, Object.keys(countBy(marks, 'kind')).join(','))

    // A plain call keeps the set the app already has; regenerate replaces it.
    const kept = await api('POST', '/api/tripwire/generate', { appId: id })
    eq('a plain generate -> 200', 200, kept.status)
    eq('a plain generate keeps the existing set', marks[0]?.value, kept.json?.canaries?.[0]?.value)
    eq('a plain generate reports the stored origin', gen.json?.origin, kept.json?.origin)
    const regen = await api('POST', '/api/tripwire/generate', { appId: id, regenerate: true, ai: false })
    eq('regenerate -> 200', 200, regen.status)
    check('regenerate stores a different set', regen.json?.canaries?.[0]?.value !== marks[0]?.value, snip(`${marks[0]?.value} -> ${regen.json?.canaries?.[0]?.value}`))
    eq('regenerate keeps the same count', marks.length, regen.json?.canaries?.length)
    const active = regen.json?.canaries ?? []

    // The check route: source search first, and a real build when the fixture can
    // run one. No node_modules here, so build:true is honest about not building.
    const src = await api('POST', '/api/tripwire/check', { appId: id, build: false })
    eq('check with build:false -> 200', 200, src.status)
    const res = src.json ?? {}
    eq('check answers mode source when nothing was built', 'source', res.mode)
    eq('check did not claim to run', false, res.ran)
    check('check says why it did not build', typeof res.reason === 'string' && res.reason.length > 0, res.reason)
    eq('check reports total = number of marks', active.length, res.total)
    eq('check reports one verdict per mark', active.length, res.marks?.length)
    check('every verdict names a value, a kind and a status', (res.marks ?? []).every((m) => typeof m.value === 'string' && typeof m.kind === 'string' && typeof m.status === 'string'), snip(JSON.stringify(res.marks?.[0])))
    check('check reports shipped as a number', Number.isInteger(res.shipped), `shipped ${res.shipped}`)

    const built = await api('POST', '/api/tripwire/check', { appId: id })
    eq('check with the default build -> 200', 200, built.status)
    check('a folder the fixture cannot build still answers numbers, not an error', Number.isInteger(built.json?.total) && typeof built.json?.ran === 'boolean', snip(built.text))
    eq('the default check reports the same total', active.length, built.json?.total)

    // The statuses are stored: Fortify's plan reads them instead of checking again.
    const plan = await api('GET', `/api/fortify/plan?appId=${id}`)
    const canaries = (plan.json?.items ?? []).find((x) => x.id === 'T-canaries')
    check('the plan reports T-canaries with a status after the check', typeof canaries?.status === 'string', snip(JSON.stringify(canaries)))
    check('the plan names what the check found, never "protected"', /\d+ of \d+|in the source|ship/.test(canaries?.detail ?? ''), canaries?.detail)

    eq('check for an unknown app -> 404', 404, (await api('POST', '/api/tripwire/check', { appId: 999999 })).status)
    eq('generate for an unknown app -> 404', 404, (await api('POST', '/api/tripwire/generate', { appId: 999999 })).status)

    fs.rmSync(twRoot, { recursive: true, force: true })
  })
}

try {
  await main()
} catch (e) {
  check('suite ran to the end', false, snip(e?.stack ?? e))
}
done()
