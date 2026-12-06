'use strict'
// analyze.js — per-session level timing from the SSE event log + manifest.
// Usage: node analyze.js out/human-eval
const fs = require('fs')
const path = require('path')

const dir = process.argv[2] || 'out/human-eval'
const events = fs
  .readFileSync(path.join(dir, 'events.jsonl'), 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((l) => JSON.parse(l))
const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'))
const summary = JSON.parse(fs.readFileSync(path.join(dir, 'summary.json'), 'utf8'))
const byId = new Map()
for (const ev of events) {
  if (!byId.has(ev.session)) byId.set(ev.session, [])
  byId.get(ev.session).push(ev)
}

function isAsset(p) {
  return /\.(js|mjs|css|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|map)$/i.test(p || '')
}

const rows = []
for (const rec of manifest.results) {
  const evs = (byId.get(rec.expectedId) || []).sort((a, b) => new Date(a.ts) - new Date(b.ts))
  const reqs = evs.filter((e) => e.kind === 'request')
  const first = reqs[0] ? new Date(reqs[0].ts).getTime() : null
  const reached = {}
  for (const e of reqs) {
    for (const k of [1, 2, 3]) {
      if (e.level >= k && !reached[k]) {
        reached[k] = {
          index: reqs.indexOf(e) + 1,
          at: Math.round(new Date(e.ts).getTime() - first),
          risk: e.risk,
          path: e.path,
        }
      }
    }
  }
  const pageReqs = reqs.filter((e) => !isAsset(e.path))
  let pageReached = {}
  for (const e of pageReqs) {
    for (const k of [1, 2, 3]) {
      if (e.level >= k && !pageReached[k]) pageReached[k] = pageReqs.indexOf(e) + 1
    }
  }
  const maxLevel = reqs.reduce((m, e) => Math.max(m, e.level), 0)
  const peak = reqs.reduce(
    (best, e) => (e.risk > best.risk ? { risk: e.risk, at: Math.round(new Date(e.ts).getTime() - first) } : best),
    { risk: -1, at: null },
  )
  const decoys = evs.filter((e) => e.kind === 'decoy_hit').length
  const tarpits = evs.filter((e) => e.kind === 'tarpit').length
  const v = (summary.verification || []).find((x) => x.index === rec.index) || {}
  rows.push({
    index: rec.index,
    flow: rec.flow,
    durationS: rec.durationS,
    requests: rec.requests,
    eventRequests: reqs.length,
    pageRequests: rec.pageRequests,
    assets: rec.assetRequests,
    maxLevel,
    peakRisk: peak.risk,
    peakAt: peak.at,
    l1: reached[1] || null,
    l2: reached[2] || null,
    l3: reached[3] || null,
    pageL1: pageReached[1] || null,
    pageL2: pageReached[2] || null,
    pageL3: pageReached[3] || null,
    finalRisk: v.risk != null ? v.risk : null,
    latencyMS: v.latency_ms != null ? v.latency_ms : null,
    adminLevel: v.level != null ? v.level : null,
    features: v.features || null,
    decoys,
    tarpits,
    errors: rec.errors && rec.errors.length ? rec.errors.length : 0,
  })
}

function pct(a, b) {
  return b ? ((100 * a) / b).toFixed(1) + '%' : '—'
}

const fp1 = rows.filter((r) => r.maxLevel >= 1)
const fp2 = rows.filter((r) => r.maxLevel >= 2)
const fp3 = rows.filter((r) => r.maxLevel >= 3)

console.log('## Per-session results\n')
console.log('| # | flow | s | requests | max | t(max) ms | L1 req@ms | L2 req@ms | L3 req@ms | peak risk | final risk | admin |')
console.log('|---|---|---:|---:|---:|---:|---|---|---|---:|---:|---:|')
for (const r of rows) {
  const f = (x) => (x ? `${x.index}@${x.at}` : '—')
  const tmax = r.l3 ? r.l3.at : r.l2 ? r.l2.at : r.l1 ? r.l1.at : '—'
  console.log(
    `| ${r.index} | ${r.flow} | ${r.durationS} | ${r.requests} | ${r.maxLevel} | ${tmax} | ${f(r.l1)} | ${f(r.l2)} | ${f(r.l3)} | ${r.peakRisk < 0 ? '—' : r.peakRisk.toFixed(3)} | ${r.finalRisk == null ? '—' : r.finalRisk.toFixed(3)} | ${r.adminLevel} |`,
  )
}

console.log('\n## False positives (simulated humans reaching each level)\n')
console.log('| scope | n | L1+ | L2+ | L3+ | FP rate L1 | FP rate L2 | FP rate L3 |')
console.log('|---|---:|---:|---:|---:|---:|---:|---:|')
const scopes = [['ALL', rows]]
const flows = [...new Set(rows.map((r) => r.flow))].sort()
for (const fl of flows) scopes.push([fl, rows.filter((r) => r.flow === fl)])
for (const [name, rs] of scopes) {
  const a = rs.filter((r) => r.maxLevel >= 1).length
  const b = rs.filter((r) => r.maxLevel >= 2).length
  const c = rs.filter((r) => r.maxLevel >= 3).length
  console.log(
    `| ${name} | ${rs.length} | ${a} | ${b} | ${c} | ${pct(a, rs.length)} | ${pct(b, rs.length)} | ${pct(c, rs.length)} |`,
  )
}

console.log('\n## Detection latency (first request -> level 1)\n')
for (const r of fp1) {
  console.log(
    `#${r.index} ${r.flow}: ${r.l1.at} ms after request 1 (request ${r.l1.index}), risk ${r.l1.risk.toFixed(3)}; admin latency_ms=${r.latencyMS == null ? '—' : r.latencyMS}`,
  )
}
if (!fp1.length) console.log('none: no simulated human was flagged.')

console.log('\n## Ladder actions observed\n')
const acted = rows.filter((r) => r.decoys || r.tarpits)
console.log(acted.length
  ? acted.map((r) => `#${r.index} ${r.flow}: decoy_hit=${r.decoys} tarpit=${r.tarpits}`).join('\n')
  : 'no decoy hits or tarpit responses were emitted')

console.log('\n## Unmatched / gaps\n')
const unmatched = rows.filter((r) => r.adminLevel == null)
console.log(unmatched.length ? unmatched.map((r) => `#${r.index} ${r.flow} no admin session`).join('\n') : 'every session matched an admin session')
const missingEvents = rows.filter((r) => r.eventRequests === 0 && r.requests > 0)
console.log(missingEvents.length ? 'sessions with requests but no request events: ' + missingEvents.map((r) => r.index).join(',') : 'every session had request events')
const mismatched = rows.filter((r) => r.eventRequests !== r.requests)
console.log(
  mismatched.length
    ? 'browser-vs-event request count mismatches: ' +
        mismatched.map((r) => `#${r.index} ${r.flow} browser=${r.requests} events=${r.eventRequests}`).join('; ')
    : 'browser request counts and SSE request events agree for every session',
)

fs.writeFileSync(
  path.join(dir, 'analysis.json'),
  JSON.stringify({ generatedAt: new Date().toISOString(), rows }, null, 2) + '\n',
)
