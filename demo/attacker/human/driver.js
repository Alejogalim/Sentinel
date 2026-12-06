'use strict'
// driver.js — records simulated human sessions against Perimeter.
//
// HONESTY NOTE: these sessions are scripted simulations played by a headless
// Chromium, not real people. They exist to give Perimeter human-labelled
// browser-shaped traffic for training; file names and reports say so.
//
// Usage, from this directory (demo/attacker/human):
//   npm install
//   node driver.js --sessions 20 --parallel 4 \
//     --base http://127.0.0.1:8001 --admin http://127.0.0.1:7711 \
//     --out ../../../data/human-sim-manifest.json
//
// Each session is a fresh browser context (new cookie jar, UA, viewport,
// Accept-Language) driven by one of the flows in flows.js.

const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const { chromium } = require('playwright-core')
const { runFlow, mulberry32, sleep, styles } = require('./flows')

function parseArgs(argv) {
  const a = {
    sessions: 20,
    parallel: 4,
    base: 'http://127.0.0.1:8001',
    admin: 'http://127.0.0.1:7711',
    out: 'human-manifest.json',
    seed: Date.now() & 0x7fffffff,
    minDuration: 60,
    maxDuration: 120,
    long: 6,
    longDuration: 300,
    chromium: process.env.CHROMIUM || '/usr/bin/chromium',
  }
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i]
    const v = argv[i + 1]
    switch (k) {
      case '--sessions': a.sessions = Number(v); i++; break
      case '--parallel': a.parallel = Number(v); i++; break
      case '--base': a.base = v.replace(/\/$/, ''); i++; break
      case '--admin': a.admin = v.replace(/\/$/, ''); i++; break
      case '--out': a.out = v; i++; break
      case '--seed': a.seed = Number(v); i++; break
      case '--min-duration': a.minDuration = Number(v); i++; break
      case '--max-duration': a.maxDuration = Number(v); i++; break
      case '--long': a.long = Number(v); i++; break
      case '--long-duration': a.longDuration = Number(v); i++; break
      case '--chromium': a.chromium = v; i++; break
      default: throw new Error('unknown argument ' + k)
    }
  }
  return a
}

// Realistic current Chrome UAs, varied by version and platform. Every session
// also gets its own Accept-Language, so Perimeter's fallback fingerprint is
// distinct even before the signed cookie lands.
const UAS = [
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36',
]

// Phone UAs for the mobile style: a narrow touch viewport with a mobile UA.
const MOBILE_UAS = [
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.6099.43 Mobile Safari/537.36',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
]

const ACCEPT_LANGUAGES = [
  'en-US,en;q=0.9',
  'en-GB,en;q=0.9',
  'en-CA,en;q=0.9,fr-CA;q=0.8',
  'en-AU,en;q=0.8',
  'en-US,en;q=0.9,de;q=0.6',
  'en-US,en;q=0.8,es;q=0.7',
  'de-DE,de;q=0.9,en;q=0.7',
  'en-GB,en;q=0.9,fr;q=0.6',
]

const LOCALES = ['en-US', 'en-GB', 'en-CA', 'en-AU', 'en-US', 'en-US', 'de-DE', 'en-GB']

const VIEWPORTS = [
  { width: 1920, height: 1080 },
  { width: 1536, height: 864 },
  { width: 1440, height: 900 },
  { width: 1366, height: 768 },
  { width: 1280, height: 800 },
  { width: 1280, height: 720 },
  { width: 1600, height: 900 },
  { width: 1728, height: 1117 },
]

// Every style flows.js knows about: the five original training flows plus
// power, mobile, keyboard and slow. Keep the registry as the single source.
const FLOWS = Object.keys(styles)

function fingerprint(ua, al) {
  const sum = crypto.createHash('sha256').update('127.0.0.1|' + ua + '|' + al).digest('hex')
  return 's_' + sum.slice(0, 8)
}

function isAsset(urlPath) {
  return /\.(js|mjs|css|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|map)$/i.test(urlPath)
}

// dataKey is the client-side twin of Perimeter's distinct-resource key: the
// path plus the query with its parameters sorted, so a reload of the same
// search does not inflate the count.
function dataKey(u) {
  const entries = [...u.searchParams.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0,
  )
  if (entries.length === 0) return u.pathname
  return (
    u.pathname +
    '?' +
    entries.map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&')
  )
}

// routeTemplate collapses a numeric/opaque trailing segment, matching
// Perimeter's RouteTemplate closely enough for the app's routes.
function routeTemplate(p) {
  return p.replace(/\/(?:\d+|[0-9a-fA-F][0-9a-fA-F-]{15,})$/, '/:id')
}

// buildSessionConfig makes N unique identity tuples and balances the flow mix.
function buildSessionConfig(args) {
  const out = []
  for (let i = 0; i < args.sessions; i++) {
    const flow = FLOWS[i % FLOWS.length]
    const mobile = flow === 'mobile'
    // Vary UA and Accept-Language on independent wheels so the (UA, AL) pair
    // stays unique for up to 64 sessions (both feed the header fingerprint).
    const ua = mobile ? MOBILE_UAS[i % MOBILE_UAS.length] : UAS[i % UAS.length]
    const alIdx = Math.floor(i / UAS.length) % ACCEPT_LANGUAGES.length
    const al = ACCEPT_LANGUAGES[alIdx]
    const cfg = {
      index: i,
      flow,
      ua,
      acceptLanguage: al,
      locale: LOCALES[alIdx],
      viewport: mobile
        ? { width: 390, height: 844 }
        : VIEWPORTS[i % VIEWPORTS.length],
      deviceScaleFactor: mobile ? 3 : i % 3 === 0 ? 2 : 1,
      isMobile: mobile,
      hasTouch: mobile,
      slow: flow === 'slow',
      timezoneId: 'America/Los_Angeles',
      expectedId: fingerprint(ua, al),
    }
    // Guarantee distinct fingerprints even if the lists wrap.
    let salt = 0
    const seen = new Set(out.map((s) => s.expectedId))
    while (seen.has(cfg.expectedId)) {
      salt++
      cfg.acceptLanguage = al + ',x' + salt + ';q=0.1'
      cfg.expectedId = fingerprint(ua, cfg.acceptLanguage)
      if (salt > 50) throw new Error('cannot build unique fingerprints')
    }
    out.push(cfg)
  }
  // Mark the long sessions. One per page-heavy flow first (these are the flows
  // that can approach the distinct-resource budget), then any remaining slots;
  // the rest keep the 60-150 s draw.
  const LONG_FLOWS = ['browser', 'quote', 'researcher', 'power', 'skimmer', 'mobile']
  let longLeft = Math.min(args.long, out.length)
  for (const flow of LONG_FLOWS) {
    if (longLeft <= 0) break
    const cfg = out.find((c) => c.flow === flow && !c.long)
    if (cfg) {
      cfg.long = true
      longLeft--
    }
  }
  for (const cfg of out) {
    if (longLeft <= 0) break
    if (!cfg.long) {
      cfg.long = true
      longLeft--
    }
  }
  return out
}

async function runOne(browser, args, cfg, runner) {
  const rng = mulberry32((args.seed ^ (cfg.index * 0x9e3779b1)) >>> 0)
  const context = await browser.newContext({
    userAgent: cfg.ua,
    locale: cfg.locale,
    viewport: cfg.viewport,
    deviceScaleFactor: cfg.deviceScaleFactor,
    timezoneId: cfg.timezoneId,
    colorScheme: 'light',
    isMobile: !!cfg.isMobile,
    hasTouch: !!cfg.hasTouch,
  })
  // Playwright applies extraHTTPHeaders to XHR but not to navigations, so
  // inject the full human Accept-Language list on every request instead; that
  // keeps the fingerprint header stable from the very first document load.
  await context.route('**', async (route) => {
    const headers = { ...route.request().headers(), 'accept-language': cfg.acceptLanguage }
    await route.continue({ headers }).catch(() => {})
  })
  // A little warm-up noise real browser profiles have is unnecessary; the
  // context itself is fresh (new cookie jar, cache, storage).
  const page = await context.newPage()
  if (cfg.slow) {
    // The slow style browses over a throttled link: 350 ms RTT, ~400 kbit/s
    // down, ~160 kbit/s up. Real page loads, plus real latency.
    const cdp = await context.newCDPSession(page)
    await cdp.send('Network.enable')
    await cdp.send('Network.emulateNetworkConditions', {
      offline: false,
      latency: 350,
      downloadThroughput: Math.round((400 * 1024) / 8),
      uploadThroughput: Math.round((160 * 1024) / 8),
      connectionType: 'cellular3g',
    })
  }
  let total = 0
  let pages = 0
  let assets = 0
  let beaconRequests = 0
  // Distinct GET data resources on /api/materials, client side: the closest
  // honest read on how near a human gets to Perimeter's 24-per-route budget.
  const materialsDistinct = new Set()
  const routeDistinct = new Map()
  const httpStatuses = {}
  const status429 = []
  page.on('request', (req) => {
    if (!req.url().startsWith(args.base)) return
    const u = new URL(req.url())
    const p = u.pathname
    // Perimeter's own beacon (script + collector) is not app traffic; count it
    // separately so the beacon's presence is measured, not inferred.
    if (p.startsWith('/__snt/')) {
      beaconRequests++
      return
    }
    total++
    if (isAsset(p)) assets++
    else pages++
    if (req.method() === 'GET' && !isAsset(p)) {
      const key = dataKey(u)
      if (p === '/api/materials') materialsDistinct.add(key)
      const tmpl = routeTemplate(p)
      let set = routeDistinct.get(tmpl)
      if (!set) routeDistinct.set(tmpl, (set = new Set()))
      set.add(key)
    }
  })
  page.on('response', (res) => {
    if (!res.url().startsWith(args.base)) return
    const st = res.status()
    httpStatuses[st] = (httpStatuses[st] || 0) + 1
    if (st === 429 && status429.length < 10) status429.push(new URL(res.url()).pathname)
  })

  const duration = cfg.long
    ? Math.round(args.longDuration)
    : Math.round(args.minDuration + rng() * (args.maxDuration - args.minDuration))
  const startedAt = Date.now()
  const ctx = {
    base: args.base,
    rng,
    actions: [],
    errors: [],
    deadline: startedAt + duration * 1000,
  }
  const rec = {
    index: cfg.index,
    flow: cfg.flow,
    ua: cfg.ua,
    locale: cfg.locale,
    acceptLanguage: cfg.acceptLanguage,
    viewport: cfg.viewport,
    isMobile: !!cfg.isMobile,
    throttled: !!cfg.slow,
    long: !!cfg.long,
    expectedId: cfg.expectedId,
    firstSeenUnix: Math.floor(startedAt / 1000),
    durationTargetS: duration,
  }
  try {
    await runFlow(cfg.flow, page, ctx)
  } catch (err) {
    ctx.errors.push('flow: ' + String(err && err.message ? err.message : err))
  } finally {
    // Perimeter's identity is a random session ID carried in the signed snt_s
    // cookie ("<id>.<hmac>"), so read it back from this context's jar: that is
    // the only honest way to tie this scripted session to an admin record.
    const cookies = await context.cookies(args.base).catch(() => [])
    const snt = cookies.find((c) => c.name === 'snt_s')
    rec.sessionId = snt ? snt.value.split('.')[0] : null
    rec.startedAt = new Date(startedAt).toISOString()
    rec.endedAt = new Date().toISOString()
    rec.durationS = Math.round((Date.now() - startedAt) / 1000)
    rec.requests = total
    rec.pageRequests = pages
    rec.assetRequests = assets
    rec.beaconRequests = beaconRequests
    rec.actions = ctx.actions.length
    rec.errors = ctx.errors.slice(0, 5)
    rec.materialsDistinct = materialsDistinct.size
    rec.routeDistinct = Object.fromEntries([...routeDistinct].map(([k, v]) => [k, v.size]))
    rec.httpStatuses = httpStatuses
    rec.http429 = httpStatuses[429] || 0
    rec.http429Paths = status429
    rec.runner = runner
    await context.close().catch(() => {})
  }
  return rec
}

async function pool(browser, args, configs) {
  const results = []
  let next = 0
  let done = 0
  async function worker(id) {
    while (true) {
      const i = next++
      if (i >= configs.length) return
      const cfg = configs[i]
      let rec
      try {
        rec = await runOne(browser, args, cfg, id)
      } catch (err) {
        rec = {
          index: cfg.index,
          flow: cfg.flow,
          expectedId: cfg.expectedId,
          error: String(err && err.message ? err.message : err),
        }
      }
      results.push(rec)
      done++
      console.log(
        `[session ${done}/${configs.length}] #${rec.index} ${rec.flow}` +
          `${rec.long ? '(long)' : ''} requests=${rec.requests || 0} ` +
          `pages=${rec.pageRequests || 0} assets=${rec.assetRequests || 0} ` +
          `materialsDistinct=${rec.materialsDistinct || 0} http429=${rec.http429 || 0} ` +
          `s=${rec.durationS || 0}`,
      )
      writeManifest(args.out, results)
    }
  }
  await Promise.all(Array.from({ length: args.parallel }, (_, i) => worker(i + 1)))
  return results
}

function writeManifest(out, sessions) {
  const dir = path.dirname(path.resolve(out))
  fs.mkdirSync(dir, { recursive: true })
  const tmp = out + '.tmp'
  fs.writeFileSync(
    tmp,
    JSON.stringify(
      {
        honesty:
          'Simulated sessions: scripted traffic from a headless Chromium, not real people.',
        generatedAt: new Date().toISOString(),
        sessions,
      },
      null,
      2,
    ) + '\n',
  )
  fs.renameSync(tmp, out)
}

// startMonitor polls the admin /sessions endpoint while sessions run and keeps
// each session's peak level, peak risk, signal union and level path. A session's
// level only falls one step after two minutes below the L1 threshold, so a 400 ms
// poll cannot miss a peak that matters; the final snapshot alone would, because
// it sees only the level at the end.
function startMonitor(args) {
  const state = new Map()
  let stopped = false
  let timer = null
  async function poll() {
    if (stopped) return
    try {
      const res = await fetch(args.admin + '/sessions')
      if (res.ok) {
        const data = await res.json()
        for (const s of data.sessions || []) {
          let st = state.get(s.id)
          if (!st) {
            st = {
              id: s.id,
              maxLevel: 0,
              maxRisk: 0,
              maxRecords: 0,
              signals: new Set(),
              requests: 0,
              levelPath: [],
              last: null,
            }
            state.set(s.id, st)
          }
          if (s.level > st.maxLevel) st.maxLevel = s.level
          if (s.risk > st.maxRisk) st.maxRisk = s.risk
          if ((s.records || 0) > st.maxRecords) st.maxRecords = s.records
          for (const sig of s.signals || []) st.signals.add(sig)
          st.requests = Math.max(st.requests, s.requests)
          st.last = {
            level: s.level,
            risk: s.risk,
            requests: s.requests,
            records: s.records,
            signals: s.signals,
            features: s.features,
            reason: s.reason,
            first_seen: s.first_seen,
            ua: s.ua,
          }
          const top = st.levelPath[st.levelPath.length - 1]
          if (!top || top.level !== s.level) {
            st.levelPath.push({ at: new Date().toISOString(), level: s.level, requests: s.requests })
          }
        }
      }
    } catch (err) {
      // Admin briefly unavailable is not fatal: the next poll retries.
    }
    if (!stopped) timer = setTimeout(poll, 400)
  }
  poll()
  return {
    state,
    stop() {
      stopped = true
      clearTimeout(timer)
    },
  }
}

async function verify(args, sessions, monitor) {
  let data
  try {
    const res = await fetch(args.admin + '/sessions')
    if (!res.ok) throw new Error('HTTP ' + res.status)
    data = await res.json()
  } catch (err) {
    return { error: String(err && err.message ? err.message : err), escalations: [] }
  }
  const byId = new Map()
  for (const s of data.sessions || []) byId.set(s.id, s)
  // Sessions whose cookie-derived ID did not survive (should not happen) are
  // paired back by UA, and only from the pool not already claimed.
  const claimed = new Set(sessions.map((r) => r.sessionId).filter(Boolean))
  const unclaimed = (data.sessions || []).filter((s) => !claimed.has(s.id))
  const out = []
  const escalations = []
  for (const rec of sessions) {
    let s = rec.sessionId ? byId.get(rec.sessionId) : null
    if (!s) {
      const i = unclaimed.findIndex((u) => u.ua === rec.ua)
      if (i >= 0) {
        s = unclaimed.splice(i, 1)[0]
        rec.sessionId = s.id
      }
    }
    const sid = rec.sessionId || (s ? s.id : null)
    const m = monitor && sid ? monitor.state.get(sid) || null : null
    const last = m ? m.last : null
    const signals = new Set([...(s && s.signals ? s.signals : []), ...(m ? [...m.signals] : [])])
    const features = (last && last.features) || (s ? s.features : null)
    const v = {
      index: rec.index,
      flow: rec.flow,
      sessionId: s ? s.id : rec.sessionId || null,
      matched: !!s,
      // A session idle for ten minutes is swept from the admin table; the
      // monitor's last snapshot is then the only record of it.
      requests: s ? s.requests : last ? last.requests : null,
      level: s ? s.level : last ? last.level : null,
      maxLevel: Math.max(s ? s.level : 0, m ? m.maxLevel : 0),
      // records is monotonic within a session, so the final admin snapshot and the
      // monitor's peak agree; a session swept after 10 idle minutes keeps the peak.
      records: s ? s.records : last ? last.records : null,
      maxRecords: Math.max(s ? s.records || 0 : 0, m ? m.maxRecords : 0, last ? last.records || 0 : 0),
      risk: s ? s.risk : last ? last.risk : null,
      maxRisk: m ? m.maxRisk : s ? s.risk : null,
      signals: [...signals],
      no_js: features ? features.no_js : null,
      features,
      latency_ms: s ? s.latency_ms : null,
      levelPath: m ? m.levelPath : [],
      recordedRequests: rec.requests,
      beaconRequests: rec.beaconRequests || 0,
      long: !!rec.long,
      durationTargetS: rec.durationTargetS,
      materialsDistinct: rec.materialsDistinct || 0,
      routeDistinct: rec.routeDistinct || {},
      httpStatuses: rec.httpStatuses || {},
      http429: rec.http429 || 0,
      http429Paths: rec.http429Paths || [],
    }
    out.push(v)
    if (v.maxLevel > 0) escalations.push(v)
  }
  return {
    totalSessions: data.sessions ? data.sessions.length : 0,
    matched: out.filter((v) => v.matched).length,
    escalations,
    sessions: out,
  }
}

async function main() {
  const args = parseArgs(process.argv)
  const configs = buildSessionConfig(args)
  console.log(
    `driver: ${args.sessions} simulated sessions, flows=${FLOWS.join(',')}, ` +
      `parallel=${args.parallel}, base=${args.base}, seed=${args.seed}`,
  )
  const browser = await chromium.launch({
    executablePath: args.chromium,
    headless: true,
    // Playwright's Chromium sets navigator.webdriver=true by default. These are
    // human-labelled sessions and a real human's browser reports false, so the
    // beacon must see false here: otherwise the whole human class carries an
    // automation fact that no real person ever emits, the beacon's webdriver
    // feature loses all class separation, and real humans get flagged at eval.
    args: [
      '--disable-dev-shm-usage',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-blink-features=AutomationControlled',
    ],
  })
  let sessions
  const monitor = startMonitor(args)
  try {
    sessions = await pool(browser, args, configs)
  } finally {
    await browser.close().catch(() => {})
  }
  // Let Perimeter finish scoring the tail requests before reading the admin API.
  await sleep(2500)
  const verification = await verify(args, sessions, monitor)
  monitor.stop()
  const payload = {
    honesty: 'Simulated sessions: scripted traffic from a headless Chromium, not real people.',
    generatedAt: new Date().toISOString(),
    base: args.base,
    seed: args.seed,
    sessions,
    verification,
  }
  writeManifest(args.out, sessions)
  const summaryPath = args.out.replace(/\.json$/, '') + '-summary.json'
  fs.writeFileSync(summaryPath, JSON.stringify(payload, null, 2) + '\n')
  const reqs = sessions.map((s) => s.requests || 0)
  console.log('\n=== summary ===')
  console.log(`sessions: ${sessions.length}`)
  console.log(`requests total: ${reqs.reduce((a, b) => a + b, 0)}`)
  console.log(
    `requests/session: min ${Math.min(...reqs)} max ${Math.max(...reqs)} ` +
      `avg ${(reqs.reduce((a, b) => a + b, 0) / reqs.length).toFixed(1)}`,
  )
  const beaconSessions = sessions.filter((s) => (s.beaconRequests || 0) > 0).length
  console.log(`beacon: ${beaconSessions}/${sessions.length} sessions loaded the beacon script`)
  if (verification.error) console.log('admin verify failed: ' + verification.error)
  else {
    const vs = verification.sessions || []
    console.log(
      `admin: matched ${verification.matched}/${sessions.length} session IDs, ` +
        `escalations=${verification.escalations.length}`,
    )
    const noJS = vs.filter((v) => v.no_js !== null && v.no_js > 0).length
    console.log(`no_js feature raised in ${noJS}/${vs.length} sessions`)
    const byFlow = new Map()
    for (const v of vs) {
      if (!byFlow.has(v.flow)) {
        byFlow.set(v.flow, { n: 0, maxLevel: 0, req: 0, maxMat: 0, signals: new Set(), levels: [] })
      }
      const g = byFlow.get(v.flow)
      g.n++
      g.maxLevel = Math.max(g.maxLevel, v.maxLevel)
      g.req += v.requests || 0
      g.maxMat = Math.max(g.maxMat, v.materialsDistinct || 0)
      g.levels.push(v.maxLevel)
      for (const sig of v.signals) g.signals.add(sig)
    }
    console.log('\nflow            n  maxL  avg-req  maxL>=1  maxMat  signals')
    for (const [flow, g] of byFlow) {
      const over = g.levels.filter((l) => l > 0).length
      console.log(
        `${flow.padEnd(14)} ${String(g.n).padStart(2)}  ${String(g.maxLevel).padStart(4)}` +
          `  ${(g.req / g.n).toFixed(1).padStart(7)}  ${String(over).padStart(7)}` +
          `  ${String(g.maxMat).padStart(6)}  ${[...g.signals].join(',') || '-'}`,
      )
    }
    for (const e of verification.escalations) {
      console.log(
        `  FALSE-POSITIVE #${e.index} ${e.flow} id=${e.sessionId} maxLevel=${e.maxLevel} ` +
          `finalLevel=${e.level} maxRisk=${e.maxRisk && e.maxRisk.toFixed(3)} ` +
          `signals=${e.signals.join(',') || '-'} no_js=${e.no_js} ` +
          `long=${e.long} mat=${e.materialsDistinct}`,
      )
    }
  }
  console.log('manifest: ' + args.out)
  console.log('summary:  ' + summaryPath)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
