'use strict'
// human_eval.js — pass test / false-positive eval for the TRAINED Perimeter model.
//
// HONESTY NOTE: every "human" session here is a scripted simulation played by a
// real headless Chromium, not a real person. Four flow styles are new and were
// NOT part of the training captures: power (0.5-2 s between actions), mobile
// (390x844 touch viewport), keyboard (focus+Enter), slow (CDP-throttled link).
//
// It drives sessions through Perimeter, subscribes to the admin SSE feed, and
// records every request event so each session's request-index to level 1/2/3
// is measured, not guessed. Nothing here tunes the model.
//
// Usage (from this directory):
//   node human_eval.js --sessions 24 --parallel 4 --long 6 \
//     --base http://127.0.0.1:8004 --admin http://127.0.0.1:7714 \
//     --out out/human-eval --seed 20261206

const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const { chromium } = require('../human/node_modules/playwright-core')
const { runFlow, mulberry32, sleep } = require('../human/flows')

let gatewayFails = 0
let gatewayDead = false

function parseArgs(argv) {
  const a = {
    sessions: 24,
    parallel: 4,
    long: 6,
    base: 'http://127.0.0.1:8004',
    admin: 'http://127.0.0.1:7714',
    out: 'out/human-eval',
    seed: 20261206,
    minDuration: 60,
    maxDuration: 120,
    longDuration: 300,
    chromium: process.env.CHROMIUM || '/usr/bin/chromium',
    smoke: false,
  }
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i]
    const v = argv[i + 1]
    switch (k) {
      case '--sessions': a.sessions = Number(v); i++; break
      case '--parallel': a.parallel = Number(v); i++; break
      case '--long': a.long = Number(v); i++; break
      case '--base': a.base = v.replace(/\/$/, ''); i++; break
      case '--admin': a.admin = v.replace(/\/$/, ''); i++; break
      case '--out': a.out = v; i++; break
      case '--seed': a.seed = Number(v); i++; break
      case '--min-duration': a.minDuration = Number(v); i++; break
      case '--max-duration': a.maxDuration = Number(v); i++; break
      case '--long-duration': a.longDuration = Number(v); i++; break
      case '--chromium': a.chromium = v; i++; break
      case '--flow': a.smokeFlow = v; i++; break
      case '--smoke': a.smoke = true; break
      default: throw new Error('unknown argument ' + k)
    }
  }
  return a
}

const MOBILE_UAS = [
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.6099.43 Mobile Safari/537.36',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
]

const DESKTOP_UAS = [
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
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

const DESKTOP_VIEWPORTS = [
  { width: 1920, height: 1080 },
  { width: 1536, height: 864 },
  { width: 1440, height: 900 },
  { width: 1366, height: 768 },
  { width: 1280, height: 800 },
  { width: 1280, height: 720 },
]

const ALL_FLOWS = [
  'browser', 'quote', 'skimmer', 'returner', 'researcher',
  'power', 'mobile', 'slow', 'keyboard',
]

function fingerprint(ua, al) {
  const sum = crypto.createHash('sha256').update('127.0.0.1|' + ua + '|' + al).digest('hex')
  return 's_' + sum.slice(0, 8)
}

function isAsset(urlPath) {
  return /\.(js|mjs|css|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|map)$/i.test(urlPath)
}

// buildPlan lays out long sessions first (so a 4-way pool makes its makespan
// early) and balances every flow across both long and short groups.
function buildPlan(args) {
  const rng = mulberry32(args.seed >>> 0)
  const longFlows = ['power', 'mobile', 'slow', 'keyboard', 'quote', 'browser']
  const plan = []
  const used = new Set()

  function make(i, flow, durationS) {
    const mobile = flow === 'mobile'
    const uaPool = mobile ? MOBILE_UAS : DESKTOP_UAS
    let ua = uaPool[i % uaPool.length]
    const alBase = ACCEPT_LANGUAGES[Math.floor(i / uaPool.length) % ACCEPT_LANGUAGES.length]
    let al = alBase
    let expectedId = fingerprint(ua, al)
    let salt = 0
    while (used.has(expectedId)) {
      salt++
      al = alBase + ',x' + salt + ';q=0.1'
      expectedId = fingerprint(ua, al)
      if (salt > 50) throw new Error('cannot build unique fingerprints')
    }
    used.add(expectedId)
    const locale = LOCALES[Math.floor(i / uaPool.length) % LOCALES.length]
    const viewport = mobile ? { width: 390, height: 844 } : DESKTOP_VIEWPORTS[i % DESKTOP_VIEWPORTS.length]
    return {
      index: plan.length,
      flow,
      ua,
      acceptLanguage: al,
      locale,
      viewport,
      deviceScaleFactor: mobile ? 3 : i % 3 === 0 ? 2 : 1,
      isMobile: mobile,
      hasTouch: mobile,
      timezoneId: 'America/Los_Angeles',
      expectedId,
      durationS,
      slow: flow === 'slow',
    }
  }

  if (args.smoke) return [make(0, args.smokeFlow || 'browser', args.minDuration)]

  const nLong = Math.min(args.long, args.sessions)
  for (let i = 0; i < nLong; i++) {
    plan.push(make(i, longFlows[i % longFlows.length], args.longDuration))
  }
  for (let i = nLong; i < args.sessions; i++) {
    const flow = ALL_FLOWS[(i - nLong) % ALL_FLOWS.length]
    const d = Math.round(args.minDuration + rng() * (args.maxDuration - args.minDuration))
    plan.push(make(i, flow, d))
  }
  return plan
}

// --- SSE recorder -----------------------------------------------------------

function startRecorder(admin, outPath) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true })
  const stream = fs.createWriteStream(outPath, { flags: 'w' })
  const events = []
  let stopped = false
  let controller = null
  let markReady
  const ready = new Promise((resolve) => { markReady = resolve })

  async function loop() {
    while (!stopped) {
      controller = new AbortController()
      try {
        const res = await fetch(admin + '/events', {
          signal: controller.signal,
          headers: { Accept: 'text/event-stream' },
        })
        if (!res.ok || !res.body) throw new Error('HTTP ' + res.status)
        markReady()
        const decoder = new TextDecoder()
        let buf = ''
        for await (const chunk of res.body) {
          buf += decoder.decode(chunk, { stream: true })
          let cut
          while ((cut = buf.indexOf('\n\n')) >= 0) {
            const block = buf.slice(0, cut)
            buf = buf.slice(cut + 2)
            for (const line of block.split('\n')) {
              if (!line.startsWith('data: ')) continue
              try {
                const ev = JSON.parse(line.slice(6))
                events.push(ev)
                stream.write(JSON.stringify(ev) + '\n')
              } catch (_) { /* ignore malformed */ }
            }
          }
        }
      } catch (err) {
        if (!stopped) await sleep(250)
      }
    }
  }

  loop()
  return {
    events,
    ready,
    async stop() {
      stopped = true
      if (controller) controller.abort()
      await new Promise((r) => stream.end(r))
    },
  }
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
    isMobile: cfg.isMobile,
    hasTouch: cfg.hasTouch,
  })
  await context.route('**', async (route) => {
    const headers = { ...route.request().headers(), 'accept-language': cfg.acceptLanguage }
    await route.continue({ headers }).catch(() => {})
  })
  const page = await context.newPage()

  if (cfg.slow) {
    // Throttled link: 350 ms RTT, ~400 kbit/s down, ~160 kbit/s up.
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
  page.on('request', (req) => {
    if (!req.url().startsWith(args.base)) return
    total++
    const p = new URL(req.url()).pathname
    if (isAsset(p)) assets++
    else pages++
  })

  const startedAt = Date.now()
  const ctx = {
    base: args.base,
    rng,
    actions: [],
    errors: [],
    deadline: startedAt + cfg.durationS * 1000,
  }
  const rec = {
    index: cfg.index,
    flow: cfg.flow,
    ua: cfg.ua,
    locale: cfg.locale,
    acceptLanguage: cfg.acceptLanguage,
    viewport: cfg.viewport,
    expectedId: cfg.expectedId,
    plannedDurationS: cfg.durationS,
    firstSeenUnix: Math.floor(startedAt / 1000),
  }
  try {
    await runFlow(cfg.flow, page, ctx)
  } catch (err) {
    ctx.errors.push('flow: ' + String(err && err.message ? err.message : err))
  } finally {
    rec.startedAt = new Date(startedAt).toISOString()
    rec.endedAt = new Date().toISOString()
    rec.durationS = Math.round((Date.now() - startedAt) / 1000)
    rec.requests = total
    rec.pageRequests = pages
    rec.assetRequests = assets
    rec.actions = ctx.actions.length
    rec.errors = ctx.errors.slice(0, 5)
    rec.runner = runner
    await context.close().catch(() => {})
  }
  return rec
}

function writeJSON(p, v) {
  fs.mkdirSync(path.dirname(path.resolve(p)), { recursive: true })
  const tmp = p + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(v, null, 2) + '\n')
  fs.renameSync(tmp, p)
}

async function verify(args, sessions) {
  try {
    const res = await fetch(args.admin + '/sessions')
    if (!res.ok) throw new Error('HTTP ' + res.status)
    const data = await res.json()
    const byId = new Map((data.sessions || []).map((s) => [s.id, s]))
    return sessions.map((rec) => {
      const s = byId.get(rec.expectedId)
      return {
        index: rec.index,
        flow: rec.flow,
        expectedId: rec.expectedId,
        matched: !!s,
        requests: s ? s.requests : null,
        level: s ? s.level : null,
        risk: s ? s.risk : null,
        latency_ms: s ? s.latency_ms : null,
        features: s ? s.features : null,
        recordedRequests: rec.requests,
      }
    })
  } catch (err) {
    return { error: String(err && err.message ? err.message : err) }
  }
}

async function main() {
  const args = parseArgs(process.argv)
  const plan = buildPlan(args)
  fs.mkdirSync(args.out, { recursive: true })
  const eventsPath = path.join(args.out, 'events.jsonl')
  const manifestPath = path.join(args.out, 'manifest.json')
  console.log(
    `human_eval: ${plan.length} simulated sessions, long=${args.long}, ` +
      `parallel=${args.parallel}, base=${args.base}, seed=${args.seed}`,
  )

  const recorder = startRecorder(args.admin, eventsPath)
  await recorder.ready

  const browser = await chromium.launch({
    executablePath: args.chromium,
    headless: true,
    args: ['--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check'],
  })
  const watchdog = setInterval(async () => {
    try {
      const r = await fetch(args.admin + '/healthz', { signal: AbortSignal.timeout(2000) })
      if (!r.ok) throw new Error('HTTP ' + r.status)
      gatewayFails = 0
    } catch (_) {
      gatewayFails++
      if (gatewayFails >= 3 && !gatewayDead) {
        gatewayDead = true
        console.error('watchdog: Perimeter admin unreachable 3 checks in a row; stopping the run')
      }
    }
  }, 5000)
  const results = []
  let next = 0
  let done = 0
  async function worker(id) {
    while (true) {
      if (gatewayDead) return
      const i = next++
      if (i >= plan.length) return
      const cfg = plan[i]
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
        `[session ${done}/${plan.length}] #${rec.index} ${rec.flow} ` +
          `planned=${cfg.durationS}s actual=${rec.durationS || 0}s ` +
          `requests=${rec.requests || 0} pages=${rec.pageRequests || 0} assets=${rec.assetRequests || 0}`,
      )
      writeJSON(manifestPath, {
        honesty: 'Simulated sessions: scripted traffic from a headless Chromium, not real people. Four styles are new and were not in training.',
        generatedAt: new Date().toISOString(),
        base: args.base,
        seed: args.seed,
        sessions: plan,
        results: results.sort((a, b) => a.index - b.index),
      })
    }
  }
  try {
    await Promise.all(Array.from({ length: args.parallel }, (_, i) => worker(i + 1)))
  } finally {
    clearInterval(watchdog)
    await browser.close().catch(() => {})
  }

  await sleep(2000) // let the last events land
  await recorder.stop()
  if (gatewayDead) {
    console.error('ABORTED: Perimeter died mid-run; this run is not a valid pass test.')
    process.exitCode = 2
    return
  }
  const verification = await verify(args, results.sort((a, b) => a.index - b.index))
  const summary = {
    honesty: 'Simulated sessions, not real people.',
    generatedAt: new Date().toISOString(),
    seed: args.seed,
    base: args.base,
    sessions: results.sort((a, b) => a.index - b.index),
    verification,
    events: recorder.events.length,
  }
  writeJSON(path.join(args.out, 'summary.json'), summary)
  console.log(`events recorded: ${recorder.events.length}`)
  console.log('summary: ' + path.join(args.out, 'summary.json'))
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
