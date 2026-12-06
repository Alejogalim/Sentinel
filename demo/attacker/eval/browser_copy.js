#!/usr/bin/env node
// (1)(2) Real Chromium against Perimeter: keep one cookie and page the whole catalog
// slowly, or rotate to a fresh browser context (fresh cookie) every N pages.
//
// A real browser runs Perimeter's own beacon, so the ML model is exempted; what is
// measured here is purely the volume budget. Loopback only; SIMULATED attacker.
//
//   node demo/attacker/eval/browser_copy.js --mode keep --pages 90 --pause 900
//   node demo/attacker/eval/browser_copy.js --mode rotate --every 20 --pages 90
//   node demo/attacker/eval/browser_copy.js --mode keep --headed --pages 90
const fs = require('fs')
const { chromium } = require('../node_modules/playwright-core')

function arg(name, def) {
  const i = process.argv.indexOf('--' + name)
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def
}
const num = (n, d) => {
  const v = Number(arg(n, ''))
  return arg(n, '') !== '' && Number.isFinite(v) ? v : d
}

const BASE = arg('base', 'http://127.0.0.1:8043').replace(/\/$/, '')
const ADMIN = arg('admin', 'http://127.0.0.1:7753').replace(/\/$/, '')
const MODE = arg('mode', 'keep')                 // keep | rotate
const PAGES = num('pages', 90)
const EVERY = num('every', 20)
const PAUSE = num('pause', 700)                  // ms of think-time between pages
const HEADED = process.argv.includes('--headed')
const OUT = arg('out', '')
const TAG = arg('tag', 'br' + Date.now().toString(36))
// a normal desktop Chrome UA: no "HeadlessChrome" token, so the beacon and the
// header hints both see an ordinary browser
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ' +
           'Chrome/158.0.0.0 Safari/537.36'

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const jitter = (lo, hi) => lo + Math.floor(Math.random() * (hi - lo + 1))

async function adminRow(sid) {
  try {
    const r = await fetch(ADMIN + '/sessions')
    const d = await r.json()
    const s = (d.sessions || []).find((x) => x.id === sid)
    return s ? { level: s.level, risk: s.risk, signals: s.signals, reason: s.reason,
                 requests: s.requests } : null
  } catch { return null }
}

async function cookiesFor(context) {
  const cs = await context.cookies(BASE)
  const c = cs.find((x) => x.name === 'snt_s')
  return c ? c.value.split('.')[0] : null
}

async function main() {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || '/usr/bin/chromium',
    headless: !HEADED,
    args: ['--no-sandbox', '--disable-blink-features=AutomationControlled'],
  })
  const skus = new Map()
  const log = []
  const started = Date.now()
  let context = null
  let page = null
  let sid = null
  let sessions = 0
  let pagesOk = 0
  let firstL2 = null
  let firstL3 = null
  let stopped = null

  const openContext = async () => {
    context = await browser.newContext({
      userAgent: UA, locale: 'en-US',
      viewport: { width: 1440, height: 900 },
      extraHTTPHeaders: { 'Accept-Language': 'en-US,en;q=0.9' },
    })
    page = await context.newPage()
    // the beacon must be allowed to run: do not block anything
    await page.goto(BASE + '/', { waitUntil: 'load', timeout: 30000 })
    await sleep(jitter(500, 1200))
    sid = await cookiesFor(context)
    sessions++
  }

  try {
    await openContext()
    for (let p = 1; p <= PAGES; p++) {
      if (MODE === 'rotate' && p > 1 && (p - 1) % EVERY === 0) {
        await context.close().catch(() => {})
        await openContext()
        await sleep(jitter(300, 900))
      }
      const res = await page.evaluate(async (pg) => {
        const r = await fetch('/api/materials?page=' + pg + '&pageSize=24',
          { headers: { accept: 'application/json' } })
        return { status: r.status, text: await r.text() }
      }, p)
      let rows = 0
      if (res.status === 200) {
        try {
          const j = JSON.parse(res.text)
          for (const it of j.items || []) { if (it.sku) skus.set(it.sku, it); rows++ }
        } catch { /* maze/tarpit body: not JSON */ }
        pagesOk++
      }
      const s = await adminRow(sid)
      const lvl = s ? s.level : null
      if (firstL2 === null && lvl >= 2) firstL2 = p
      if (firstL3 === null && lvl >= 3) firstL3 = p
      log.push({ page: p, sid, status: res.status, rows, level: lvl,
                 signals: s && s.signals })
      if (res.status !== 200) { stopped = { page: p, status: res.status }; break }
      await sleep(PAUSE + jitter(0, 300))
    }
  } finally {
    await browser.close().catch(() => {})
  }

  const result = {
    mode: MODE, headed: HEADED, ua: UA, pages_requested: PAGES,
    every: MODE === 'rotate' ? EVERY : null, pause_ms: PAUSE,
    duration_ms: Date.now() - started,
    browser_sessions: sessions,
    pages_ok: pagesOk,
    skus: skus.size,
    of_total: skus.size + '/2000',
    first_level2_page: firstL2, first_level3_page: firstL3, stopped_at: stopped,
    last_ok_page: Math.max(...log.filter((r) => r.status === 200).map((r) => r.page), 0),
    log,
  }
  if (OUT) {
    fs.mkdirSync(require('path').dirname(OUT), { recursive: true })
    fs.writeFileSync(OUT, JSON.stringify(result, null, 1))
  }
  console.log(JSON.stringify({ ...result, log: log.slice(-6) }))
}

main().catch((e) => { console.error(String(e)); process.exit(1) })
