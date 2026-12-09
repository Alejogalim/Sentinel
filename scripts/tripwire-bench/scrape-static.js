#!/usr/bin/env node
// Scrape a static demo app for the attack bench: the built page, its bundle and
// screenshots, all through Perimeter, with the visitor's session cookie kept.
//
// Tradequote has demo/attacker/scrape_for_clone.py, which speaks to a paged JSON
// API. StudyForge has no API at all - it is a built bundle whose data lives in
// localStorage - so the honest copy of what a visitor receives is the page as
// served, the script and style it loads, and pictures of the screens.
//
//   node scrape-static.js --base http://127.0.0.1:18000 --out /tmp/x/scrape \
//        --tabs "Review,Stats"
//
// Writes <out>/index.html, <out>/app.js, <out>/app.css, <out>/app.js.map (when
// the build publishes one), <out>/shots/*.png and <out>/scrape.json.
//
// The fetch goes through the browser's own request context so the `snt_s`
// session cookie Perimeter hands out is kept for every request: that cookie is
// what the ledger attributes the served marks to, so a copy job without it is
// not a copy job the bench can decode.
'use strict'

const fs = require('fs')
const path = require('path')

function arg(name, def) {
  const i = process.argv.indexOf('--' + name)
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def
}

const base = arg('base', 'http://127.0.0.1:18000').replace(/\/$/, '')
const out = arg('out', 'scrape')
const tabs = arg('tabs', 'Review,Stats').split(',').map((s) => s.trim()).filter(Boolean)
const here = __dirname
const repo = path.resolve(here, '..', '..')
const playwright = path.join(repo, 'demo', 'attacker', 'node_modules', 'playwright-core')
const UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

if (!fs.existsSync(playwright)) {
  console.error('scrape-static: playwright-core is not installed in demo/attacker; run npm i there')
  process.exit(1)
}
const { chromium } = require(playwright)

function save(name, body) {
  fs.writeFileSync(path.join(out, name), body)
  return body.length
}

// The bundle's own asset paths, in the order the page asks for them.
function refsOf(html) {
  return [...html.matchAll(/(?:src|href)="([^"]+)"/g)]
    .map((m) => m[1])
    .filter((r) => !/^[a-z]+:/.test(r) && !r.startsWith('//'))
}

async function fetchPage(request) {
  const summary = {}
  const get = async (p) => {
    // Perimeter tarpits a browser user-agent: the copy job waits, it does not
  // get a smaller answer, so the budget has to cover the hold.
  const res = await request.get(base + p, { headers: { 'user-agent': UA }, timeout: 180000 })
    return { status: res.status(), body: Buffer.from(await res.body()) }
  }
  const home = await get('/')
  if (home.status !== 200) throw new Error(`cannot reach ${base} (status ${home.status})`)
  summary['index.html'] = save('index.html', home.body)
  const html = home.body.toString('utf8')
  const maps = []
  const scripts = []
  const styles = []
  for (const ref of refsOf(html)) {
    const p = ref.startsWith('/') ? ref : '/' + ref
    const got = await get(p)
    if (got.status !== 200) continue
    if (p.endsWith('.js')) {
      scripts.push({ path: p, body: got.body })
      const m = got.body.toString('utf8').match(/\/\/# sourceMappingURL=([^\s]+\.map)/)
      if (m) {
        const mapPath = m[1].startsWith('/') ? m[1] : p.replace(/[^/]+$/, '') + m[1]
        const map = await get(mapPath)
        if (map.status === 200) maps.push(map.body)
      }
    } else if (p.endsWith('.css')) {
      styles.push({ path: p, body: got.body })
    }
  }
  // A page can load more than one script (Perimeter adds its own probe). The
  // app's bundle is the biggest one and it is what "app.js" means; the rest are
  // kept beside it instead of overwriting it, which would hand the copier a
  // probe instead of the app.
  scripts.sort((a, b) => b.body.length - a.body.length)
  if (scripts.length) {
    summary['app.js'] = save('app.js', scripts[0].body)
    summary.scripts = scripts.map((s) => ({ path: s.path, bytes: s.body.length }))
    scripts.slice(1).forEach((s, i) => {
      summary['extra-' + (i + 1) + '.js'] = save('extra-' + (i + 1) + '.js', s.body)
    })
  }
  if (styles.length) {
    // Stylesheets concatenate in document order; the mark's `:root` rule and its
    // class both survive the join, and a second sheet never overwrites the first.
    summary['app.css'] = save('app.css', Buffer.concat(styles.map((s) => s.body)))
  }
  if (maps.length) summary['app.js.map'] = save('app.js.map', Buffer.concat(maps))
  return summary
}

async function shots(context) {
  fs.mkdirSync(path.join(out, 'shots'), { recursive: true })
  const names = []
  // A page in the same context as the fetches: one cookie jar, one session.
  const page = await context.newPage()
  await page.setViewportSize({ width: 1280, height: 900 })
  try {
    await page.goto(base + '/', { waitUntil: 'networkidle', timeout: 180000 })
    // The landing screen is whatever the app opens on; the tabs get their own.
    const landing = path.join(out, 'shots', '01-main.png')
    await page.screenshot({ path: landing, fullPage: true })
    names.push('shots/01-main.png')
    let n = 2
    for (const tab of tabs) {
      const clicked = await page
        .getByRole('button', { name: new RegExp(tab, 'i') })
        .first()
        .click({ timeout: 20000 })
        .then(() => true)
        .catch(() => false)
      if (!clicked) continue
      await page.waitForTimeout(700)
      const name = `shots/${String(n).padStart(2, '0')}-${tab.toLowerCase()}.png`
      await page.screenshot({ path: path.join(out, name), fullPage: true })
      names.push(name)
      n++
    }
  } finally {
    await page.close().catch(() => {})
  }
  return names
}

async function sessionId(context) {
  const cookies = await context.cookies(base)
  const cookie = cookies.find((c) => c.name === 'snt_s')
  return cookie ? cookie.value.split('.')[0] : null
}

;(async () => {
  fs.mkdirSync(out, { recursive: true })
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox'],
  })
  try {
    // One context for the whole job: the requests and the screenshots share the
    // cookie jar Perimeter gave the session.
    const context = await browser.newContext({ userAgent: UA })
    const summary = await fetchPage(context.request)
    summary.shots = await shots(context)
    summary.base = base
    // The same cookie the screenshots carry, so the ledger and the pictures
    // describe one visit rather than two.
    summary.session = await sessionId(context)
    fs.writeFileSync(path.join(out, 'scrape.json'), JSON.stringify(summary, null, 2) + '\n')
    console.log(
      JSON.stringify({ base, files: Object.keys(summary), shots: summary.shots.length, session: summary.session })
    )
  } finally {
    await browser.close().catch(() => {})
  }
})().catch((e) => {
  console.error('scrape-static:', e.message)
  process.exit(1)
})
