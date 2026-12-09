// UI pass: drives the real sentinel-vantage core (served SPA) with headless Chromium.
// Covers Apps (add, scan, tiles, review, remove) and Dragnet (scan, filter, rows,
// dismiss/restore, fix-all, agent hand-off, per-finding agent dialog, URL-only apps).
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { ctx, api, check, eq, section, done } from './lib.mjs'

const pw = await import(`${ctx.playwright}/index.js`)
const chromium = pw.chromium ?? pw.default.chromium
const ART = ctx.artifacts
mkdirSync(ART, { recursive: true })

const PLAIN = {
  secret: 'A secret key is readable by anyone who opens your app',
  logic_in_client: 'Your business rules ship inside the app',
  sourcemap: 'Your original source code ships with the app',
  endpoint_map: 'Your API routes are listed in the shipped code',
  prompt_leak: 'Your AI prompt ships with the app',
  debug_artifact: 'Debug output was left in production code',
}
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 }
const DISMISS_REASON = 'Kept on purpose, reviewed' // exactly 25 chars
const SCAN_MS = 90000 // a scan walks a whole fixture folder; every other wait is 15 s
const TOAST_MS = 30000 // fix-all and agent-driven toasts follow real work, not a click
// 404s the SPA legitimately gets before the first scan, plus the favicon. The plan
// route is here for a core that predates Fortify: the panel then renders nothing,
// and step 11 is what fails loudly if that core is the one under test.
// /api/maze/bundle answers 404 until the app's first approved bundle.
const NOT_FOUND_OK = new Set(['/api/dragnet/report', '/api/dragnet/history', '/api/fortify/plan', '/api/maze/bundle', '/favicon.ico'])
// A core whose /api/tripwire/check route has not landed answers 404 there. Tripwire
// disables the button with a reason on that answer, so the request is tolerated and
// step 12 fails loudly instead of the whole run tripping on the network log.
const CHECK_ROUTE = '/api/tripwire/check'

const ids = {} // app name -> id
const pageErrors = []
const consoleErrors = []
const badRequests = []
const expectedRejections = [] // 4xx from POST /api/apps for the bad folder path (product answers correctly)
const allowRejections = { on: false, statuses: new Set() }
const termLines = () => (existsSync(ctx.termLog) ? readFileSync(ctx.termLog, 'utf8').split('\n').filter(Boolean).length : 0)
const git = (dir, ...args) => execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8' }).trim()

let page
const until = async (fn, ms = 15000, step = 250) => {
  const end = Date.now() + ms
  let last = false
  while (Date.now() < end) {
    try {
      last = await fn()
      if (last) return last
    } catch {
      last = false
    }
    await new Promise((r) => setTimeout(r, step))
  }
  return last
}
const visible = (loc) => loc.first().isVisible().catch(() => false)
const seeText = (re, ms = 15000) =>
  page.getByText(re).first().waitFor({ state: 'visible', timeout: ms }).then(() => true, () => false)
const shot = (name) => page.screenshot({ path: `${ART}/ui-${name}.png` }).catch(() => {})
const blurActive = () => page.evaluate(() => document.activeElement && document.activeElement.blur())
const heroExposure = async () => {
  const big = await page.getByRole('region', { name: 'Exposure' }).getByText(/^\d{1,3}$/).first().innerText({ timeout: 3000 }).catch(() => '')
  return big ? Number(big) : null
}
const reportOf = async (name) => {
  const r = await api('GET', `/api/dragnet/report?appId=${ids[name]}`)
  return r.status === 200 ? r.json : null
}
const openList = () => page.getByRole('list', { name: 'Open findings', exact: true })
const rowsLoc = () => openList().locator('li')
const rowsText = async () => (await rowsLoc().allInnerTexts()).join('\n')
const card = (name) =>
  page.getByText(name, { exact: true }).first().locator(`xpath=ancestor::div[.//button[@aria-label="Remove ${name}"]][1]`)
const dismissedToggle = () => page.locator('#dismissed-toggle')
async function setDismissedOpen(open) {
  if ((await dismissedToggle().getAttribute('aria-expanded')) !== String(open)) await dismissedToggle().click()
}
const basename = (p) => String(p ?? '').split('/').pop()

// Scan requests are awaited on the wire, so a step never polls for a scan that has not started.
async function scanWait(trigger, label) {
  const resp = page
    .waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/dragnet/scan', { timeout: SCAN_MS })
    .catch((e) => e)
  await trigger()
  const r = await resp
  if (r instanceof Error) return check(`${label}: scan request answered`, false, r.message.split('\n')[0])
  check(`${label}: scan request answered`, r.status() < 300, `status=${r.status()}`)
}

// The bar lists groups (Apps, Fortify, Live, Copies, Settings); a feature lives
// inside one of them as a sub-section tab.
const GROUPS = ['Apps', 'Fortify', 'Live', 'Copies', 'Settings']
const FEATURE_GROUP = {
  Dragnet: 'Fortify',
  Tripwire: 'Fortify',
  Carbon: 'Fortify',
  Perimeter: 'Live',
  Maze: 'Live',
  Nightscope: 'Copies',
  Lineup: 'Copies',
  Witness: 'Copies',
  General: 'Settings',
  Overclock: 'Settings',
}

async function goScreen(name) {
  const feature = FEATURE_GROUP[name]
  const group = feature ?? name
  if (!GROUPS.includes(group)) throw new Error(`goScreen: unknown screen "${name}"`)
  const nav = page.getByRole('navigation', { name: 'Features' })
  if (!(await visible(nav))) await page.getByRole('button', { name: 'Open sections' }).click()
  // The drawer's own nav is the only "Features" nav in the DOM at this point.
  await page.getByRole('navigation', { name: 'Features' }).getByRole('button', { name: group, exact: true }).first().click()
  if (!feature) return
  const tab = page.getByRole('tab', { name, exact: true })
  check(`"${name}" opens its "${group}" tab`, !!(await until(() => visible(tab), 5000)))
  await tab.click()
}

async function chooseOption(combo, optionName) {
  if ((await combo.getAttribute('aria-expanded')) !== 'true') await combo.click()
  await page.getByRole('option', { name: optionName }).click()
}

async function pickApp(name) {
  await goScreen('Dragnet')
  await chooseOption(page.getByRole('combobox', { name: /^App/ }), new RegExp('^' + name + '\\b'))
}

async function openAddDialog() {
  await page.getByRole('button', { name: 'Add app', exact: true }).first().click()
  const dlg = page.getByRole('dialog')
  await dlg.waitFor({ state: 'visible' })
  return dlg
}

async function addApp({ mode, value, name }) {
  const dlg = await openAddDialog()
  await dlg.getByRole('radio', { name: mode === 'url' ? 'Paste a URL' : 'Choose a folder' }).click()
  await dlg.locator(mode === 'url' ? '#target' : '#root').fill(value)
  if (name) await dlg.locator('#name').fill(name)
  await dlg.getByRole('button', { name: 'Add app', exact: true }).click()
  await dlg.waitFor({ state: 'hidden' })
}

async function step(title, fn) {
  section(title)
  try {
    await fn()
  } catch (e) {
    check(`${title}: completed without exception`, false, String(e?.message ?? e).split('\n')[0])
  }
}

// ---------------------------------------------------------------- browser setup
const browser = await chromium.launch({ executablePath: ctx.chromium, headless: true, args: ['--no-sandbox'] })
const context = await browser.newContext({ viewport: { width: 1680, height: 1000 }, reducedMotion: 'reduce' })
await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: ctx.core })
page = await context.newPage()
page.setDefaultTimeout(15000)
page.on('pageerror', (e) => pageErrors.push(String(e.message)))
page.on('console', (m) => {
  if (m.type() !== 'error') return
  const text = m.text()
  let url
  try {
    url = new URL(m.location()?.url ?? '')
  } catch {
    url = null
  }
  const status = Number(/status of (\d{3})/.exec(text)?.[1] ?? 0)
  // Chromium logs every failed subresource as a console error; only the whitelisted ones are dropped.
  if (url && /Failed to load resource/.test(text)) {
    if (status === 404 && NOT_FOUND_OK.has(url.pathname)) return
    if (status === 404 && url.pathname === CHECK_ROUTE) return
    if (status === 402 && url.pathname.startsWith('/api/lineup/')) return
    if (url.pathname === '/api/apps' && allowRejections.statuses.has(status)) return
  }
  consoleErrors.push(text)
})
page.on('response', (r) => {
  const status = r.status()
  if (status < 400) return
  const u = new URL(r.url())
  const method = r.request().method()
  if (status === 404 && method === 'GET' && NOT_FOUND_OK.has(u.pathname)) return
  if (status === 404 && method === 'POST' && u.pathname === CHECK_ROUTE) {
    expectedRejections.push(`${status} ${method} ${u.pathname} (no check route in this core)`)
    return
  }
  // The suite runs on a free plan: Lineup's gate answers 402, which step 16 asserts reads as an unlock.
  if (status === 402 && u.pathname.startsWith('/api/lineup/')) {
    expectedRejections.push(`${status} ${method} ${u.pathname} (free plan)`)
    return
  }
  if (allowRejections.on && method === 'POST' && u.pathname === '/api/apps' && status < 500) {
    expectedRejections.push(`${status} ${method} ${u.pathname}`)
    allowRejections.statuses.add(status)
    return
  }
  badRequests.push(`${status} ${method} ${u.pathname}`)
})
// 'requestfailed' hands over a Request, not a Response. A reload aborts whatever is in
// flight (the SSE stream included): that is the browser closing it, not the product
// failing — but only while a reload this script asked for is in progress.
let reloading = false
page.on('requestfailed', (r) => {
  const reason = r.failure()?.errorText ?? ''
  if (reloading && reason === 'net::ERR_ABORTED') return
  badRequests.push(`failed ${r.method()} ${new URL(r.url()).pathname} ${reason}`)
})
/** Reloads the page, tolerating only the aborts the reload itself causes. */
async function reload() {
  reloading = true
  try {
    await page.reload({ waitUntil: 'load' })
  } finally {
    reloading = false
  }
}

await page.goto(ctx.core, { waitUntil: 'domcontentloaded' })

// ---------------------------------------------------------------- 1. Navigation: groups, tabs, persistence
await step('1. Navigation: group bar, sub-section tabs, arrow keys, stored nav', async () => {
  const bar = page.getByRole('navigation', { name: 'Features' })
  const barNames = (await bar.getByRole('button').allInnerTexts()).map((t) => t.trim())
  eq('bar lists exactly the Sentinel groups', 'Apps,Fortify,Live,Copies,Settings', barNames.join(','))

  await goScreen('Fortify')
  // A feature screen may render its own h1; the shell's carries the group name.
  const groupTitle = async () => (await page.locator('#shell-title').innerText()).trim()
  check('group title is "Fortify"', (await groupTitle()) === 'Fortify')
  const tabs = page.getByRole('tablist', { name: 'Fortify sections' })
  check('Fortify shows a tablist', await visible(tabs))
  const dragnet = page.getByRole('tab', { name: 'Dragnet', exact: true })
  check('tablist has a "Dragnet" tab', await visible(dragnet))
  check('Dragnet starts selected', (await dragnet.getAttribute('aria-selected')) === 'true')
  check('tab name is the feature alone, not the question', (await page.getByRole('tab', { name: /How exposed is my app/ }).count()) === 0)
  const describedBy = await dragnet.getAttribute('aria-describedby')
  check('the question travels as the tab description', !!describedBy && (await page.locator(`#${describedBy}`).innerText()).includes('How exposed is my app'))
  check('roving tabindex: selected tab is 0, the others -1', (await dragnet.getAttribute('tabindex')) === '0' && (await page.getByRole('tab', { name: 'Tripwire', exact: true }).getAttribute('tabindex')) === '-1')

  await dragnet.focus()
  await page.keyboard.press('ArrowRight')
  const tripwire = page.getByRole('tab', { name: 'Tripwire', exact: true })
  check('ArrowRight selects Tripwire', (await tripwire.getAttribute('aria-selected')) === 'true')
  check('ArrowRight moves focus with the selection', await tripwire.evaluate((el) => el === document.activeElement))
  const tripwireId = await tripwire.getAttribute('id')
  check('the panel is labelled by the active tab', await until(async () =>
    (await page.locator('[role=tabpanel]').getAttribute('aria-labelledby')) === tripwireId))

  await reload()
  const after = page.getByRole('tab', { name: 'Tripwire', exact: true })
  check('reload restores fortify/tripwire', await visible(after) && (await after.getAttribute('aria-selected')) === 'true')
  check('storage keeps the open group and its sub-section', await until(async () => {
    const raw = await page.evaluate(() => localStorage.getItem('sentinel.nav.v2'))
    if (!raw) return false
    const v = JSON.parse(raw)
    return v.group === 'fortify' && v.subs?.fortify === 'tripwire'
  }))

  // An install that predates the groups stored only a flat screen name.
  await page.evaluate(() => {
    localStorage.removeItem('sentinel.nav.v2')
    localStorage.setItem('sentinel.screen.v1', 'lineup')
  })
  await reload()
  check('stored screen v1 "lineup" opens Copies', (await groupTitle()) === 'Copies')
  const lineup = page.getByRole('tab', { name: 'Lineup', exact: true })
  check('stored screen v1 "lineup" selects the Lineup tab', (await lineup.getAttribute('aria-selected')) === 'true')

  // Back to a fresh install, so the rest of the run starts on Apps.
  await page.evaluate(() => {
    localStorage.removeItem('sentinel.nav.v2')
    localStorage.removeItem('sentinel.screen.v1')
  })
  await reload()
  check('no stored nav opens Apps', (await groupTitle()) === 'Apps')
})

// ---------------------------------------------------------------- 1. Apps: empty state, validation, add apps
await step('1. Apps: empty state, add-app validation, add four apps', async () => {
  await goScreen('Apps')
  check('empty state shows "No apps yet"', await seeText(/No apps yet/, 10000))
  await shot('01-apps-empty')

  const dlg = await openAddDialog()
  await dlg.getByRole('radio', { name: 'Choose a folder' }).click()
  const submit = dlg.getByRole('button', { name: 'Add app', exact: true })
  await dlg.locator('#root').fill('')
  check('empty folder path disables "Add app"', !(await submit.isEnabled()))
  await dlg.locator('#root').fill('/nonexistent/sentinel-e2e-missing-dir')
  allowRejections.on = true
  if (await submit.isEnabled()) {
    await submit.click()
    const errShown = await until(() => dlg.locator('p.text-ember, [role=alert]').first().isVisible().catch(() => false))
    check('missing folder shows an inline error', !!errShown)
  } else {
    check('missing folder shows an inline error', false, 'Add app stayed disabled for a missing folder path')
  }
  allowRejections.on = false
  check('dialog stays open after a bad path', await dlg.isVisible())
  const before = await api('GET', '/api/apps')
  check('no app added for a bad path', (before.json ?? []).length === 0, `apps=${(before.json ?? []).length}`)
  await dlg.getByRole('button', { name: 'Cancel', exact: true }).click()
  await dlg.waitFor({ state: 'hidden' })

  await addApp({ mode: 'folder', value: ctx.fixtures.noise, name: 'Noise' })
  await addApp({ mode: 'folder', value: ctx.fixtures.studyforge, name: 'StudyForge' })
  await addApp({ mode: 'folder', value: ctx.fixtures.tradequote, name: 'Tradequote' })
  await addApp({ mode: 'url', value: ctx.sites.leaky, name: 'Leaky' })

  const apps = (await api('GET', '/api/apps')).json ?? []
  for (const a of apps) ids[a.name] = a.id
  eq('four apps registered', 4, apps.length)
  check('all four names present', ['Noise', 'StudyForge', 'Tradequote', 'Leaky'].every((n) => ids[n] !== undefined), JSON.stringify(Object.keys(ids)))
  check('Apps screen lists StudyForge', await seeText(/StudyForge/, 10000))
  await shot('01-apps-added')
})

// ---------------------------------------------------------------- 2. Apps: scan from card, tiles, Review
await step('2. Apps: scan StudyForge from its card, tiles filter, Review opens Dragnet', async () => {
  await goScreen('Apps')
  const sf = card('StudyForge')
  await scanWait(() => sf.getByRole('button', { name: /^Scan$/ }).click(), 'StudyForge card scan')
  const scanned = await until(async () => (await reportOf('StudyForge')) !== null)
  check('StudyForge scan report exists', !!scanned)
  const txt = await until(async () => /7 (findings|total)/.test(await sf.innerText()) && (await sf.innerText()))
  check('StudyForge card shows 7 findings', !!txt, txt ? '' : await sf.innerText().catch(() => 'no card'))
  await shot('02-apps-scanned')

  const tile = (label) => page.getByRole('button', { name: new RegExp(`^${label}`) })
  await tile('Needs attention').click()
  check('"Needs attention" tile is pressed', (await tile('Needs attention').getAttribute('aria-pressed')) === 'true')
  check('"Never scanned" apps hidden under "Needs attention"', await until(async () => !(await visible(page.getByText('Noise', { exact: true })))))
  check('StudyForge (has open findings) still shown under "Needs attention"', await visible(page.getByText('StudyForge', { exact: true })))
  await tile('Never scanned').click()
  check('"Never scanned" shows Noise', await visible(page.getByText('Noise', { exact: true })))
  check('"Never scanned" hides StudyForge', await until(async () => !(await visible(page.getByText('StudyForge', { exact: true })))))
  await tile('Open findings').click() // key "all" resets the filter
  check('reset to all shows every app', (await visible(page.getByText('Noise', { exact: true }))) && (await visible(page.getByText('Leaky', { exact: true }))))

  const review = sf.getByRole('button', { name: /^Review \d+$/ })
  check('StudyForge card has a "Review N" button', (await review.count()) > 0)
  await review.click()
  const combo = page.getByRole('combobox', { name: /^App/ })
  check('Review opens Dragnet with StudyForge selected', (await combo.innerText()).includes('StudyForge'), await combo.innerText())
})

// ---------------------------------------------------------------- 2b. App picker: readable trigger, listbox, keyboard, Escape
const luminance = (rgb) => {
  const [r, g, b] = rgb.match(/[\d.]+/g).slice(0, 3).map((v) => {
    const c = Number(v) / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}
await step('2b. App picker: readable trigger, listbox, keyboard, Escape', async () => {
  await goScreen('Dragnet')
  const combo = page.getByRole('combobox', { name: /^App/ })
  check('app picker trigger is visible', await visible(combo))
  const style = await combo.evaluate((el) => {
    const s = getComputedStyle(el)
    return { bg: s.backgroundColor, fg: s.color }
  })
  check('app picker trigger has a dark background', luminance(style.bg) < 0.25, style.bg)
  check('app picker trigger has light text', luminance(style.fg) > 0.6, style.fg)

  const apps = (await api('GET', '/api/apps')).json ?? []
  await combo.click()
  const listbox = page.getByRole('listbox')
  check('listbox opens on click', await visible(listbox))
  const optionLocs = page.getByRole('option')
  const labels = await optionLocs.allInnerTexts()
  eq('listbox lists every app', apps.length, labels.length)
  check('every app name is an option', apps.every((a) => labels.some((t) => t.startsWith(a.name))), labels.join(' | '))

  const currentName = (await combo.innerText()).split('·')[0].trim()
  const cur = labels.findIndex((t) => t.startsWith(currentName))
  const goDown = cur < labels.length - 1
  const target = goDown ? cur + 1 : cur - 1
  await page.keyboard.press(goDown ? 'ArrowDown' : 'ArrowUp')
  eq('arrow key moves the active option', await optionLocs.nth(target).getAttribute('id'), await combo.getAttribute('aria-activedescendant'))
  const targetName = apps.map((a) => a.name).find((n) => labels[target].startsWith(n))
  await page.keyboard.press('Enter')
  check('Enter chooses the active option', await until(async () => (await combo.innerText()).includes(targetName)))
  check('listbox closes after choosing', await until(async () => !(await visible(listbox))))

  await combo.click()
  await listbox.waitFor({ state: 'visible' })
  await shot('app-picker-open')
  await page.keyboard.press('Escape')
  check('Escape closes the listbox', await until(async () => !(await visible(listbox))))
  eq('trigger reports closed after Escape', 'false', await combo.getAttribute('aria-expanded'))
  check('focus returns to the trigger after Escape', await combo.evaluate((el) => el === document.activeElement))
})

// ---------------------------------------------------------------- 3. Dragnet: never state, key scan, rows, filter
let noiseReport = null
await step('3. Dragnet: Noise first scan by key, rows, MUST-FIND/MUST-NOT-FIND, filter', async () => {
  await pickApp('Noise')
  await page.getByRole('button', { name: /^Scan now/ }).first().waitFor({ state: 'visible' }).catch(() => {})
  check('never state: exactly one "Scan now" button', (await page.getByRole('button', { name: /^Scan now/ }).count()) === 1)
  check('never state: no header "Scan again"', (await page.getByRole('button', { name: /^Scan again/ }).count()) === 0)
  await shot('03-dragnet-never')

  await blurActive()
  await scanWait(() => page.keyboard.press('s'), 'Noise key scan')
  noiseReport = await until(() => reportOf('Noise'))
  check('pressing "s" starts and finishes the Noise scan', !!noiseReport)
  if (!noiseReport) return
  await openList().waitFor({ state: 'visible' })

  const findings = noiseReport.findings ?? []
  const closable = findings.filter((f) => f.class !== 'structural')
  const exp = await until(async () => (await heroExposure()) === noiseReport.exposure)
  check('hero exposure = API exposure', !!exp, `hero=${await heroExposure()} api=${noiseReport.exposure}`)
  const status = await page.getByText(/\d+ things? to fix/).first().innerText().catch(() => '')
  check('status line counts open (non-structural) findings', status.includes(`${closable.length} things`) || status.includes(`${closable.length} thing `), status)

  // MUST-FIND (strict, from API)
  const mustFind = [
    ['src/config.ts', 'secret', 'critical'],
    ['src/ai.ts', 'secret'],
    ['src/lib/prompts.ts', 'prompt_leak'],
    ['vite.config.ts', 'sourcemap'],
    ['prod.env', 'secret'],
    ['public/backup.sql', 'secret', 'critical'],
    ['src/App.tsx', 'secret'],
  ]
  for (const [file, cat, sev] of mustFind) {
    const hit = findings.find((f) => (f.location?.file ?? '').endsWith(file) && f.category === cat && (!sev || f.severity === sev))
    check(`finds ${cat}${sev ? ` (${sev})` : ''} in ${file}`, !!hit, `findings in ${file}: ${findings.filter((f) => (f.location?.file ?? '').endsWith(file)).map((f) => f.category).join(',') || 'none'}`)
  }
  const sfix = findings.find((f) => (f.location?.file ?? '').endsWith('vite.config.ts'))
  check('sourcemap finding is automatic', !!sfix && sfix.autofix === true)

  // MUST-NOT-FIND (strict, from API)
  const forbidden = ['connectors/src/cli.ts', 'src/lib/types.ts', 'src/screens/Clock.tsx', 'src/locales/en.json', 'db/migrations/0001_init.sql', 'vendor/jquery.min.js', 'site.env', 'ignored/leak.ts', 'src/tool.ts', 'package-lock.json']
  const leaked = findings.filter((f) => forbidden.some((p) => (f.location?.file ?? '').endsWith(p)))
  check('no finding in the MUST-NOT-FIND files', leaked.length === 0, leaked.map((f) => `${f.location?.file}:${f.category}`).join(', '))
  const cap = (p, ok) => {
    const hits = findings.filter((f) => (f.location?.file ?? '').endsWith(p))
    check(`${p} findings within allowed severity`, hits.every(ok), hits.map((f) => `${f.category}/${f.severity}`).join(', ') || 'none')
  }
  cap('src/api/client.ts', (f) => f.category === 'endpoint_map' && f.severity === 'low')
  cap('src/__tests__/auth.test.ts', (f) => f.category === 'secret' && ['medium', 'low'].includes(f.severity))
  cap('src/firebase.ts', (f) => f.severity !== 'high' && f.severity !== 'critical')

  // Rows (UI)
  const rows = rowsLoc()
  const total = await rows.count()
  eq('row count matches open findings', closable.length, total)
  const txt = await rowsText()
  for (const [file] of mustFind) check(`row shows ${file}`, txt.includes(file))
  for (const c of new Set(closable.map((f) => f.category))) check(`row title plain for ${c}`, txt.includes(PLAIN[c]))
  check('rows carry Automatic badges', txt.includes('Automatic'))
  check('rows carry Agent badges', txt.includes('Agent'))
  // Structural findings sit in their own collapsed section; endpoint_map shows its plain title there.
  await page.getByText(/^Structural, not scored \(\d+\)$/).first().click()
  check('structural section shows endpoint map title', await seeText(PLAIN.endpoint_map))
  check('structural section says it is not scored', await seeText(/Structural, not scored: \d+ /))

  // Filter appears above six findings
  const filter = page.getByLabel('Filter findings')
  check('filter input shown (more than six findings)', (await filter.count()) > 0 && (await filter.isVisible()))
  await filter.fill('config')
  const cfg = await rows.count()
  check('filter "config" narrows rows', cfg >= 1 && cfg < total, `rows=${cfg} of ${total}`)
  await filter.fill('zzqxv')
  check('nonsense query shows empty message', await seeText(/No finding matches "zzqxv"/, 5000))
  await filter.fill('')
  eq('filter cleared restores all rows', total, await rows.count())
  await shot('03-dragnet-scanned')
})

// ---------------------------------------------------------------- 4. Dragnet: row expand, actions menu, Esc, keys in filter
await step('4. Dragnet: row expand, actions menu, Escape focus return, keys in filter', async () => {
  const findings = noiseReport?.findings ?? []
  if (!findings.length) throw new Error('no Noise report from step 3')
  const rows = rowsLoc()
  const row0 = rows.nth(0)
  const toggle = row0.locator('button[aria-expanded]').first()
  await toggle.click()
  eq('row expands (aria-expanded=true)', 'true', await toggle.getAttribute('aria-expanded'))
  check('expanded row shows "Why it matters"', await visible(row0.getByText(/Why it matters/)))
  // The first row is whichever finding the UI sorts first (severity, then location); identify it from its text.
  const rowTxt = await row0.innerText()
  const shown = findings.filter((f) => rowTxt.includes(PLAIN[f.category]) && rowTxt.includes(basename(f.location?.file)))
  check('expanded row shows its finding explanation', shown.some((f) => f.why && rowTxt.includes(f.why.slice(0, 25))), rowTxt.slice(0, 200))
  await toggle.click()

  const texts = await rows.allInnerTexts()
  const autoIdx = texts.findIndex((t) => t.includes('Automatic'))
  const agentIdx = texts.findIndex((t) => !t.includes('Automatic'))

  check('an automatic row exists for the menu checks', autoIdx >= 0)
  const trig = rows.nth(autoIdx).getByRole('button', { name: /^Actions for / })
  const trigLabel = await trig.getAttribute('aria-label')
  await trig.click()
  const menu = page.getByRole('menu')
  await menu.waitFor({ state: 'visible' })
  const names = await menu.getByRole('menuitem').allInnerTexts()
  check('menu has "Fix with agent"', names.some((n) => n.includes('Fix with agent')), names.join(' | '))
  check('menu has "Copy fix"', names.some((n) => n.includes('Copy fix')))
  check('menu has "Not an issue"', names.some((n) => n.includes('Not an issue')))
  check('automatic row menu has "Fix…"', names.some((n) => n.includes('Fix…') || n.includes('Fix...')))
  await page.keyboard.press('Escape')
  check('Escape closes the menu', !(await visible(menu)))
  const focused = await page.evaluate(() => document.activeElement?.getAttribute('aria-label'))
  eq('focus returns to the actions trigger', trigLabel, focused)

  if (agentIdx >= 0) {
    const t2 = rows.nth(agentIdx).getByRole('button', { name: /^Actions for / })
    await t2.click()
    const m2 = page.getByRole('menu')
    await m2.waitFor({ state: 'visible' })
    const n2 = await m2.getByRole('menuitem').allInnerTexts()
    check('agent row menu has no "Fix…" item', !n2.some((n) => n.includes('Fix…') || n.includes('Fix...')), n2.join(' | '))
    await page.keyboard.press('Escape')
  }

  const before = (await reportOf('Noise'))?.scannedAt
  const filter = page.getByLabel('Filter findings')
  await filter.click()
  await page.keyboard.press('s')
  await page.keyboard.press('f')
  await new Promise((r) => setTimeout(r, 1500))
  eq('typing s/f in the filter does not rescan', before, (await reportOf('Noise'))?.scannedAt)
  check('typing s/f in the filter does not start a fix', !(await seeText(/Applied|Fixing|fixing/, 500)))
  await filter.fill('')
})

// ---------------------------------------------------------------- 5. StudyForge: fix all automatically
let sfBranchBefore = ''
let sfBranchAfter = ''
await step('5. StudyForge: hero, fix-all automatically, toast, delta, history, fixed-just-now', async () => {
  await pickApp('StudyForge')
  check('hero text "7 things to fix · 5 fixable automatically"', await seeText(/7 things to fix · 5 fixable automatically/, 10000))
  sfBranchBefore = git(ctx.fixtures.studyforge, 'rev-parse', '--abbrev-ref', 'HEAD')
  await shot('05-studyforge-hero')

  const toast = page.getByText(/Applied 5 fix/).first()
  check('button explains it is patches without AI', await seeText(/no AI/i, 5000))
  await page.getByRole('button', { name: /^Fix 5 automatically/ }).click()
  const adlg = page.getByRole('dialog')
  await adlg.waitFor({ state: 'visible', timeout: 10000 })
  check('auto-fix dialog says no AI is involved', await visible(adlg.getByText(/No AI is involved/)))
  await adlg.getByText(/new branch/i).first().waitFor({ state: 'visible', timeout: 10000 }).catch(() => {})
  check('auto-fix dialog says it is saved on a new branch', await visible(adlg.getByText(/new branch/i)), (await adlg.innerText()).slice(0, 300))
  eq('git is untouched before confirming', sfBranchBefore, git(ctx.fixtures.studyforge, 'rev-parse', '--abbrev-ref', 'HEAD'))
  await shot('05-autofix-dialog')
  await adlg.getByRole('button', { name: /^Apply 5 fixes/ }).click()
  const toastShown = await toast.waitFor({ state: 'visible', timeout: TOAST_MS }).then(() => true, () => false)
  check('fix-all toast "Applied 5 fixes"', toastShown)
  const toastTxt = toastShown ? await toast.innerText() : ''
  sfBranchAfter = git(ctx.fixtures.studyforge, 'rev-parse', '--abbrev-ref', 'HEAD')
  check('fix-all created a branch distinct from the original', sfBranchAfter !== '' && sfBranchAfter !== sfBranchBefore, `before=${sfBranchBefore} after=${sfBranchAfter}`)
  check('toast names the fix branch', toastTxt.includes(sfBranchAfter), toastTxt.slice(0, 200))
  check('delta chip "since last scan"', await seeText(/since last scan/, 10000))
  check('history sparkline "Last 2 scans"', await seeText(/Last 2 scans/, 10000))
  check('"fixed just now" section shown', await seeText(/fixed just now/i, 10000))
  check('fixed section caps at three and reports "and 2 more fixed"', await seeText(/and 2 more fixed/, 10000))

  const rep = await reportOf('StudyForge')
  const ok = await until(async () => (await heroExposure()) === rep.exposure, 10000)
  check('hero matches API exposure after fix-all', !!ok, `hero=${await heroExposure()} api=${rep ? rep.exposure : 'n/a'}`)
  const rotationPanels = await page.locator('section[aria-labelledby="rotation-heading"]').count()
  check('keys-to-rotate panel is rendered at most once', rotationPanels <= 1, `panels=${rotationPanels}`)
  check('no React duplicate-key warning so far', !consoleErrors.some((t) => /same key/i.test(t)), consoleErrors.filter((t) => /same key/i.test(t)).slice(0, 1).join(' | '))
  await shot('05-studyforge-fixed')
})

// ---------------------------------------------------------------- 6. Dismiss + restore + rescan
await step('6. Dismiss a logic_in_client finding, restore it, rescan', async () => {
  const rows = rowsLoc()
  const logicRow = rows.filter({ hasText: PLAIN.logic_in_client }).first()
  const t0 = Date.now()
  await until(async () => (await logicRow.count()) > 0, 10000)
  check('logic_in_client row present before dismiss', (await logicRow.count()) > 0, `appeared after ${Date.now() - t0}ms: ` + (await rowsText()).slice(0, 200))
  const before = await rows.count()
  await logicRow.getByRole('button', { name: /^Actions for / }).click()
  await page.getByRole('menu').getByRole('menuitem', { name: /Not an issue/ }).click()
  const dlg = page.getByRole('dialog')
  await dlg.waitFor({ state: 'visible' })
  for (const label of ['Not a real problem', 'The app needs this', 'I accept the risk']) {
    check(`dismiss dialog offers "${label}"`, await visible(dlg.getByText(label).first()))
  }
  await dlg.getByText('Not a real problem').first().click()
  await dlg.locator('#dismiss-reason').fill(DISMISS_REASON)
  check('dismiss reason is 25 characters', DISMISS_REASON.length === 25)
  await dlg.getByRole('button', { name: 'Not an issue', exact: true }).click()
  await dlg.waitFor({ state: 'hidden' })
  check('dismiss note shown', await seeText(/Marked as not an issue\./))
  eq('dismissed row removed from the list', before - 1, await rows.count())
  check('toggle reads "Dismissed (1)"', (await dismissedToggle().innerText()).includes('Dismissed (1)'), await dismissedToggle().innerText().catch(() => ''))
  await setDismissedOpen(true)
  const panel = page.locator('#dismissed-panel')
  check('dismissed panel shows the user reason', await visible(panel.getByText(DISMISS_REASON)))
  await panel.getByRole('button', { name: /^Restore/ }).click()
  check('restore message', await seeText(/Restored\. Scan again to see it\./))
  await scanWait(() => page.getByRole('button', { name: /^Scan again/ }).first().click(), 'rescan after restore')
  const back = await until(async () => (await rowsLoc().count()) === before, 30000)
  check('rescan brings the restored finding back', !!back, `rows=${await rowsLoc().count()} expected=${before}`)
  await shot('06-restored')
})

// ---------------------------------------------------------------- 7. Agent hand-off (first use via picker)
await step('7. Agent hand-off: picker, launch, screen updates by itself, Check now', async () => {
  const c0 = await heroExposure()
  const linesBefore = termLines()
  await page.getByRole('button', { name: /^Fix (\d+|the other \d+) with agent/ }).first().click()
  const dlg = page.getByRole('dialog', { name: 'Agent and model' })
  check('agent picker opens on first use', await visible(dlg))
  await chooseOption(dlg.getByRole('combobox', { name: 'Agent', exact: true }), /^Claude Code/)
  await dlg.getByLabel('Model (optional)').fill('haiku')
  // The agent works in the background: start watching for its toast and hero change before launching.
  const toastP = seeText(/Your agent marked 1 finding as not an issue/, TOAST_MS)
  const heroP = until(async () => (await heroExposure()) !== c0, TOAST_MS)
  await dlg.getByRole('button', { name: 'Use and launch' }).click()
  await dlg.waitFor({ state: 'hidden' })
  const choice = await page.evaluate(() => localStorage.getItem('sentinel.agentChoice'))
  const parsed = choice ? JSON.parse(choice) : {}
  check('choice saved: agent=claude, model=haiku', parsed.agent === 'claude' && parsed.model === 'haiku', choice ?? 'null')
  check('terminal received a launch', await until(() => termLines() > linesBefore, 10000), `lines=${termLines()}`)
  check('working strip "An agent is fixing this in your terminal"', await seeText(/An agent is fixing this in your terminal/, 10000))
  await shot('07-working')

  check('toast "Your agent marked 1 finding as not an issue"', await toastP)
  check('hero changes by itself while the agent works', !!(await heroP), `before=${c0} now=${await heroExposure()}`)
  check('dismissed toggle reads "Dismissed (1, 1 by agent)"', /Dismissed \(1, 1 by agent\)/.test(await dismissedToggle().innerText().catch(() => '')), await dismissedToggle().innerText().catch(() => ''))
  await setDismissedOpen(true)
  check('agent caption "Marked as not an issue by your coding agent:"', await seeText(/Marked as not an issue by your coding agent:/, 5000))
  check('agent item shows the Agent badge', await visible(page.locator('#dismissed-panel').getByText('Agent', { exact: true })))
  await setDismissedOpen(false)

  await page.getByRole('button', { name: 'Check now', exact: true }).click()
  await new Promise((r) => setTimeout(r, 1500))
  check('Check now ends the hand-off with a "Done. Exposure" toast', await seeText(/Done\. Exposure/, 10000))
  await shot('07-after-check')
})

// ---------------------------------------------------------------- 8. Per-finding agent dialog (remembered choice)
await step('8. Per-finding "Fix with agent" dialog: preselect, Copy report, Cancel, Launch', async () => {
  await rowsLoc().first().getByRole('button', { name: /^Actions for / }).click()
  await page.getByRole('menu').getByRole('menuitem', { name: /Fix with agent/ }).click()
  const dlg = page.getByRole('dialog')
  await dlg.waitFor({ state: 'visible' })
  const agentTrigger = dlg.locator('#agent-fix-agent')
  await until(async () => (await agentTrigger.innerText()).includes('Claude Code'))
  check('agent preselected from the remembered choice', (await agentTrigger.innerText()).includes('Claude Code'), await agentTrigger.innerText())
  eq('model preselected from the remembered choice', 'haiku', await dlg.locator('#agent-fix-model').inputValue())
  check('folder field is the StudyForge folder', (await dlg.locator('#agent-fix-folder').inputValue()).includes('studyforge'))

  await dlg.getByRole('button', { name: 'Copy report', exact: true }).click()
  const clip = await until(async () => {
    const t = await page.evaluate(() => navigator.clipboard.readText()).catch(() => '')
    return t.startsWith('# Fix a Sentinel finding') ? t : false
  }, 5000)
  check('Copy report puts the fix report on the clipboard', !!clip)
  await dlg.getByRole('button', { name: 'Cancel', exact: true }).click()
  await dlg.waitFor({ state: 'hidden' })
  check('Cancel closes without launching', !(await visible(page.getByRole('dialog'))))

  const linesBefore = termLines()
  await rowsLoc().first().getByRole('button', { name: /^Actions for / }).click()
  await page.getByRole('menu').getByRole('menuitem', { name: /Fix with agent/ }).click()
  const dlg2 = page.getByRole('dialog')
  await dlg2.getByRole('button', { name: 'Launch agent', exact: true }).click()
  // After a successful launch the dialog stays open and says where the terminal opened.
  check('launch reports the terminal opened', await dlg2.getByText(/Opened a terminal in/).waitFor({ state: 'visible' }).then(() => true, () => false))
  check('launch reaches the terminal', await until(() => termLines() > linesBefore, 10000), `lines=${termLines()}`)
  await dlg2.getByRole('button', { name: 'Close', exact: true }).first().click()
  await dlg2.waitFor({ state: 'hidden' })
  check('launch dialog closes', !(await visible(page.getByRole('dialog'))))
  check('second launch did not reopen the picker', !(await visible(page.getByRole('dialog', { name: 'Agent and model' }))))
})

// ---------------------------------------------------------------- 9. Tradequote and URL-only Leaky
await step('9. Tradequote scan (pricing logic) and URL-only Leaky (no source folder)', async () => {
  await pickApp('Tradequote')
  await blurActive()
  await scanWait(() => page.keyboard.press('s'), 'Tradequote key scan')
  const tq = await until(() => reportOf('Tradequote'))
  check('Tradequote scan finished', !!tq)
  await openList().waitFor({ state: 'visible' })
  const tqText = await rowsText()
  check('Tradequote shows web/src/lib/pricing.ts business-logic finding', tqText.includes('web/src/lib/pricing.ts') && tqText.includes(PLAIN.logic_in_client), tqText.slice(0, 200))
  check('Tradequote has "Fix N with agent"', await visible(page.getByRole('button', { name: /^Fix (\d+|the other \d+) with agent/ })))

  await pickApp('Leaky')
  await scanWait(() => page.getByRole('button', { name: /^Scan now/ }).click(), 'Leaky scan')
  const lk = await until(() => reportOf('Leaky'))
  check('Leaky (URL-only) scan finished', !!lk)
  await openList().waitFor({ state: 'visible' })
  const lkText = await rowsText()
  check('Leaky shows secret row', lkText.includes(PLAIN.secret), lkText.slice(0, 200))
  check('Leaky shows prompt_leak row', lkText.includes(PLAIN.prompt_leak))
  check('Leaky shows sourcemap row', lkText.includes(PLAIN.sourcemap))
  check('Leaky explains adding a source folder for automatic fixes', await seeText(/Add the project folder to fix automatically/, 5000))
  await shot('09-leaky')

  await rowsLoc().first().getByRole('button', { name: /^Actions for / }).click()
  const lm = page.getByRole('menu')
  await lm.waitFor({ state: 'visible' })
  const fwa = lm.getByRole('menuitem', { name: /Fix with agent/ })
  check('URL-only app: "Fix with agent" is disabled', (await fwa.getAttribute('aria-disabled')) === 'true', `aria-disabled=${await fwa.getAttribute('aria-disabled')}`)
  check('URL-only app: no "Fix…" item', (await lm.getByRole('menuitem', { name: /^Fix(…|\.\.\.)/ }).count()) === 0)
  check('URL-only app: "Fix with agent" shows the "Needs a source folder" reason as visible text and tooltip', (await fwa.getAttribute('title')) === 'Needs a source folder' && /Needs a source folder/.test(await fwa.innerText()), `title=${await fwa.getAttribute('title')} text=${JSON.stringify(await fwa.innerText())}`)
  await lm.getByRole('menuitem', { name: /Copy fix/ }).click()
  check('Copy fix toast', await seeText(/Fix copied\. Paste it where it belongs\./, 5000))
  const clip = await page.evaluate(() => navigator.clipboard.readText()).catch(() => '')
  check('Copy fix puts text on the clipboard', clip.trim().length > 0)
  const agentBtns = page.getByRole('button', { name: /^Fix (\d+|the other \d+) with agent/ })
  for (let i = 0; i < (await agentBtns.count()); i++) {
    check('URL-only app: agent fix button is disabled', !(await agentBtns.nth(i).isEnabled()))
  }
})

// ---------------------------------------------------------------- 10. Remove an app
await step('10. Remove Leaky: cancel keeps it, confirm removes it', async () => {
  await goScreen('Apps')
  const rm = page.getByRole('button', { name: 'Remove Leaky', exact: true })
  await rm.click()
  const dlg = page.getByRole('dialog')
  check('confirm dialog "Remove this app?"', await seeText(/Remove this app\?/, 5000))
  await dlg.getByRole('button', { name: 'Cancel', exact: true }).click()
  await dlg.waitFor({ state: 'hidden' })
  check('cancel keeps Leaky', await visible(page.getByText('Leaky', { exact: true })))

  await rm.click()
  await dlg.getByRole('button', { name: 'Remove app', exact: true }).click()
  await dlg.waitFor({ state: 'hidden' })
  check('Leaky card removed', await until(async () => !(await visible(page.getByText('Leaky', { exact: true }))), 10000))
  check('undo toast "Leaky removed"', await seeText(/Leaky removed/, 5000))
  check('Undo button shown', await visible(page.getByRole('button', { name: 'Undo', exact: true })))
  const apps = (await api('GET', '/api/apps')).json ?? []
  eq('API reports three apps after removal', 3, apps.length)
  check('API no longer lists Leaky', !apps.some((a) => a.name === 'Leaky'))

  await goScreen('Dragnet')
  const sel = page.getByRole('combobox', { name: /^App/ })
  await sel.click()
  const opts = await page.getByRole('option').allInnerTexts()
  check('Dragnet no longer lists Leaky', !opts.some((o) => o.includes('Leaky')), opts.join(' | '))
  await page.keyboard.press('Escape')
  check('Dragnet selection is not the removed app', !(await sel.innerText()).includes('Leaky'))
})

// ---------------------------------------------------------------- 11. Fortify protections
await step('11. Protections: three rows, honest-file preview, apply on a branch', async () => {
  await pickApp('Tradequote')
  const region = page.getByRole('region', { name: 'Protections' })
  const shown = await until(() => visible(region), 20000)
  check('Dragnet shows a "Protections" region', !!shown)
  if (!shown) return

  // The panel paints its heading first and the rows once the core answers the plan.
  const rowList = region.getByRole('list', { name: 'Protections', exact: true })
  const rows = rowList.locator(':scope > li')
  const listed = await until(async () => (await rows.count()) === 3, 30000)
  check('Protections lists the three protections', !!listed, `rows=${await rows.count()}`)
  const text = await region.innerText()
  for (const title of ['Tripwire marks', 'Tell agents the rules', 'Set a robots trap']) {
    check(`Protections has a "${title}" row`, text.includes(title), text.slice(0, 200))
  }
  check('Protections says it is not scored', /Not scored\./.test(text), text.slice(0, 120))
  check('Protections names the detected stack', /·/.test(text), text.split('\n').find((l) => l.includes('·')) ?? 'no profile line')
  // The findings list reloads on the app switch, as it always has; wait for it before comparing.
  const findingsKept = await until(async () => (await rowsText()).length > 0, 20000)
  check('Protections leaves the findings list alone', !!findingsKept, (await rowsText()).slice(0, 200))
  const chips = await rows.allInnerTexts()
  check(
    'every row carries a status chip with text',
    chips.every((t) => /Missing|Applied|Partly done|Yours|Not for this app|Agent can do it/.test(t)),
    chips.join(' | '),
  )

  // The plan decides what this fixture's profile allows; the rows must match it either way.
  const planRes = await api('GET', `/api/fortify/plan?appId=${ids.Tradequote}`)
  const planIds = (planRes.json?.items ?? []).map((i) => i.id)
  eq('plan has the three item ids, in order', 'T-canaries,M-honest,M-trap', planIds.join(','))
  const honestItem = (planRes.json?.items ?? []).find((i) => i.id === 'M-honest') ?? {}
  const honest = rows.filter({ hasText: 'Tell agents the rules' }).first()
  const before = await honest.innerText()

  if (honestItem.status === 'not_applicable') {
    check('"Not for this app" row spells out the reason', String(honestItem.detail ?? '').trim().length > 10, String(honestItem.detail ?? ''))
    const said = String(honestItem.detail ?? '').trim()
    check('the row shows that reason on screen', said === '' || before.includes(said), before.slice(0, 240))
    return
  }

  const previewBtn = honest.getByRole('button', { name: /^Preview/ })
  check('"Tell agents the rules" offers a Preview', (await previewBtn.count()) > 0, before.slice(0, 200))
  if ((await previewBtn.count()) === 0) return
  await previewBtn.click()
  const dlg = page.getByRole('dialog')
  await dlg.waitFor({ state: 'visible' })
  check('preview diff mentions robots.txt', !!(await until(async () => (await dlg.innerText()).includes('robots.txt'), 15000)), (await dlg.innerText()).slice(0, 300))
  // While the modal is open Radix hides the page from the ARIA tree, so the row is
  // read once the dialog has closed: a preview alone must leave it unchanged.

  const gitTry = (...args) => {
    try {
      return git(ctx.fixtures.tradequote, ...args)
    } catch (e) {
      return `(git failed: ${String(e?.message ?? e).split('\n')[0]})`
    }
  }
  const prevBranch = gitTry('rev-parse', '--abbrev-ref', 'HEAD')
  await dlg.getByRole('button', { name: 'Apply on a branch', exact: true }).click()
  check('apply closes the preview', !!(await until(async () => !(await visible(dlg)), 60000)))
  check('preview and apply wrote only the plan: the row is still the honest-files row', (await until(async () => (await honest.innerText()).includes('Tell agents the rules'), 20000)), before.slice(0, 120))
  const line = await until(async () => {
    const m = /Applied \d+ protection[^\n]*/.exec(await region.innerText())
    return m ? m[0] : false
  }, 60000)
  check('result line says what was applied', !!line, (await region.innerText()).slice(-300))
  const branch = gitTry('rev-parse', '--abbrev-ref', 'HEAD')
  check('apply made a sentinel/fortify branch', /^sentinel\/fortify-/.test(branch) && branch !== prevBranch, `before=${prevBranch} after=${branch}`)
  check('result line names that branch', !!line && line.includes(branch), `${line} / ${branch}`)
  check('"Tell agents the rules" chip reads Applied', !!(await until(async () => /Applied/.test(await honest.innerText()), 20000)), (await honest.innerText().catch(() => '')).slice(0, 200))
  const touched = gitTry('diff', '--name-only', `${prevBranch}..${branch}`).split('\n')
  check('the branch writes robots.txt', touched.some((f) => f.endsWith('robots.txt')), touched.join(', '))
  await shot('11-protections')
})

// ---------------------------------------------------------------- 12. Tripwire: three steps on a folder app
await step('12. Tripwire: generate, marks by kind, apply on a branch, check', async () => {
  await pickApp('StudyForge')
  await goScreen('Tripwire')
  const steps = page.getByRole('region', { name: /Make marks|Your marks|Put them in your app/ })
  check('Tripwire paints its three steps', (await until(async () => (await steps.count()) === 3, 20000)), `regions=${await steps.count()}`)
  // The shell owns the app picker: the screen itself must not offer a second one.
  const appCombos = page.getByRole('combobox', { name: /^App/ })
  check('only the shell has an app picker', (await appCombos.count()) === 1, `comboboxes=${await appCombos.count()}`)
  check('the app picker sits outside the step cards', (await page.getByRole('region', { name: /Make marks/ }).getByRole('combobox').count()) === 0)
  check('Tripwire has no h1 of its own', (await page.locator('main h1').count()) === 1)

  const genBtn = page.getByRole('button', { name: /^(Generate marks|Regenerate)$/ })
  check('step 1 offers a generate action', await visible(genBtn))
  // Fortify's plan already touched this app's marks, so the button may read
  // "Regenerate": that path asks first, and the confirm has to be answered or
  // the modal blocks every later click.
  if ((await genBtn.innerText()).trim() === 'Regenerate') {
    await genBtn.click()
    const confirm = page.getByRole('dialog', { name: /Replace these marks\?/ })
    check('regenerate asks before replacing the set', !!(await until(() => visible(confirm), 10000)))
    await confirm.getByRole('button', { name: 'Regenerate', exact: true }).click()
    await confirm.waitFor({ state: 'hidden' })
  } else {
    await genBtn.click()
  }
  // Only body rows carry a mark; the kind header rows hold the label alone.
  const rows = page.locator('main table tbody[data-kind] tr').filter({ has: page.locator('code') })
  const listed = await until(async () => (await rows.count()) >= 8, 60000)
  check('generate lists at least 8 marks', !!listed, `rows=${await rows.count()}`)
  const kinds = new Set(
    await page.locator('main table tbody[data-kind]').evaluateAll((els) => els.map((e) => e.getAttribute('data-kind'))),
  )
  const FRIENDLY = ['Catalog record', 'Visible text', 'Data row id', 'API route', 'Response field', 'Style name', 'Page tag', 'Storage key', 'Error text', 'Shown value', 'Code name', 'Code field', 'Decoy route', 'Decoy SKU']
  const groupText = await page.locator('main table th[scope=colgroup]').allInnerTexts()
  check('kinds are grouped under friendly labels', groupText.length >= 4 && groupText.every((t) => FRIENDLY.some((f) => t.includes(f))), groupText.join(' | '))
  check('marks cover more than one kind', kinds.size >= 4, [...kinds].join(','))
  check('origin line says how the set was made', await seeText(/written by AI from your app|Made by AI from your app|Made from templates/, 10000))
  check('every mark row carries a status chip with text', (await rows.allInnerTexts()).every((t) => /New|In source|Ships|Live|Missing/.test(t)))
  await shot('12-tripwire-marks')

  // Apply automatically: a dialog with the real diff, then a branch of its own.
  const gitTry = (...args) => {
    try {
      return git(ctx.fixtures.studyforge, ...args)
    } catch (e) {
      return `(git failed: ${String(e?.message ?? e).split('\n')[0]})`
    }
  }
  const prevBranch = gitTry('rev-parse', '--abbrev-ref', 'HEAD')
  await page.getByRole('button', { name: 'Apply automatically', exact: true }).click()
  const dlg = page.getByRole('dialog')
  await dlg.waitFor({ state: 'visible' })
  check('apply dialog is titled', (await until(async () => /Apply marks automatically/.test(await dlg.innerText()), 15000)), (await dlg.innerText()).slice(0, 120))
  check('apply dialog shows a diff', (await until(async () => /Proposed patch/.test(await dlg.innerText()), 20000)), (await dlg.innerText()).slice(0, 200))
  await dlg.getByRole('button', { name: 'Apply on a branch', exact: true }).click()
  check('apply closes the dialog', !!(await until(async () => !(await visible(dlg)), 60000)))
  // Apply commits on a branch of its own and puts you back where you were, so
  // HEAD is expected to be unchanged: the new branch is the one the screen names.
  check('apply leaves the working tree on its original branch', gitTry('rev-parse', '--abbrev-ref', 'HEAD') === prevBranch, `now=${gitTry('rev-parse', '--abbrev-ref', 'HEAD')}`)
  const branchLine = await until(async () => {
    const m = /Patch committed on branch (\S+)/.exec(await page.locator('main').innerText())
    return m ? m[1].replace(/\.$/, '') : false
  }, 20000)
  check('screen names the branch it wrote', !!branchLine, String(branchLine || 'no branch line'))
  check('that branch is a tripwire branch, not the one you were on', !!branchLine && /^sentinel\/(fix-)?tripwire/.test(branchLine) && branchLine !== prevBranch, `before=${prevBranch} branch=${branchLine}`)
  check('git has the branch the screen named', !!branchLine && gitTry('branch', '--list', branchLine).includes(branchLine), gitTry('branch', '--list', 'sentinel/*'))
  check('a branch is not checked out, so the screen says to merge before Check', await seeText(/Merge or check out/, 5000))

  // Check: a build or a live fetch reads the marks back out.
  const chk = page.getByRole('button', { name: /^(Check|Building your app…)$/ })
  check('step 3 offers Check', await visible(chk))
  const checkResp = page
    .waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/tripwire/check', { timeout: 180000 })
    .catch((e) => e)
  await chk.click()
  const resp = await checkResp
  check('check request answered', !(resp instanceof Error) && resp.status() < 300, resp instanceof Error ? resp.message.split('\n')[0] : `status=${resp.status()}`)
  const summary = await until(async () => {
    const text = await page.locator('main').innerText()
    const m = /(\d+) of (\d+) marks? ships?/.exec(text)
    if (m) return m[0]
    // A fixture with no node_modules cannot be built, and a core without the route
    // cannot measure at all: either way the screen must say why, with no number.
    if (/No number to show:|The check could not run/.test(text)) return 'unbuilt (reason shown)'
    if (/no check route yet/.test(text)) return 'check route missing from this core'
    return false
  }, 120000)
  check('check lands either a real count or the reason it could not measure', !!summary, summary || 'no summary and no reason')
  check('per-mark status chips after the check', (await rows.allInnerTexts()).some((t) => /Ships|Live|In source|Missing/.test(t)))
  await shot('12-tripwire-check')

  // Decode lives in a collapsed section: closed until asked for.
  const decodeToggle = page.getByRole('button', { name: /Check a suspected copy/ })
  check('decode sits in a collapsed section', (await decodeToggle.getAttribute('aria-expanded')) === 'false')
  await decodeToggle.click()
  check('decode opens on request', (await decodeToggle.getAttribute('aria-expanded')) === 'true' || (await until(async () => (await decodeToggle.getAttribute('aria-expanded')) === 'true')))
  check('decode offers its textarea', await visible(page.getByLabel('Captured response')))
})

// ---------------------------------------------------------------- 13. Perimeter: no server, no gateway
await step('13. Perimeter: product sentence, no-server state, Fortify link', async () => {
  await goScreen('Perimeter')
  check(
    'product sentence says what Perimeter is for',
    await seeText(/If your app has a server, Perimeter sits in front of it/)
  )
  // Every app in this pass is a folder (the URL-only app was removed in step 10),
  // and no gateway runs under the suite: the screen must say there is nothing to
  // put a gateway in front of, not offer a setup that cannot work.
  check(
    'folder-only app shows the no-server state',
    await seeText(/No traffic to protect/)
  )
  check(
    'no-server state says Fortify is the protection for files',
    await seeText(/protect its files with Fortify/)
  )
  check('no setup card is offered without a server', !(await visible(page.getByText('Generate package', { exact: true }))))
  const fortify = page.getByRole('button', { name: 'Open Fortify', exact: true })
  check('no-server state links to Fortify', await visible(fortify))
  await fortify.click()
  check('the link opens Fortify → Dragnet', await seeText(/Exposure|Open findings/))
})

// ---------------------------------------------------------------- 14. Maze: check, plan, apply
await step('14. Maze: no gateway, plan with terms, publish in the footer', async () => {
  await goScreen('Maze')
  check(
    'Maze says Perimeter must be put in front instead of inventing a served bundle',
    await seeText(/Until it sits in front of/)
  )
  check('it offers the Perimeter setup with my agent', await visible(page.getByRole('button', { name: 'Set up with my agent' })))
  check('the plan is shown', await visible(page.getByRole('heading', { name: 'The plan' })))
  check('terms for agents are still authored here', await visible(page.getByLabel('Licence line')))
  check('publishing is offered', await visible(page.getByRole('button', { name: 'Publish to Perimeter' })))
  check('the absorbed counters are gone', !(await visible(page.getByText('Absorbed and stopped', { exact: true }))))
})

// ---------------------------------------------------------------- 15. Settings and Fortify: Perimeter entry points
await step('15. Settings alerts and the fourth protection card', async () => {
  await goScreen('General')
  const alertsTitle = page.getByText('Perimeter alerts', { exact: true })
  check(
    'Settings has a Perimeter alerts section',
    !!(await until(() => visible(alertsTitle), 15000))
  )
  const desktop = page.getByRole('checkbox', { name: /Desktop alerts/ })
  const alertsReady = !!(await until(() => visible(desktop), 15000))
  check(
    'alert settings load, or say why this core cannot',
    alertsReady || (await seeText(/no alert settings yet|Start the Vantage core/))
  )
  if (alertsReady) {
    check('per-type alert toggles are offered', (await page.getByRole('checkbox').count()) >= 4)
    check('quiet hours are offered', await visible(page.getByLabel('From')))
    check(
      'the webhook is named as a server setting',
      await seeText(/perimeter\.yaml on the server \(alerts\.webhook_url\)/)
    )
  }

  await goScreen('Dragnet')
  const card = page.getByText('Put Perimeter in front', { exact: true })
  check(
    'Protections carries a Put Perimeter in front card',
    !!(await until(() => visible(card), 20000))
  )
  check('the card states this app has no server', await seeText(/no server|This app has no server URL/))
})


// ---------------------------------------------------------------- 16. Lineup: compare a copy, proof, the notice gate
await step('16. Lineup: form, decode-only case, proof, draft notice, licence gate', async () => {
  // One app for the whole shell: pick Tradequote, then open Lineup.
  await pickApp('Tradequote')
  await goScreen('Lineup')
  check(
    'the product sentence says what Lineup does',
    await seeText(/Found a copy\? Lineup gathers the proof/)
  )
  const suspectField = page.getByLabel('Where is their copy?')
  check('the form names the suspect field', await visible(suspectField))
  check(
    'the marks line says what will be searched',
    await seeText(/Looking for \d+ marks?|No marks to search yet/)
  )
  check(
    'the AI judge is offered with its disclosure',
    await seeText(/Also ask the AI judge/)
  )
  check('the desk lists cases separately from the form', await seeText(/Cases/))

  // A decode-only comparison: a copy of the fixture with one of the app's own
  // record marks planted in it. The core decides the strength; the screen only
  // shows it.
  const suspect = join(ART, 'lineup-suspect')
  cpSync(ctx.fixtures.tradequote, suspect, { recursive: true })
  const gen = await api('POST', '/api/tripwire/generate', { appId: ids.Tradequote })
  const cans = gen.json?.canaries ?? []
  const strong =
    cans.find((c) => c.kind === 'record') ??
    cans.find((c) => c.kind === 'data-row-id') ??
    cans.find((c) => typeof c.value === 'string' && c.value.length >= 8)
  check('the app has a mark to plant', !!strong, gen.text.slice(0, 120))
  if (strong) {
    writeFileSync(
      join(suspect, 'lineup-marker.ts'),
      `// planted by the suite, never shipped\n${strong.body || `export const copyId = ${JSON.stringify(strong.value)}`}\n`,
    )
  }

  const licence = (await api('GET', '/api/license')).json ?? {}
  const unlocked = licence.active === true && Array.isArray(licence.unlocked) && licence.unlocked.includes('lineup')

  await suspectField.fill(suspect)
  check(
    'the form says a folder was understood',
    await seeText(/Folder — read on disk/)
  )

  if (!unlocked) {
    // The suite runs a free plan: the gate must read as an unlock, never a retry.
    check('a free plan shows the licence strip', await seeText(/Lineup is part of Overclock/))
    check('the strip offers a plan, not a retry', await visible(page.getByRole('button', { name: 'See plans', exact: true })))
    await page.getByRole('button', { name: 'Compare', exact: true }).click()
    check(
      'Compare answers the gate in plain words',
      await seeText(/needs an Overclock licence/, 20000)
    )
    check('the gate is not a generic failure hint', !(await seeText(/core log on :7710/, 1500)))
    return
  }

  await page.getByRole('button', { name: 'Compare', exact: true }).click()
  const proved = await until(() => visible(page.getByText('Proof', { exact: true })), 120000, 500)
  check('the planted mark makes the case Proof', !!proved)
  if (!proved) return
  check('the case names the suspect folder', await seeText(/lineup-suspect/))
  check('marks are listed with their count', await seeText(/Marks found · \d+/))
  check('the timeline leads with the snapshot', await seeText(/Proof timeline/))
  check(
    'decode-only says screens were not compared',
    await seeText(/Screens were not compared/)
  )
  check('the case offers its status control', await seeText(/Status/))

  // The draft is built from the notice profile; with none, the dialog says so.
  const draftButton = page.getByRole('button', { name: 'Draft notice', exact: true })
  check('a Proof case offers Draft notice', !!(await until(() => visible(draftButton), 10000)))
  await draftButton.click()
  const dialog = page.getByRole('dialog')
  check('the draft opens in a dialog', !!(await until(() => visible(dialog), 15000)))
  check(
    'the dialog names the missing profile details',
    await seeText(/missing details only you can give/)
  )
  check('the dialog links to Settings', await seeText(/Settings → Notice details/))
  check('the dialog says Sentinel does not send it', await seeText(/Sentinel does not send it/))
  await page.getByRole('button', { name: 'Close', exact: true }).click()

  // The profile lives in Settings.
  await goScreen('General')
  check('Settings has a Notice details section', await seeText(/Notice details/))
  check('the profile asks for a name and an email', (await visible(page.getByLabel('Your name', { exact: true }))) && (await visible(page.getByLabel('Email', { exact: true }))))
  await shot('16-lineup')
})

// ---------------------------------------------------------------- 17. Final: errors and requests
section('17. Final: page errors, console errors, failed or error requests')
check('no uncaught page errors', pageErrors.length === 0, pageErrors.slice(0, 3).join(' | '))
check('no console errors (whitelisted 404s and expected rejections excluded)', consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '))
check('no failed or 4xx/5xx requests (whitelisted ones excluded)', badRequests.length === 0, badRequests.slice(0, 5).join(' | '))
console.log(`expected rejections (bad add-app folder): ${expectedRejections.join(', ') || 'none'}`)
await shot('11-final')
await browser.close()
console.log(`artifacts: ${ART}`)
done()
