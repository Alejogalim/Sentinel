'use strict'
// flows.js — scripted, human-like browsing flows for the Tradequote demo.
//
// These are simulations, not recordings of real people: the driver replays
// plausible navigation patterns through a real headless Chromium so Perimeter
// sees browser-shaped traffic (assets, referers, think time, revisits).
//
// Each flow keeps acting until ctx.deadline passes. Actions are paced by
// 1-12 s think time; the driver compresses real session length to 60-120 s.

function mulberry32(seed) {
  let a = seed >>> 0
  return function () {
    a |= 0
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const randInt = (rng, lo, hi) => lo + Math.floor(rng() * (hi - lo + 1))
const pick = (rng, arr) => arr[Math.floor(rng() * arr.length)]

// think returns a human pause in ms: 1-12 s, skewed short with a long tail.
function think(rng) {
  const base = 1000 + Math.pow(rng(), 1.7) * 11000
  return Math.round(base + (rng() - 0.5) * 600) // jitter
}

// fastThink is a power user's pause in ms: 0.5-2 s.
function fastThink(rng) {
  return Math.round(500 + rng() * 1500)
}

// touchThink is a phone user's pause: 1.5-4 s.
function touchThink(rng) {
  return Math.round(1500 + rng() * 2500)
}

// idle pauses with small mouse movement and no requests.
async function idle(page, rng, ms) {
  const until = Date.now() + ms
  while (Date.now() < until) {
    const vp = page.viewportSize() || { width: 1280, height: 800 }
    await page.mouse.move(
      randInt(rng, 80, vp.width - 80),
      randInt(rng, 120, vp.height - 80),
      { steps: randInt(rng, 3, 12) },
    )
    await sleep(randInt(rng, 400, 1200))
  }
}

async function readPause(page, rng) {
  await idle(page, rng, randInt(rng, 800, 3500))
}

async function scroll(page, rng) {
  const vp = page.viewportSize() || { width: 1280, height: 800 }
  await page.mouse.move(randInt(rng, 200, vp.width - 100), randInt(rng, 300, vp.height - 100), {
    steps: randInt(rng, 4, 14),
  })
  await page.mouse.wheel(0, randInt(rng, 120, 700))
  await sleep(randInt(rng, 300, 1100))
}

async function nav(page, rng, label) {
  await page.locator('nav .nav-item', { hasText: label }).first().click({ timeout: 15000 })
  await sleep(randInt(rng, 250, 800))
}

// type types key by key with human-ish gaps so the app's debounce fires naturally.
async function typeInto(page, rng, locator, text) {
  await locator.click({ timeout: 15000 })
  await locator.fill('', { timeout: 5000 }).catch(() => {})
  const per = randInt(rng, 55, 130)
  for (const ch of text) {
    await locator.press(ch).catch(() => locator.type(ch))
    await sleep(per + randInt(rng, -20, 40))
  }
}

const queries = [
  'seam tile', 'tile', 'grout', 'marine', 'deck', 'epoxy', 'sealant', 'primer', 'ledge',
  'mortar', 'screed', 'leveller', 'baseboard', 'trim', 'adhesive', 'nosing',
]

async function materialsSearch(page, rng) {
  const input = page.locator('input[aria-label="Search the catalog"]')
  if ((await input.count()) === 0) return
  const q = pick(rng, queries)
  await typeInto(page, rng, input, q)
  await sleep(randInt(rng, 500, 1200)) // debounce + render
  await readPause(page, rng)
}

async function paginate(page, rng, clicks) {
  for (let i = 0; i < clicks; i++) {
    const next = page.locator('.pager button', { hasText: 'Next' }).first()
    if ((await next.count()) === 0 || (await next.isDisabled().catch(() => true))) return
    await next.click({ timeout: 15000 })
    await readPause(page, rng)
  }
}

async function previousPage(page, rng) {
  const prev = page.locator('.pager button', { hasText: 'Previous' }).first()
  if ((await prev.count()) === 0 || (await prev.isDisabled().catch(() => true))) return
  await prev.click({ timeout: 15000 })
  await readPause(page, rng)
}

async function quoteSearch(page, rng) {
  const input = page.locator('input[aria-label="Search materials"]')
  if ((await input.count()) === 0) return
  const q = pick(rng, queries)
  await typeInto(page, rng, input, q)
  await sleep(randInt(rng, 400, 1000))
  const rows = page.locator('.results tbody tr')
  const n = await rows.count()
  if (n === 0) return
  await rows.nth(randInt(rng, 0, Math.min(n, 3) - 1)).click({ timeout: 15000 })
  await readPause(page, rng)
}

async function fillCustomer(page, rng, name) {
  const input = page.locator('#customer')
  if ((await input.count()) === 0) return
  await typeInto(page, rng, input, name)
}

async function setQuantity(page, rng) {
  const qty = page.locator('input.qty')
  const n = await qty.count()
  if (n === 0) return
  const values = [1, 2, 4, 6, 10, 12, 25, 40, 60, 120, 200]
  await qty.nth(randInt(rng, 0, n - 1)).fill(String(pick(rng, values)), { timeout: 10000 })
  await sleep(randInt(rng, 300, 900))
}

async function region(page, rng) {
  const sel = page.locator('#region')
  if ((await sel.count()) === 0) return
  await sel.selectOption(pick(rng, ['west', 'central', 'east']))
  await sleep(randInt(rng, 300, 900))
}

async function submitQuote(page, rng) {
  const btn = page.locator('button.primary', { hasText: 'Create quote' }).first()
  if ((await btn.count()) === 0) return
  if (await btn.isDisabled().catch(() => true)) return
  await btn.click({ timeout: 15000 })
  await sleep(randInt(rng, 500, 1500))
}

async function viewQuote(page, rng) {
  const view = page.locator('button.ghost', { hasText: 'View' }).first()
  if ((await view.count()) === 0) return
  await view.click({ timeout: 15000 })
  await readPause(page, rng)
  const close = page.locator('button.ghost', { hasText: 'Close' }).first()
  if ((await close.count()) > 0) await close.click({ timeout: 10000 }).catch(() => {})
}

async function reload(page, rng) {
  await page.reload({ waitUntil: 'load', timeout: 20000 }).catch(() => {})
  await readPause(page, rng)
}

// home returns to the app root: a same-URL navigation, like a human clicking
// the brand or pressing the address bar entry again.
async function home(page, ctx, rng) {
  await page.goto(ctx.base + '/', { waitUntil: 'load', timeout: 25000 })
  await readPause(page, rng)
}

const customers = [
  'Harbor Point Builders', 'Northline Contracting', 'Cedar & Co Interiors',
  'R. Alvarez Renovations', 'Summit Facilities', 'Brightwater Kitchens',
  'Fair Oak Construction', 'Pinecrest Property', 'M. Okafor Tiling',
  'Lighthouse Restorations', 'Granite Row Builders', 'Westgate Maintenance',
]

// --- power-user helpers: fast typing, short pauses, no reading --------------

async function fastType(page, rng, locator, text) {
  await locator.click({ timeout: 15000 })
  await locator.fill('', { timeout: 5000 }).catch(() => {})
  const per = randInt(rng, 25, 70)
  for (const ch of text) {
    await locator.press(ch).catch(() => locator.type(ch))
    await sleep(per + randInt(rng, -10, 20))
  }
}

async function powerSearch(page, rng) {
  const input = page.locator('input[aria-label="Search the catalog"]')
  if ((await input.count()) === 0) return
  await fastType(page, rng, input, pick(rng, queries))
  await sleep(randInt(rng, 250, 600))
}

async function powerPaginate(page, rng) {
  const next = page.locator('.pager button', { hasText: 'Next' }).first()
  if ((await next.count()) === 0 || (await next.isDisabled().catch(() => true))) return
  await next.click({ timeout: 15000 })
  await sleep(randInt(rng, 350, 800))
}

async function powerScroll(page, rng) {
  await page.mouse.wheel(0, randInt(rng, 250, 900))
  await sleep(randInt(rng, 150, 450))
}

async function powerAddLine(page, rng) {
  const input = page.locator('input[aria-label="Search materials"]')
  if ((await input.count()) === 0) return
  await fastType(page, rng, input, pick(rng, queries))
  await sleep(randInt(rng, 350, 700))
  const rows = page.locator('.results tbody tr')
  const n = await rows.count()
  if (n === 0) return
  await rows.nth(randInt(rng, 0, Math.min(n, 4) - 1)).click({ timeout: 15000 })
  await sleep(randInt(rng, 300, 700))
}

async function powerFillCustomer(page, rng) {
  const input = page.locator('#customer')
  if ((await input.count()) === 0) return
  await fastType(page, rng, input, pick(rng, customers))
}

async function powerSubmitQuote(page, rng) {
  const btn = page.locator('button.primary', { hasText: 'Create quote' }).first()
  if ((await btn.count()) === 0 || (await btn.isDisabled().catch(() => true))) return
  await btn.click({ timeout: 15000 })
  await sleep(randInt(rng, 400, 900))
}

// --- mobile helpers: touch taps, slower thumb typing ------------------------

async function touch(locator) {
  await locator.tap({ timeout: 15000 }).catch(() => locator.click({ timeout: 15000 }))
}

async function tapNav(page, rng, label) {
  const item = page.locator('nav .nav-item', { hasText: label }).first()
  if ((await item.count()) === 0) return
  await item.scrollIntoViewIfNeeded({ timeout: 5000 }).catch(() => {})
  await touch(item)
  await sleep(randInt(rng, 500, 1400))
}

async function thumbType(page, rng, locator, text) {
  await touch(locator)
  await locator.fill('', { timeout: 5000 }).catch(() => {})
  const per = randInt(rng, 80, 180)
  for (const ch of text) {
    await locator.press(ch).catch(() => locator.type(ch))
    await sleep(per + randInt(rng, -25, 45))
  }
}

async function mobileSearch(page, rng) {
  const input = page.locator('input[aria-label="Search the catalog"]')
  if ((await input.count()) === 0) return
  await thumbType(page, rng, input, pick(rng, queries))
  await sleep(randInt(rng, 700, 1600))
}

async function mobilePaginate(page, rng) {
  // The pager sits under a table that scrolls inside the card at phone widths
  // (see .card { overflow-x: auto } in the app CSS). Before that fix the grid
  // column widened to the table, the page overflowed 390px, and a tap at the
  // Next button's coordinates landed on a <td> and silently did nothing. Tap
  // the real pager and confirm the page label actually moved.
  const label = page.locator('.pager span').first()
  if ((await label.count()) === 0) return
  const before = await label.textContent().catch(() => null)
  const next = page.locator('.pager button', { hasText: 'Next' }).first()
  if ((await next.count()) === 0 || (await next.isDisabled().catch(() => true))) return
  await next.scrollIntoViewIfNeeded({ timeout: 5000 }).catch(() => {})
  await touch(next)
  await page
    .waitForFunction(
      (prev) => {
        const el = document.querySelector('.pager span')
        return el && el.textContent !== prev
      },
      before,
      { timeout: 1500 },
    )
    .catch(() => next.click({ timeout: 5000 }).catch(() => {}))
  await sleep(randInt(rng, 800, 1800))
}

async function mobileScroll(page, rng) {
  await page.mouse.wheel(0, randInt(rng, 200, 800))
  await sleep(randInt(rng, 500, 1400))
}

async function mobileQuoteSearch(page, rng) {
  const input = page.locator('input[aria-label="Search materials"]')
  if ((await input.count()) === 0) return
  await thumbType(page, rng, input, pick(rng, queries))
  await sleep(randInt(rng, 700, 1500))
  const rows = page.locator('.results tbody tr')
  const n = await rows.count()
  if (n === 0) return
  await touch(rows.nth(randInt(rng, 0, Math.min(n, 3) - 1)))
  await sleep(randInt(rng, 600, 1400))
}

// --- keyboard-first helpers: focus + type + Enter ---------------------------

async function kbdSearch(page, rng) {
  const input = page.locator('input[aria-label="Search the catalog"]')
  if ((await input.count()) === 0) return
  await input.focus()
  await page.keyboard.type(pick(rng, queries), { delay: randInt(rng, 40, 110) })
  await page.keyboard.press('Enter')
  await sleep(randInt(rng, 500, 1300))
}

async function kbdQuoteSearch(page, rng) {
  const input = page.locator('input[aria-label="Search materials"]')
  if ((await input.count()) === 0) return
  await input.focus()
  await page.keyboard.type(pick(rng, queries), { delay: randInt(rng, 40, 110) })
  await sleep(randInt(rng, 500, 1200))
}

async function kbdActivate(page, rng, label) {
  const item = page.locator('nav .nav-item', { hasText: label }).first()
  if ((await item.count()) === 0) return
  await item.focus()
  await page.keyboard.press('Enter')
  await sleep(randInt(rng, 500, 1400))
}

async function kbdPager(page, rng) {
  const next = page.locator('.pager button', { hasText: 'Next' }).first()
  if ((await next.count()) === 0 || (await next.isDisabled().catch(() => true))) return
  await next.focus()
  await page.keyboard.press('Enter')
  await sleep(randInt(rng, 500, 1200))
}

async function kbdTabTraverse(page, rng) {
  const n = randInt(rng, 3, 9)
  for (let i = 0; i < n; i++) {
    await page.keyboard.press('Tab')
    await sleep(randInt(rng, 120, 400))
  }
  if (rng() > 0.4) await page.keyboard.press('Enter')
  await sleep(randInt(rng, 500, 1300))
}

// A style is a list of named actions; each loop turn picks one weighted by the
// style. Unknown/failed actions fall through to a safe reload or nav.
const styles = {
  // browser: wanders the whole app, reads, paginates a little, revisits.
  browser: [
    { w: 3, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 3, run: (p, c, r) => materialsSearch(p, r) },
    { w: 2, run: (p, c, r) => paginate(p, r, randInt(r, 1, 2)) },
    { w: 2, run: (p, c, r) => nav(p, r, 'New quote') },
    { w: 2, run: (p, c, r) => nav(p, r, 'Quotes') },
    { w: 1, run: (p, c, r) => nav(p, r, 'Settings') },
    { w: 2, run: (p, c, r) => scroll(p, r) },
    { w: 1, run: (p, c, r) => viewQuote(p, r) },
    { w: 1, run: (p, c, r) => reload(p, r) },
    { w: 1, run: (p, c, r) => idle(p, r, randInt(r, 2500, 9000)) },
  ],
  // quote: goes straight at the quote form and creates one or two quotes.
  quote: [
    { w: 5, run: (p, c, r) => quoteSearch(p, r) },
    { w: 2, run: (p, c, r) => setQuantity(p, r) },
    { w: 2, run: (p, c, r) => fillCustomer(p, r, pick(r, customers)) },
    { w: 1, run: (p, c, r) => region(p, r) },
    { w: 2, run: (p, c, r) => submitQuote(p, r) },
    { w: 2, run: (p, c, r) => nav(p, r, 'Quotes') },
    { w: 2, run: (p, c, r) => viewQuote(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'New quote') },
    { w: 1, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 1, run: (p, c, r) => scroll(p, r) },
  ],
  // skimmer: reads the catalog fast, mostly search + a page or two, then leaves.
  skimmer: [
    { w: 5, run: (p, c, r) => materialsSearch(p, r) },
    { w: 3, run: (p, c, r) => paginate(p, r, 1) },
    { w: 1, run: (p, c, r) => previousPage(p, r) },
    { w: 2, run: (p, c, r) => scroll(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'New quote') },
    { w: 1, run: (p, c, r) => quoteSearch(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 1, run: (p, c, r) => idle(p, r, randInt(r, 1500, 6000)) },
  ],
  // returner: a first pass, a long idle, then comes back and revisits pages.
  returner: [
    { w: 3, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 2, run: (p, c, r) => materialsSearch(p, r) },
    { w: 2, run: (p, c, r) => paginate(p, r, 1) },
    { w: 2, run: (p, c, r) => idle(p, r, randInt(r, 9000, 20000)) },
    { w: 2, run: (p, c, r) => reload(p, r) },
    { w: 2, run: (p, c, r) => home(p, c, r) },
    { w: 2, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 1, run: (p, c, r) => previousPage(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'Quotes') },
    { w: 1, run: (p, c, r) => nav(p, r, 'Settings') },
    { w: 1, run: (p, c, r) => scroll(p, r) },
  ],
  // researcher: search-heavy product hunting, filters, back and forth.
  researcher: [
    { w: 4, run: (p, c, r) => materialsSearch(p, r) },
    { w: 2, run: (p, c, r) => paginate(p, r, 1) },
    { w: 2, run: (p, c, r) => previousPage(p, r) },
    { w: 3, run: (p, c, r) => nav(p, r, 'New quote') },
    { w: 3, run: (p, c, r) => quoteSearch(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 1, run: (p, c, r) => scroll(p, r) },
    { w: 2, run: (p, c, r) => readPause(p, r) },
  ],
  // power: a fast desktop user, 0.5-2 s between actions, no reading pauses.
  // Rapid search, pagination and quote entry; this is the highest-rpm human.
  power: [
    { w: 4, run: (p, c, r) => powerSearch(p, r) },
    { w: 3, run: (p, c, r) => powerPaginate(p, r) },
    { w: 3, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 2, run: (p, c, r) => nav(p, r, 'New quote') },
    { w: 2, run: (p, c, r) => powerAddLine(p, r) },
    { w: 1, run: (p, c, r) => powerFillCustomer(p, r) },
    { w: 1, run: (p, c, r) => powerSubmitQuote(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'Quotes') },
    { w: 1, run: (p, c, r) => powerScroll(p, r) },
    { w: 1, run: (p, c, r) => idle(p, r, randInt(r, 500, 1500)) },
  ],
  // mobile: a phone user on a narrow viewport, touch taps, slow thumb typing.
  mobile: [
    { w: 4, run: (p, c, r) => tapNav(p, r, 'Materials') },
    { w: 3, run: (p, c, r) => mobileSearch(p, r) },
    { w: 2, run: (p, c, r) => mobilePaginate(p, r) },
    { w: 2, run: (p, c, r) => tapNav(p, r, 'New quote') },
    { w: 2, run: (p, c, r) => mobileQuoteSearch(p, r) },
    { w: 1, run: (p, c, r) => tapNav(p, r, 'Quotes') },
    { w: 2, run: (p, c, r) => mobileScroll(p, r) },
    { w: 1, run: (p, c, r) => idle(p, r, randInt(r, 1500, 4000)) },
  ],
  // keyboard: keyboard-first, focus and Enter instead of clicking, typing keys.
  keyboard: [
    { w: 4, run: (p, c, r) => kbdSearch(p, r) },
    { w: 3, run: (p, c, r) => kbdActivate(p, r, 'Materials') },
    { w: 2, run: (p, c, r) => kbdPager(p, r) },
    { w: 3, run: (p, c, r) => kbdActivate(p, r, 'New quote') },
    { w: 2, run: (p, c, r) => kbdQuoteSearch(p, r) },
    { w: 2, run: (p, c, r) => kbdTabTraverse(p, r) },
    { w: 1, run: (p, c, r) => kbdActivate(p, r, 'Quotes') },
    { w: 1, run: (p, c, r) => scroll(p, r) },
    { w: 1, run: (p, c, r) => readPause(p, r) },
  ],
  // slow: ordinary desktop pace, but every document load crosses a throttled
  // link (the eval driver applies CDP network emulation). Full reloads included.
  slow: [
    { w: 3, run: (p, c, r) => nav(p, r, 'Materials') },
    { w: 2, run: (p, c, r) => materialsSearch(p, r) },
    { w: 2, run: (p, c, r) => paginate(p, r, 1) },
    { w: 2, run: (p, c, r) => home(p, c, r) },
    { w: 2, run: (p, c, r) => reload(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'New quote') },
    { w: 1, run: (p, c, r) => quoteSearch(p, r) },
    { w: 1, run: (p, c, r) => nav(p, r, 'Quotes') },
    { w: 1, run: (p, c, r) => scroll(p, r) },
    { w: 2, run: (p, c, r) => idle(p, r, randInt(r, 3000, 10000)) },
  ],
}

styles.power.pace = fastThink
styles.mobile.pace = touchThink
styles.keyboard.pace = (rng) => Math.round(2000 + rng() * 4000)
styles.slow.pace = think

function pickAction(rng, style) {
  const total = style.reduce((s, a) => s + a.w, 0)
  let x = rng() * total
  for (const a of style) {
    x -= a.w
    if (x <= 0) return a
  }
  return style[style.length - 1]
}

// quotePrologue builds one real quote through the form before the random
// wandering starts, so quote-focused sessions actually exercise the workflow.
async function quotePrologue(page, ctx) {
  const rng = ctx.rng
  for (let i = 0; i < 2; i++) {
    await quoteSearch(page, rng)
    await sleep(think(rng) / 2)
  }
  await setQuantity(page, rng)
  await fillCustomer(page, rng, pick(rng, customers))
  await region(page, rng)
  await sleep(think(rng) / 2)
  await submitQuote(page, rng)
  await nav(page, rng, 'Quotes')
  await viewQuote(page, rng)
  await nav(page, rng, 'New quote')
}

// runFlow drives one fresh browser context until ctx.deadline. Every action is
// preceded by think time; failures are contained per action.
async function runFlow(kind, page, ctx) {
  const rng = ctx.rng
  const style = styles[kind] || styles.browser
  const pace = typeof style.pace === 'function' ? style.pace : think
  await page.goto(ctx.base + '/', { waitUntil: 'load', timeout: 25000 })
  await readPause(page, rng)
  if (kind === 'quote' && Date.now() < ctx.deadline) {
    try {
      await quotePrologue(page, ctx)
    } catch (err) {
      ctx.errors.push('prologue: ' + String(err && err.message ? err.message : err))
      await page.goto(ctx.base + '/', { waitUntil: 'load', timeout: 20000 }).catch(() => {})
    }
  }
  while (Date.now() < ctx.deadline) {
    await sleep(pace(rng))
    if (Date.now() >= ctx.deadline) break
    const action = pickAction(rng, style)
    try {
      await action.run(page, ctx, rng)
      ctx.actions.push(action.run.name || 'action')
    } catch (err) {
      // A human who hits a broken control just moves on or reloads.
      ctx.errors.push(String(err && err.message ? err.message : err))
      await page.goto(ctx.base + '/', { waitUntil: 'load', timeout: 20000 }).catch(() => {})
      await sleep(randInt(rng, 500, 1500))
    }
  }
}

module.exports = { runFlow, styles, mulberry32, sleep }
