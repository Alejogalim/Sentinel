#!/usr/bin/env node
// Headless-browser scraper: visits the Tradequote UI in Chromium and pages
// through the Materials table with no think-time. SIMULATED agent session.
//
// Usage:
//   node playwright_scraper.js --base http://127.0.0.1:8002 --locale en-US \
//       --pages 25 --max-ms 90000
const { chromium } = require('playwright-core')

function arg(name, def) {
  const i = process.argv.indexOf('--' + name)
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def
}

async function main() {
  const base = arg('base', 'http://127.0.0.1:8002')
  const locale = arg('locale', 'en-US')
  const pages = parseInt(arg('pages', '25'), 10)
  const maxMs = parseInt(arg('max-ms', '90000'), 10)
  const started = Date.now()
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox'],
  })
  const context = await browser.newContext({ locale })
  const page = await context.newPage()
  let actions = 0
  try {
    await page.goto(base + '/', { waitUntil: 'domcontentloaded', timeout: 30000 })
    actions++
    // Visit each tab once.
    for (const name of ['Materials', 'Quotes', 'Settings', 'New quote']) {
      await page.getByRole('button', { name: new RegExp(name) }).click({ timeout: 5000 }).catch(() => {})
      actions++
      await page.waitForTimeout(120)
    }
    await page.getByRole('button', { name: /Materials/ }).click({ timeout: 5000 }).catch(() => {})
    await page.waitForTimeout(200)
    // Hammer Next as fast as the UI allows.
    for (let i = 0; i < pages && Date.now() - started < maxMs; i++) {
      const next = page.getByRole('button', { name: 'Next' })
      const disabled = await next.isDisabled().catch(() => true)
      if (disabled) break
      await next.click({ timeout: 5000 }).catch(() => {})
      actions++
      await page.waitForTimeout(150)
    }
    await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {})
    actions++
  } finally {
    await browser.close().catch(() => {})
  }
  console.log(JSON.stringify({ locale, actions, duration_ms: Date.now() - started }))
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
