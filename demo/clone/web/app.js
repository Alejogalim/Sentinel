// Clone UI — plain DOM, no framework, no build step.
const $ = (sel) => document.querySelector(sel)

const state = {
  regions: [],
  region: 'west',
  drafts: [],
  catalog: { q: '', page: 1, pages: 1, total: 0, pageSize: 20 },
  quotes: [],
  saving: false,
}

const money = (v) =>
  (Number.isFinite(v) ? v : 0).toLocaleString('en-US', { style: 'currency', currency: 'USD' })

async function api(path, opts) {
  const res = await fetch(path, opts)
  const text = await res.text()
  let body = null
  try {
    body = text ? JSON.parse(text) : null
  } catch {
    body = null
  }
  if (!res.ok) throw new Error((body && body.error) || `HTTP ${res.status}`)
  return body
}

function el(tag, className, text) {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (text !== undefined && text !== null) node.textContent = String(text)
  return node
}

function regionPricing() {
  return state.regions.find((r) => r.id === state.region) || state.regions[0]
}

// Same ladder the original UI advertises.
function volumeDiscount(qty) {
  if (qty >= 500) return 0.07
  if (qty >= 100) return 0.04
  if (qty >= 25) return 0.015
  return 0
}

function round2(v) {
  return Math.round(v * 100) / 100
}

function priceLine(m, r, qty) {
  const listPrice = round2(m.basePrice * r.multiplier)
  const discount = volumeDiscount(qty)
  const unitPrice = round2(listPrice * (1 - discount))
  return { sku: m.sku, name: m.name, unit: m.unit, qty, listPrice, unitPrice, discount, total: round2(unitPrice * qty) }
}

function computeTotals(lines, r) {
  let subtotal = 0
  let discounted = 0
  for (const l of lines) {
    subtotal += l.listPrice * l.qty
    discounted += l.total
  }
  subtotal = round2(subtotal)
  discounted = round2(discounted)
  const discount = round2(subtotal - discounted)
  const freight = lines.length > 0 && discounted < 500 ? r.freight : 0
  const tax = round2((discounted + freight) * r.taxRate)
  return { subtotal, discount, freight, tax, total: round2(discounted + freight + tax) }
}

function showTab(tab) {
  for (const button of document.querySelectorAll('.nav-item')) {
    button.classList.toggle('active', button.dataset.tab === tab)
  }
  for (const section of document.querySelectorAll('.tab')) {
    section.hidden = section.id !== 'tab-' + tab
  }
  if (tab === 'quotes') loadQuotes()
}

// ---- Materials catalog ----

async function loadCatalog() {
  const { q, page, pageSize } = state.catalog
  const body = await api(
    '/api/materials?q=' + encodeURIComponent(q) + '&page=' + page + '&pageSize=' + pageSize,
  )
  state.catalog.total = body.total
  state.catalog.pages = body.pages
  $('#materials-hint').textContent = body.total.toLocaleString() + ' stocked items'
  $('#materials-lede').textContent = body.total.toLocaleString() + ' stocked items from the branch catalog.'

  const tbody = $('#catalog-body')
  tbody.replaceChildren()
  for (const m of body.items) {
    const tr = el('tr')
    const item = el('td')
    item.append(el('strong', null, m.name))
    item.append(el('div', 'small muted', m.brand + ' · ' + m.sku))
    tr.append(item)
    const cat = el('td')
    cat.append(el('span', 'tag', m.category))
    tr.append(cat)
    tr.append(el('td', 'small muted', 'per ' + m.unit))
    tr.append(el('td', 'num', money(m.basePrice)))
    tr.append(el('td', 'num', m.stock))
    tr.append(el('td', 'num small muted', m.leadDays + ' d'))
    tbody.append(tr)
  }
  $('#catalog-empty').hidden = body.items.length > 0
  $('#page-label').textContent = 'Page ' + body.page + ' of ' + Math.max(body.pages, 1)
  $('#prev-page').disabled = body.page <= 1
  $('#next-page').disabled = body.page >= body.pages
}

// ---- Quote builder ----

let searchTimer = null

function searchMaterials(term) {
  clearTimeout(searchTimer)
  if (!term.trim()) {
    $('#search-results').hidden = true
    $('#search-empty').hidden = true
    return
  }
  searchTimer = setTimeout(async () => {
    const body = await api('/api/materials?q=' + encodeURIComponent(term) + '&page=1&pageSize=8')
    const tbody = $('#search-body')
    tbody.replaceChildren()
    for (const m of body.items) {
      const tr = el('tr')
      const item = el('td')
      item.append(el('strong', null, m.name))
      item.append(el('div', 'small muted', m.brand + ' · ' + m.category + ' · ' + m.sku))
      tr.append(item)
      tr.append(el('td', 'num', money(m.basePrice)))
      tr.append(el('td', 'num small muted', 'per ' + m.unit))
      tr.addEventListener('click', () => addDraft(m))
      tbody.append(tr)
    }
    $('#search-results').hidden = body.items.length === 0
    $('#search-empty').hidden = body.items.length !== 0
    $('#search-empty').textContent = 'No matches for “' + term + '”.'
  }, 150)
}

function addDraft(m) {
  if (!state.drafts.some((d) => d.material.sku === m.sku)) {
    state.drafts.push({ material: m, qty: 1 })
  }
  $('#material-search').value = ''
  $('#search-results').hidden = true
  $('#search-empty').hidden = true
  renderDrafts()
}

function renderDrafts() {
  const tbody = $('#drafts-body')
  tbody.replaceChildren()
  const region = regionPricing()
  const lines = region ? state.drafts.map((d) => priceLine(d.material, region, d.qty)) : []

  for (const draft of state.drafts) {
    const line = lines.find((l) => l.sku === draft.material.sku)
    const tr = el('tr')
    const item = el('td')
    item.append(el('strong', null, draft.material.name))
    const meta = el('div', 'small muted')
    meta.textContent = draft.material.sku + ' · per ' + draft.material.unit
    if (line && line.discount > 0) {
      meta.append(document.createTextNode(' '))
      meta.append(el('span', 'tag', Math.round(line.discount * 100) + '% volume'))
    }
    item.append(meta)
    tr.append(item)

    const qtyCell = el('td', 'num')
    const input = el('input', 'qty')
    input.type = 'number'
    input.min = '1'
    input.value = String(draft.qty)
    input.setAttribute('aria-label', 'Quantity for ' + draft.material.name)
    input.addEventListener('change', () => {
      draft.qty = Math.max(1, Number(input.value) || 1)
      renderDrafts()
    })
    qtyCell.append(input)
    tr.append(qtyCell)

    tr.append(el('td', 'num', line ? money(line.unitPrice) : '—'))
    tr.append(el('td', 'num', line ? money(line.total) : '—'))
    const removeCell = el('td', 'num')
    const remove = el('button', 'ghost', 'Remove')
    remove.addEventListener('click', () => {
      state.drafts = state.drafts.filter((d) => d.material.sku !== draft.material.sku)
      renderDrafts()
    })
    removeCell.append(remove)
    tr.append(removeCell)
    tbody.append(tr)
  }

  $('#drafts-empty').hidden = state.drafts.length > 0
  $('#drafts-table').hidden = state.drafts.length === 0

  const totals = region
    ? computeTotals(lines, region)
    : { subtotal: 0, discount: 0, freight: 0, tax: 0, total: 0 }
  $('#t-subtotal').textContent = money(totals.subtotal)
  $('#t-discount').textContent = totals.discount > 0 ? '−' + money(totals.discount) : money(0)
  $('#t-freight').textContent = money(totals.freight)
  $('#t-tax').textContent = money(totals.tax)
  $('#t-taxrate').textContent = region ? '(' + (region.taxRate * 100).toFixed(2) + '%)' : ''
  $('#t-total').textContent = money(totals.total)
  updateSubmit()
}

function updateSubmit() {
  $('#create-quote').disabled =
    state.saving || !$('#customer').value.trim() || state.drafts.length === 0
}

async function createQuote() {
  const region = regionPricing()
  if (!region) return
  state.saving = true
  $('#quote-error').hidden = true
  $('#create-quote').textContent = 'Saving…'
  updateSubmit()
  try {
    const quote = await api('/api/quotes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        customer: $('#customer').value.trim(),
        region: region.id,
        notes: $('#notes').value.trim(),
        items: state.drafts.map((d) => ({ sku: d.material.sku, qty: d.qty })),
      }),
    })
    const banner = $('#quote-banner')
    banner.replaceChildren()
    banner.append(document.createTextNode('Quote '))
    banner.append(el('strong', null, quote.id))
    banner.append(document.createTextNode(' saved for ' + quote.customer + ' — ' + money(quote.total) + '.'))
    banner.hidden = false

    state.drafts = []
    $('#customer').value = ''
    $('#notes').value = ''
    renderDrafts()
    loadQuotes()
  } catch (e) {
    $('#quote-error').textContent = e.message
    $('#quote-error').hidden = false
  } finally {
    state.saving = false
    $('#create-quote').textContent = 'Create quote'
    updateSubmit()
  }
}

// ---- Quotes ----

async function loadQuotes() {
  try {
    state.quotes = (await api('/api/quotes')) || []
  } catch {
    state.quotes = []
  }
  const tbody = $('#quotes-body')
  tbody.replaceChildren()
  for (const q of state.quotes) {
    const tr = el('tr')
    tr.append(el('td', null, q.id))
    tr.append(el('td', null, q.customer))
    tr.append(el('td', null, q.region))
    tr.append(el('td', 'num', q.lines.length))
    tr.append(el('td', 'num', money(q.total)))
    tbody.append(tr)
  }
  $('#quotes-empty').hidden = state.quotes.length > 0
  $('#quotes-table').hidden = state.quotes.length === 0
}

// ---- Boot ----

async function boot() {
  try {
    state.regions = await api('/api/regions')
  } catch (e) {
    const banner = $('#quote-banner')
    banner.textContent = 'Could not reach the Tradequote API (' + e.message + ').'
    banner.hidden = false
  }
  const select = $('#region')
  select.replaceChildren()
  for (const r of state.regions) {
    const option = el('option', null, r.name + ' · ' + Math.round((r.multiplier - 1) * 100) + '% uplift')
    option.value = r.id
    select.append(option)
  }
  if (state.regions.length && !state.regions.some((r) => r.id === state.region)) {
    state.region = state.regions[0].id
  }
  select.value = state.region

  for (const button of document.querySelectorAll('.nav-item')) {
    button.addEventListener('click', () => showTab(button.dataset.tab))
  }
  $('#catalog-search').addEventListener('input', (e) => {
    state.catalog.q = e.target.value
    state.catalog.page = 1
    loadCatalog()
  })
  $('#prev-page').addEventListener('click', () => {
    if (state.catalog.page > 1) {
      state.catalog.page--
      loadCatalog()
    }
  })
  $('#next-page').addEventListener('click', () => {
    if (state.catalog.page < state.catalog.pages) {
      state.catalog.page++
      loadCatalog()
    }
  })
  $('#material-search').addEventListener('input', (e) => searchMaterials(e.target.value))
  $('#customer').addEventListener('input', updateSubmit)
  select.addEventListener('change', () => {
    state.region = select.value
    renderDrafts()
  })
  $('#create-quote').addEventListener('click', createQuote)
  $('#tab-select').addEventListener('change', (e) => showTab(e.target.value))

  showTab('quote')
  renderDrafts()
  loadCatalog()
  loadQuotes()
}

boot()
