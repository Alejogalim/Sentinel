import { useEffect, useMemo, useState } from 'react'
import { createQuote, searchMaterials } from '../api'
import type { Quote } from '../api'
import { computeTotals, money, priceLine } from '../lib/pricing'
import type { Material, Region } from '../lib/pricing'

type Draft = { material: Material; qty: number }

export default function NewQuote({
  regions,
  onCreated,
}: {
  regions: Region[]
  onCreated: () => void
}) {
  const [customer, setCustomer] = useState('')
  const [regionID, setRegionID] = useState('west')
  const [notes, setNotes] = useState('')
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<Material[]>([])
  const [drafts, setDrafts] = useState<Draft[]>([])
  const [saving, setSaving] = useState(false)
  const [created, setCreated] = useState<Quote | null>(null)
  const [error, setError] = useState<string | null>(null)

  const region = regions.find((r) => r.id === regionID) ?? regions[0]

  useEffect(() => {
    if (!query.trim()) {
      setResults([])
      return
    }
    let alive = true
    searchMaterials(query, 1, 8)
      .then((p) => alive && setResults(p.items))
      .catch(() => alive && setResults([]))
    return () => {
      alive = false
    }
  }, [query])

  const lines = useMemo(
    () => (region ? drafts.map((d) => priceLine(d.material, region, d.qty)) : []),
    [drafts, region],
  )
  const totals = useMemo(
    () => (region ? computeTotals(lines, region) : { subtotal: 0, discount: 0, freight: 0, tax: 0, total: 0 }),
    [lines, region],
  )

  function add(m: Material) {
    setDrafts((d) => (d.some((x) => x.material.sku === m.sku) ? d : [...d, { material: m, qty: 1 }]))
    setQuery('')
    setResults([])
  }

  function setQty(sku: string, qty: number) {
    setDrafts((d) => d.map((x) => (x.material.sku === sku ? { ...x, qty } : x)))
  }

  function remove(sku: string) {
    setDrafts((d) => d.filter((x) => x.material.sku !== sku))
  }

  async function submit() {
    setSaving(true)
    setError(null)
    try {
      const quote = await createQuote({
        customer,
        region: regionID,
        notes,
        items: drafts.map((d) => ({ sku: d.material.sku, qty: d.qty })),
      })
      setCreated(quote)
      setDrafts([])
      setCustomer('')
      setNotes('')
      onCreated()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const canSubmit = customer.trim().length > 0 && drafts.length > 0 && !saving

  return (
    <>
      <h1>New quote</h1>
      <p className="lede">Pick materials, set quantities, send it. Prices follow the current branch region.</p>

      {created && (
        <div className="banner">
          Quote <strong>{created.id}</strong> saved for {created.customer} — {money(created.total)}.
        </div>
      )}

      <div className="grid-2">
        <div className="stack">
          <section className="card">
            <h2>Customer</h2>
            <div className="row">
              <div>
                <label htmlFor="customer">Customer or job</label>
                <input
                  id="customer"
                  value={customer}
                  onChange={(e) => setCustomer(e.target.value)}
                  placeholder="Harbor Point Builders"
                />
              </div>
              <div>
                <label htmlFor="region">Region</label>
                <select id="region" value={regionID} onChange={(e) => setRegionID(e.target.value)}>
                  {regions.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name} · {Math.round((r.multiplier - 1) * 100)}% uplift
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div style={{ marginTop: 12 }}>
              <label htmlFor="notes">Notes (optional)</label>
              <input
                id="notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Phase 2 lobby, delivery week of Dec 15"
              />
            </div>
          </section>

          <section className="card">
            <h2>Materials</h2>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search SKU, name, brand or category — try “seam tile”"
              aria-label="Search materials"
            />
            {results.length > 0 && (
              <div className="results">
                <table>
                  <tbody>
                    {results.map((m) => (
                      <tr key={m.sku} onClick={() => add(m)}>
                        <td>
                          <strong>{m.name}</strong>
                          <div className="small muted">
                            {m.brand} · {m.category} · {m.sku}
                          </div>
                        </td>
                        <td className="num">{money(m.basePrice)}</td>
                        <td className="num small muted">per {m.unit}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {query.trim() && results.length === 0 && <p className="empty">No matches for “{query}”.</p>}
          </section>

          <section className="card">
            <h2>Line items</h2>
            {drafts.length === 0 ? (
              <p className="empty">Nothing added yet. Search above and click a material.</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Item</th>
                    <th className="num">Qty</th>
                    <th className="num">Unit</th>
                    <th className="num">Total</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {drafts.map((d) => {
                    const line = lines.find((l) => l.sku === d.material.sku)
                    return (
                      <tr key={d.material.sku}>
                        <td>
                          <strong>{d.material.name}</strong>
                          <div className="small muted">
                            {d.material.sku} · per {d.material.unit}
                            {line && line.discount > 0 && (
                              <>
                                {' '}
                                <span className="tag">{Math.round(line.discount * 100)}% volume</span>
                              </>
                            )}
                          </div>
                        </td>
                        <td className="num">
                          <input
                            className="qty"
                            type="number"
                            min={1}
                            value={d.qty}
                            onChange={(e) => setQty(d.material.sku, Math.max(1, Number(e.target.value)))}
                            aria-label={`Quantity for ${d.material.name}`}
                          />
                        </td>
                        <td className="num">{line ? money(line.unitPrice) : '—'}</td>
                        <td className="num">{line ? money(line.total) : '—'}</td>
                        <td className="num">
                          <button className="ghost" onClick={() => remove(d.material.sku)}>
                            Remove
                          </button>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
          </section>
        </div>

        <aside className="card">
          <h2>Summary</h2>
          <div className="totals">
            <div>
              <span>Subtotal</span>
              <span>{money(totals.subtotal)}</span>
            </div>
            <div>
              <span>Volume discount</span>
              <span>{totals.discount > 0 ? `−${money(totals.discount)}` : money(0)}</span>
            </div>
            <div>
              <span>Freight {totals.freight === 0 && <span className="small muted">(free over $500)</span>}</span>
              <span>{money(totals.freight)}</span>
            </div>
            <div>
              <span>Tax {region ? <span className="small muted">({(region.taxRate * 100).toFixed(2)}%)</span> : null}</span>
              <span>{money(totals.tax)}</span>
            </div>
            <div className="grand">
              <span>Total</span>
              <span>{money(totals.total)}</span>
            </div>
          </div>

          {error && <div className="banner error" style={{ marginTop: 14 }}>{error}</div>}

          <button
            className="primary"
            style={{ marginTop: 16, width: '100%' }}
            disabled={!canSubmit}
            onClick={submit}
          >
            {saving ? 'Saving…' : 'Create quote'}
          </button>
          <p className="small muted" style={{ marginTop: 10 }}>
            Quantities of 25+, 100+ and 500+ unlock 1.5%, 4% and 7%.
          </p>
        </aside>
      </div>
    </>
  )
}
