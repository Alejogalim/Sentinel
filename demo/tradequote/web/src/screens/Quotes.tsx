import { useEffect, useState } from 'react'
import { listQuotes } from '../api'
import type { Quote } from '../api'
import { money } from '../lib/pricing'

export default function Quotes({ refresh }: { refresh: number }) {
  const [quotes, setQuotes] = useState<Quote[]>([])
  const [open, setOpen] = useState<Quote | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    listQuotes()
      .then(setQuotes)
      .catch((e: Error) => setError(e.message))
  }, [refresh])

  return (
    <>
      <h1>Quotes</h1>
      <p className="lede">Newest first. Quotes live in the branch for this demo session.</p>

      {error && <div className="banner error">{error}</div>}

      <section className="card">
        {quotes.length === 0 ? (
          <p className="empty">No quotes yet. Create one from “New quote”.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Quote</th>
                <th>Customer</th>
                <th>Region</th>
                <th className="num">Lines</th>
                <th className="num">Total</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {quotes.map((q) => (
                <tr key={q.id}>
                  <td>
                    <strong>{q.id}</strong>
                    <div className="small muted">{new Date(q.createdAt).toLocaleString()}</div>
                  </td>
                  <td>{q.customer}</td>
                  <td>
                    <span className="tag">{q.region}</span>
                  </td>
                  <td className="num">{q.lines.length}</td>
                  <td className="num">{money(q.total)}</td>
                  <td className="num">
                    <button className="ghost" onClick={() => setOpen(q)}>
                      View
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {open && (
        <section className="card" style={{ marginTop: 16 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
            <h2>
              {open.id} — {open.customer}
            </h2>
            <button className="ghost" onClick={() => setOpen(null)}>
              Close
            </button>
          </div>
          {open.notes && <p className="small muted">{open.notes}</p>}
          <table>
            <thead>
              <tr>
                <th>Item</th>
                <th className="num">Qty</th>
                <th className="num">Unit</th>
                <th className="num">Total</th>
              </tr>
            </thead>
            <tbody>
              {open.lines.map((l) => (
                <tr key={l.sku}>
                  <td>
                    {l.name}
                    <div className="small muted">
                      {l.sku} · per {l.unit}
                    </div>
                  </td>
                  <td className="num">{l.qty}</td>
                  <td className="num">{money(l.unitPrice)}</td>
                  <td className="num">{money(l.total)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="totals">
            <div>
              <span>Subtotal</span>
              <span>{money(open.subtotal)}</span>
            </div>
            <div>
              <span>Discount</span>
              <span>{open.discount > 0 ? `−${money(open.discount)}` : money(0)}</span>
            </div>
            <div>
              <span>Freight</span>
              <span>{money(open.freight)}</span>
            </div>
            <div>
              <span>Tax</span>
              <span>{money(open.tax)}</span>
            </div>
            <div className="grand">
              <span>Total</span>
              <span>{money(open.total)}</span>
            </div>
          </div>
        </section>
      )}
    </>
  )
}
