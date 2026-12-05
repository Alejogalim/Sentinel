import { useEffect, useState } from 'react'
import { searchMaterials } from '../api'
import { money } from '../lib/pricing'
import type { Material } from '../lib/pricing'

export default function Materials() {
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const [items, setItems] = useState<Material[]>([])
  const [total, setTotal] = useState(0)
  const [pages, setPages] = useState(0)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setLoading(true)
    const t = setTimeout(() => {
      searchMaterials(query, page, 20)
        .then((p) => {
          setItems(p.items)
          setTotal(p.total)
          setPages(p.pages)
        })
        .finally(() => setLoading(false))
    }, 150)
    return () => clearTimeout(t)
  }, [query, page])

  return (
    <>
      <h1>Materials</h1>
      <p className="lede">{total.toLocaleString()} stocked items across 18 categories.</p>

      <section className="card">
        <input
          value={query}
          onChange={(e) => {
            setQuery(e.target.value)
            setPage(1)
          }}
          placeholder="Search by SKU, name, brand or category"
          aria-label="Search the catalog"
        />

        <table style={{ marginTop: 14 }}>
          <thead>
            <tr>
              <th>Item</th>
              <th>Category</th>
              <th>Unit</th>
              <th className="num">List</th>
              <th className="num">Stock</th>
              <th className="num">Lead</th>
            </tr>
          </thead>
          <tbody>
            {items.map((m) => (
              <tr key={m.sku}>
                <td>
                  <strong>{m.name}</strong>
                  <div className="small muted">
                    {m.brand} · {m.sku}
                  </div>
                </td>
                <td>
                  <span className="tag">{m.category}</span>
                </td>
                <td className="small muted">per {m.unit}</td>
                <td className="num">{money(m.basePrice)}</td>
                <td className="num">{m.stock}</td>
                <td className="num small muted">{m.leadDays} d</td>
              </tr>
            ))}
          </tbody>
        </table>

        {!loading && items.length === 0 && <p className="empty">Nothing matches that search.</p>}

        <div className="pager">
          <button className="ghost" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
            Previous
          </button>
          <span>
            Page {page} of {Math.max(pages, 1)}
          </span>
          <button className="ghost" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>
            Next
          </button>
          {loading && <span>Loading…</span>}
        </div>
      </section>
    </>
  )
}
