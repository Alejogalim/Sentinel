import type { Region } from '../lib/pricing'

export default function Settings({ regions }: { regions: Region[] }) {
  return (
    <>
      <h1>Settings</h1>
      <p className="lede">Branch defaults. These apply to every new quote.</p>

      <div className="grid-2">
        <section className="card">
          <h2>Region pricing</h2>
          <table>
            <thead>
              <tr>
                <th>Region</th>
                <th className="num">Uplift</th>
                <th className="num">Tax</th>
                <th className="num">Freight</th>
              </tr>
            </thead>
            <tbody>
              {regions.map((r) => (
                <tr key={r.id}>
                  <td>{r.name}</td>
                  <td className="num">{Math.round((r.multiplier - 1) * 100)}%</td>
                  <td className="num">{(r.taxRate * 100).toFixed(2)}%</td>
                  <td className="num">${r.freight.toFixed(0)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="small muted" style={{ marginTop: 12 }}>
            Freight is waived on orders over $500. Tax is applied to goods plus freight.
          </p>
        </section>

        <section className="card">
          <h2>Volume ladder</h2>
          <table>
            <thead>
              <tr>
                <th>Quantity</th>
                <th className="num">Discount</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>25 – 99</td>
                <td className="num">1.5%</td>
              </tr>
              <tr>
                <td>100 – 499</td>
                <td className="num">4%</td>
              </tr>
              <tr>
                <td>500 +</td>
                <td className="num">7%</td>
              </tr>
            </tbody>
          </table>
          <p className="small muted" style={{ marginTop: 12 }}>
            Applied per line item, before tax.
          </p>
        </section>
      </div>
    </>
  )
}
