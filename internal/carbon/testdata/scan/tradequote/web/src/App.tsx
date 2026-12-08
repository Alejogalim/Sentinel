import { useState } from 'react'
import { priceLine } from './lib/pricing'

export default function App() {
  const [qty, setQty] = useState(1)
  const total = priceLine(10, 1.2, qty).total
  return (
    <main>
      <h1>Tradequote</h1>
      <input value={qty} onChange={(e) => setQty(Number(e.target.value))} />
      <p>Total: {total}</p>
    </main>
  )
}
