export type Line = { listPrice: number; qty: number; discount: number; total: number }

const LADDER: [number, number][] = [[500, 0.07], [100, 0.04], [25, 0.015]]

export function volumeDiscount(qty: number): number {
  for (const [min, rate] of LADDER) {
    if (qty >= min) return rate
  }
  return 0
}

export function round2(v: number): number {
  return Math.round(v * 100) / 100
}

export function priceLine(basePrice: number, multiplier: number, qty: number): Line {
  const listPrice = round2(basePrice * multiplier)
  const discount = volumeDiscount(qty)
  const unitPrice = round2(listPrice * (1 - discount))
  return { listPrice, qty, discount, total: round2(unitPrice * qty) }
}

export function computeTotals(lines: Line[], taxRate: number, freight: number): number {
  let subtotal = 0
  let discounted = 0
  for (const l of lines) {
    subtotal += l.listPrice * l.qty
    discounted += l.total
  }
  subtotal = round2(subtotal)
  discounted = round2(discounted)
  const tax = round2((discounted + freight) * taxRate)
  return round2(discounted + freight + tax)
}
