// Tradequote pricing engine — browser copy.
//
// This mirrors api/main.go on the server. It exists in the client bundle so the
// quote builder can show totals before you submit. (Sentinel's Dragnet flags
// exactly this: your pricing rules shipped to every visitor. Keep it — the demo
// depends on finding it.)
//
// rules: regional multiplier × volume ladder → freight under $500 → local tax.

export type Region = {
  id: string
  name: string
  multiplier: number
  taxRate: number
  freight: number
}

export type Material = {
  sku: string
  name: string
  brand: string
  category: string
  unit: string
  basePrice: number
  stock: number
  leadDays: number
}

export type Line = {
  sku: string
  name: string
  unit: string
  qty: number
  listPrice: number
  unitPrice: number
  discount: number
  total: number
}

export type Totals = {
  subtotal: number
  discount: number
  freight: number
  tax: number
  total: number
}

export function volumeDiscount(qty: number): number {
  if (qty >= 500) return 0.07
  if (qty >= 100) return 0.04
  if (qty >= 25) return 0.015
  return 0
}

export function round2(v: number): number {
  return Math.round(v * 100) / 100
}

export function priceLine(m: Material, r: Region, qty: number): Line {
  const listPrice = round2(m.basePrice * r.multiplier)
  const discount = volumeDiscount(qty)
  const unitPrice = round2(listPrice * (1 - discount))
  return {
    sku: m.sku,
    name: m.name,
    unit: m.unit,
    qty,
    listPrice,
    unitPrice,
    discount,
    total: round2(unitPrice * qty),
  }
}

export function computeTotals(lines: Line[], r: Region): Totals {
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
  return {
    subtotal,
    discount,
    freight,
    tax,
    total: round2(discounted + freight + tax),
  }
}

export const money = (v: number) =>
  v.toLocaleString('en-US', { style: 'currency', currency: 'USD' })
