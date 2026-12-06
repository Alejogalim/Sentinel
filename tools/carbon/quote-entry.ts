// Carbon's JS measurement entry: a thin, realistic shipped wrapper around
// Tradequote's pricing module. esbuild bundles this as an IIFE exposing
// `CarbonPricing.computeQuote`, which is what the harness evaluates.
import {
  computeTotals,
  priceLine,
  type Material,
  type Region,
  type Totals,
} from '../../demo/tradequote/web/src/lib/pricing'

export type QuoteMaterial = Pick<Material, 'sku' | 'name' | 'unit' | 'basePrice'>

export type QuoteInput = {
  materials: QuoteMaterial[]
  region: Region
  items: { materialId: string; qty: number }[]
}

/**
 * computeQuote is the only entry point a visitor of the demo can reach.
 * `materialId` is a material's `sku`; items are priced at the region's
 * multiplier and volume ladder, then totaled with freight and tax.
 */
export function computeQuote(input: QuoteInput): Totals {
  const bySku: Record<string, QuoteMaterial> = {}
  for (const m of input.materials) bySku[m.sku] = m
  const lines = input.items.map((item) => {
    const m = bySku[item.materialId]
    if (!m) throw new Error('unknown material: ' + item.materialId)
    return priceLine(m as Material, input.region, item.qty)
  })
  return computeTotals(lines, input.region)
}
