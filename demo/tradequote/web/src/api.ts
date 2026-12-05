import type { Line, Material, Region, Totals } from './lib/pricing'

const base = ''

async function get<T>(path: string): Promise<T> {
  const res = await fetch(base + path)
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
  return res.json() as Promise<T>
}

export type MaterialPage = {
  items: Material[]
  total: number
  page: number
  pageSize: number
  pages: number
}

export type Quote = {
  id: string
  createdAt: string
  customer: string
  region: string
  notes?: string
  lines: Line[]
  subtotal: number
  discount: number
  freight: number
  tax: number
  total: number
  currency: string
}

export function searchMaterials(q: string, page = 1, pageSize = 24) {
  const params = new URLSearchParams({ q, page: String(page), pageSize: String(pageSize) })
  return get<MaterialPage>(`/api/materials?${params}`)
}

export function listRegions() {
  return get<Region[]>('/api/regions')
}

export function listQuotes() {
  return get<Quote[]>('/api/quotes')
}

export function getQuote(id: string) {
  return get<Quote>(`/api/quotes/${id}`)
}

export async function createQuote(input: {
  customer: string
  region: string
  notes?: string
  items: { sku: string; qty: number }[]
}): Promise<Quote> {
  const res = await fetch('/api/quotes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }))
    throw new Error(body.error ?? 'could not create quote')
  }
  return res.json() as Promise<Quote>
}

export type { Totals }
