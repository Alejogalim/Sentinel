import type { Line, Material, Region, Totals } from './lib/pricing'
import type {
  CreationOptionsJSON,
  PublicKeyCredentialJSON,
  RequestOptionsJSON,
} from './lib/webauthn'

const base = ''

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function failure(res: Response): Promise<ApiError> {
  let detail = ''
  try {
    const body = (await res.json()) as { error?: unknown }
    if (typeof body?.error === 'string') detail = body.error
  } catch {
    // not JSON — fall through to the status line
  }
  const fallback = `${res.status} ${res.statusText}`.trim()
  return new ApiError(res.status, detail || fallback)
}

async function get<T>(path: string): Promise<T> {
  const res = await fetch(base + path)
  if (!res.ok) throw await failure(res)
  return res.json() as Promise<T>
}

async function post<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(base + path, {
    method: 'POST',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!res.ok) throw await failure(res)
  if (res.status === 204) return {} as T
  return (await res.json().catch(() => ({}))) as T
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

// --- Vouch (verified client tier) ------------------------------------------

export type VouchStatus = {
  verified: boolean
  user?: string
  tier?: string
}

export function vouchStatus() {
  return get<VouchStatus>('/api/vouch/status')
}

export type RegisterBegin = {
  sessionId: string
  publicKey: CreationOptionsJSON
}

export type LoginBegin = {
  sessionId: string
  publicKey: RequestOptionsJSON
}

export function vouchRegisterBegin(name: string) {
  return post<RegisterBegin>('/api/vouch/register/begin', { name })
}

export function vouchRegisterFinish(sessionId: string, credential: PublicKeyCredentialJSON) {
  return post<{ ok: boolean }>('/api/vouch/register/finish', { sessionId, credential })
}

export function vouchLoginBegin(name: string) {
  return post<LoginBegin>('/api/vouch/login/begin', { name })
}

export function vouchLoginFinish(sessionId: string, credential: PublicKeyCredentialJSON) {
  return post<{ verified: boolean }>('/api/vouch/login/finish', { sessionId, credential })
}

export function vouchLogout() {
  return post<Record<string, never>>('/api/vouch/logout')
}

// --- Protected export -------------------------------------------------------

export type MaterialsExport = { blob: Blob; filename: string }

function filenameFrom(header: string | null, contentType: string): string {
  if (header) {
    const quoted = /filename\*=UTF-8''([^;]+)/i.exec(header) ?? /filename="([^"]+)"/i.exec(header)
    if (quoted?.[1]) {
      try {
        return decodeURIComponent(quoted[1])
      } catch {
        return quoted[1]
      }
    }
    const bare = /filename=([^;]+)/i.exec(header)
    if (bare?.[1]) return bare[1].trim()
  }
  const stamp = new Date().toISOString().slice(0, 10)
  const ext = contentType.includes('json') ? 'json' : 'txt'
  return `tradequote-materials-${stamp}.${ext}`
}

export async function exportMaterials(): Promise<MaterialsExport> {
  const res = await fetch('/api/materials/export')
  if (!res.ok) throw await failure(res)
  return {
    blob: await res.blob(),
    filename: filenameFrom(res.headers.get('Content-Disposition'), res.headers.get('Content-Type') ?? ''),
  }
}

export type { Totals }
