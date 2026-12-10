import { useEffect, useMemo, useRef, useState } from 'react'
import { toast } from 'sonner'
import { createQuote, searchMaterials } from '../api'
import { computeTotals, money, priceLine } from '../lib/pricing'
import { Trash2 } from 'lucide-react'
import type { Quote } from '../api'
import type { Material, Region } from '../lib/pricing'
import { TotalRow } from '@/components/total-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Kbd } from '@/components/ui/kbd'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { cn } from '@/lib/utils'

type Draft = { material: Material; qty: number }

// The hint names the key the clerk actually presses. Ctrl+K and ⌘K both work.
const isMac = /mac|iphone|ipad|ipod/i.test(
  (navigator as Navigator & { userAgentData?: { platform: string } }).userAgentData?.platform ?? navigator.platform,
)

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
  // Bumped on every send; only a send animates the stamp, so nothing moves on load.
  const [stampKey, setStampKey] = useState(0)
  const searchRef = useRef<HTMLInputElement>(null)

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

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        searchRef.current?.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const lines = useMemo(
    () => (region ? drafts.map((d) => priceLine(d.material, region, d.qty)) : []),
    [drafts, region],
  )
  const totals = useMemo(
    () => (region ? computeTotals(lines, region) : { subtotal: 0, discount: 0, freight: 0, tax: 0, total: 0 }),
    [lines, region],
  )

  // After a send the ticket keeps the sent quote until the clerk starts the next one.
  const ticketLines = created ? created.lines : lines
  const ticketTotals = created ?? totals
  const ticketRegion = created ? regions.find((r) => r.id === created.region) : region

  function add(m: Material) {
    setCreated(null)
    setDrafts((d) => (d.some((x) => x.material.sku === m.sku) ? d : [...d, { material: m, qty: 1 }]))
    setQuery('')
    setResults([])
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
      setStampKey((k) => k + 1)
      setDrafts([])
      setCustomer('')
      setNotes('')
      onCreated()
      toast(`Quote ${quote.id} sent`, { description: `${quote.customer} · ${money(quote.total)}` })
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const canSubmit = customer.trim().length > 0 && drafts.length > 0 && !saving
  const primaryDisabled = !created && !canSubmit
  const primaryLabel = created ? 'Start a new quote' : saving ? 'Sending…' : 'Send quote'

  function onPrimary() {
    if (created) setCreated(null)
    else void submit()
  }

  return (
    <div className="grid gap-6">
      <header className="grid gap-1">
        <h1 className="text-2xl">New quote</h1>
        <p className="text-muted-foreground">Pick materials, set quantities, send it. Prices follow the current branch region.</p>
      </header>

      <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_340px]">
        <div className="grid min-w-0 gap-6">
          <Card>
            <CardHeader>
              <CardTitle>Customer</CardTitle>
            </CardHeader>
            <CardContent>
              <FieldGroup className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="customer">Customer or job</FieldLabel>
                  <Input
                    id="customer"
                    value={customer}
                    onChange={(e) => {
                      setCreated(null)
                      setCustomer(e.target.value)
                    }}
                    placeholder="Harbor Point Builders"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="region">Region</FieldLabel>
                  <Select value={regionID} onValueChange={setRegionID}>
                    <SelectTrigger id="region" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {regions.map((r) => (
                        <SelectItem key={r.id} value={r.id}>
                          {r.name} · {Math.round((r.multiplier - 1) * 100)}% uplift
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor="notes">Notes (optional)</FieldLabel>
                  <Input
                    id="notes"
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Phase 2 lobby, delivery week of Dec 15"
                  />
                </Field>
              </FieldGroup>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Materials</CardTitle>
              <CardDescription>Search, then select a material to add it.</CardDescription>
              <CardAction>
                <Kbd>{isMac ? '⌘K' : 'Ctrl K'}</Kbd>
              </CardAction>
            </CardHeader>
            <CardContent>
              <Command shouldFilter={false}>
                <CommandInput
                  ref={searchRef}
                  value={query}
                  onValueChange={setQuery}
                  placeholder="Search SKU, name, brand or category — try “seam tile”"
                  aria-label="Search materials"
                />
                {query.trim() && (
                  <CommandList className="mt-2 rounded-md border border-border">
                    <CommandEmpty>No materials match “{query}” — try a brand or SKU</CommandEmpty>
                    <CommandGroup>
                      {results.map((m) => (
                        <CommandItem key={m.sku} value={m.sku} onSelect={() => add(m)} className="gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="font-medium">{m.name}</div>
                            <div className="text-sm text-muted-foreground">
                              {m.brand} · {m.category} · {m.sku}
                            </div>
                          </div>
                          <span className="tabular-nums">{money(m.basePrice)}</span>
                          <span className="text-sm text-muted-foreground">per {m.unit}</span>
                        </CommandItem>
                      ))}
                    </CommandGroup>
                  </CommandList>
                )}
              </Command>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Line items</CardTitle>
              <CardDescription>
                {drafts.length === 0 ? 'Nothing added yet.' : `${drafts.length} ${drafts.length === 1 ? 'item' : 'items'}`}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {drafts.length === 0 ? (
                <Empty className="border border-dashed border-border">
                  <EmptyHeader>
                    <EmptyTitle>No lines yet</EmptyTitle>
                    <EmptyDescription>Search above and select a material.</EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <div className="grid">
                  <div className="hidden text-sm text-muted-foreground sm:grid sm:grid-cols-[minmax(0,1fr)_5rem_6rem_6rem_2.25rem] sm:gap-x-4 sm:border-b sm:border-border sm:pb-2">
                    <span>Item</span>
                    <span className="text-right">Qty</span>
                    <span className="text-right">Unit</span>
                    <span className="text-right">Total</span>
                    <span>
                      <span className="sr-only">Actions</span>
                    </span>
                  </div>
                  <ul className="divide-y divide-border">
                    {drafts.map((d) => {
                      const line = lines.find((l) => l.sku === d.material.sku)
                      return (
                        <li
                          key={d.material.sku}
                          className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 py-3 sm:grid-cols-[minmax(0,1fr)_5rem_6rem_6rem_2.25rem] sm:gap-x-4 sm:py-2.5"
                        >
                          <div className="min-w-0">
                            <div className="font-medium">{d.material.name}</div>
                            <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
                              <span>
                                {d.material.sku} · per {d.material.unit}
                              </span>
                              {line && line.discount > 0 && (
                                <Badge variant="outline">{Math.round(line.discount * 100)}% volume</Badge>
                              )}
                            </div>
                          </div>
                          <Input
                            className="row-start-2 col-start-1 w-24 text-right tabular-nums sm:row-start-auto sm:col-start-auto sm:w-20"
                            type="number"
                            min={1}
                            value={d.qty}
                            onChange={(e) =>
                              setDrafts((ds) =>
                                ds.map((x) =>
                                  x.material.sku === d.material.sku
                                    ? { ...x, qty: Math.max(1, Number(e.target.value)) }
                                    : x,
                                ),
                              )
                            }
                            aria-label={`Quantity for ${d.material.name}`}
                          />
                          <span className="hidden text-right tabular-nums sm:block">
                            {line ? money(line.unitPrice) : '—'}
                          </span>
                          <span className="row-start-2 col-start-2 justify-self-end text-right tabular-nums sm:row-start-auto sm:col-start-auto sm:justify-self-auto">
                            {line ? money(line.total) : '—'}
                          </span>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="row-start-1 col-start-2 justify-self-end sm:row-start-auto sm:col-start-auto"
                            onClick={() => setDrafts((ds) => ds.filter((x) => x.material.sku !== d.material.sku))}
                            aria-label={`Remove ${d.material.name}`}
                          >
                            <Trash2 aria-hidden="true" />
                          </Button>
                        </li>
                      )
                    })}
                  </ul>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        <aside className="lg:sticky lg:top-6">
          <div className="ticket-wrap">
            <section aria-labelledby="ticket-heading" className="ticket bg-card px-5 pt-8 pb-6">
              <h2 id="ticket-heading" className="text-xl">
                {created ? `Quote ${created.id} sent` : 'Job ticket'}
              </h2>
              <p className="text-sm text-muted-foreground">
                {(created ? created.customer : customer.trim()) || 'No customer yet'} · {ticketRegion?.name ?? '—'}
              </p>

              <div className="mt-5 grid gap-2">
                {ticketLines.length === 0 ? (
                  <p className="text-sm text-muted-foreground">Add materials to start the ticket</p>
                ) : (
                  ticketLines.map((l) => (
                    <TotalRow key={l.sku} label={`${l.qty} × ${l.name}`} value={money(l.total)} />
                  ))
                )}
                <div className={cn('grid gap-2', ticketLines.length > 0 && 'border-t border-dashed border-border pt-2')}>
                  <TotalRow label="Subtotal" value={money(ticketTotals.subtotal)} />
                  <TotalRow
                    label="Volume discount"
                    value={ticketTotals.discount > 0 ? `−${money(ticketTotals.discount)}` : money(0)}
                  />
                  <TotalRow
                    label="Freight"
                    note={ticketTotals.freight === 0 ? '(free over $500)' : undefined}
                    value={money(ticketTotals.freight)}
                  />
                  <TotalRow
                    label="Tax"
                    note={ticketRegion ? `(${(ticketRegion.taxRate * 100).toFixed(2)}%)` : undefined}
                    value={money(ticketTotals.tax)}
                  />
                </div>
              </div>

              <div
                key={stampKey}
                className={cn(
                  'mt-5 flex items-baseline justify-between gap-4 bg-hi-vis px-4 py-3 text-hi-vis-foreground',
                  stampKey > 0 && 'stamp-settle',
                )}
              >
                <span className="text-base font-medium">Total</span>
                <span className="quote-total text-2xl leading-none sm:text-4xl">{money(ticketTotals.total)}</span>
              </div>

              {error && (
                <Alert variant="destructive" className="mt-5">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}

              <Button
                size="lg"
                variant={created ? 'outline' : 'default'}
                className="mt-5 hidden w-full sm:flex"
                disabled={primaryDisabled}
                onClick={onPrimary}
              >
                {primaryLabel}
              </Button>
              <p className="mt-4 text-sm text-muted-foreground">
                Quantities of 25+, 100+ and 500+ unlock 1.5%, 4% and 7%.
              </p>
            </section>
          </div>
        </aside>
      </div>

      <div className="fixed inset-x-0 bottom-0 z-20 flex items-center justify-between gap-4 border-t border-border bg-card px-4 py-3 sm:hidden">
        <div className="grid">
          <span className="text-sm text-muted-foreground">Total</span>
          <span className="quote-total text-xl tabular-nums">{money(ticketTotals.total)}</span>
        </div>
        <Button variant={created ? 'outline' : 'default'} disabled={primaryDisabled} onClick={onPrimary}>
          {primaryLabel}
        </Button>
      </div>
    </div>
  )
}
