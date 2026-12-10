import { useEffect, useState } from 'react'
import { listQuotes } from '../api'
import type { Quote } from '../api'
import { money } from '../lib/pricing'
import { TotalRow } from '@/components/total-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Separator } from '@/components/ui/separator'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

export default function Quotes({ refresh }: { refresh: number }) {
  const [quotes, setQuotes] = useState<Quote[]>([])
  // The selected quote stays set while the sheet animates closed, so its content doesn't blank out.
  const [selected, setSelected] = useState<Quote | null>(null)
  const [sheetOpen, setSheetOpen] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    listQuotes()
      .then(setQuotes)
      .catch((e: Error) => setError(e.message))
  }, [refresh])

  function openQuote(q: Quote) {
    setSelected(q)
    setSheetOpen(true)
  }

  return (
    <div className="grid gap-6">
      <header className="grid gap-1">
        <h1 className="text-2xl">Quotes</h1>
        <p className="text-muted-foreground">Newest first. Quotes live in the branch for this demo session.</p>
      </header>

      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle>All quotes</CardTitle>
          <CardDescription>{quotes.length} sent from this branch.</CardDescription>
        </CardHeader>
        <CardContent>
          {quotes.length === 0 ? (
            <Empty className="border border-dashed border-border">
              <EmptyHeader>
                <EmptyTitle>No quotes yet</EmptyTitle>
                <EmptyDescription>Create one from “New quote”.</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Quote</TableHead>
                    <TableHead>Customer</TableHead>
                    <TableHead>Region</TableHead>
                    <TableHead className="text-right">Lines</TableHead>
                    <TableHead className="text-right">Total</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {quotes.map((q) => (
                    <TableRow key={q.id} className="cursor-pointer" onClick={() => openQuote(q)}>
                      <TableCell>
                        <Button variant="link" className="h-auto p-0 font-medium" onClick={() => openQuote(q)}>
                          {q.id}
                        </Button>
                        <div className="text-sm text-muted-foreground">{new Date(q.createdAt).toLocaleString()}</div>
                      </TableCell>
                      <TableCell>{q.customer}</TableCell>
                      <TableCell>
                        <Badge variant="outline">{q.region}</Badge>
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{q.lines.length}</TableCell>
                      <TableCell className="text-right tabular-nums">{money(q.total)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent side="right" className="w-full overflow-y-auto sm:max-w-xl">
          {selected && (
            <>
              <SheetHeader>
                <SheetTitle>
                  {selected.id} — {selected.customer}
                </SheetTitle>
                <SheetDescription>
                  {new Date(selected.createdAt).toLocaleString()} · {selected.region}
                  {selected.notes ? ` · ${selected.notes}` : ''}
                </SheetDescription>
              </SheetHeader>

              <div className="grid gap-6 px-4 pb-6">
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Item</TableHead>
                        <TableHead className="text-right">Qty</TableHead>
                        <TableHead className="text-right">Unit</TableHead>
                        <TableHead className="text-right">Total</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {selected.lines.map((l) => (
                        <TableRow key={l.sku}>
                          <TableCell>
                            <div className="font-medium">{l.name}</div>
                            <div className="text-sm text-muted-foreground">
                              {l.sku} · per {l.unit}
                            </div>
                          </TableCell>
                          <TableCell className="text-right tabular-nums">{l.qty}</TableCell>
                          <TableCell className="text-right tabular-nums">{money(l.unitPrice)}</TableCell>
                          <TableCell className="text-right tabular-nums">{money(l.total)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>

                <div className="grid gap-2">
                  <TotalRow label="Subtotal" value={money(selected.subtotal)} />
                  <TotalRow
                    label="Discount"
                    value={selected.discount > 0 ? `−${money(selected.discount)}` : money(0)}
                  />
                  <TotalRow label="Freight" value={money(selected.freight)} />
                  <TotalRow label="Tax" value={money(selected.tax)} />
                  <Separator className="my-1" />
                  <div className="flex items-baseline justify-between gap-4">
                    <span className="text-base font-medium">Total</span>
                    <span className="quote-total text-2xl tabular-nums">{money(selected.total)}</span>
                  </div>
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  )
}
