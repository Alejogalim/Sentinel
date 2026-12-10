import { useEffect, useState } from 'react'
import type { MaterialPage } from '../api'
import { money } from '../lib/pricing'
import type { Material } from '../lib/pricing'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Empty, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { Pagination, PaginationContent, PaginationItem } from '@/components/ui/pagination'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Search } from 'lucide-react'

const PAGE_SIZE = 20

// api.ts has no category support, so this screen reads the category and filtered
// catalog routes itself. Same routes, same response shapes.
async function getJSON<T>(path: string, params?: URLSearchParams): Promise<T> {
  const res = await fetch(params ? `${path}?${params}` : path)
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
  return (await res.json()) as T
}

export default function Materials() {
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('all')
  const [page, setPage] = useState(1)
  const [items, setItems] = useState<Material[]>([])
  const [total, setTotal] = useState(0)
  const [pages, setPages] = useState(0)
  const [categories, setCategories] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    getJSON<string[]>('/api/categories')
      .then(setCategories)
      .catch((e: Error) => setError(e.message))
  }, [])

  useEffect(() => {
    setLoading(true)
    const t = setTimeout(() => {
      const params = new URLSearchParams({ q: query, page: String(page), pageSize: String(PAGE_SIZE) })
      if (category !== 'all') params.set('category', category)
      getJSON<MaterialPage>('/api/materials', params)
        .then((p) => {
          setItems(p.items)
          setTotal(p.total)
          setPages(p.pages)
          setError(null)
        })
        .catch((e: Error) => setError(e.message))
        .finally(() => setLoading(false))
    }, 150)
    return () => clearTimeout(t)
  }, [query, category, page])

  const trimmed = query.trim()

  return (
    <div className="grid gap-6">
      <header className="grid gap-1">
        <h1 className="text-2xl">Materials</h1>
        <p className="text-muted-foreground">Stocked items at list price, before branch uplift.</p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle>Catalog</CardTitle>
          <CardDescription>
            {total.toLocaleString()} stocked items across {categories.length} categories.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}

          <div className="flex flex-col gap-3 sm:flex-row">
            <InputGroup className="sm:flex-1">
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value)
                  setPage(1)
                }}
                placeholder="Search by SKU, name, brand or category"
                aria-label="Search the catalog"
              />
            </InputGroup>
            <Select
              value={category}
              onValueChange={(v) => {
                setCategory(v)
                setPage(1)
              }}
            >
              <SelectTrigger aria-label="Category" className="w-full sm:w-64">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All categories</SelectItem>
                {categories.map((c) => (
                  <SelectItem key={c} value={c}>
                    {c}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>SKU</TableHead>
                  <TableHead>Name</TableHead>
                  <TableHead>Brand</TableHead>
                  <TableHead>Unit</TableHead>
                  <TableHead className="text-right">Price</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && items.length === 0
                  ? Array.from({ length: 6 }, (_, i) => (
                      <TableRow key={i}>
                        <TableCell colSpan={5}>
                          <Skeleton className="h-5 w-full" />
                        </TableCell>
                      </TableRow>
                    ))
                  : items.map((m) => (
                      <TableRow key={m.sku}>
                        <TableCell className="tabular-nums text-muted-foreground">{m.sku}</TableCell>
                        <TableCell className="font-medium">{m.name}</TableCell>
                        <TableCell>{m.brand}</TableCell>
                        <TableCell className="text-muted-foreground">per {m.unit}</TableCell>
                        <TableCell className="text-right tabular-nums">{money(m.basePrice)}</TableCell>
                      </TableRow>
                    ))}
              </TableBody>
            </Table>
          </div>

          {!loading && items.length === 0 && (
            <Empty className="border border-dashed border-border">
              <EmptyHeader>
                <EmptyTitle>
                  {trimmed ? `No materials match “${trimmed}” — try a brand or SKU` : 'Nothing matches that filter'}
                </EmptyTitle>
              </EmptyHeader>
            </Empty>
          )}

          <Pagination className="justify-between">
            <PaginationContent className="w-full justify-between">
              <PaginationItem>
                <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
                  Previous
                </Button>
              </PaginationItem>
              <PaginationItem>
                <span className="text-sm text-muted-foreground tabular-nums">
                  Page {page} of {Math.max(pages, 1)}
                </span>
              </PaginationItem>
              <PaginationItem>
                <Button variant="outline" size="sm" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>
                  Next
                </Button>
              </PaginationItem>
            </PaginationContent>
          </Pagination>
        </CardContent>
      </Card>
    </div>
  )
}
