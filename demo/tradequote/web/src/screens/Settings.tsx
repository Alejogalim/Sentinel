import type { Region } from '../lib/pricing'
import Vouch from './Vouch'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

export default function Settings({ regions }: { regions: Region[] }) {
  return (
    <div className="grid gap-6">
      <header className="grid gap-1">
        <h1 className="text-2xl">Settings</h1>
        <p className="text-muted-foreground">Branch defaults, and the optional passkey check for this browser.</p>
      </header>

      <Vouch />

      <section aria-labelledby="branch-defaults" className="grid gap-4">
        <div className="grid gap-1">
          <h2 id="branch-defaults" className="text-xl">
            Branch defaults
          </h2>
          <p className="text-sm text-muted-foreground">These apply to every new quote.</p>
        </div>

        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Region pricing</CardTitle>
              <CardDescription>Uplift on list price, tax, and freight per region.</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-3">
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Region</TableHead>
                      <TableHead className="text-right">Uplift</TableHead>
                      <TableHead className="text-right">Tax</TableHead>
                      <TableHead className="text-right">Freight</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {regions.map((r) => (
                      <TableRow key={r.id}>
                        <TableCell>{r.name}</TableCell>
                        <TableCell className="text-right tabular-nums">
                          {Math.round((r.multiplier - 1) * 100)}%
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{(r.taxRate * 100).toFixed(2)}%</TableCell>
                        <TableCell className="text-right tabular-nums">${r.freight.toFixed(0)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <p className="text-sm text-muted-foreground">
                Freight is waived on orders over $500. Tax is applied to goods plus freight.
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Volume ladder</CardTitle>
              <CardDescription>Discount by quantity on each line item.</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-3">
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Quantity</TableHead>
                      <TableHead className="text-right">Discount</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow>
                      <TableCell>25 – 99</TableCell>
                      <TableCell className="text-right tabular-nums">1.5%</TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>100 – 499</TableCell>
                      <TableCell className="text-right tabular-nums">4%</TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>500 +</TableCell>
                      <TableCell className="text-right tabular-nums">7%</TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </div>
              <p className="text-sm text-muted-foreground">Applied per line item, before tax.</p>
            </CardContent>
          </Card>
        </div>
      </section>
    </div>
  )
}
