import { useEffect, useState } from 'react'
import { listRegions } from './api'
import type { Region } from './lib/pricing'
import NewQuote from './screens/NewQuote'
import Materials from './screens/Materials'
import Quotes from './screens/Quotes'
import Settings from './screens/Settings'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Toaster } from '@/components/ui/sonner'

type Tab = 'quote' | 'materials' | 'quotes' | 'settings'

const tabs: { id: Tab; label: string }[] = [
  { id: 'quote', label: 'New quote' },
  { id: 'materials', label: 'Materials' },
  { id: 'quotes', label: 'Quotes' },
  { id: 'settings', label: 'Settings' },
]

export default function App() {
  const [tab, setTab] = useState<Tab>('quote')
  const [regions, setRegions] = useState<Region[]>([])
  const [error, setError] = useState<string | null>(null)
  const [refresh, setRefresh] = useState(0)

  useEffect(() => {
    listRegions()
      .then(setRegions)
      .catch((e: Error) => setError(`Could not reach the Tradequote API (${e.message}). Is :8080 running?`))
  }, [])

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as Tab)} className="min-h-dvh gap-0">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-[1200px] flex-wrap items-center gap-x-8 gap-y-3 px-4 py-3 sm:px-6">
          <div className="mr-auto flex items-baseline gap-3">
            <span className="font-heading text-xl font-semibold text-foreground">Tradequote</span>
            <span className="text-sm text-muted-foreground">Northport branch</span>
          </div>

          <TabsList variant="line" className="hidden sm:flex">
            {tabs.map((t) => (
              <TabsTrigger key={t.id} value={t.id}>
                {t.label}
              </TabsTrigger>
            ))}
          </TabsList>

          <Select value={tab} onValueChange={(v) => setTab(v as Tab)}>
            <SelectTrigger aria-label="Section" className="w-full sm:hidden">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {tabs.map((t) => (
                <SelectItem key={t.id} value={t.id}>
                  {t.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1200px] flex-1 px-4 pt-6 pb-28 sm:px-6 sm:pt-8 sm:pb-12">
        {error && (
          <Alert variant="destructive" role="alert" className="mb-6">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {!error && regions.length === 0 && (
          <Alert role="status" className="mb-6">
            <Spinner />
            <AlertDescription>Connecting…</AlertDescription>
          </Alert>
        )}

        <TabsContent value="quote">
          <NewQuote regions={regions} onCreated={() => setRefresh((n) => n + 1)} />
        </TabsContent>
        <TabsContent value="materials">
          <Materials />
        </TabsContent>
        <TabsContent value="quotes">
          <Quotes refresh={refresh} />
        </TabsContent>
        <TabsContent value="settings">
          <Settings regions={regions} />
        </TabsContent>
      </main>

      <Toaster />
    </Tabs>
  )
}
