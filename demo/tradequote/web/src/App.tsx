import { useEffect, useState } from 'react'
import { listRegions } from './api'
import type { Region } from './lib/pricing'
import NewQuote from './screens/NewQuote'
import Materials from './screens/Materials'
import Quotes from './screens/Quotes'
import Settings from './screens/Settings'

type Tab = 'quote' | 'materials' | 'quotes' | 'settings'

const tabs: { id: Tab; label: string; hint: string }[] = [
  { id: 'quote', label: 'New quote', hint: 'Build and send a quote' },
  { id: 'materials', label: 'Materials', hint: '2,000 stocked items' },
  { id: 'quotes', label: 'Quotes', hint: 'Everything you have sent' },
  { id: 'settings', label: 'Settings', hint: 'Defaults for this branch' },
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
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">TQ</span>
          <div>
            <strong>Tradequote</strong>
            <small>Northport branch</small>
          </div>
        </div>
        <nav>
          {tabs.map((t) => (
            <button
              key={t.id}
              className={tab === t.id ? 'nav-item active' : 'nav-item'}
              onClick={() => setTab(t.id)}
              aria-current={tab === t.id ? 'page' : undefined}
            >
              <span>{t.label}</span>
              <small>{t.hint}</small>
            </button>
          ))}
        </nav>
        <footer className="sidebar-foot">
          <span className="dot" /> API connected
        </footer>
      </aside>

      <main className="content">
        {error && <div className="banner error">{error}</div>}
        {!error && regions.length === 0 && <div className="banner">Connecting…</div>}
        {tab === 'quote' && (
          <NewQuote regions={regions} onCreated={() => setRefresh((n) => n + 1)} />
        )}
        {tab === 'materials' && <Materials />}
        {tab === 'quotes' && <Quotes refresh={refresh} />}
        {tab === 'settings' && <Settings regions={regions} />}
      </main>
    </div>
  )
}
