import { AnimatePresence, motion } from 'motion/react'
import {
  LayoutGrid,
  Moon,
  Radar,
  Route,
  Rows3,
  ScanSearch,
  Settings as SettingsIcon,
  Stamp,
  Waypoints,
  type LucideIcon,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { AddAppDialog } from './components/AddAppDialog'
import { AsciiRain } from './components/AsciiRain'
import { Badge } from './components/ui/badge'
import { Button } from './components/ui/button'
import { Apps } from './screens/Apps'
import { Dragnet } from './screens/Dragnet'
import { Maze } from './screens/Maze'
import { Monitor } from './screens/Monitor'
import { Settings } from './screens/Settings'
import { FeatureScreen } from './screens/features'
import { Witness } from './screens/Witness'
import { useApps } from './lib/useApps'
import { AppSelectionProvider, useAppSelection } from './lib/appSelection'
import { useCore, type CoreStatus } from './lib/useCore'
import { useEvents } from './lib/useEvents'
import sentinelMark from './assets/sentinel-mark.png'
import { cn } from './lib/utils'

type Mode = 'simple' | 'advanced'
type ScreenId =
  | 'apps'
  | 'dragnet'
  | 'perimeter'
  | 'tripwire'
  | 'maze'
  | 'witness'
  | 'lineup'
  | 'nightscope'
  | 'settings'

type NavItem = {
  id: ScreenId
  label: string
  section: 'overview' | 'protect'
  icon: LucideIcon
}

const nav: NavItem[] = [
  { id: 'apps', label: 'Apps', section: 'overview', icon: LayoutGrid },
  { id: 'dragnet', label: 'Dragnet', section: 'protect', icon: ScanSearch },
  { id: 'perimeter', label: 'Perimeter', section: 'protect', icon: Radar },
  { id: 'tripwire', label: 'Tripwire', section: 'protect', icon: Waypoints },
  { id: 'maze', label: 'Maze', section: 'protect', icon: Route },
  { id: 'witness', label: 'Witness', section: 'protect', icon: Stamp },
  { id: 'lineup', label: 'Lineup', section: 'protect', icon: Rows3 },
  { id: 'nightscope', label: 'Nightscope', section: 'protect', icon: Moon },
]

// Simple mode keeps every demo beat; advanced only adds the unfinished screens.
const simpleScreens: ScreenId[] = ['apps', 'dragnet', 'perimeter', 'maze', 'witness', 'settings']

export default function App() {
  const core = useCore()
  const events = useEvents(core.status)
  const { apps, addApp, removeApp, error } = useApps(core.status)

  return (
    <AppSelectionProvider apps={apps}>
      <Shell
        apps={apps}
        addApp={addApp}
        removeApp={removeApp}
        error={error}
        core={core}
        events={events}
      />
    </AppSelectionProvider>
  )
}

function Shell({
  apps,
  addApp,
  removeApp,
  error,
  core,
  events,
}: {
  apps: ReturnType<typeof useApps>['apps']
  addApp: ReturnType<typeof useApps>['addApp']
  removeApp: ReturnType<typeof useApps>['removeApp']
  error: string | null
  core: ReturnType<typeof useCore>
  events: ReturnType<typeof useEvents>
}) {
  const { setSelectedId } = useAppSelection()
  const [mode, setMode] = useState<Mode>('simple')
  const [screen, setScreen] = useState<ScreenId>('apps')
  const [addOpen, setAddOpen] = useState(false)

  const visible = useMemo(
    () => nav.filter((n) => mode === 'advanced' || simpleScreens.includes(n.id)),
    [mode],
  )
  const current = nav.find((n) => n.id === screen)
  const title = current?.label ?? 'Settings'

  return (
    <div className="relative flex h-full min-h-screen text-ivory">
      <AsciiRain />

      <aside className="relative z-10 flex w-56 shrink-0 flex-col border-r border-seam/60">
        {/* Name and strapline stay together in the lockup; the rule below them
            is the same 72px datum as the header's border. */}
        <div className="flex h-[72px] items-center gap-2.5 border-b border-seam/60 px-4">
          <img src={sentinelMark} alt="" aria-hidden className="h-10 w-auto shrink-0" />
          <div className="min-w-0 flex-1">
            <div className="font-lockup text-[12px] leading-none tracking-[0.14em] text-ivory">
              SENTINEL
            </div>
            <div className="mt-2 font-mono text-[8px] uppercase leading-none tracking-[0.18em] text-ash">
              You were here first
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-5 px-2 py-2">
          {(['overview', 'protect'] as const).map((section) => {
            const items = visible.filter((n) => n.section === section)
            if (items.length === 0) return null
            return (
              <div key={section}>
                <div className="px-2.5 pb-1.5 text-[10px] font-bold uppercase tracking-widest text-ash-dim">
                  {section === 'overview' ? 'Overview' : 'Protect'}
                </div>
                <div className="space-y-0.5">
                  {items.map((item) => (
                    <NavButton
                      key={item.id}
                      item={item}
                      active={screen === item.id}
                      onClick={() => setScreen(item.id)}
                    />
                  ))}
                </div>
              </div>
            )
          })}
        </nav>

        <div className="border-t border-seam/60 px-2 py-2">
          <NavButton
            item={{ id: 'settings', label: 'Settings', section: 'overview', icon: SettingsIcon }}
            active={screen === 'settings'}
            onClick={() => setScreen('settings')}
          />
          <div className="mt-2 flex items-center justify-between px-1">
            <ModeToggle mode={mode} onChange={setMode} />
            <span className="font-mono text-[10px] tracking-wide text-ash-dim">
              {mode === 'simple' ? 'basic' : 'expert'}
            </span>
          </div>
        </div>
      </aside>

      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        <header className="flex h-[72px] items-center justify-between gap-4 border-b border-seam/60 px-6">
          <div className="flex min-w-0 items-baseline gap-2">
            {screen !== 'apps' && screen !== 'settings' && (
              <>
                <span className="text-[13px] text-ash">Apps</span>
                <span aria-hidden className="text-[13px] text-ash-dim">
                  /
                </span>
              </>
            )}
            <h1 className="truncate text-[15px] font-medium text-ivory">{title}</h1>
          </div>
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <span
                aria-hidden
                className={cn(
                  'size-1.5 rounded-full',
                  core.status === 'online' ? 'bg-gold' : 'bg-ash/40',
                )}
              />
              <span className="text-[11px] text-ash-dim">
                {core.status === 'online'
                  ? `core online${events.count > 0 ? ` · ${events.count} events` : ''}`
                  : core.status === 'connecting'
                    ? 'connecting'
                    : 'core offline'}
              </span>
            </div>
            <span aria-hidden className="h-4 w-px bg-seam/60" />
            <span className="text-[11px] text-ash-dim">
              {apps.length === 0
                ? 'Nothing protected yet'
                : `${apps.length} app${apps.length === 1 ? '' : 's'} protected`}
            </span>
            <Button variant="primary" size="sm" onClick={() => setAddOpen(true)}>
              Add app
            </Button>
          </div>
        </header>

        <main className="scroll-thin flex-1 overflow-y-auto px-6 py-6">
          <AnimatePresence mode="wait">
            <motion.div
              key={screen}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.16, ease: 'easeOut' }}
              className="mx-auto w-full max-w-[76rem]"
            >
              {screen === 'apps' && (
                  <Apps
                    apps={apps}
                    status={core.status}
                    error={error}
                    coreError={core.lastError}
                    onAdd={() => setAddOpen(true)}
                    onRemove={removeApp}
                    onScan={(id) => {
                      setSelectedId(id)
                      setScreen('dragnet')
                    }}
                    onRestore={(app) =>
                      void addApp({
                        name: app.name,
                        kind: app.isURL ? 'url' : 'folder',
                        target: app.target,
                      })
                    }
                  />
                )}
                {screen === 'dragnet' && (
                  <Dragnet
                    apps={apps}
                    status={core.status}
                    onOpenApps={() => setScreen('apps')}
                  />
                )}
                {screen === 'maze' && <Maze apps={apps} status={core.status} />}
                {screen === 'witness' && <Witness apps={apps} status={core.status} />}
                {screen === 'perimeter' && <Monitor />}
              {screen === 'settings' && (
                <Settings
                  status={core.status}
                  version={core.version}
                  events={events.state}
                  eventCount={events.count}
                />
              )}
              {screen !== 'apps' &&
                screen !== 'settings' &&
                screen !== 'dragnet' &&
                screen !== 'maze' &&
                screen !== 'witness' &&
                screen !== 'perimeter' && <FeatureScreen screenKey={screen} />}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <AddAppDialog open={addOpen} onOpenChange={setAddOpen} onAdd={addApp} />
    </div>
  )
}

function NavButton({
  item,
  active,
  onClick,
}: {
  item: NavItem
  active: boolean
  onClick: () => void
}) {
  const Icon = item.icon
  return (
    <button
      type="button"
      onClick={onClick}
      aria-current={active ? 'page' : undefined}
      className={cn(
        'group relative flex h-8 w-full items-center gap-2.5 rounded px-2.5 text-left text-[13px] transition-colors',
        active ? 'bg-raised/70 text-ivory' : 'text-ash hover:bg-raised/40 hover:text-ivory',
      )}
    >
      {active && (
        <span aria-hidden className="absolute left-0 top-1.5 h-5 w-0.5 rounded-full bg-gold" />
      )}
      <Icon
        aria-hidden
        strokeWidth={1.5}
        className={cn('size-4 shrink-0', active ? 'text-gold' : 'text-ash/70 group-hover:text-ash')}
      />
      <span className="truncate">{item.label}</span>
    </button>
  )
}

function ModeToggle({ mode, onChange }: { mode: Mode; onChange: (m: Mode) => void }) {
  return (
    <div className="flex rounded border border-seam/60 p-0.5" role="tablist" aria-label="Mode">
      {(['simple', 'advanced'] as Mode[]).map((m) => (
        <button
          key={m}
          role="tab"
          aria-selected={mode === m}
          onClick={() => onChange(m)}
          className={cn(
            'rounded px-1.5 py-0.5 text-[10px] uppercase tracking-wide transition-colors',
            mode === m ? 'bg-raised text-ivory' : 'text-ash-dim hover:text-ash',
          )}
        >
          {m}
        </button>
      ))}
    </div>
  )
}

export function CoreStatusBadge({ status }: { status: CoreStatus }) {
  return <Badge tone={status === 'online' ? 'gold' : 'ash'}>{status}</Badge>
}
