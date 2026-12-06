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
import { SentinelMark } from './components/SentinelMark'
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
  const { selectedId, setSelectedId } = useAppSelection()
  const [mode, setMode] = useState<Mode>('simple')
  const [screen, setScreen] = useState<ScreenId>('apps')
  const [addOpen, setAddOpen] = useState(false)

  const visible = useMemo(
    () => nav.filter((n) => mode === 'advanced' || simpleScreens.includes(n.id)),
    [mode],
  )
  const title = nav.find((n) => n.id === screen)?.label ?? 'Settings'
  const showApps = screen !== 'apps' && screen !== 'settings'

  return (
    <div className="relative min-h-screen text-ivory">
      <AsciiRain />

      <div className="relative z-10 mx-auto flex min-h-screen w-full max-w-[88rem] flex-col px-6">
        <header className="flex flex-wrap items-center gap-x-7 gap-y-4 py-5">
          <div className="flex shrink-0 items-center gap-2.5">
            <SentinelMark className="h-9 w-auto" />
            <div>
              <div className="font-lockup text-[15px] font-semibold leading-none tracking-[0.06em] text-ivory">
                SENTINEL
              </div>
              <div className="mt-1.5 font-mono text-[7px] uppercase leading-none tracking-[0.12em] text-ash">
                You were here first
              </div>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-0.5" aria-label="Features">
            {visible.map((item) => (
              <NavButton
                key={item.id}
                item={item}
                active={screen === item.id}
                onClick={() => setScreen(item.id)}
              />
            ))}
            <NavButton
              item={{ id: 'settings', label: 'Settings', section: 'overview', icon: SettingsIcon }}
              active={screen === 'settings'}
              onClick={() => setScreen('settings')}
            />
          </nav>

          <div className="ml-auto flex items-center gap-4">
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

        <main className="scroll-thin flex-1 pb-10">
          <h1 className="text-[22px] font-medium tracking-[-0.01em] text-ivory">{title}</h1>

          {showApps && apps.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-1.5" aria-label="Selected app">
              <span className="mr-1 text-[10px] uppercase tracking-widest text-ash-dim">App</span>
              {apps.map((app) => (
                <button
                  key={app.id}
                  type="button"
                  aria-pressed={app.id === selectedId}
                  onClick={() => setSelectedId(app.id)}
                  className={cn(
                    'rounded-full px-3 py-1 text-[11px] transition-colors',
                    app.id === selectedId
                      ? 'bg-raised text-ivory'
                      : 'text-ash hover:bg-raised/40 hover:text-ivory',
                  )}
                >
                  {app.name}
                </button>
              ))}
            </div>
          )}

          <div className="mt-5">
            <AnimatePresence mode="wait">
              <motion.div
                key={screen}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                className="w-full"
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
                {screen === 'perimeter' && <Monitor onOpenMaze={() => setScreen('maze')} />}
                {screen === 'settings' && (
                  <Settings
                    status={core.status}
                    version={core.version}
                    events={events.state}
                    eventCount={events.count}
                    mode={mode}
                    onModeChange={setMode}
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
          </div>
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
        'flex h-8 items-center gap-2 rounded-md px-2.5 text-[13px] transition-colors',
        active ? 'bg-raised/70 text-ivory' : 'text-ash hover:bg-raised/40 hover:text-ivory',
      )}
    >
      <Icon
        aria-hidden
        strokeWidth={1.5}
        className={cn('size-4 shrink-0', active ? 'text-gold' : 'text-ash/70')}
      />
      <span className="truncate">{item.label}</span>
    </button>
  )
}

export function CoreStatusBadge({ status }: { status: CoreStatus }) {
  return <Badge tone={status === 'online' ? 'gold' : 'ash'}>{status}</Badge>
}
