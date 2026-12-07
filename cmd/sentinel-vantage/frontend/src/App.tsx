import { AnimatePresence, motion } from 'motion/react'
import {
  Crosshair,
  Gauge,
  KeyRound,
  LayoutGrid,
  Menu,
  Moon,
  Plus,
  Radar,
  Route,
  Rows3,
  ScanSearch,
  Settings as SettingsIcon,
  Stamp,
  Waypoints,
  X,
  type LucideIcon,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { AddAppDialog } from './components/AddAppDialog'
import { AsciiRain } from './components/AsciiRain'
import { Button } from './components/ui/button'
import lockup from './Logo/sentinel-lockup.png'
import vantageLockup from './Logo/vantage-lockup.png'
import { Apps } from './screens/Apps'
import { Carbon } from './screens/Carbon'
import { Dragnet } from './screens/Dragnet'
import { Lineup } from './screens/Lineup'
import { Maze } from './screens/Maze'
import { Monitor } from './screens/Monitor'
import { Nightscope } from './screens/Nightscope'
import { Overclock } from './screens/Overclock'
import { Settings } from './screens/Settings'
import { Tripwire } from './screens/Tripwire'
import { Vantage } from './screens/Vantage'
import { Witness } from './screens/Witness'
import { Wizard, markWizardCompleted, resetWizard, wizardCompleted } from './screens/Wizard'
import { useApps } from './lib/useApps'
import { AppSelectionProvider, useAppSelection } from './lib/appSelection'
import { useCore, type CoreStatus } from './lib/useCore'
import { useEvents } from './lib/useEvents'
import { cn } from './lib/utils'

type Mode = 'simple' | 'advanced'
/** Two products, one window: Sentinel defends (gold), Vantage attacks (red). */
type Brand = 'sentinel' | 'vantage'
type ScreenId =
  | 'apps'
  | 'vantage'
  | 'dragnet'
  | 'perimeter'
  | 'tripwire'
  | 'maze'
  | 'witness'
  | 'lineup'
  | 'nightscope'
  | 'carbon'
  | 'overclock'
  | 'settings'

type NavItem = {
  id: ScreenId
  label: string
  icon: LucideIcon
}

const nav: NavItem[] = [
  { id: 'apps', label: 'Apps', icon: LayoutGrid },
  { id: 'vantage', label: 'Red Team', icon: Crosshair },
  { id: 'dragnet', label: 'Dragnet', icon: ScanSearch },
  { id: 'perimeter', label: 'Perimeter', icon: Radar },
  { id: 'tripwire', label: 'Tripwire', icon: Waypoints },
  { id: 'maze', label: 'Maze', icon: Route },
  { id: 'witness', label: 'Witness', icon: Stamp },
  { id: 'lineup', label: 'Lineup', icon: Rows3 },
  { id: 'nightscope', label: 'Nightscope', icon: Moon },
  { id: 'carbon', label: 'Carbon', icon: Gauge },
  { id: 'overclock', label: 'Overclock', icon: KeyRound },
  { id: 'settings', label: 'Settings', icon: SettingsIcon },
]

/** The bar's groups, separated by a hairline rather than a second row of labels. */
const sections: { key: string; ids: ScreenId[] }[] = [
  { key: 'overview', ids: ['apps'] },
  { key: 'attack', ids: ['vantage'] },
  {
    key: 'defend',
    ids: ['dragnet', 'perimeter', 'tripwire', 'maze', 'witness', 'lineup', 'nightscope', 'carbon'],
  },
  { key: 'account', ids: ['overclock', 'settings'] },
]

// Simple mode keeps every demo beat; advanced adds the long-tail screens.
// Settings stays in both: it is where the AI key lives, and the previous shell
// reached it from a button the mode never hid.
const simpleScreens: ScreenId[] = [
  'apps',
  'vantage',
  'dragnet',
  'perimeter',
  'tripwire',
  'maze',
  'witness',
  'overclock',
  'settings',
]

/** Vantage is the attack product: the app list and the simulator. */
const vantageNav: ScreenId[] = ['apps', 'vantage', 'settings']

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
  const [mode, setMode] = useState<Mode>(() => {
    // Remember the mode: a reload used to drop an Advanced user back into setup.
    try {
      return localStorage.getItem('sentinel.mode.v1') === 'advanced' ? 'advanced' : 'simple'
    } catch {
      return 'simple'
    }
  })
  const [brand, setBrand] = useState<Brand>(() => {
    try {
      return localStorage.getItem('sentinel.brand.v1') === 'vantage' ? 'vantage' : 'sentinel'
    } catch {
      return 'sentinel'
    }
  })
  const [screen, setScreen] = useState<ScreenId>('apps')
  const [addOpen, setAddOpen] = useState(false)
  const [navOpen, setNavOpen] = useState(false)
  /** Simple mode opens on the three-step setup until it has been finished or skipped. */
  const [wizardDone, setWizardDone] = useState(wizardCompleted)
  const headingRef = useRef<HTMLHeadingElement>(null)

  // Moving between features should not leave focus and scroll behind.
  useEffect(() => {
    headingRef.current?.focus()
    window.scrollTo({ top: 0 })
    setNavOpen(false)
  }, [screen])

  // The narrow-window sidebar closes with Escape.
  useEffect(() => {
    if (!navOpen) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setNavOpen(false)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [navOpen])

  const visible = useMemo(
    () =>
      nav.filter(
        (n) =>
          (mode === 'advanced' || simpleScreens.includes(n.id)) &&
          (brand === 'vantage' ? vantageNav.includes(n.id) : n.id !== 'vantage'),
      ),
    [mode, brand],
  )
  const grouped = useMemo(
    () =>
      sections
        .map((s) => ({
          key: s.key,
          items: s.ids
            .map((id) => visible.find((n) => n.id === id))
            .filter((n): n is NavItem => Boolean(n)),
        }))
        .filter((s) => s.items.length > 0),
    [visible],
  )
  const title = screen === 'settings' ? 'Settings' : nav.find((n) => n.id === screen)?.label ?? 'Settings'
  const showApps = screen !== 'apps' && screen !== 'settings'
  const inSetup = mode === 'simple' && !wizardDone && screen === 'apps'

  function changeMode(next: Mode) {
    setMode(next)
    try {
      localStorage.setItem('sentinel.mode.v1', next)
    } catch {
      /* storage disabled: the session keeps the mode in memory */
    }
    if (next === 'advanced') {
      // Choosing Advanced is leaving setup on purpose, however you got there.
      markWizardCompleted()
      setWizardDone(true)
    }
  }

  function changeBrand(next: Brand) {
    setBrand(next)
    try {
      localStorage.setItem('sentinel.brand.v1', next)
    } catch {
      /* storage disabled: the session keeps the brand in memory */
    }
    // Land on the product's own screen, so the switch is visible immediately.
    setScreen(next === 'vantage' ? 'vantage' : 'apps')
  }

  function finishSetup() {
    markWizardCompleted()
    setWizardDone(true)
    setScreen('apps')
  }

  function switchToAdvanced() {
    markWizardCompleted()
    setWizardDone(true)
    setMode('advanced')
  }

  function restartSetup() {
    resetWizard()
    setWizardDone(false)
    setMode('simple')
    setScreen('apps')
  }

  // The canvas reads --color-gold when it paints; tell it the accent moved.
  useEffect(() => {
    window.dispatchEvent(new Event('sentinel:brand'))
  }, [brand])

  return (
    <div className="relative min-h-screen text-ivory" data-brand={brand}>
      <AsciiRain />
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-raised focus:px-3 focus:py-2 focus:text-[13px] focus:text-ivory"
      >
        Skip to content
      </a>

      <div className="relative z-10 flex min-h-screen w-full flex-col px-6">
        <header className="sticky top-0 z-30 bg-void py-4">
          <div className="flex items-center gap-6">
            <img
              src={brand === 'vantage' ? vantageLockup : lockup}
              alt={brand === 'vantage' ? 'Vantage' : 'Sentinel'}
              className="h-8 w-auto shrink-0"
            />

            <nav
              className="hidden min-[1600px]:flex flex-1 items-center justify-center"
              aria-label="Features"
            >
              {grouped.map((section, i) => (
                <div key={section.key} className="flex shrink-0 items-center gap-0.5">
                  {i > 0 && <span aria-hidden className="mx-2 h-4 w-px bg-seam" />}
                  {section.items.map((item) => (
                    <NavButton
                      key={item.id}
                      item={item}
                      active={screen === item.id}
                      onClick={() => setScreen(item.id)}
                    />
                  ))}
                </div>
              ))}
            </nav>

            <div className="ml-auto flex shrink-0 items-center gap-3">
              {core.status !== 'online' && (
                <span className="flex items-center gap-2 text-[11px] text-ash-dim">
                  <span aria-hidden className="size-1.5 rounded-full bg-ash/40" />
                  offline
                </span>
              )}
              <BrandToggle brand={brand} onChange={changeBrand} />
              <ModeToggle mode={mode} onChange={changeMode} />
              <Button
                variant="ghost"
                size="icon"
                className="min-[1600px]:hidden"
                aria-label="Open sections"
                aria-expanded={navOpen}
                onClick={() => setNavOpen(true)}
              >
                <Menu />
              </Button>
            </div>
          </div>
        </header>

        {navOpen && (
          <div className="fixed inset-0 z-40 min-[1600px]:hidden">
            <button
              type="button"
              aria-label="Close sections"
              className="absolute inset-0 cursor-default bg-void/70"
              onClick={() => setNavOpen(false)}
            />
            <aside className="absolute inset-y-0 left-0 w-72 max-w-[85vw] overflow-y-auto border-r border-seam bg-void p-4">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-[11px] uppercase tracking-widest text-ash-dim">Sections</span>
                <Button variant="ghost" size="icon" aria-label="Close sections" onClick={() => setNavOpen(false)}>
                  <X />
                </Button>
              </div>
              <nav className="flex flex-col gap-0.5" aria-label="Features">
                {visible.map((item) => (
                  <NavButton
                    key={item.id}
                    item={item}
                    active={screen === item.id}
                    wide
                    onClick={() => {
                      setScreen(item.id)
                      setNavOpen(false)
                    }}
                  />
                ))}
              </nav>
            </aside>
          </div>
        )}

        <main
          id="main"
          tabIndex={-1}
          className="scroll-thin mx-auto w-full max-w-[88rem] flex-1 pb-10 outline-none"
        >
          <div className="mt-8 flex flex-wrap items-center justify-between gap-3">
            <h1
              ref={headingRef}
              tabIndex={-1}
              className="text-[24px] font-semibold tracking-[-0.015em] text-ivory outline-none"
            >
              {title}
            </h1>

            <div className="flex items-center gap-3">
              {showApps && apps.length > 1 && (
                <label className="flex items-center gap-2 text-[10px] uppercase tracking-widest text-ash-dim">
                  App
                  <select
                    value={selectedId ?? ''}
                    onChange={(e) => setSelectedId(Number(e.target.value))}
                    className="h-8 rounded-md border border-seam/60 bg-panel px-2 text-[12px] normal-case tracking-normal text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
                  >
                    {apps.map((app) => (
                      <option key={app.id} value={app.id}>
                        {app.name} · {app.sideLabel}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {!inSetup && (
                <Button
                  variant="primary"
                  size="icon"
                  aria-label="Add app"
                  title="Add app"
                  onClick={() => setAddOpen(true)}
                >
                  <Plus />
                </Button>
              )}
            </div>
          </div>

          <div className="mt-5">
            <AnimatePresence mode="wait">
              <motion.div
                key={screen + mode + (inSetup ? '-setup' : '')}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4, transition: { duration: 0.08 } }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                className="w-full"
              >
                {inSetup && (
                  <Wizard
                    apps={apps}
                    status={core.status}
                    onAdd={addApp}
                    onFinish={finishSetup}
                    onOpenReport={() => {
                      finishSetup()
                      setScreen('dragnet')
                    }}
                    onSwitchToAdvanced={switchToAdvanced}
                  />
                )}
                {!inSetup && screen === 'apps' && (
                  <Apps
                    apps={apps}
                    status={core.status}
                    error={error}
                    coreError={core.lastError}
                    onAdd={() => setAddOpen(true)}
                    onRemove={removeApp}
                    onReview={(id) => {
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
                {screen === 'vantage' && <Vantage apps={apps} status={core.status} />}
                {screen === 'dragnet' && (
                  <Dragnet apps={apps} status={core.status} onOpenApps={() => setScreen('apps')} />
                )}
                {screen === 'maze' && <Maze apps={apps} status={core.status} />}
                {screen === 'witness' && <Witness apps={apps} status={core.status} />}
                {screen === 'tripwire' && <Tripwire apps={apps} status={core.status} />}
                {screen === 'lineup' && <Lineup apps={apps} status={core.status} />}
                {screen === 'nightscope' && (
                  <Nightscope
                    apps={apps}
                    status={core.status}
                    onOpenLineup={() => setScreen('lineup')}
                  />
                )}
                {screen === 'carbon' && <Carbon status={core.status} />}
                {screen === 'perimeter' && <Monitor onOpenMaze={() => setScreen('maze')} />}
                {screen === 'overclock' && <Overclock status={core.status} />}
                {screen === 'settings' && (
                  <Settings
                    status={core.status}
                    version={core.version}
                    events={events.state}
                    eventCount={events.count}
                    mode={mode}
                    onRestartSetup={mode === 'simple' ? restartSetup : undefined}
                  />
                )}
              </motion.div>
            </AnimatePresence>
          </div>
        </main>
      </div>

      <AddAppDialog open={addOpen} onOpenChange={setAddOpen} onAdd={addApp} />
    </div>
  )
}

function BrandToggle({ brand, onChange }: { brand: Brand; onChange: (b: Brand) => void }) {
  return (
    <div className="flex border border-seam p-0.5" role="tablist" aria-label="Product">
      {(['sentinel', 'vantage'] as Brand[]).map((b) => (
        <button
          key={b}
          type="button"
          role="tab"
          aria-selected={brand === b}
          onClick={() => onChange(b)}
          className={cn(
            'flex items-center gap-1.5 px-2.5 py-1 text-xs capitalize',
            brand === b ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
          )}
        >
          <span
            aria-hidden
            className={cn('size-1.5 rounded-full', brand === b ? 'bg-gold' : 'bg-ash/40')}
          />
          {b}
        </button>
      ))}
    </div>
  )
}

function ModeToggle({ mode, onChange }: { mode: Mode; onChange: (m: Mode) => void }) {
  return (
    <div className="flex border border-seam p-0.5" role="tablist" aria-label="Mode">
      {(['simple', 'advanced'] as Mode[]).map((m) => (
        <button
          key={m}
          type="button"
          role="tab"
          aria-selected={mode === m}
          onClick={() => onChange(m)}
          className={cn(
            'px-2.5 py-1 text-xs capitalize',
            mode === m ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
          )}
        >
          {m}
        </button>
      ))}
    </div>
  )
}

function NavButton({
  item,
  active,
  onClick,
  wide = false,
}: {
  item: { id: ScreenId; label: string; icon: LucideIcon }
  active: boolean
  onClick: () => void
  /** Full-width row, for the narrow-window sidebar. */
  wide?: boolean
}) {
  const Icon = item.icon
  return (
    <button
      type="button"
      onClick={onClick}
      aria-current={active ? 'page' : undefined}
      className={cn(
        'btn-fill flex h-9 items-center gap-2 text-[13px]',
        wide ? 'w-full justify-start px-3' : 'shrink-0 px-3',
        '[--btn-fill:color-mix(in_oklab,var(--color-gold)_10%,transparent)]',
        '[--btn-hover-color:var(--color-ivory)]',
        active
          ? 'bg-raised/70 text-ivory shadow-[inset_0_-2px_0_var(--color-gold)]'
          : 'text-ash',
      )}
    >
      <Icon
        aria-hidden
        strokeWidth={1.5}
        className={cn('size-4 shrink-0', active ? 'text-gold' : 'text-current')}
      />
      <span className="truncate">{item.label}</span>
    </button>
  )
}

export function CoreStatusBadge({ status }: { status: CoreStatus }) {
  return (
    <span
      className={cn(
        'inline-flex shrink-0 items-center border px-2 py-1 text-[11px] font-medium',
        status === 'online' ? 'border-gold/40 text-gold' : 'border-seam text-ash',
      )}
    >
      {status}
    </span>
  )
}
