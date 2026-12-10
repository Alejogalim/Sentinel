import { AnimatePresence, motion } from 'motion/react'
import {
  Activity,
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
import { SectionTabs, sectionPanelId, sectionTabId } from './components/SectionTabs'
import { Button } from './components/ui/button'
import { Select } from './components/ui/select'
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
import { Posture } from './screens/Posture'
import { Vantage } from './screens/Vantage'
import { Witness } from './screens/Witness'
import { useApps, type AppsState } from './lib/useApps'
import { AppSelectionProvider, useAppSelection } from './lib/appSelection'
import { useCore, type CoreState, type CoreStatus } from './lib/useCore'
import { useEvents, type EventsState } from './lib/useEvents'
import { cn } from './lib/utils'

/** Two products, one window: Sentinel defends (gold), Vantage attacks (red). */
type Brand = 'sentinel' | 'vantage'

/** The sub-sections. Feature names are settled; these are the tab ids. */
type SubId =
  | 'dragnet'
  | 'tripwire'
  | 'carbon'
  | 'perimeter'
  | 'maze'
  | 'nightscope'
  | 'lineup'
  | 'witness'
  | 'general'
  | 'overclock'

/** What the top bar lists. One loop for Sentinel, the attack product for Vantage. */
type GroupId = 'apps' | 'fortify' | 'live' | 'copies' | 'settings' | 'posture' | 'vantage'

type NavSub = { id: SubId; label: string; question?: string }

type NavGroup = {
  id: GroupId
  label: string
  icon: LucideIcon
  /** One line under the group title: what this stage of the loop answers. */
  question?: string
  /** In order: the first one is the group's default. */
  subs?: NavSub[]
}

/**
 * The questions mirror `screens/features.tsx` (which stays the source for the
 * feature copy); Carbon, Maze, Overclock and General are named in the IA spec.
 */
const groups: Record<GroupId, NavGroup> = {
  apps: { id: 'apps', label: 'Apps', icon: LayoutGrid },
  fortify: {
    id: 'fortify',
    label: 'Fortify',
    icon: ScanSearch,
    question: 'Make the app harder to copy',
    subs: [
      { id: 'dragnet', label: 'Dragnet', question: 'How exposed is my app?' },
      { id: 'tripwire', label: 'Tripwire', question: 'Catch copies' },
      { id: 'carbon', label: 'Carbon', question: 'Make shipped code costly to read' },
    ],
  },
  live: {
    id: 'live',
    label: 'Live',
    icon: Radar,
    question: 'Watch it while it runs',
    subs: [
      { id: 'perimeter', label: 'Perimeter', question: 'Protect it' },
      { id: 'maze', label: 'Maze', question: 'Feed agents the truth, or decoys' },
    ],
  },
  copies: {
    id: 'copies',
    label: 'Copies',
    icon: Moon,
    question: 'Find copies and act on them',
    subs: [
      { id: 'nightscope', label: 'Nightscope', question: 'Tell me when someone copies' },
      { id: 'lineup', label: 'Lineup', question: 'Help me act' },
      { id: 'witness', label: 'Witness', question: 'Prove it is mine' },
    ],
  },
  settings: {
    id: 'settings',
    label: 'Settings',
    icon: SettingsIcon,
    subs: [
      { id: 'general', label: 'General', question: 'Core, events, data' },
      { id: 'overclock', label: 'Overclock', question: 'Your plan' },
    ],
  },
  posture: { id: 'posture', label: 'Posture', icon: Activity },
  vantage: { id: 'vantage', label: 'Red Team', icon: Crosshair },
}

/** Sentinel is the product loop; Vantage is the attack product. */
const sentinelGroups: GroupId[] = ['apps', 'fortify', 'live', 'copies', 'settings']
const vantageGroups: GroupId[] = ['apps', 'posture', 'vantage', 'settings']

const GROUP_IDS = new Set<GroupId>(Object.keys(groups) as GroupId[])

function groupsFor(brand: Brand): GroupId[] {
  return brand === 'vantage' ? vantageGroups : sentinelGroups
}

/**
 * The old flat screen ids, and where each one lives now. The same table serves
 * the v1 storage migration and Posture's `onGoTo(id)` cross-links.
 */
const LEGACY: Record<string, { group: GroupId; sub?: SubId }> = {
  apps: { group: 'apps' },
  posture: { group: 'posture' },
  vantage: { group: 'vantage' },
  settings: { group: 'settings' },
  dragnet: { group: 'fortify', sub: 'dragnet' },
  tripwire: { group: 'fortify', sub: 'tripwire' },
  carbon: { group: 'fortify', sub: 'carbon' },
  perimeter: { group: 'live', sub: 'perimeter' },
  maze: { group: 'live', sub: 'maze' },
  nightscope: { group: 'copies', sub: 'nightscope' },
  lineup: { group: 'copies', sub: 'lineup' },
  witness: { group: 'copies', sub: 'witness' },
  overclock: { group: 'settings', sub: 'overclock' },
}

const NAV_KEY = 'sentinel.nav.v2'
const SCREEN_KEY = 'sentinel.screen.v1'
const BRAND_KEY = 'sentinel.brand.v1'

/** `{ group, subs }`: the open group, and the sub-section each group last showed. */
type NavState = { group: GroupId; subs: Partial<Record<GroupId, SubId>> }

function isSub(group: GroupId, value: unknown): value is SubId {
  return typeof value === 'string' && !!groups[group].subs?.some((s) => s.id === value)
}

/**
 * Restores the navigation. A `v2` value that names a group (and valid subs)
 * wins; without one the old `sentinel.screen.v1` is migrated; anything else,
 * and a group this brand does not show, lands on Apps.
 */
function readNav(brand: Brand): NavState {
  const shown = new Set(groupsFor(brand))
  const fallback: NavState = { group: 'apps', subs: {} }
  try {
    const raw = localStorage.getItem(NAV_KEY)
    if (raw) {
      const parsed: unknown = JSON.parse(raw)
      if (parsed && typeof parsed === 'object') {
        const stored = parsed as { group?: unknown; subs?: unknown }
        const subs: Partial<Record<GroupId, SubId>> = {}
        if (stored.subs && typeof stored.subs === 'object') {
          for (const [key, value] of Object.entries(stored.subs as Record<string, unknown>)) {
            if (GROUP_IDS.has(key as GroupId) && isSub(key as GroupId, value)) {
              subs[key as GroupId] = value
            }
          }
        }
        if (typeof stored.group === 'string' && GROUP_IDS.has(stored.group as GroupId)) {
          const group = stored.group as GroupId
          // A group this brand hides still keeps its remembered subs, so switching
          // back to the brand that shows it returns to the same sub-section.
          return shown.has(group) ? { group, subs } : { group: 'apps', subs }
        }
        return { group: 'apps', subs }
      }
    }
    const legacy = localStorage.getItem(SCREEN_KEY)
    if (legacy) {
      const hit = LEGACY[legacy]
      if (hit && shown.has(hit.group)) {
        return { group: hit.group, subs: hit.sub ? { [hit.group]: hit.sub } : {} }
      }
    }
  } catch {
    /* storage disabled or unreadable: the session starts on Apps */
  }
  return fallback
}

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
  apps: AppsState['apps']
  addApp: AppsState['addApp']
  removeApp: AppsState['removeApp']
  error: string | null
  core: CoreState
  events: EventsState
}) {
  const { selectedId, setSelectedId } = useAppSelection()
  const [brand, setBrand] = useState<Brand>(() => {
    try {
      return localStorage.getItem(BRAND_KEY) === 'vantage' ? 'vantage' : 'sentinel'
    } catch {
      return 'sentinel'
    }
  })
  const [nav, setNav] = useState<NavState>(() => readNav(brand))
  const [addOpen, setAddOpen] = useState(false)
  const [navOpen, setNavOpen] = useState(false)
  const headingRef = useRef<HTMLHeadingElement>(null)

  // The open group, with a guard so a stale group cannot outlive a brand switch.
  const group = useMemo<GroupId>(
    () => (groupsFor(brand).includes(nav.group) ? nav.group : 'apps'),
    [brand, nav.group],
  )
  // The first sub-section is the default, so a group needs no stored choice.
  const sub = nav.subs[group] ?? groups[group].subs?.[0]?.id
  const definition = groups[group]
  const tabs = definition.subs ?? []

  const visible = useMemo(() => groupsFor(brand).map((id) => groups[id]), [brand])

  // The key is written after the state settles, so the migration also persists.
  useEffect(() => {
    try {
      localStorage.setItem(NAV_KEY, JSON.stringify({ group: nav.group, subs: nav.subs }))
    } catch {
      /* storage disabled: in-memory is enough */
    }
  }, [nav])

  /** Opens a group, remembering the sub-section it should show. */
  function goTo(nextGroup: GroupId, nextSub?: SubId) {
    setNav((prev) => ({
      group: nextGroup,
      subs: nextSub ? { ...prev.subs, [nextGroup]: nextSub } : prev.subs,
    }))
  }

  // Perimeter's setup, client drawer and Fortify card live in different groups.
  // They ask the shell to move with one event rather than threading callbacks
  // through every screen in between. Both parts are checked against this table.
  useEffect(() => {
    function onNavigate(e: Event) {
      const detail = (e as CustomEvent<{ group?: unknown; sub?: unknown }>).detail
      if (!detail || typeof detail.group !== 'string') return
      if (!GROUP_IDS.has(detail.group as GroupId)) return
      const nextGroup = detail.group as GroupId
      const nextSub =
        typeof detail.sub === 'string' && isSub(nextGroup, detail.sub)
          ? (detail.sub as SubId)
          : undefined
      goTo(nextGroup, nextSub)
    }
    window.addEventListener('sentinel:navigate', onNavigate)
    return () => window.removeEventListener('sentinel:navigate', onNavigate)
  }, [])

  /** Follows an old flat screen id (Posture's buttons still speak that language). */
  function goToScreen(id: string) {
    const hit = LEGACY[id]
    if (!hit) return
    // Posture can point at a group only Sentinel shows ("See Perimeter"). That is
    // a request for the defending product, so switch to it and land there: no
    // changeBrand reset, which would drop the sub-section just asked for.
    if (!groupsFor(brand).includes(hit.group)) {
      setBrand('sentinel')
      try {
        localStorage.setItem(BRAND_KEY, 'sentinel')
      } catch {
        /* storage disabled: the session keeps the brand in memory */
      }
    }
    goTo(hit.group, hit.sub)
  }

  // A group change is a new page: focus and scroll start at the top. A sub
  // change keeps the keyboard in the tablist (SectionTabs focuses its tab).
  useEffect(() => {
    headingRef.current?.focus()
    window.scrollTo({ top: 0 })
    setNavOpen(false)
  }, [group])

  // The narrow-window sidebar closes with Escape.
  useEffect(() => {
    if (!navOpen) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setNavOpen(false)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [navOpen])

  function changeBrand(next: Brand) {
    setBrand(next)
    try {
      localStorage.setItem(BRAND_KEY, next)
    } catch {
      /* storage disabled: the session keeps the brand in memory */
    }
    // Land on the product's own screen, so the switch is visible immediately.
    setNav({ group: next === 'vantage' ? 'vantage' : 'apps', subs: nav.subs })
  }

  // The canvas reads --color-gold when it paints; tell it the accent moved.
  useEffect(() => {
    window.dispatchEvent(new Event('sentinel:brand'))
  }, [brand])

  const showApps = group !== 'apps' && group !== 'settings'
  const panelId = sectionPanelId(group)
  const activeTabId = sub ? sectionTabId(group, sub) : undefined

  const screen = (
    <>
      {group === 'apps' && (
        <Apps
          apps={apps}
          status={core.status}
          error={error}
          coreError={core.lastError}
          onAdd={() => setAddOpen(true)}
          onRemove={removeApp}
          onReview={(id) => {
            setSelectedId(id)
            goTo('fortify', 'dragnet')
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
      {group === 'posture' && (
        <Posture apps={apps} status={core.status} onGoTo={goToScreen} />
      )}
      {group === 'vantage' && <Vantage apps={apps} status={core.status} />}
      {group === 'fortify' && sub === 'dragnet' && (
        <Dragnet apps={apps} status={core.status} onOpenApps={() => goTo('apps')} />
      )}
      {group === 'fortify' && sub === 'tripwire' && <Tripwire apps={apps} status={core.status} />}
      {group === 'fortify' && sub === 'carbon' && <Carbon status={core.status} />}
      {group === 'live' && sub === 'perimeter' && <Monitor />}
      {group === 'live' && sub === 'maze' && <Maze apps={apps} status={core.status} />}
      {group === 'copies' && sub === 'nightscope' && (
        <Nightscope
          apps={apps}
          status={core.status}
          onGoTo={(target) => {
            if (target === 'overclock') {
              goTo('settings', 'overclock')
            } else if (target === 'tripwire') {
              goTo('fortify', 'tripwire')
            } else if (target === 'apps') {
              goTo('apps')
            } else {
              goTo('copies', 'lineup')
            }
          }}
        />
      )}
      {group === 'copies' && sub === 'lineup' && <Lineup apps={apps} status={core.status} />}
      {group === 'copies' && sub === 'witness' && (
        <Witness apps={apps} status={core.status} onGoTo={goToScreen} events={events} />
      )}
      {group === 'settings' && sub === 'general' && (
        <Settings
          status={core.status}
          version={core.version}
          events={events.state}
          eventCount={events.count}
          mode="advanced"
        />
      )}
      {group === 'settings' && sub === 'overclock' && <Overclock status={core.status} />}
    </>
  )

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
          <div className="flex flex-wrap items-center gap-x-2 gap-y-2 sm:gap-x-6">
            <img
              src={brand === 'vantage' ? vantageLockup : lockup}
              alt={brand === 'vantage' ? 'Vantage' : 'Sentinel'}
              className="h-6 w-auto shrink-0 sm:h-8"
            />

            <nav
              className="hidden min-[1600px]:flex flex-1 items-center justify-center"
              aria-label="Features"
            >
              {visible.map((item, i) => (
                <div key={item.id} className="flex shrink-0 items-center gap-0.5">
                  {i > 0 && <span aria-hidden className="mx-2 h-4 w-px bg-seam" />}
                  <NavButton
                    item={item}
                    active={group === item.id}
                    onClick={() => goTo(item.id)}
                  />
                </div>
              ))}
            </nav>

            <div className="ml-auto flex shrink-0 items-center gap-2 sm:gap-3">
              {core.status !== 'online' && (
                <span className="flex items-center gap-2 text-[11px] text-ash-dim">
                  <span aria-hidden className="size-1.5 rounded-full bg-ash/40" />
                  offline
                </span>
              )}
              <BrandToggle brand={brand} onChange={changeBrand} />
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
                    active={group === item.id}
                    wide
                    onClick={() => {
                      goTo(item.id)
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
          <div className="mt-8 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-4 md:flex md:justify-between md:gap-6">
            <div className="min-w-0">
              <h1
                ref={headingRef}
                id="shell-title"
                tabIndex={-1}
                className="text-[24px] font-semibold tracking-[-0.015em] text-ivory outline-none"
              >
                {definition.label}
              </h1>
              {definition.question && (
                <p className="mt-1 max-w-[60ch] text-[13px] leading-[1.55] text-ash">{definition.question}</p>
              )}
            </div>

            {showApps && apps.length > 1 && (
              <label className="col-span-2 row-start-2 flex items-center gap-3 text-[11px] uppercase tracking-[0.08em] text-ash-dim md:ml-auto">
                App
                <div className="min-w-0 flex-1 md:w-56 md:flex-none">
                  <Select
                    value={selectedId}
                    onChange={(id) => setSelectedId(id)}
                    options={apps.map((app) => ({
                      value: app.id,
                      label: app.name,
                      hint: app.kindLabel,
                    }))}
                    aria-label="App"
                    size="sm"
                    className="h-10 normal-case tracking-normal md:h-8"
                    minMenuWidth={208}
                  />
                </div>
              </label>
            )}
            <Button
              variant="primary"
              size="icon"
              className="col-start-2 row-start-1"
              aria-label="Add app"
              title="Add app"
              onClick={() => setAddOpen(true)}
            >
              <Plus />
            </Button>
          </div>

          {tabs.length > 0 && (
            <SectionTabs
              key={group}
              groupId={group}
              groupLabel={definition.label}
              tabs={tabs}
              activeId={sub ?? tabs[0].id}
              onSelect={(id) => goTo(group, id as SubId)}
            />
          )}

          <div className={tabs.length > 0 ? 'mt-8' : 'mt-5'}>
            <AnimatePresence mode="wait">
              <motion.div
                key={`${group}/${sub ?? ''}`}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4, transition: { duration: 0.08 } }}
                transition={{ duration: 0.16, ease: 'easeOut' }}
                className="w-full"
                role={tabs.length > 0 ? 'tabpanel' : undefined}
                id={tabs.length > 0 ? panelId : undefined}
                aria-labelledby={tabs.length > 0 ? activeTabId : undefined}
                tabIndex={tabs.length > 0 ? 0 : undefined}
              >
                {screen}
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
            'flex items-center gap-1.5 px-2 py-1 text-[11px] capitalize sm:px-2.5 sm:text-xs',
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

function NavButton({
  item,
  active,
  onClick,
  wide = false,
}: {
  item: { id: GroupId; label: string; icon: LucideIcon }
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
