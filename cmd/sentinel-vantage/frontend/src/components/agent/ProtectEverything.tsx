import { useCallback, useEffect, useState } from 'react'
import { api, CoreError, type PendingItem, type PendingSection } from '../../lib/api'
import { AgentLaunch } from './AgentLaunch'

/**
 * The launcher's order, and the plain names of the sections. Lineup cases are
 * deliberately absent: a case is worked one session at a time from its own
 * screen, and the launch route refuses more than one item.
 */
const SECTIONS: { key: PendingSection; label: string }[] = [
  { key: 'perimeter', label: 'Perimeter' },
  { key: 'dragnet', label: 'Dragnet' },
  { key: 'carbon', label: 'Carbon' },
  { key: 'tripwire', label: 'Tripwire' },
  { key: 'maze', label: 'Maze' },
  { key: 'build', label: 'App hardening' },
]

/**
 * Everything one app still needs, as one hand-off to the user's own agent:
 * pending items grouped by section, all checked to start, and the shared
 * launcher for whatever is left checked. Reads the core's list; never scans.
 */
export function ProtectEverything({
  appId,
  appName,
  className,
}: {
  appId: number
  appName: string
  className?: string
}) {
  /** Everything still to do; null while it is being read. */
  const [pending, setPending] = useState<PendingItem[] | null>(null)
  /** A core built before GET /api/agent/pending. */
  const [missing, setMissing] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)
  /** The ids the user left checked; everything is checked when the list lands. */
  const [checked, setChecked] = useState<Set<string>>(new Set())

  const load = useCallback(async () => {
    setPending(null)
    setProblem(null)
    try {
      const res = await api.agentPending(appId)
      // A core built before Lineup left this list may still list its cases.
      // They are not part of Protect everything: one case per session, launched
      // from the case view.
      const items = res.items.filter((i) => i.section !== 'lineup')
      setPending(items)
      setMissing(false)
      setChecked(new Set(items.map((i) => i.id)))
    } catch (e) {
      if (e instanceof CoreError && e.status === 404) {
        setMissing(true)
        setPending([])
        return
      }
      setMissing(false)
      setPending([])
      setProblem(e instanceof Error ? e.message : 'The core did not answer.')
    }
  }, [appId])

  useEffect(() => {
    void load()
  }, [load])

  const groups = SECTIONS.map((section) => ({
    ...section,
    items: (pending ?? []).filter((i) => i.section === section.key),
  })).filter((g) => g.items.length > 0)
  const checkedIds = (pending ?? []).filter((i) => checked.has(i.id)).map((i) => i.id)

  function toggle(id: string, on: boolean) {
    setChecked((prev) => {
      const next = new Set(prev)
      if (on) next.add(id)
      else next.delete(id)
      return next
    })
  }

  if (missing) {
    return (
      <p className="text-sm leading-relaxed text-ash">
        This core build cannot list pending work yet. Restart Sentinel (make stop, then make dev),
        then try again.
      </p>
    )
  }

  if (problem) {
    return (
      <p role="alert" className="text-sm text-ember">
        {problem}
      </p>
    )
  }

  if (pending === null) {
    return <p className="text-xs text-ash">Reading what still needs doing…</p>
  }

  if (pending.length === 0) {
    return <p className="text-sm text-ash">Nothing pending for {appName}.</p>
  }

  return (
    <div className={className}>
      <fieldset>
        <legend className="sr-only">Everything to hand over</legend>
        <div className="scroll-thin max-h-[44vh] space-y-4 overflow-y-auto pr-1">
          {groups.map((group) => (
            <div key={group.key}>
              <p className="text-[11px] uppercase tracking-widest text-ash">{group.label}</p>
              <ul className="mt-2 space-y-1.5">
                {group.items.map((item) => (
                  <li key={item.id}>
                    <label className="flex cursor-pointer items-start gap-2.5 text-sm text-ivory/90">
                      <input
                        type="checkbox"
                        checked={checked.has(item.id)}
                        onChange={(e) => toggle(item.id, e.target.checked)}
                        className="mt-0.5 size-4 shrink-0 cursor-pointer accent-gold"
                      />
                      <span className="min-w-0">{item.title}</span>
                    </label>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </fieldset>

      <div className="mt-5 flex flex-wrap items-center justify-between gap-x-4 gap-y-3 border-t border-seam/70 pt-4">
        <p className="text-[11px] text-ash">
          {checkedIds.length} of {pending.length} selected
        </p>
        <AgentLaunch
          appId={appId}
          items={checkedIds}
          label="Protect with my agent"
          align="start"
          disabled={checkedIds.length === 0}
        />
      </div>
    </div>
  )
}
