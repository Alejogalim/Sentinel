import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react'
import { cn } from '../lib/utils'

export type SectionTab = { id: string; label: string; question?: string }

/** One panel per group: the tablist points every tab at it. */
export const sectionPanelId = (groupId: string) => `section-panel-${groupId}`
/** One tab id per sub-section, so the panel can name its active tab. */
export const sectionTabId = (groupId: string, tabId: string) => `section-tab-${groupId}-${tabId}`

/**
 * The sub-navigation under a group's title: one tab per feature.
 *
 * A tab's accessible name is the feature name alone; the question travels as
 * its description, so a screen reader says "Dragnet, tab, selected, How
 * exposed is my app?" and `getByRole('tab', { name: 'Dragnet' })` stays exact.
 * Arrow keys, Home and End walk the tabs with a roving tabindex.
 */
export function SectionTabs({
  groupId,
  groupLabel,
  tabs,
  activeId,
  onSelect,
}: {
  groupId: string
  groupLabel: string
  tabs: SectionTab[]
  activeId: string
  onSelect: (id: string) => void
}) {
  const buttons = useRef<Record<string, HTMLButtonElement | null>>({})
  const list = useRef<HTMLDivElement>(null)
  const mounted = useRef(false)
  /** Where the gold underline sits: the active tab's left edge and width inside the row. */
  const [bar, setBar] = useState<{ left: number; width: number } | null>(null)

  // The underline follows the active tab and slides there; it is re-measured when
  // the row resizes (a rotated phone, a wider window) so it never drifts.
  useLayoutEffect(() => {
    const measure = () => {
      const el = buttons.current[activeId]
      if (el) setBar({ left: el.offsetLeft, width: el.offsetWidth })
    }
    measure()
    const row = list.current
    if (!row || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(measure)
    observer.observe(row)
    return () => observer.disconnect()
  }, [activeId, tabs])

  // A sub-section change from the page (a cross-link, a stored nav) keeps the
  // keyboard in the tablist. On a group change App moves focus to the h1, and
  // its effect runs after this one, so the heading wins there.
  useEffect(() => {
    if (!mounted.current) {
      mounted.current = true
      return
    }
    buttons.current[activeId]?.focus()
  }, [activeId])

  // On a phone the row scrolls: keep the active tab in view.
  useEffect(() => {
    buttons.current[activeId]?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }, [activeId])

  function onKeyDown(e: KeyboardEvent<HTMLButtonElement>, index: number) {
    const last = tabs.length - 1
    let next: number | null = null
    if (e.key === 'ArrowRight') next = index === last ? 0 : index + 1
    else if (e.key === 'ArrowLeft') next = index === 0 ? last : index - 1
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = last
    if (next === null) return
    e.preventDefault()
    const target = tabs[next]
    onSelect(target.id)
    // The element is already in the DOM, so focus follows the selection now.
    buttons.current[target.id]?.focus()
  }

  return (
    <div className="mt-6 border-b border-seam">
      <div
        ref={list}
        role="tablist"
        aria-label={`${groupLabel} sections`}
        className="scroll-x-quiet relative -mb-px flex gap-1 overflow-x-auto overflow-y-hidden overscroll-x-contain"
      >
        {tabs.map((tab, i) => {
          const selected = tab.id === activeId
          const questionId = `${sectionTabId(groupId, tab.id)}-question`
          return (
            <button
              key={tab.id}
              ref={(el) => {
                buttons.current[tab.id] = el
              }}
              type="button"
              role="tab"
              id={sectionTabId(groupId, tab.id)}
              aria-selected={selected}
              aria-controls={sectionPanelId(groupId)}
              aria-label={tab.label}
              aria-describedby={tab.question ? questionId : undefined}
              tabIndex={selected ? 0 : -1}
              onClick={() => onSelect(tab.id)}
              onKeyDown={(e) => onKeyDown(e, i)}
              className={cn(
                'btn-fill flex min-h-[3.25rem] shrink-0 flex-col items-start justify-center gap-0.5 whitespace-nowrap px-4 py-2.5 text-left first:pl-0',
                '[--btn-fill:color-mix(in_oklab,var(--color-gold)_10%,transparent)]',
                '[--btn-hover-color:var(--color-ivory)]',
                selected ? 'text-ivory' : 'text-ash',
              )}
            >
              <span className="text-[14px] font-medium leading-tight">{tab.label}</span>
              {tab.question && (
                <span
                  id={questionId}
                  className={cn('text-[11px] leading-tight', selected ? 'text-ash' : 'text-ash-dim')}
                >
                  {tab.question}
                </span>
              )}
            </button>
          )
        })}
        <span
          aria-hidden
          className="pointer-events-none absolute bottom-0 h-0.5 bg-gold transition-[left,width] duration-200 ease-out motion-reduce:transition-none"
          style={{ left: bar?.left ?? 0, width: bar?.width ?? 0, opacity: bar ? 1 : 0 }}
        />
      </div>
    </div>
  )
}
