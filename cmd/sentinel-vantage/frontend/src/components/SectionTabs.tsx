import { useEffect, useRef, type KeyboardEvent } from 'react'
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
  const mounted = useRef(false)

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
    <div
      role="tablist"
      aria-label={`${groupLabel} sections`}
      className="mt-4 flex flex-wrap items-end gap-0.5 border-b border-seam"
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
              'btn-fill flex flex-col items-start gap-0.5 px-3 pb-1.5 pt-2 text-left text-[13px]',
              '[--btn-fill:color-mix(in_oklab,var(--color-gold)_10%,transparent)]',
              '[--btn-hover-color:var(--color-ivory)]',
              selected
                ? 'bg-raised/70 text-ivory shadow-[inset_0_-2px_0_var(--color-gold)]'
                : 'text-ash',
            )}
          >
            <span className="truncate leading-tight">{tab.label}</span>
            {tab.question && (
              <span
                id={questionId}
                className={cn(
                  'truncate text-[11px] leading-tight',
                  selected ? 'text-ash' : 'text-ash-dim',
                )}
              >
                {tab.question}
              </span>
            )}
          </button>
        )
      })}
    </div>
  )
}
