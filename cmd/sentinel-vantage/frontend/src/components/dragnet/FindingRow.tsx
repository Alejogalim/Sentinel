import { useEffect, useId, useRef, useState } from 'react'
import type { KeyboardEvent } from 'react'
import { ChevronDown, CircleCheck, EllipsisVertical } from 'lucide-react'
import type { Finding } from '../../lib/api'
import { confidenceLabel, effortOf, gainLine, plainTitle, shortLocation } from '../../lib/findings'
import { cn } from '../../lib/utils'
import { Badge } from '../ui/badge'

type RowActions = {
  hasFolder: boolean
  onFixWithAgent: (f: Finding) => void
  onFixAuto: (f: Finding) => void
  onCopyFix: (f: Finding) => void
  onDismiss: (f: Finding) => void
  /** A structural finding: listed, not scored, and only copyable. */
  structural?: boolean
}

/** Ember only for critical, gold for high, ash for the rest. */
const pipTone: Record<Finding['severity'], string> = {
  critical: 'bg-ember',
  high: 'bg-gold',
  medium: 'bg-ash',
  low: 'bg-ash',
}

const severityWord: Record<Finding['severity'], string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
}

const noteTone = {
  amber: { rail: 'bg-amber/80', text: 'text-amber' },
  verdigris: { rail: 'bg-verdigris', text: 'text-verdigris' },
} as const

/** An open finding: a disclosure row with one actions menu. */
export function FindingRow({ finding: f, ...actions }: RowActions & { finding: Finding }) {
  const [open, setOpen] = useState(false)
  const panelId = useId()
  const title = plainTitle[f.category]
  const auto = effortOf(f) === 'auto'
  const structural = actions.structural === true

  return (
    <li>
      <div className="flex items-stretch">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={open ? panelId : undefined}
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-raised/40 focus-visible:-outline-offset-2 focus-visible:outline-2 focus-visible:outline-gold"
        >
          <span aria-hidden className={cn('size-2 shrink-0 rounded-full', pipTone[f.severity])} />
          <span className="sr-only">{severityWord[f.severity]} severity: </span>
          <span className="min-w-0 flex-1">
            <span className={cn('block truncate text-[13px]', structural ? 'text-ash' : 'text-ivory')}>{title}</span>
            <span className="block truncate text-[12px] text-ash">{gainLine[f.category]}</span>
            <span className="block truncate font-mono text-[11px] text-ash-dim">{shortLocation(f)}</span>
          </span>
          <span className="flex shrink-0 items-center gap-1.5">
            {f.confidence && (
              <Badge
                tone="ash"
                className={cn('px-1.5 py-0.5 text-[10px]', f.confidence === 'possible' && 'opacity-60')}
                title={confidenceLabel[f.confidence].hint}
              >
                {confidenceLabel[f.confidence].label}
              </Badge>
            )}
            {f.accepted && (
              <Badge tone="ash" className="px-1.5 py-0.5 text-[10px]" title="You accepted this risk. It still counts in Exposure.">
                Accepted
              </Badge>
            )}
            {!structural && (
              <Badge
                tone={auto ? 'gold' : 'ash'}
                className="px-1.5 py-0.5 text-[10px]"
                title={auto ? 'Dragnet can apply this fix itself' : 'A coding agent makes this fix'}
              >
                {auto ? 'Automatic' : 'Agent'}
              </Badge>
            )}
          </span>
          <ChevronDown
            aria-hidden
            strokeWidth={1.5}
            className={cn('size-4 shrink-0 text-ash transition-transform', open && 'rotate-180')}
          />
        </button>
        <div className="relative flex shrink-0 items-center pr-2">
          <ActionsMenu finding={f} {...actions} />
        </div>
      </div>
      {open && (
        <div
          id={panelId}
          className="border-t border-seam/60 bg-void/40 px-4 py-4 [animation:detail-open_170ms_cubic-bezier(0.23,1,0.32,1)]"
        >
          <p className="scroll-thin max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-void/60 px-3 py-2 font-mono text-[11px] text-ivory/90">
            {f.evidence}
          </p>
          <div className="mt-3 grid gap-4 md:grid-cols-2">
            <Note label="Why it matters" tone="amber">
              {f.why}
            </Note>
            <Note label="Fix" tone="verdigris">
              {f.fix}
            </Note>
          </div>
        </div>
      )}
    </li>
  )
}

function Note({
  label,
  tone,
  children,
}: {
  label: string
  tone: keyof typeof noteTone
  children: string
}) {
  const t = noteTone[tone]
  return (
    <div className="relative pl-4">
      <span aria-hidden className={cn('absolute left-0 top-0 h-full w-0.5 rounded-full', t.rail)} />
      <div className={cn('text-[10px] uppercase tracking-[0.08em]', t.text)}>{label}</div>
      <p className="mt-1 text-[13px] leading-[1.55] text-ivory">{children}</p>
    </div>
  )
}

type MenuItem = { key: string; label: string; disabled?: boolean; hint?: string; run: () => void }

/**
 * One quiet "⋯" button and a small menu. Closes on Escape, Tab, outside press
 * and after a choice; focus returns to the button so a dialog it opens has a
 * place to go back to.
 */
function ActionsMenu({ finding: f, ...actions }: RowActions & { finding: Finding }) {
  const [open, setOpen] = useState(false)
  const trigger = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)
  const title = plainTitle[f.category]
  const { hasFolder } = actions

  const items: MenuItem[] = actions.structural
    ? [{ key: 'copy', label: 'Copy fix', run: () => actions.onCopyFix(f) }]
    : [
        {
          key: 'agent',
          label: 'Fix with agent',
          disabled: !hasFolder,
          hint: hasFolder ? undefined : 'Needs a source folder',
          run: () => actions.onFixWithAgent(f),
        },
        ...(effortOf(f) === 'auto' && hasFolder
          ? [{ key: 'auto', label: 'Fix…', run: () => actions.onFixAuto(f) }]
          : []),
        { key: 'copy', label: 'Copy fix', run: () => actions.onCopyFix(f) },
        { key: 'dismiss', label: 'Not an issue', run: () => actions.onDismiss(f) },
      ]

  useEffect(() => {
    if (!open) return
    menu.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus()
    function onPointerDown(e: PointerEvent) {
      const t = e.target as Node
      if (menu.current?.contains(t) || trigger.current?.contains(t)) return
      setOpen(false)
    }
    document.addEventListener('pointerdown', onPointerDown)
    return () => document.removeEventListener('pointerdown', onPointerDown)
  }, [open])

  function close(returnFocus: boolean) {
    setOpen(false)
    if (returnFocus) trigger.current?.focus()
  }

  function choose(item: MenuItem) {
    if (item.disabled) return
    // Focus moves first so the button, not the item about to unmount, is what a dialog returns to.
    trigger.current?.focus()
    setOpen(false)
    item.run()
  }

  function onMenuKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const els = Array.from(menu.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])
    const i = els.indexOf(document.activeElement as HTMLElement)
    const last = els.length - 1
    switch (e.key) {
      case 'Escape':
      case 'Tab':
        close(true)
        break
      case 'ArrowDown':
        els[i >= last ? 0 : i + 1]?.focus()
        break
      case 'ArrowUp':
        els[i <= 0 ? last : i - 1]?.focus()
        break
      case 'Home':
        els[0]?.focus()
        break
      case 'End':
        els[last]?.focus()
        break
      default:
        return
    }
    e.preventDefault()
    e.stopPropagation()
  }

  return (
    <>
      <button
        ref={trigger}
        type="button"
        aria-label={`Actions for ${title}`}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (e.key !== 'ArrowDown') return
          e.preventDefault()
          setOpen(true)
        }}
        className="rounded p-1.5 text-ash transition-colors hover:text-ivory focus-visible:-outline-offset-2 focus-visible:outline-2 focus-visible:outline-gold"
      >
        <EllipsisVertical aria-hidden strokeWidth={1.5} className="size-4" />
      </button>
      {open && (
        <div
          ref={menu}
          role="menu"
          aria-label={`Actions for ${title}`}
          onKeyDown={onMenuKeyDown}
          className="absolute right-2 top-full z-20 mt-1 w-56 rounded-md border border-seam bg-panel py-1 shadow-[0_12px_32px_rgba(0,0,0,0.6)]"
        >
          {items.map((item) => (
            <button
              key={item.key}
              type="button"
              role="menuitem"
              aria-disabled={item.disabled || undefined}
              title={item.hint}
              onClick={() => choose(item)}
              className="flex w-full flex-col items-start px-3 py-2 text-left text-[13px] text-ivory transition-colors hover:bg-raised focus-visible:bg-raised focus-visible:-outline-offset-2 focus-visible:outline-2 focus-visible:outline-gold aria-disabled:cursor-not-allowed aria-disabled:text-ash-dim"
            >
              {item.label}
              {item.disabled && item.hint && <span className="text-[11px] text-ash-dim">{item.hint}</span>}
            </button>
          ))}
        </div>
      )}
    </>
  )
}

/** A finding closed since the previous report: a check, struck through, no actions. */
export function FixedRow({ finding: f }: { finding: Finding }) {
  return (
    <div className="flex items-center gap-3 px-4 py-3">
      <CircleCheck aria-hidden strokeWidth={1.5} className="size-4 shrink-0 text-verdigris" />
      <span className="sr-only">Fixed: </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[13px] text-ash line-through decoration-ash-dim">
          {plainTitle[f.category]}
        </span>
        <span className="block truncate font-mono text-[11px] text-ash-dim">{shortLocation(f)}</span>
      </span>
    </div>
  )
}
