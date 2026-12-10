import { ChevronRight, type LucideIcon } from 'lucide-react'
import { useId, useState, type ReactNode } from 'react'
import { cn } from '../../lib/utils'
import { Collapse } from '../ui/collapse'

type Tone = 'default' | 'verdigris' | 'amber'

const calloutTone: Record<Tone, { box: string; icon: string }> = {
  default: { box: 'border-ash/25 bg-panel/40', icon: 'text-ash' },
  verdigris: { box: 'border-verdigris/40 bg-panel/40', icon: 'text-verdigris' },
  amber: { box: 'border-amber/40 bg-panel/40', icon: 'text-amber' },
}

/**
 * A fact that must not be hidden behind a click: the central claim or a caveat.
 * It uses the same card body as a ProofSection, but has no chevron.
 */
export function ProofCallout({
  icon: Icon,
  title,
  summary,
  tone = 'default',
  className,
  children,
}: {
  icon: LucideIcon
  title: string
  summary: string
  tone?: Tone
  className?: string
  children: ReactNode
}) {
  const t = calloutTone[tone]
  return (
    <section className={cn('border', t.box, className)}>
      <div className="flex items-start gap-3 px-4 py-3">
        <Icon className={cn('mt-0.5 size-4 shrink-0', t.icon)} strokeWidth={1.5} aria-hidden />
        <div className="min-w-0 flex-1">
          <h3 className="text-[13px] font-medium leading-snug text-ivory">{title}</h3>
          <p className="mt-0.5 text-[11px] leading-snug text-ash">{summary}</p>
        </div>
      </div>
      <div className="border-t border-seam px-4 py-3">{children}</div>
    </section>
  )
}

/**
 * One secondary section of the proof. A closed perimeter, a 56px header and a
 * one-line summary make it an object you can scan, not a settings row. The
 * header is a button with aria-expanded and the body glides on Collapse, so it
 * animates both ways where native details could only open.
 */
export function ProofSection({
  icon: Icon,
  title,
  summary,
  count,
  countTone = 'muted',
  defaultOpen = false,
  className,
  children,
}: {
  icon: LucideIcon
  title: string
  summary: string
  count?: string
  /** The count carries the result: marks found are verdigris, missing ones amber. */
  countTone?: 'muted' | 'verdigris' | 'amber' | 'gold'
  defaultOpen?: boolean
  className?: string
  children: ReactNode
}) {
  const [open, setOpen] = useState(defaultOpen)
  const contentId = useId()
  const countClass = {
    muted: 'text-ash',
    verdigris: 'text-verdigris',
    amber: 'text-amber',
    gold: 'text-gold',
  }[countTone]
  return (
    <div className={cn('border border-ash/25 bg-panel/40', className)}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={contentId}
        onClick={() => setOpen((v) => !v)}
        className="flex min-h-14 w-full cursor-pointer items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-raised/30 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
      >
        <Icon className="mt-0.5 size-4 shrink-0 text-ash" strokeWidth={1.5} aria-hidden />
        <span className="min-w-0 flex-1">
          <span className="block text-[13px] font-medium leading-snug text-ivory">{title}</span>
          <span className="mt-0.5 block truncate text-[11px] leading-snug text-ash" title={summary}>
            {summary}
          </span>
        </span>
        <span className="flex shrink-0 items-center gap-2 pt-0.5">
          {count && <span className={cn('font-mono text-[11px]', countClass)}>{count}</span>}
          <ChevronRight
            className={cn(
              'size-4 text-ash transition-transform duration-200',
              open && 'rotate-90',
            )}
            strokeWidth={1.5}
            aria-hidden
          />
        </span>
      </button>
      <Collapse open={open} id={contentId}>
        <div className="border-t border-seam px-4 py-3">{children}</div>
      </Collapse>
    </div>
  )
}
