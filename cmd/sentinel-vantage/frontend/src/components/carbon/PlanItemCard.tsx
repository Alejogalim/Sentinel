import { ChevronDown, ShieldCheck } from 'lucide-react'
import { useId } from 'react'
import type { CarbonItem } from '../../lib/api'
import { cn } from '../../lib/utils'
import { riskLabel, statusChip, strengthLabel } from './format'

/**
 * One ranked hardening item. The checkbox is the only decision; everything
 * else (why, what breaks, the concrete steps) is here so the decision is
 * informed without another screen.
 */
export function PlanItemCard({
  item,
  rank,
  checked,
  status,
  statusDetail,
  onToggle,
}: {
  item: CarbonItem
  rank: number
  checked: boolean
  /** From the latest verify when there is one, otherwise the stored plan status. */
  status: string
  /** The verify verdict's plain sentence, when there is one; the plan stores it too. */
  statusDetail?: string
  onToggle: (id: string, checked: boolean) => void
}) {
  const inputId = useId()
  const chip = statusChip(status)
  const showStatus = status !== 'planned'
  const detail = statusDetail || item.detail

  return (
    <article
      className={cn(
        'border-b border-seam/70 px-4 py-7 transition-colors last:border-b-0 min-[720px]:px-5',
        checked ? 'bg-basalt/60' : 'bg-transparent',
      )}
    >
      <div className="flex gap-4">
        <div className="flex w-5 shrink-0 flex-col items-center pt-0.5">
          <span aria-hidden className="font-mono text-[11px] leading-5 tabular-nums text-gold/70">
            {rank}
          </span>
          <input
            id={inputId}
            type="checkbox"
            checked={checked}
            onChange={(e) => onToggle(item.id, e.target.checked)}
            className="mt-2 size-4 shrink-0 cursor-pointer accent-gold"
            aria-describedby={`${inputId}-stops`}
          />
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
            <h3 className="text-[15px] font-medium leading-snug text-ivory">
              <label htmlFor={inputId} className="cursor-pointer">
                {item.title}
              </label>
            </h3>
            <div className="flex flex-wrap items-center gap-1.5">
              {showStatus && (
                <span
                  title={detail || undefined}
                  className={cn(
                    'inline-flex items-center gap-1.5 border px-2 py-1 text-[11px]',
                    chip.className,
                  )}
                >
                  <span aria-hidden className={cn('size-1 rounded-full', chip.dot)} />
                  {status === 'broke_app' && /revert/i.test(detail ?? '')
                    ? 'Broke your app · reverted'
                    : chip.label}
                </span>
              )}
              <span className="inline-flex items-center border border-gold/40 px-2 py-1 text-[11px] text-gold">
                {strengthLabel(item.strength)}
              </span>
              <span
                className={cn(
                  'inline-flex items-center border px-2 py-1 text-[11px]',
                  item.risk === 'low' ? 'border-seam text-ash' : 'border-amber/40 text-amber',
                )}
                title={item.riskNote}
              >
                {riskLabel(item.risk)}
              </span>
            </div>
          </div>

          <p className="mt-3 max-w-[70ch] text-[13px] leading-relaxed text-ash">{item.why}</p>

          <div className="mt-4 space-y-1.5 text-[12px] leading-relaxed">
            <p id={`${inputId}-stops`} className="flex items-start gap-2 text-ivory">
              <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-gold/80" strokeWidth={1.5} aria-hidden />
              <span className="max-w-[84ch]">
                <span className="text-ash">Stops: </span>
                {item.protects}
              </span>
            </p>
            <p
              className={cn(
                'flex items-start gap-2',
                item.risk === 'low' ? 'text-ash' : 'text-amber',
              )}
            >
              <span className="mt-px shrink-0">Could break:</span>
              <span
                className={cn('max-w-[84ch]', item.risk === 'low' ? 'text-ash' : 'text-amber/90')}
              >
                {item.riskNote || 'Nothing known for this project.'}
              </span>
            </p>
          </div>

          {item.evidence.length > 0 && (
            <div className="mt-4 flex flex-wrap items-baseline gap-x-3 gap-y-1 text-[11px]">
              <span className="text-ash">In your code</span>
              {item.evidence.map((e, i) => (
                <span
                  key={`${e.file}-${e.line ?? 0}-${i}`}
                  title={e.note}
                  className="font-mono text-ash/90 underline decoration-seam decoration-dotted underline-offset-2"
                >
                  {e.file}
                  {e.line ? `:${e.line}` : ''}
                </span>
              ))}
            </div>
          )}

          {showStatus && detail && (
            <p
              className={cn(
                'mt-2 text-[11px] leading-relaxed',
                status === 'broke_app' ? 'text-ember/90' : 'text-ash',
              )}
            >
              {detail}
            </p>
          )}

          {(item.steps.length > 0 || item.files.length > 0) && (
            <details className="group mt-4 border-t border-seam/60 pt-4">
              <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[12px] text-ash hover:text-ivory [&::-webkit-details-marker]:hidden">
                <ChevronDown
                  className="size-3.5 transition-transform group-open:rotate-180"
                  strokeWidth={1.5}
                  aria-hidden
                />
                What will change
              </summary>
              <div className="mt-3 space-y-3.5 pl-5">
                {item.steps.length > 0 && (
                  <ol className="list-decimal space-y-1 text-[13px] leading-relaxed text-ivory/90">
                    {item.steps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ol>
                )}
                {item.files.length > 0 && (
                  <div>
                    <p className="text-[11px] text-ash">Files</p>
                    <p className="mt-0.5 break-all font-mono text-[11px] leading-relaxed text-ash/90">
                      {item.files.join(' · ')}
                    </p>
                  </div>
                )}
                {item.verify.length > 0 && (
                  <p className="text-[11px] text-ash">
                    Checked by: {item.verify.join(', ')}
                  </p>
                )}
              </div>
            </details>
          )}
        </div>
      </div>
    </article>
  )
}
