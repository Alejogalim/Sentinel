import type { PerimeterNeedsYou } from '../../lib/api'

/** The button words for the actions the core names. Unknown actions keep its own words. */
function actionLabel(item: PerimeterNeedsYou): string {
  switch (item.action.trim().toLowerCase()) {
    case 'connect':
      return 'Connect'
    case 'retry':
      return 'Retry'
    case 'check':
      return 'Check again'
    case 'allow':
      return 'Allow'
    case 'selftest':
      return 'Run self-test'
    case 'resign':
      return 'Re-sign bundle'
    default:
      return item.action.trim() || 'Fix'
  }
}

/**
 * What needs the user, one row each, only when the core named something. The
 * action runs here; the screen owns what each one does.
 */
export function NeedsYou({
  items,
  busy,
  onAction,
}: {
  items: PerimeterNeedsYou[]
  busy: boolean
  onAction: (item: PerimeterNeedsYou) => void
}) {
  if (items.length === 0) return null

  return (
    <section
      aria-labelledby="needs-you-title"
      className="border border-amber/50 bg-basalt px-4 py-3"
    >
      <h2 id="needs-you-title" className="text-[11px] uppercase tracking-[0.08em] text-amber">
        Needs you
      </h2>
      <ul className="mt-2 space-y-2">
        {items.map((item, i) => (
          <li
            key={`${item.kind}-${i}`}
            className="flex flex-wrap items-center justify-between gap-3 text-[13px]"
          >
            <span className="min-w-0 flex-1 text-ivory">{item.text}</span>
            <button
              type="button"
              disabled={busy}
              onClick={() => onAction(item)}
              className="shrink-0 rounded border border-gold/60 px-3 py-1.5 text-[11px] font-medium text-gold transition-colors hover:border-gold hover:text-gold-bright disabled:opacity-50"
            >
              {actionLabel(item)}
            </button>
          </li>
        ))}
      </ul>
    </section>
  )
}
