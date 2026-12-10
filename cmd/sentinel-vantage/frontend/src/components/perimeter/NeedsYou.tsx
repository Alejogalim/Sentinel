import { Button } from '../ui/button'
import type { PerimeterNeedsYou } from '../../lib/api'
import { GroupedTable, type GroupedRow } from '../screen/GroupedTable'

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
 * The rows of Perimeter's "Needs you" step, one per thing the core named, as one
 * grouped table. The action runs here; the screen owns what each one does.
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
  const rows: GroupedRow[] = items.map((item, i) => ({
    key: `${item.kind}-${i}`,
    primary: <span className="text-ivory">{item.text}</span>,
    detail: item.label ?? '',
    status: (
      <Button type="button" variant="primary" size="sm" disabled={busy} onClick={() => onAction(item)}>
        {actionLabel(item)}
      </Button>
    ),
  }))
  return (
    <GroupedTable
      caption="Needs you"
      columns={['Thing', 'Detail', 'Action']}
      groups={[{ key: 'needs', label: 'To do', rows }]}
    />
  )
}
