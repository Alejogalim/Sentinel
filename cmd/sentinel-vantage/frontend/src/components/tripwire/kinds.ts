/** The words Tripwire uses for each kind. The core's identifiers never reach the screen. */
export const KIND_LABEL: Record<string, string> = {
  copy: 'Visible text',
  seed: 'Sample record',
  route: 'API route',
  response_field: 'Response field',
  css: 'Style name',
  meta: 'Page tag',
  storage: 'Storage key',
  error: 'Error text',
  config: 'Shown setting',
  function: 'Code name',
  field: 'Code field',
  endpoint: 'Decoy route',
  sku: 'Decoy SKU',
}

/** App-visible kinds first, then the code kinds: the order a person reads them. */
export const KIND_ORDER = [
  'copy',
  'seed',
  'route',
  'response_field',
  'css',
  'meta',
  'storage',
  'error',
  'config',
  'function',
  'field',
  'endpoint',
  'sku',
]

/** A kind the core named but this build does not know keeps its own word. */
export function kindLabel(kind: string): string {
  return KIND_LABEL[kind] ?? kind ?? 'Mark'
}

export type StatusTone = 'gold' | 'ash' | 'ember' | 'verdigris' | 'amber'

/** Status chips carry a word, never colour alone. None of them says "safe". */
export const STATUS_CHIP: Record<string, { label: string; tone: StatusTone }> = {
  new: { label: 'New', tone: 'ash' },
  in_source: { label: 'In source', tone: 'amber' },
  shipped: { label: 'Ships', tone: 'verdigris' },
  live: { label: 'Live', tone: 'verdigris' },
  missing: { label: 'Missing', tone: 'ember' },
}

/** An unknown or absent status reads as "New": nothing has been measured. */
export function statusChip(status: string | undefined): { label: string; tone: StatusTone } {
  return (status && STATUS_CHIP[status]) || STATUS_CHIP.new
}

/** The kinds the deterministic patch can place; the rest needs an agent. */
export const AUTO_KINDS = 'Code names, decoy routes, style names and page tags.'
