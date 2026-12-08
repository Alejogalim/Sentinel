import type { Coverage, Finding } from './api'

export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

export const categoryLabel: Record<Finding['category'], string> = {
  secret: 'Secret in the bundle',
  logic_in_client: 'Business logic in the client',
  sourcemap: 'Source map shipped',
  endpoint_map: 'Endpoint map',
  prompt_leak: 'Prompt leaked',
  debug_artifact: 'Debug leftover',
}

/** The order groups appear in: the ones that leak money first. */
const CATEGORY_ORDER: Finding['category'][] = [
  'secret',
  'logic_in_client',
  'sourcemap',
  'endpoint_map',
  'prompt_leak',
  'debug_artifact',
]

export type FindingCounts = Record<Finding['severity'], number> & { total: number }

export type FindingGroup = {
  category: Finding['category']
  label: string
  findings: Finding[]
  counts: FindingCounts
}

export function shortLocation(f: Finding): string {
  const l = f.location
  const where = l.url || l.file || ''
  return l.line ? `${where}:${l.line}` : where
}

function emptyCounts(): FindingCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, total: 0 }
}

/** Group findings by category, each group sorted severity-first then by place. */
export function groupFindings(findings: Finding[]): FindingGroup[] {
  const groups = new Map<Finding['category'], FindingGroup>()
  for (const f of findings) {
    let g = groups.get(f.category)
    if (!g) {
      g = { category: f.category, label: categoryLabel[f.category], findings: [], counts: emptyCounts() }
      groups.set(f.category, g)
    }
    g.findings.push(f)
    g.counts[f.severity]++
    g.counts.total++
  }
  const out = [...groups.values()]
  for (const g of out) {
    g.findings.sort(
      (a, b) =>
        SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
        shortLocation(a).localeCompare(shortLocation(b)),
    )
  }
  return out.sort(
    (a, b) => CATEGORY_ORDER.indexOf(a.category) - CATEGORY_ORDER.indexOf(b.category),
  )
}

export function countTotals(groups: FindingGroup[]): FindingCounts {
  const totals = emptyCounts()
  for (const g of groups) {
    for (const s of SEVERITIES) totals[s] += g.counts[s]
    totals.total += g.counts.total
  }
  return totals
}

/** Filter rows by severity and free text, dropping groups with no match.
    Group counts stay as the unscanned totals; callers use findings.length when
    they need the matched count. */
export function filterGroups(
  groups: FindingGroup[],
  severity: 'all' | Finding['severity'],
  query: string,
): FindingGroup[] {
  const q = query.trim().toLowerCase()
  if (severity === 'all' && !q) return groups
  return groups
    .map((g) => ({
      ...g,
      findings: g.findings.filter((f) => {
        if (severity !== 'all' && f.severity !== severity) return false
        if (!q) return true
        return (
          categoryLabel[f.category].toLowerCase().includes(q) ||
          shortLocation(f).toLowerCase().includes(q) ||
          f.id.toLowerCase().includes(q) ||
          f.evidence.toLowerCase().includes(q) ||
          f.fix.toLowerCase().includes(q)
        )
      }),
    }))
    .filter((g) => g.findings.length > 0)
}

/** A key that survives a rescan: finding ids (F-001) are renumbered every scan, this is not. */
export function findingKey(f: Finding): string {
  return `${f.category}|${f.location.file || f.location.url || ''}|${f.evidence}`
}

/** A short, plain sentence for the row: what a copier gets, no jargon. */
export const plainTitle: Record<Finding['category'], string> = {
  secret: 'A secret key is readable by anyone who opens your app',
  logic_in_client: 'Your business rules ship inside the app',
  sourcemap: 'Your original source code ships with the app',
  endpoint_map: 'Your API routes are listed in the shipped code',
  prompt_leak: 'Your AI prompt ships with the app',
  debug_artifact: 'Debug output was left in production code',
}

/** How a finding gets fixed, as the user thinks about it. */
export function effortOf(f: Finding): 'auto' | 'agent' {
  return f.autofix ? 'auto' : 'agent'
}

/** What a copier gets from this finding, as a plain sentence for the row. */
export const gainLine: Record<Finding['category'], string> = {
  secret: 'A copier can spend your account',
  logic_in_client: 'A copier reads your rules',
  sourcemap: 'A copier reads your source',
  prompt_leak: 'A copier reuses your prompt',
  endpoint_map: 'A copier sees your API surface',
  debug_artifact: 'Internals leak',
}

/** How sure the scanner is, with a hint for the chip's tooltip. */
export const confidenceLabel: Record<NonNullable<Finding['confidence']>, { label: string; hint: string }> = {
  confirmed: { label: 'Confirmed', hint: 'Proved: a request or an exact match in the code confirmed it.' },
  likely: { label: 'Likely', hint: 'A strong match. Sentinel is confident but did not prove it.' },
  possible: { label: 'Possible', hint: 'A pattern that may or may not be a real leak. Check it before you act.' },
}

/** Structural findings are routes and surfaces the app must ship; they are not scored or closable. */
export function isStructural(f: Finding): boolean {
  return f.class === 'structural'
}

/** Splits a report's findings into the closable exposure list and the structural list. */
export function splitFindings(findings: Finding[]): { open: Finding[]; structural: Finding[] } {
  const open: Finding[] = []
  const structural: Finding[] = []
  for (const f of findings) (isStructural(f) ? structural : open).push(f)
  return { open, structural }
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

/** The zero-findings line: what the scan covered. Coverage comes from the core. */
export function coverageLine(c?: Coverage): string {
  if (!c) return 'Nothing found in this scan.'
  return `Nothing found by ${plural(c.rules, 'rule', 'rules')} across ${plural(c.files, 'file', 'files')}.`
}

/** One line per skipped group, so a clean result never hides what was not read. */
export function skippedLines(c?: Coverage): string[] {
  return (c?.skipped ?? []).map((s) => `Skipped ${s.count} ${s.what}: ${s.why}.`)
}
