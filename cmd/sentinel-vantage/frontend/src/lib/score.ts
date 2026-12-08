import type { Finding, ScanReport } from './api'
import { SEVERITIES } from './findings'

/** Exposure from a report: 0-100, lower is better. null = not measured. */
export function exposureOf(report: ScanReport): number | null {
  return typeof report.exposure === 'number' ? report.exposure : null
}

export type ExposureBand = {
  label: string
  /** Text colour for the number and the band word. */
  tone: string
  /** Fill colour for the rail. */
  bar: string
}

const NOTHING_FOUND: ExposureBand = { label: 'Nothing found', tone: 'text-gold', bar: 'bg-gold' }
const ACCEPTED: ExposureBand = { label: 'Accepted', tone: 'text-gold/80', bar: 'bg-gold/60' }
const NOT_MEASURED: ExposureBand = { label: 'Not measured', tone: 'text-ash', bar: 'bg-ash-dim' }

const BANDS: Record<Finding['severity'], ExposureBand> = {
  critical: { label: 'Severe', tone: 'text-ember', bar: 'bg-ember' },
  high: { label: 'High', tone: 'text-ember', bar: 'bg-ember' },
  medium: { label: 'Moderate', tone: 'text-gold', bar: 'bg-gold' },
  low: { label: 'Low', tone: 'text-ash', bar: 'bg-ash' },
}

/**
 * The band word comes from the worst open closable finding. Structural findings
 * never set it. When nothing open is left but a finding was accepted, the band is
 * "Accepted", not "Nothing found": the risk was seen and taken, not gone. "Nothing
 * found" is neutral gold: a clean scan is not a green number.
 */
export function exposureBand(report: ScanReport): ExposureBand {
  if (exposureOf(report) === null) return NOT_MEASURED
  const closable = report.findings.filter((f) => f.class !== 'structural')
  const worst = SEVERITIES.find((s) => closable.some((f) => !f.accepted && f.severity === s))
  if (worst) return BANDS[worst]
  return closable.some((f) => f.accepted) ? ACCEPTED : NOTHING_FOUND
}
