import type { LineupCaseSource, LineupSuspect } from '../../lib/api'

/**
 * A hand-off into Lineup from another screen. Nightscope sends a hit, Perimeter
 * sends a client, and the shell mounts Lineup afterwards; the module-level box
 * avoids routing state through App. The next Lineup mount takes it once.
 */
export type LineupPrefill = {
  appId?: number
  /** An existing case to open (the core creates one for Nightscope's hand-off). */
  caseId?: number
  /** A suspect to fill the Compare form with, when no case exists yet. */
  suspect?: LineupSuspect
  /** Start comparing on arrival: Nightscope hands over a case that needs a run. */
  autoRun?: boolean
  /** Where the desk's next case comes from, when the sender has no case yet. */
  origin?: { source: LineupCaseSource; sourceRef?: string; title?: string }
}

let pending: LineupPrefill | null = null

/** Hands Lineup a target; the next mount consumes it. */
export function prefillLineup(prefill: LineupPrefill) {
  pending = prefill
}

/** Reads the hand-off without consuming it, so a second render sees the same one. */
export function peekLineupPrefill(): LineupPrefill | null {
  return pending
}

/** Clears the hand-off after the mount that took it has settled. */
export function clearLineupPrefill() {
  pending = null
}
