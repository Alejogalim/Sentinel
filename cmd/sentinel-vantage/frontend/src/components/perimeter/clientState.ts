import type { PerimeterClientState } from '../../lib/api'

/** The words the screen uses for each state. The label is never dropped in favour of colour. */
export const STATE_LABEL: Record<PerimeterClientState, string> = {
  stopped: 'Stopped',
  watching: 'Watching',
  visitor: 'Visitor',
  allowed: 'Allowed',
  selftest: 'Self-test',
}

/** Ember only for a stopped client; gold for the one being watched; verdigris when allowed out. */
export const STATE_DOT: Record<PerimeterClientState, string> = {
  stopped: 'bg-ember',
  watching: 'bg-gold',
  visitor: 'bg-ash/50',
  allowed: 'bg-verdigris',
  selftest: 'bg-ash-dim',
}

export const STATE_TONE: Record<PerimeterClientState, 'ember' | 'gold' | 'ash' | 'verdigris'> = {
  stopped: 'ember',
  watching: 'gold',
  visitor: 'ash',
  allowed: 'verdigris',
  selftest: 'ash',
}

/** "Needs attention" is the two states a person must look at. */
export function needsAttention(state: PerimeterClientState): boolean {
  return state === 'stopped' || state === 'watching'
}
