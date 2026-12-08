// A config key named "system" is not a system prompt: no role statement and
// no instruction cue.
export const cfg = { system: 'linux', theme: 'dark', retries: 3 }

export function pick(name: string): string {
  return cfg.system === name ? name : 'auto'
}
