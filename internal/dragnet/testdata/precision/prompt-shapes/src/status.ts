// UI copy under a "system" key: a status message shown to the user, not a
// prompt sent to a model.
export const banner = {
  system: 'You are offline. Check your connection and try again later, we will retry for you automatically.',
}

export function showBanner(): string {
  return banner.system
}
