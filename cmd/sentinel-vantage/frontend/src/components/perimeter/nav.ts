/**
 * Cross-screen navigation for the Perimeter feature.
 *
 * The shell owns the navigation state. A screen asks it to move with one
 * `sentinel:navigate` event carrying the group and the sub-section; the shell
 * validates both against its own table before changing anything.
 */
export function navigateTo(group: string, sub?: string) {
  window.dispatchEvent(new CustomEvent('sentinel:navigate', { detail: { group, sub } }))
}
