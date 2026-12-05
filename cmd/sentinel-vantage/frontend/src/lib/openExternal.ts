// Opening an app from Vantage.
//
// Three cases:
//   - Chromium tab (http/https origin): a real new tab.
//   - Packaged Wails app (wails:// origin): Wails' own BrowserOpenURL, because
//     window.open inside a WKWebView does nothing.
//   - `wails dev` webview (http://localhost:34115): window.open is swallowed by
//     the webview, so fall back to the runtime when it is there.
type WailsRuntime = { BrowserOpenURL?: (u: string) => void }

function runtime(): WailsRuntime | undefined {
  return (window as unknown as { runtime?: WailsRuntime }).runtime
}

export function openExternal(target: string) {
  const rt = runtime()
  const httpOrigin = location.protocol === 'http:' || location.protocol === 'https:'

  if (!httpOrigin && typeof rt?.BrowserOpenURL === 'function') {
    rt.BrowserOpenURL(target)
    return
  }

  const win = window.open(target, '_blank', 'noopener,noreferrer')
  if (win) return

  if (typeof rt?.BrowserOpenURL === 'function') rt.BrowserOpenURL(target)
}
