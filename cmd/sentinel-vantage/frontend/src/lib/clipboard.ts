// Copying a fix to the clipboard.
//
// A URL scan has no files to patch, so its fix text is guidance the user takes
// somewhere else. That must work in all three places this UI runs:
//   - packaged Wails app (wails://wails): window.runtime.ClipboardSetText,
//   - Chromium tab on http://127.0.0.1:7710: navigator.clipboard,
//   - anything older/not a secure context: a temporary textarea + execCommand.
type ClipboardRuntime = { ClipboardSetText?: (text: string) => Promise<boolean> }

function runtime(): ClipboardRuntime | undefined {
  return (window as unknown as { runtime?: ClipboardRuntime }).runtime
}

export async function copyText(text: string): Promise<boolean> {
  const rt = runtime()
  const httpOrigin = location.protocol === 'http:' || location.protocol === 'https:'

  // On an http(s) origin the Wails runtime is only a shim: ClipboardSetText
  // never resolves there, so awaiting it would hang the button. The browser API
  // is the right call in that case; the runtime is for the packaged app.
  if (!httpOrigin && typeof rt?.ClipboardSetText === 'function') {
    try {
      if (await rt.ClipboardSetText(text)) return true
    } catch {
      /* fall through */
    }
  }

  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      /* fall through */
    }
  }

  if (httpOrigin && typeof rt?.ClipboardSetText === 'function') {
    try {
      if (await rt.ClipboardSetText(text)) return true
    } catch {
      /* fall through */
    }
  }

  const area = document.createElement('textarea')
  area.value = text
  area.setAttribute('readonly', '')
  area.style.position = 'fixed'
  area.style.top = '0'
  area.style.opacity = '0'
  document.body.appendChild(area)
  area.select()
  try {
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    document.body.removeChild(area)
  }
}
