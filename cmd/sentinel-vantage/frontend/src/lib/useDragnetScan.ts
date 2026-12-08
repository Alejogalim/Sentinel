import { useEffect, useRef, useState, type RefObject } from 'react'
import { api, type Consent, type ScanReport } from './api'
import { exposureOf } from './score'
import { useAIStatus } from './useAIStatus'
import type { CoreStatus } from './useCore'

/**
 * The scan flow for one app: AI triage on or off, the cloud consent preview,
 * the rules-only fallback, and the scan itself. A result for an app the user
 * has since left is dropped rather than shown as this app's.
 */
export function useDragnetScan({
  appId,
  appName,
  status,
  selectedRef,
  onReport,
}: {
  appId: number | null
  appName: string
  status: CoreStatus
  selectedRef: RefObject<number | null>
  onReport: (r: ScanReport) => void
}) {
  const ai = useAIStatus(status)
  const [aiOn, setAiOn] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState<string | null>(null)
  /** Offers the rules-only scan after a 409 or after the user declines consent. */
  const [rulesOnly, setRulesOnly] = useState(false)
  /** One sentence for screen readers per scan; the visual screen says the rest. */
  const [announcement, setAnnouncement] = useState('')
  /** Cloud AI: review the redacted chunks before anything is sent. */
  const [consentOpen, setConsentOpen] = useState(false)
  /** The cloud preview awaiting approval before any chunk leaves the machine. */
  const [consent, setConsent] = useState<Consent | null>(null)
  /** True while acceptConsent runs, so closing the dialog is not read as a decline. */
  const consentAccepted = useRef(false)

  // A pending preview and an error belong to one app.
  useEffect(() => {
    setConsent(null)
    setConsentOpen(false)
    setRulesOnly(false)
    setError(null)
  }, [appId])

  async function runScan(opts?: { ai?: boolean; consent?: boolean }): Promise<ScanReport | null> {
    if (appId === null) return null
    const id = appId
    setScanning(true)
    setError(null)
    setRulesOnly(false)
    setAnnouncement(`Scanning ${appName}${opts?.ai ? ' with AI triage' : ''}…`)
    try {
      const next = await api.scan(id, opts)
      if (id !== selectedRef.current) {
        setAnnouncement('')
        return null
      }
      onReport(next)
      const exposure = exposureOf(next)
      setAnnouncement(
        `Scan finished. ${next.findings.length} ${
          next.findings.length === 1 ? 'finding' : 'findings'
        }. ${exposure === null ? 'Exposure not measured.' : `Exposure ${exposure} out of 100 — lower is better.`}`,
      )
      return next
    } catch (e) {
      if (id !== selectedRef.current) {
        setAnnouncement('')
        return null
      }
      const message = (e as Error).message || 'The core did not answer.'
      setError(message)
      setAnnouncement(`Scan failed: ${message}`)
      return null
    } finally {
      setScanning(false)
    }
  }

  /**
   * Every scan entry point goes through here. With triage off the scan is the
   * rules-only path; with it on a local model needs no preview, and a cloud one
   * does: the scan waits for the user to approve the exact redacted chunks.
   */
  async function startScan() {
    if (appId === null || scanning || status !== 'online') return
    setRulesOnly(false)
    consentAccepted.current = false
    if (!aiOn || ai.state !== 'ready' || !ai.ai.configured) {
      await runScan()
      return
    }
    if (ai.ai.local) {
      await runScan({ ai: true })
      return
    }
    setScanning(true)
    setError(null)
    try {
      const preview = await api.consent(appId)
      setConsent(preview)
      setConsentOpen(true)
    } catch (e) {
      // 409 is the core saying there is no provider to preview for: the scan
      // would be rules-only, so say that instead of opening a hollow dialog.
      const err = e as { status?: number; message?: string }
      setRulesOnly(err.status === 409)
      setError(
        err.status === 409
          ? `${err.message ?? 'No AI provider configured'} — set SENTINEL_AI_PROVIDER=ollama or SENTINEL_AI_KEY, or scan without AI triage.`
          : err.message || 'The scan did not run.',
      )
      setConsent(null)
      setConsentOpen(false)
    } finally {
      setScanning(false)
    }
  }

  async function acceptConsent() {
    consentAccepted.current = true
    setConsentOpen(false)
    await runScan({ ai: true, consent: true })
  }

  /** Not now / Esc / overlay close: the user declined, so offer the rules-only scan. */
  function changeConsentOpen(open: boolean) {
    setConsentOpen(open)
    if (open) return
    if (!consentAccepted.current) setRulesOnly(true)
    consentAccepted.current = false
  }

  return {
    ai,
    aiOn,
    setAiOn,
    scanning,
    error,
    rulesOnly,
    announcement,
    consent,
    consentOpen,
    runScan,
    startScan,
    acceptConsent,
    changeConsentOpen,
  }
}
