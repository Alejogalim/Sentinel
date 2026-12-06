import { useCallback, useEffect, useState } from 'react'
import { api, CoreError, type AISettingsUpdate, type Settings } from './api'
import type { CoreStatus } from './useCore'

/**
 * Settings live in the core, next to the store and the licence.
 *
 * The route is newer than the shell, so "this build has no settings API yet"
 * is a normal answer, not an error page: the screen keeps showing what the
 * core's environment says and offers a plain retry.
 */
export type SettingsAvailability =
  | { state: 'checking' }
  | { state: 'ready'; settings: Settings }
  | { state: 'unavailable'; reason: 'missing' | 'offline' | 'error'; message: string }

function unavailable(e: unknown): SettingsAvailability {
  if (!(e instanceof CoreError)) {
    return {
      state: 'unavailable',
      reason: 'error',
      message: 'The core did not answer. Check that Vantage is running and try again.',
    }
  }
  if (e.status === 404 || e.status === 501) {
    return {
      state: 'unavailable',
      reason: 'missing',
      message: 'This build has no settings API yet.',
    }
  }
  const detail = e.message.trim()
  return {
    state: 'unavailable',
    reason: 'error',
    message: detail
      ? `The core said: ${detail}`
      : `The core answered ${e.status}. Restart Vantage and try again.`,
  }
}

function saveFailure(e: unknown): string {
  if (e instanceof CoreError) {
    if (e.status === 404 || e.status === 501) {
      return 'Saving is not available in this build: it has no settings API yet.'
    }
    const detail = e.message.trim()
    return detail
      ? `Not saved. The core said: ${detail}`
      : `Not saved. The core answered ${e.status}. Try again.`
  }
  return 'Not saved. The core did not answer; check that Vantage is running and try again.'
}

export function useSettings(core: CoreStatus) {
  const [state, setState] = useState<SettingsAvailability>({ state: 'checking' })
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  /** Set after a successful PUT so the form can say "Saved" and not before. */
  const [saved, setSaved] = useState(false)

  const reload = useCallback(async () => {
    if (core === 'connecting') {
      setState({ state: 'checking' })
      return
    }
    if (core === 'offline') {
      setState({
        state: 'unavailable',
        reason: 'offline',
        message: 'The Vantage core is not running. Start it with make dev, then try again.',
      })
      return
    }
    setState((prev) => (prev.state === 'ready' ? prev : { state: 'checking' }))
    try {
      const settings = await api.getSettings()
      setState({ state: 'ready', settings })
      setSaveError(null)
    } catch (e) {
      setState(unavailable(e))
    }
  }, [core])

  useEffect(() => {
    void reload()
  }, [reload])

  const save = useCallback(async (ai: AISettingsUpdate): Promise<boolean> => {
    setSaving(true)
    setSaveError(null)
    setSaved(false)
    try {
      const settings = await api.putSettings(ai)
      setState({ state: 'ready', settings })
      setSaved(true)
      return true
    } catch (e) {
      setSaveError(saveFailure(e))
      return false
    } finally {
      setSaving(false)
    }
  }, [])

  return { availability: state, reload, save, saving, saveError, saved }
}
