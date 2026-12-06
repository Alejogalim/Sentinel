import { useEffect, useState } from 'react'
import { api, CoreError, type AIStatus } from './api'
import type { CoreStatus } from './useCore'

/**
 * Whether the core has an AI client, and whether it runs on this machine.
 * The screen must work without an answer: a core built before /api/ai/status
 * existed answers 404, and that is a normal state this week, not an error page.
 */
export type AIAvailability =
  | { state: 'checking' }
  | { state: 'ready'; ai: AIStatus }
  | { state: 'unavailable'; message: string }

function whyUnavailable(e: unknown): string {
  if (!(e instanceof CoreError)) return 'the core did not answer.'
  if (e.status === 404 || e.status === 501) return 'this core build has no AI status route yet.'
  const message = e.message.trim()
  return message ? `the core said: ${message}` : `the core answered ${e.status}.`
}

export function useAIStatus(core: CoreStatus): AIAvailability {
  const [state, setState] = useState<AIAvailability>({ state: 'checking' })

  useEffect(() => {
    if (core === 'connecting') {
      setState({ state: 'checking' })
      return
    }
    if (core === 'offline') {
      setState({ state: 'unavailable', message: 'the core is offline.' })
      return
    }

    let alive = true
    setState({ state: 'checking' })
    api
      .aiStatus()
      .then((ai) => {
        if (alive) setState({ state: 'ready', ai })
      })
      .catch((e) => {
        if (alive) setState({ state: 'unavailable', message: whyUnavailable(e) })
      })
    return () => {
      alive = false
    }
  }, [core])

  return state
}

const providerNames: Record<string, string> = {
  ollama: 'Ollama',
  openai: 'OpenAI',
  anthropic: 'Anthropic',
  deepseek: 'DeepSeek',
  commandcode: 'CommandCode',
  groq: 'Groq',
  mistral: 'Mistral',
}

/** "ollama" -> "Ollama"; anything unknown keeps its own casing. */
export function providerLabel(provider: string): string {
  const key = provider.trim().toLowerCase()
  if (!key) return 'AI provider'
  return providerNames[key] ?? provider.trim().replace(/^./, (c) => c.toUpperCase())
}
