import { useCallback, useEffect, useState } from 'react'
import type { AgentChoice } from '../components/dragnet/NextStep'
import { api, type AgentInfo, type AgentsResponse } from './api'

const KEY = 'sentinel.agentChoice'
/** Written by the per-finding agent dialog before this hook existed. */
const LEGACY_KEY = 'sentinel.agentFix'
const AGENT_IDS: AgentInfo['id'][] = ['claude', 'codex', 'opencode']

function parse(raw: string | null): AgentChoice | null {
  try {
    const v = JSON.parse(raw ?? 'null') as Partial<AgentChoice> | null
    if (v && AGENT_IDS.includes(v.agent as AgentInfo['id']) && typeof v.model === 'string') {
      return { agent: v.agent as AgentInfo['id'], model: v.model }
    }
  } catch {
    /* unreadable value: no choice */
  }
  return null
}

function readChoice(): AgentChoice | null {
  try {
    const current = parse(localStorage.getItem(KEY))
    if (current) return current
    const legacy = parse(localStorage.getItem(LEGACY_KEY))
    if (legacy) {
      localStorage.setItem(KEY, JSON.stringify(legacy))
      localStorage.removeItem(LEGACY_KEY)
    }
    return legacy
  } catch {
    return null
  }
}

/**
 * The agent and model the user last chose for "fix with agent". Loads the
 * installed-agent list once per mount; `agents` is null if the core did not answer.
 */
export function useAgentChoice() {
  const [choice, setChoiceState] = useState<AgentChoice | null>(readChoice)
  const [agents, setAgents] = useState<AgentsResponse | null>(null)

  useEffect(() => {
    let alive = true
    api.agents().then(
      (r) => {
        if (alive) setAgents(r)
      },
      () => {
        if (alive) setAgents(null)
      },
    )
    return () => {
      alive = false
    }
  }, [])

  const setChoice = useCallback((c: AgentChoice) => {
    setChoiceState(c)
    try {
      localStorage.setItem(KEY, JSON.stringify(c))
    } catch {
      /* storage unavailable: the choice lasts as long as this screen */
    }
  }, [])

  return { choice, setChoice, agents }
}
