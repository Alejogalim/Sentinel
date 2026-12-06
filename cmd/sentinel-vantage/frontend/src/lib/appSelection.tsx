import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import type { AppView } from './useApps'

/** One selected app for the whole shell, so a choice made in Dragnet is the same
    app in Witness and Maze. The screens used to keep private copies. */
type AppSelection = {
  selectedId: number | null
  setSelectedId: (id: number | null) => void
}

const Context = createContext<AppSelection | null>(null)

export function AppSelectionProvider({ apps, children }: { apps: AppView[]; children: ReactNode }) {
  const [selectedId, setSelectedId] = useState<number | null>(null)

  // Keep a valid choice: the first app when nothing is picked, and a new first
  // app when the selected one is removed.
  useEffect(() => {
    if (selectedId !== null && apps.some((a) => a.id === selectedId)) return
    setSelectedId(apps[0]?.id ?? null)
  }, [apps, selectedId])

  return <Context.Provider value={{ selectedId, setSelectedId }}>{children}</Context.Provider>
}

export function useAppSelection(): AppSelection {
  const value = useContext(Context)
  if (!value) throw new Error('useAppSelection must be used inside AppSelectionProvider')
  return value
}
