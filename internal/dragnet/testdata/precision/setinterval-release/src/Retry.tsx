import { useEffect } from 'react'

export function Retry({ onRetry }: { onRetry: () => void }) {
  // Try again after a short wait; release the lock when done.
  useEffect(() => {
    const id = setInterval(onRetry, 1000)
    console.log("retry armed")
    return () => clearInterval(id)
  }, [])
  return <button onClick={onRetry}>Try again</button>
}
