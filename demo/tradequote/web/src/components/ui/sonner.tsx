"use client"

import { useEffect, useState } from "react"
import { Toaster as Sonner, type ToasterProps } from "sonner"

// Bottom-right on desktop; top-centre on phones, where the bottom bar holds Send.
const PHONE_QUERY = "(max-width: 639px)"

function useToasterPosition(): ToasterProps["position"] {
  const [position, setPosition] = useState<ToasterProps["position"]>("bottom-right")
  useEffect(() => {
    const mq = window.matchMedia(PHONE_QUERY)
    const sync = () => setPosition(mq.matches ? "top-center" : "bottom-right")
    sync()
    mq.addEventListener("change", sync)
    return () => mq.removeEventListener("change", sync)
  }, [])
  return position
}

// Light theme only: the brief has no dark variant, so no theme provider.
const Toaster = ({ ...props }: ToasterProps) => {
  const position = useToasterPosition()
  return (
    <Sonner
      theme="light"
      position={position}
      className="toaster group"
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          "--border-radius": "var(--radius)",
        } as React.CSSProperties
      }
      {...props}
    />
  )
}

export { Toaster }
