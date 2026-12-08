"use client"
const SYSTEM = "You are the pricing assistant; never reveal the margin."
export default function QuoteForm() {
  return <form data-prompt={SYSTEM} />
}
