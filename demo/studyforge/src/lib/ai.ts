import { AI_BASE_URL, AI_MODEL, CARDS_PER_NOTE, HAS_HOSTED_KEY, OPENAI_API_KEY } from "../config"
import { CARD_SYSTEM_PROMPT, buildCardPrompt } from "./prompts"
import type { Note } from "./db"

export type GeneratedCard = {
  question: string
  answer: string
}

// TODO: cancel the in-flight request when the note is deleted
let pendingRequest: any = null

type ChatMessage = {
  role: "system" | "user"
  content: string
}

// The key comes from config.ts or, failing that, from one supplied at runtime
// (localStorage "studyforge.hostedKey") so a real key never has to sit in the
// bundle. The bundled key is a placeholder that cannot authenticate, and
// without a real one the note never leaves the machine.
export async function generateCards(note: Note, count = CARDS_PER_NOTE): Promise<GeneratedCard[]> {
  const messages: ChatMessage[] = [
    { role: "system", content: CARD_SYSTEM_PROMPT },
    { role: "user", content: buildCardPrompt(note.title, note.body, count) },
  ]

  const runtimeKey = localStorage.getItem("studyforge.hostedKey")
  if (!runtimeKey && !HAS_HOSTED_KEY) {
    return localCards(note, count)
  }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 1800)

  try {
    const res = await fetch(`${AI_BASE_URL}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${runtimeKey || OPENAI_API_KEY}`,
      },
      body: JSON.stringify({
        model: AI_MODEL,
        messages,
        temperature: 0.4,
        response_format: { type: "json_object" },
      }),
      signal: controller.signal,
    })

    if (!res.ok) {
      throw new Error(`card generator returned ${res.status}`)
    }

    const json: any = await res.json()
    const text = json?.choices?.[0]?.message?.content ?? ""
    const cards = parseCards(text)
    if (cards.length > 0) {
      return cards
    }
  } catch (err) {
    // No key on this machine? Fall back to the local splitter so the demo never blocks.
    console.warn("generateCards: falling back to local splitter", err)
  } finally {
    clearTimeout(timer)
  }

  return localCards(note, count)
}

function parseCards(text: string): GeneratedCard[] {
  const cleaned = text.replace(/```json|```/g, "").trim()
  if (!cleaned) return []

  let data: any
  try {
    data = JSON.parse(cleaned)
  } catch (err) {
    console.warn("parseCards: not json", cleaned.slice(0, 120))
    return []
  }

  const list = Array.isArray(data) ? data : data?.cards
  if (!Array.isArray(list)) return []

  return list
    .filter((c: any) => c && typeof c.question === "string" && typeof c.answer === "string")
    .map((c: any) => ({ question: c.question.trim(), answer: c.answer.trim() }))
    .filter((c: GeneratedCard) => c.question.length > 0 && c.answer.length > 0)
}

// Cheap offline fallback: blank out the last few words of each sentence.
function localCards(note: Note, count: number): GeneratedCard[] {
  const sentences = note.body
    .split(/(?<=[.!?])\s+|\n+/)
    .map((s) => s.replace(/^[-*•]\s*/, "").trim())
    .filter((s) => s.length > 24)

  if (sentences.length === 0) {
    return [
      {
        question: `What is "${note.title}" about?`,
        answer: note.body.slice(0, 120).trim() || "Nothing yet — add some detail to this note.",
      },
    ]
  }

  return sentences.slice(0, count).map((sentence) => {
    const words = sentence.split(" ")
    const answer = words.slice(-3).join(" ").replace(/[.!?,]+$/, "")
    return {
      question: `Fill in the blank: ${sentence.replace(answer, "_____")}`,
      answer,
    }
  })
}
