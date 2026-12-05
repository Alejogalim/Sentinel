import { useState } from "react"
import Notes from "./screens/Notes"
import Review from "./screens/Review"
import Stats from "./screens/Stats"
import {
  loadCards,
  loadNotes,
  loadReviews,
  newId,
  resetEverything,
  saveCards,
  saveNotes,
  saveReviews,
  seedIfEmpty,
  type Card,
  type Note,
  type ReviewEntry,
} from "./lib/db"
import { dueToday, scheduleCard, type Grade } from "./lib/scheduler"
import { APP_VERSION } from "./config"

type Tab = "notes" | "review" | "stats"

export default function App() {
  const [tab, setTab] = useState<Tab>("notes")
  const [notes, setNotes] = useState<Note[]>(loadNotes)
  const [cards, setCards] = useState<Card[]>(loadCards)
  const [reviews, setReviews] = useState<ReviewEntry[]>(loadReviews)
  const [epoch, setEpoch] = useState(0)

  const due = dueToday(cards)

  function addNote(title: string, body: string) {
    const note: Note = {
      id: newId("note"),
      title,
      body,
      createdAt: new Date().toISOString(),
    }
    const next = [note, ...notes]
    setNotes(next)
    saveNotes(next)
    return note
  }

  function deleteNote(id: string) {
    const nextNotes = notes.filter((n) => n.id !== id)
    const nextCards = cards.filter((c) => c.noteId !== id)
    setNotes(nextNotes)
    setCards(nextCards)
    saveNotes(nextNotes)
    saveCards(nextCards)
  }

  function addCards(noteId: string, generated: { question: string; answer: string }[]) {
    const now = new Date()
    const created: Card[] = generated.map((g, i) => ({
      id: newId("card"),
      noteId,
      question: g.question,
      answer: g.answer,
      interval: 0,
      ease: 2.5,
      reps: 0,
      lapses: 0,
      due: new Date(now.getTime() + i * 60 * 1000).toISOString(),
      createdAt: now.toISOString(),
      lastReviewed: null,
      lastGrade: null,
    }))
    const next = [...created, ...cards]
    setCards(next)
    saveCards(next)
    return created.length
  }

  function gradeCard(card: Card, grade: Grade) {
    const updated = scheduleCard(card, grade)
    const nextCards = cards.map((c) => (c.id === card.id ? updated : c))
    const entry: ReviewEntry = {
      id: newId("rev"),
      cardId: card.id,
      grade,
      at: new Date().toISOString(),
    }
    const nextReviews = [entry, ...reviews]
    setCards(nextCards)
    setReviews(nextReviews)
    saveCards(nextCards)
    saveReviews(nextReviews)
    return updated
  }

  function resetDemo() {
    resetEverything()
    seedIfEmpty()
    setNotes(loadNotes())
    setCards(loadCards())
    setReviews(loadReviews())
    setEpoch((e) => e + 1)
    setTab("notes")
  }

  return (
    <div className="page">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">SF</span>
          <div>
            <strong>StudyForge</strong>
            <small>notes → flashcards, every day</small>
          </div>
        </div>
        <nav className="tabs">
          <button className={tab === "notes" ? "tab active" : "tab"} onClick={() => setTab("notes")}>
            📝 Notes
          </button>
          <button className={tab === "review" ? "tab active" : "tab"} onClick={() => setTab("review")}>
            🎴 Review
            {due.length > 0 && <span className="badge">{due.length}</span>}
          </button>
          <button className={tab === "stats" ? "tab active" : "tab"} onClick={() => setTab("stats")}>
            📈 Stats
          </button>
        </nav>
      </header>

      <main className="main">
        {tab === "notes" && (
          <Notes
            key={epoch}
            notes={notes}
            cards={cards}
            onAddNote={addNote}
            onDeleteNote={deleteNote}
            onAddCards={addCards}
            onGoReview={() => setTab("review")}
          />
        )}
        {tab === "review" && (
          <Review
            key={epoch}
            cards={cards}
            notes={notes}
            onGrade={gradeCard}
            onOpenNotes={() => setTab("notes")}
          />
        )}
        {tab === "stats" && <Stats notes={notes} cards={cards} reviews={reviews} />}
      </main>

      <footer className="foot">
        <span>
          StudyForge v{APP_VERSION} · everything is stored in this browser
        </span>
        <button className="linkish" onClick={resetDemo}>
          Reset demo data
        </button>
      </footer>
    </div>
  )
}
