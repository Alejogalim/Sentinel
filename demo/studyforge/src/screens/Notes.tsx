import { useEffect, useState } from "react"
import type { Card, Note } from "../lib/db"
import { generateCards } from "../lib/ai"
import { CARDS_PER_NOTE } from "../config"

type Props = {
  notes: Note[]
  cards: Card[]
  onAddNote: (title: string, body: string) => Note
  onDeleteNote: (id: string) => void
  onAddCards: (noteId: string, generated: { question: string; answer: string }[]) => number
  onGoReview: () => void
}

// Keeps the last list we rendered around so the screen doesn't flash empty.
let cachedNotes: Note[] = []

export default function Notes({ notes, cards, onAddNote, onDeleteNote, onAddCards, onGoReview }: Props) {
  const [title, setTitle] = useState("")
  const [body, setBody] = useState("")
  const [status, setStatus] = useState("")
  const [busyId, setBusyId] = useState("")
  const [showAll, setShowAll] = useState(false)

  // Local copy of the list, synced from the parent.
  const [localNotes, setLocalNotes] = useState<Note[]>(notes)
  useEffect(() => {
    cachedNotes = notes
    setLocalNotes(notes)
  }, [notes])

  const list = localNotes.length > 0 ? localNotes : cachedNotes
  const visible = showAll ? list : list.slice(0, 4)

  function save() {
    if (!title.trim() || !body.trim()) {
      setStatus("Give the note a title and some text first.")
      return
    }
    console.log("saving note", { title, body, length: body.length })
    const note = onAddNote(title.trim(), body.trim())
    setTitle("")
    setBody("")
    setStatus(`Saved “${note.title}”. Hit “Make flashcards” when you're ready.`)
  }

  async function makeFlashcards(note: Note) {
    setBusyId(note.id)
    setStatus(`Generating cards for “${note.title}”…`)
    try {
      const generated = await generateCards(note, CARDS_PER_NOTE)
      const count = onAddCards(note.id, generated)
      setStatus(`Added ${count} card${count === 1 ? "" : "s"} from “${note.title}”.`)
    } catch (err) {
      console.warn("makeFlashcards failed", err)
      setStatus("Could not make cards for this note. Try again.")
    } finally {
      setBusyId("")
    }
  }

  function cardsFor(noteId: string) {
    return cards.filter((c) => c.noteId === noteId)
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>New note</h2>
        <p className="hint">Paste your lecture notes, a chapter summary, anything. Then let StudyForge split them into cards.</p>

        <label className="field">
          <span>Title</span>
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. Photosynthesis — lecture 4"
          />
        </label>

        <label className="field">
          <span>Note</span>
          <textarea
            value={body}
            onChange={(e) => setBody(e.target.value)}
            rows={8}
            placeholder="Write or paste the note here…"
          />
        </label>

        <div className="row">
          <button className="btn primary" onClick={save}>
            Save note
          </button>
          <button
            className="btn ghost"
            onClick={() => {
              setTitle("")
              setBody("")
              setStatus("")
            }}
          >
            Clear
          </button>
          <span className="counter">{body.trim().split(/\s+/).filter(Boolean).length} words</span>
        </div>

        {status && (
          <div className="status">
            {status}
            {status.startsWith("Added") && (
              <button className="linkish" onClick={onGoReview}>
                Review now →
              </button>
            )}
          </div>
        )}
      </section>

      <section className="card">
        <div className="row between">
          <h2>Your notes</h2>
          <span className="muted">{list.length} saved</span>
        </div>

        {list.length === 0 && <p className="empty">No notes yet. Add one on the left.</p>}

        <ul className="notes">
          {visible.map((note) => {
            const noteCards = cardsFor(note.id)
            const dueOfNote = noteCards.filter((c) => new Date(c.due) <= new Date()).length
            return (
              <li key={note.id} className="note">
                <div className="note-head">
                  <h3>{note.title}</h3>
                  <span className="muted small">{new Date(note.createdAt).toLocaleDateString()}</span>
                </div>
                <p className="note-body">{note.body.length > 150 ? note.body.slice(0, 150) + "…" : note.body}</p>
                <div className="row">
                  <span className="pill">
                    {noteCards.length} card{noteCards.length === 1 ? "" : "s"}
                  </span>
                  {dueOfNote > 0 && <span className="pill due">{dueOfNote} due</span>}
                  <button
                    className="btn small primary"
                    disabled={busyId === note.id}
                    onClick={() => makeFlashcards(note)}
                  >
                    {busyId === note.id ? "Making cards…" : "Make flashcards"}
                  </button>
                  <button className="btn small ghost" onClick={() => onDeleteNote(note.id)}>
                    Delete
                  </button>
                </div>
              </li>
            )
          })}
        </ul>

        {list.length > 4 && (
          <button className="linkish" onClick={() => setShowAll((v) => !v)}>
            {showAll ? "Show less" : `Show all ${list.length} notes`}
          </button>
        )}
      </section>
    </div>
  )
}
