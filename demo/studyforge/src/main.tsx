import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import App from "./App"
import { seedIfEmpty } from "./lib/db"
import "./styles.css"

// Fill the local db before the first render so the screens aren't empty.
seedIfEmpty()

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
