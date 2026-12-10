# Tradequote UI rebuild (shadcn) — brief

Tradequote is the demo app the video attacks, copies and protects. Today it reads as a
plain template, so the video looks cheap. This rebuild changes **how it looks only**.
What Sentinel finds in it, and how the Go API behaves, stay exactly as they are.

## Subject
- **What:** instant job quotes for a small building-supply branch ("Northport branch").
- **Who:** a counter clerk or contractor pricing a job between phone calls.
- **Primary job:** search materials, set quantities, and send a priced quote in under a minute.

## Design plan

### Color (light theme only)
| Name | Hex | Role |
|---|---|---|
| Galvanized | `#EDEFEC` | page background |
| Sheet | `#FFFFFF` | surfaces (cards, ticket, tables) |
| Graphite | `#1C2228` | text and primary buttons |
| Chalk line | `#2450D3` | links, focus ring, active tab, selected rows. This is the blue of a snapped chalk line. |
| Hi-vis | `#F2A900` | **only** the quote-total stamp and the "sent" confirmation |
| Rule | `#C8CDCF` | borders and dividers |

Muted text `#5B656B`, destructive `#B42318`. Map all of these onto the shadcn CSS variables
(`--background`, `--foreground`, `--primary`, `--ring`, `--accent`, `--border`, …). Never write
raw colors in components.

### Type
- **One family: Archivo**, a variable font with a width axis (`@fontsource-variable/archivo`, bundled with the app, nothing fetched at runtime).
  - Body: width 100, weight 400.
  - Headings: width 112 (semi-expanded), weight 650.
  - The quote total: width 125, weight 750, `tabular-nums`.
- Scale: 14 / 16 / 20 / 28 / 44 px. Line-height 1.5 for body, 1.15 for headings.
- SKUs and prices use `tabular-nums` in Archivo. No monospace font anywhere. No ALL-CAPS labels.

### Shape
- Radius 3 px on controls and 6 px on cards. The ticket has no rounded corners.
- No shadows except the ticket, which sits on the page with one hard 1 px offset line.

### Layout
```
┌ Tradequote · Northport branch ──────── [New quote] [Materials] [Quotes] [Settings] ┐
├─────────────────────────────────────────────────────────────────────────────────────┤
│ New quote                                                                           │
│ ┌ Customer ─────────────────────────┐   ┌ JOB TICKET (sticky) ────────────────┐     │
│ │ customer · region · notes         │   │ Harbor Point Builders · West         │     │
│ └───────────────────────────────────┘   │ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─    │     │
│ ┌ Materials ────────────────────────┐   │ 4 × Seam tile ............ $312.00   │     │
│ │ [search SKU, name, brand ⌘K]      │   │ subtotal / discount / freight / tax  │     │
│ │ line table: item · qty · price ✕  │   │ ┌──────────────┐                     │     │
│ └───────────────────────────────────┘   │ │  $1,284.50   │ ← hi-vis stamp       │     │
│                                         │ └──────────────┘  [Send quote]        │     │
│                                         └──────────────────────────────────────┘     │
└─────────────────────────────────────────────────────────────────────────────────────┘
```
- Top bar, not a sidebar. Use `Tabs` for the four screens; they collapse to a select below 640 px. Content max width 1200 px, left aligned.
- **New quote:** two columns, ≥1024 px. Left: Customer card, then Materials (a `Command` search, then the line table). Right: the **job ticket**, sticky.
  - Below 1024 px the ticket stacks under Materials.
  - Below 640 px a bottom bar shows the total and "Send quote".
- **Materials:** a `Table` with search, a category `ToggleGroup` or `Select`, and `Pagination`. Every row shows SKU, name, brand, unit and price.
- **Quotes:** a `Table` of sent quotes (id, customer, region, date, total). A row opens a `Sheet` with the lines.
- **Settings and Vouch:** keep the content. Restyle with `Card` + `FieldGroup`/`Field`.

### Principles
1. **The job ticket is the one memorable element.** It has a perforated top edge (a CSS radial-gradient mask, decoration only, `aria-hidden`), dotted leaders between item and price, and the hi-vis total stamp. Keep everything else quiet.
2. **Motion has one moment.** On "Send quote", the stamp settles (scale 1.04 → 1, 180 ms) and a toast says "Quote Q-… sent". Nothing animates on page load. Respect `prefers-reduced-motion`.
3. **Copy is plain counter language:** "Send quote", "Add to quote", "No materials match "seam tile" — try a brand or SKU". The button says "Send quote", so the toast says "Quote sent".

### Review against generic defaults (done before building)
| Generic default | Choice for Tradequote |
|---|---|
| Sidebar SaaS shell | Top bar with tabs, like a counter terminal |
| Mono labels | Archivo `tabular-nums` |
| One accent everywhere | Chalk blue for interaction; hi-vis amber only for the total |
| Uniform rounded cards | Small radii and a square ticket |
| Stat-card hero | The ticket total is the hero, because the total is the product |

## Hard constraints (do not break the demo)
- Edit **only `demo/tradequote/web/**`**. Never touch `api/`, `seed/`, or the Go code.
- **Keep `web/src/lib/pricing.ts` byte-for-byte**, and keep it imported and used by the client to price lines. Shipping that logic to the browser is the leak Dragnet must find (`logic_in_client`). `api.ts` keeps every exported function, endpoint and type.
- **Keep the `Vouch.tsx` and `lib/webauthn.ts` behaviour.** Restyle only.
- No hidden text, no text hidden from assistive technology, no hidden Unicode, no canaries or Tripwire marks.
- Must not break, and must be run:
  - `go test ./internal/dragnet/ ./internal/carbon/ ./internal/evidence/ ./internal/handoff/ ./internal/mcp/... -run 'Tradequote|MoveLogic|NoFixForHuman|Fix|Scan' -count=1`
  - Exception: `TestJSScoreContained` is slow and already fails.
- The quality floor: responsive from 360 to 1920 px with no horizontal overflow, visible keyboard focus, WCAG AA contrast, and reduced motion respected.
