// Package tripwire plants canaries and watermarks and watches them for hits (lead).
//
// A canary is a value shaped like something the app itself would name - a
// function, a field, a route, a SKU - that no honest copy needs. Planting it in
// the source (through a reviewable patch) and on the wire (Perimeter's
// per-session marks) turns "the clone looks similar" into "the clone contains
// our mark, and here is the session it came from".
//
// Canaries are generated per deployment and live in the store, never in this
// repository: a search for our own marks must not find the project that made
// them.
package tripwire
