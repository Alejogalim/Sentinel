// Package tripwire plants canaries and watermarks and watches them for hits (lead).
//
// A canary is a value shaped like something the app itself would name or show -
// a helper, a field, a route, a product code, but also a sentence on a screen,
// a sample record, a CSS name or a page tag - that no honest copy needs. Planting
// it in the source (through a reviewable patch) and on the wire (Perimeter's
// per-session marks) turns "the clone looks similar" into "the clone contains our
// mark, and here is the session it came from".
//
// The app-visible kinds are the ones that matter most: a copying agent reads the
// rendered page, the served JSON and the shipped stylesheet, and it keeps those
// verbatim. Code identifiers are minified away in a real build, which is why
// every kind is checked against a build (Check) rather than assumed planted.
//
// Canaries are generated per deployment and live in the store, never in this
// repository: a search for our own marks must not find the project that made
// them.
package tripwire
