// Package synth learns the shape of real JSON records and makes new records that fit it.
//
// Perimeter serves a decoy row to a flagged session, and the row has to look like its
// neighbours: real values, the app's own words, and an id in the app's own id format. A row
// filled with zero values is dropped by a copying agent as junk, which is what the
// 2026-12-08 measurement showed (docs/archive/superpowers/specs/2026-12-08-tripwire-v3-design.md).
//
// Learn takes the records a response is made of, Record makes one more, and Plausible
// checks that a record is indistinguishable from the real ones: every field present and
// non-empty, the same JSON kinds, numbers inside the real range with the same decimals, an
// id in the learned format that no real row uses, and no test/telemetry-sounding words.
//
// Everything is deterministic: a seed always yields the same record, so the id that was
// served to a session can be recomputed from that session and the canary it carried.
package synth
