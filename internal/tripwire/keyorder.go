package tripwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// observeKeyOrder finds every JSON object in body and, for each one whose key
// set matches a shape the ledger has an order for, records the session whose
// order appears on the wire.
//
// Only a record of at least minOrderKeys keys is evidence: below that the
// factorial is small enough that an unrelated body lands on a session's order by
// chance. A match is asserted only when exactly one ledger session chose that
// order and the order is not the sorted-key one; anything else is a candidate,
// never a fact.
//
// encoding/json loses key order, so the objects are re-read with a streaming
// decoder that keeps it: a HAR's response bodies are parsed out and scanned the
// same way a plain JSON body is.
func observeKeyOrder(body []byte, led ledgerView, out *Decoded) {
	for _, doc := range jsonDocs(body) {
		for _, order := range objectOrders(doc) {
			if len(order) < minOrderKeys {
				continue
			}
			cands := led.byShape[shapeOf(order)]
			if len(cands) == 0 {
				continue
			}
			var match []string
			for _, c := range cands {
				if equalOrder(c.order, order) {
					match = append(match, c.session)
				}
			}
			if len(match) == 0 {
				continue
			}
			label := "key order of {" + strings.Join(order, ", ") + "} records"
			sorted := equalOrder(order, sortedKeys(order))
			if len(match) == 1 && !sorted {
				out.Sessions = mergeSessions(out.Sessions, []SessionMatch{{
					Session: match[0], Evidence: []string{label},
				}})
				continue
			}
			// Two sessions chose the same order, or the body is a sorted-key
			// dump: listing one as fact would be a guess, so every candidate is
			// listed instead.
			if len(match) > 1 {
				label += " (ambiguous: " + strings.Join(match, ", ") + ")"
			}
			if sorted {
				label += " (sorted-key order)"
			}
			for _, s := range match {
				out.Candidates = mergeSessions(out.Candidates, []SessionMatch{{
					Session: s, Evidence: []string{label},
				}})
			}
		}
	}
}

// jsonDocs returns the JSON documents inside body: the body itself when it
// parses, plus each HAR response body (content.text) when it is a HAR.
func jsonDocs(body []byte) [][]byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	out := [][]byte{trimmed}
	if trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"log"`)) {
		out = append(out, harBodies(trimmed)...)
	}
	return out
}

// harBodies pulls the recorded response bodies out of a HAR archive. A HAR keeps
// them as a JSON string inside content.text, so each one is a document of its
// own for the key-order scan.
func harBodies(body []byte) [][]byte {
	var har struct {
		Log struct {
			Entries []struct {
				Response struct {
					Content struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(body, &har); err != nil {
		return nil
	}
	var out [][]byte
	for _, e := range har.Log.Entries {
		text := strings.TrimSpace(e.Response.Content.Text)
		if text == "" || !json.Valid([]byte(text)) {
			continue
		}
		out = append(out, []byte(text))
	}
	return out
}

// objectOrders lists the key order of every object in doc, outermost first.
func objectOrders(doc []byte) [][]string {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var out [][]string
	if err := collectValue(dec, &out); err != nil {
		// A body that is not JSON has no key order to read; the canary hits
		// already found in it stand.
		return out
	}
	return out
}

// collectValue reads one JSON value, appending the key order of every object it
// contains. It is a hand-rolled descent because json.Decoder's Token keeps the
// order the bytes had, while Unmarshal into a map does not.
func collectValue(dec *json.Decoder, out *[][]string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil // a scalar
	}
	switch d {
	case '{':
		if err := collectObject(dec, out); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := collectValue(dec, out); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // ']'
			return err
		}
	}
	return nil
}

// collectObject reads an object's keys in wire order, descending into every
// value so nested objects are collected too.
func collectObject(dec *json.Decoder, out *[][]string) error {
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return errNotObjectKey
		}
		if !contains(keys, key) {
			keys = append(keys, key)
		}
		if err := collectValue(dec, out); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // '}'
		return err
	}
	if len(keys) > 0 {
		*out = append(*out, keys)
	}
	return nil
}

// errNotObjectKey is the sentinel error for a malformed object body.
var errNotObjectKey = errors.New("tripwire: object key is not a string")

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// sortedKeys returns a sorted copy of keys.
func sortedKeys(keys []string) []string {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	return sorted
}

// shapeOf is the record shape Perimeter keys its orders on: the first 16 hex
// characters of SHA-256 over the sorted keys joined by commas.
func shapeOf(keys []string) string {
	sum := sha256.Sum256([]byte(strings.Join(sortedKeys(keys), ",")))
	return hex.EncodeToString(sum[:])[:16]
}

// equalOrder reports whether two key orders are the same sequence.
func equalOrder(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
