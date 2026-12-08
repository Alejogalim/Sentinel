package dragnet

import (
	"bytes"
	"encoding/json"
)

// validSourceMapBody reports whether body is a source map (v3 JSON with
// mappings and sources). embedded counts the original files whose source the
// map carries (non-null sourcesContent entries); sources counts the listed
// originals.
func validSourceMapBody(body []byte) (ok bool, embedded, sources int) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return false, 0, 0
	}
	var m struct {
		Mappings       *string           `json:"mappings"`
		Sources        []json.RawMessage `json:"sources"`
		SourcesContent []json.RawMessage `json:"sourcesContent"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return false, 0, 0
	}
	if m.Mappings == nil || m.Sources == nil {
		return false, 0, 0
	}
	for _, c := range m.SourcesContent {
		if !bytes.Equal(bytes.TrimSpace(c), []byte("null")) {
			embedded++
		}
	}
	return true, embedded, len(m.Sources)
}
