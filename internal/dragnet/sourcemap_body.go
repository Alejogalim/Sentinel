package dragnet

import (
	"bytes"
	"encoding/json"
)

// validSourceMapBody reports whether body is a source map (v3 JSON with
// mappings and sources). hasSourcesContent is true when at least one original
// file is embedded; sources counts the listed originals.
func validSourceMapBody(body []byte) (ok bool, hasSourcesContent bool, sources int) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return false, false, 0
	}
	var m struct {
		Mappings       *string           `json:"mappings"`
		Sources        []json.RawMessage `json:"sources"`
		SourcesContent []json.RawMessage `json:"sourcesContent"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return false, false, 0
	}
	if m.Mappings == nil || m.Sources == nil {
		return false, false, 0
	}
	for _, c := range m.SourcesContent {
		if !bytes.Equal(bytes.TrimSpace(c), []byte("null")) {
			hasSourcesContent = true
			break
		}
	}
	return true, hasSourcesContent, len(m.Sources)
}
