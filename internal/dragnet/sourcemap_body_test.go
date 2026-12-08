package dragnet

import "testing"

func TestValidSourceMapBody(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		ok       bool
		embedded int
		sources  int
	}{
		{"valid map with original source", `{"version":3,"sources":["a.ts"],"sourcesContent":["x"],"mappings":""}`, true, 1, 1},
		{"valid map with two embedded sources", `{"version":3,"sources":["a.ts","b.ts"],"sourcesContent":["x","y"],"mappings":""}`, true, 2, 2},
		{"valid map with null source content", `{"version":3,"sources":["a.ts"],"sourcesContent":[null],"mappings":"AAAA"}`, true, 0, 1},
		{"valid map with one null among embedded", `{"version":3,"sources":["a.ts","b.ts"],"sourcesContent":[null,"y"],"mappings":""}`, true, 1, 2},
		{"valid map with empty sources", `{"version":3,"sources":[],"mappings":""}`, true, 0, 0},
		{"valid map with empty source content list", `{"version":3,"sources":["a.ts"],"sourcesContent":[],"mappings":""}`, true, 0, 1},
		{"leading whitespace before object", "  \n{\"version\":3,\"sources\":[\"a.ts\"],\"mappings\":\"\"}", true, 0, 1},
		{"missing mappings", `{"version":3,"sources":["a.ts"]}`, false, 0, 0},
		{"missing sources", `{"version":3,"mappings":""}`, false, 0, 0},
		{"null sources", `{"version":3,"sources":null,"mappings":""}`, false, 0, 0},
		{"not json", `not a source map`, false, 0, 0},
		{"top level array", `[]`, false, 0, 0},
		{"empty body", ``, false, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, embedded, sources := validSourceMapBody([]byte(tc.body))
			if ok != tc.ok || embedded != tc.embedded || sources != tc.sources {
				t.Errorf("validSourceMapBody = (%v, %d, %d), want (%v, %d, %d)",
					ok, embedded, sources, tc.ok, tc.embedded, tc.sources)
			}
		})
	}
}
