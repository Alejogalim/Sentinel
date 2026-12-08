package dragnet

import "testing"

func TestValidSourceMapBody(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		ok      bool
		content bool
		sources int
	}{
		{"valid map with original source", `{"version":3,"sources":["a.ts"],"sourcesContent":["x"],"mappings":""}`, true, true, 1},
		{"valid map with null source content", `{"version":3,"sources":["a.ts"],"sourcesContent":[null],"mappings":"AAAA"}`, true, false, 1},
		{"valid map with empty sources", `{"version":3,"sources":[],"mappings":""}`, true, false, 0},
		{"valid map with empty source content list", `{"version":3,"sources":["a.ts"],"sourcesContent":[],"mappings":""}`, true, false, 1},
		{"leading whitespace before object", "  \n{\"version\":3,\"sources\":[\"a.ts\"],\"mappings\":\"\"}", true, false, 1},
		{"missing mappings", `{"version":3,"sources":["a.ts"]}`, false, false, 0},
		{"missing sources", `{"version":3,"mappings":""}`, false, false, 0},
		{"null sources", `{"version":3,"sources":null,"mappings":""}`, false, false, 0},
		{"not json", `not a source map`, false, false, 0},
		{"top level array", `[]`, false, false, 0},
		{"empty body", ``, false, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, content, sources := validSourceMapBody([]byte(tc.body))
			if ok != tc.ok || content != tc.content || sources != tc.sources {
				t.Errorf("validSourceMapBody = (%v, %v, %d), want (%v, %v, %d)",
					ok, content, sources, tc.ok, tc.content, tc.sources)
			}
		})
	}
}
