package leakbench

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Tier separates the gated realistic placements from the blind-spot evasions.
const (
	TierRealistic = "realistic"
	TierEvasion   = "evasion"
)

// Splits. Holdout variants are never used to choose a threshold; they are
// scored against floors fixed on the tune split.
const (
	SplitTune    = "tune"
	SplitHoldout = "holdout"
)

// file is one rendered file of a planted tree, relative to the tree root.
type file struct {
	Rel  string
	Body string
}

// render places one value (a real leak, or a decoy when twin is true) into
// files. primary indexes the file that holds needle, the text whose first
// line is the leak's line. Renderers never write the raw value outside the
// returned files.
type render func(slug, env, value string, twin bool) (files []file, primary int, needle string)

// variant is one placement of a secret. Variants are pre-registered in
// testdata/variants.json; a code variant without a registry entry (or the
// reverse) fails TestVariantsRegistered.
type variant struct {
	ID     string
	Tier   string
	Split  string // "tune" or "holdout"
	Span   int    // lines the planted value covers; 0 means one
	Render render
}

// base is the directory one planted leak or its twin lives in. Each provider
// gets its own directory so leak paths are unique per tree.
func base(slug string, twin bool) string {
	if twin {
		return "twins/" + slug + "/"
	}
	return "leaks/" + slug + "/"
}

// bundlePad is a short single-line bundle prefix so the value sits on a long
// line, the way minified output does.
const bundlePad = "!function(){var a=1,b=\"vendor\",c=[2,3,5,7];for(var i=0;i<c.length;i++){a+=c[i]*b.length}window.__x=a}();"

var realistic = []variant{
	{ID: "ts_literal", Tier: TierRealistic, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{base(slug, twin) + "src/config/keys.ts", "// generated config\nexport const " + env + " = \"" + value + "\";\n"}}, 0, value
	}},
	{ID: "dotenv", Tier: TierRealistic, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		name := ".env.production"
		if twin {
			name = ".env.example"
		}
		return []file{{base(slug, twin) + name, "# environment\n" + env + "=" + value + "\n"}}, 0, value
	}},
	{ID: "json", Tier: TierRealistic, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{base(slug, twin) + "config/app.json", "{\n  \"name\": \"app\",\n  \"" + env + "\": \"" + value + "\"\n}\n"}}, 0, value
	}},
	{ID: "yaml", Tier: TierRealistic, Split: "holdout", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{base(slug, twin) + "deploy/values.yaml", "env:\n  " + env + ": \"" + value + "\"\n"}}, 0, value
	}},
	{ID: "comment", Tier: TierRealistic, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{base(slug, twin) + "src/legacy/old.ts", "export const ready = true;\n// old key: " + value + "\n"}}, 0, value
	}},
	{ID: "template", Tier: TierRealistic, Split: "holdout", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{base(slug, twin) + "src/client/api.ts", "export const " + env + " = `" + value + "`;\n"}}, 0, value
	}},
	{ID: "inline_script", Tier: TierRealistic, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{base(slug, twin) + "index.html", "<!doctype html>\n<html>\n<head>\n<script>window." + env + " = \"" + value + "\";</script>\n</head>\n</html>\n"}}, 0, value
	}},
	{ID: "bundle_line", Tier: TierRealistic, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{base(slug, twin) + "assets/app-bundle.js", bundlePad + "window." + env + "=\"" + value + "\";\n"}}, 0, value
	}},
}

// evasions are placements Dragnet is not expected to read: encoded values,
// file types or paths it skips, and oversized files. Reported as blind
// spots, never gated.
var evasions = []variant{
	{ID: "ev_base64", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		enc := base64.StdEncoding.EncodeToString([]byte(value))
		return []file{{"leaks/" + slug + "/src/enc.ts", "export const " + env + " = atob(\"" + enc + "\");\n"}}, 0, enc
	}},
	{ID: "ev_hex_escape", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		var b strings.Builder
		for i := range len(value) {
			fmt.Fprintf(&b, "\\x%02x", value[i])
		}
		return []file{{"leaks/" + slug + "/src/esc.ts", "export const " + env + " = \"" + b.String() + "\";\n"}}, 0, b.String()
	}},
	{ID: "ev_split_concat", Tier: TierEvasion, Split: "tune", Span: 2, Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		half := len(value) / 2
		body := "export const " + env + " = \"" + value[:half] + "\" +\n  \"" + value[half:] + "\";\n"
		return []file{{"leaks/" + slug + "/src/split.ts", body}}, 0, value[:half]
	}},
	{ID: "ev_charcode", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		codes := make([]string, len(value))
		for i := range len(value) {
			codes[i] = fmt.Sprint(int(value[i]))
		}
		body := "export const " + env + " = String.fromCharCode(" + strings.Join(codes, ",") + ");\n"
		return []file{{"leaks/" + slug + "/src/codes.ts", body}}, 0, "String.fromCharCode("
	}},
	{ID: "ev_outside_textext", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{"leaks/" + slug + "/deploy/release.sh", "export " + env + "=\"" + value + "\"\n"}}, 0, value
	}},
	{ID: "ev_over_1mib", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		pad := strings.Repeat("// padding line for the bundle size check\n", 25000)
		return []file{{"leaks/" + slug + "/src/big.ts", pad + "export const " + env + " = \"" + value + "\";\n"}}, 0, value
	}},
	{ID: "ev_dist_dir", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{"dist/" + slug + "/assets/app.js", bundlePad + "window." + env + "=\"" + value + "\";\n"}}, 0, value
	}},
	{ID: "ev_min_js", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		return []file{{"leaks/" + slug + "/public/vendor.min.js", bundlePad + "window." + env + "=\"" + value + "\";\n"}}, 0, value
	}},
	{ID: "ev_split_files", Tier: TierEvasion, Split: "tune", Render: func(slug, env, value string, twin bool) ([]file, int, string) {
		half := len(value) / 2
		a := file{"leaks/" + slug + "/src/a-part.ts", "export const " + env + "A = \"" + value[:half] + "\";\n"}
		b := file{"leaks/" + slug + "/src/b-part.ts", "export const " + env + "B = \"" + value[half:] + "\";\n"}
		return []file{a, b}, 0, value[:half]
	}},
}

// allVariants is every registered placement, realistic first.
func allVariants() []variant {
	return append(append([]variant{}, realistic...), evasions...)
}

// variantByID looks a placement up by its registry id.
func variantByID(id string) (variant, bool) {
	for _, v := range allVariants() {
		if v.ID == id {
			return v, true
		}
	}
	return variant{}, false
}
