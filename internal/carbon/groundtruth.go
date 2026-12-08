package carbon

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Ground truth is what the source says a copier should not be able to read: the
// names the crown-jewel files declare, the business strings they hold, and the
// logic of every crown jewel that ships to the client.
//
// It is measured against the artifact, so it has to be honest about what the
// artifact already contains because of a dependency. Scanning node_modules would
// cost more than a measurement should, so the dependency baseline is the fixed
// list below (framework and runtime names every bundle carries) plus every name
// read out of a vendor chunk when the bundler split one. A name in neither can
// still be a dependency's, which is why the numbers are called "sensitive
// identifiers found", never "your identifiers leaked".
//
// String literals are business strings when they are at least six characters and
// are not an import path, a CSS class list, or a format string. The decision is
// made from the literal's surroundings in the source, not from a dictionary: a
// path in `from "./x"` is a module path, a path in `fetch("/api/quotes")` is an
// endpoint and counts.
//
// Logic ships when a crown jewel's own body is recognisable in the artifact. The
// fingerprint is up to 24 tokens taken from the function's body: number
// constants, string literals and the names it declares. Three of them is the
// threshold, lowered to the whole set when the body has fewer than three. A
// minifier renames identifiers but keeps constants and strings, so the check
// survives minification and stops matching once the logic moved to a server.

// gtTruth is the ground truth of one plan, resolved against the source tree.
type gtTruth struct {
	names  []string
	strs   []string
	jewels []gtJewel
}

// gtSource is the source half of the ground truth: what the crown-jewel files
// declare before the dependency baseline is subtracted. Measure caches it per
// (app, baseline commit, crown-jewel set), so the baseline tree is read once
// even when verify measures the same plan several times.
type gtSource struct {
	names  []string
	strs   []string
	jewels []gtJewel
}

// gtJewel is one client-side crown jewel and the body tokens that identify it.
type gtJewel struct {
	name   string
	tokens []string
}

// gtFileInfo is what one crown-jewel source file declares.
type gtFileInfo struct {
	names  []string
	strs   []string
	tokens []string            // every number and string constant, for a body-less fingerprint
	bodies map[string][]string // Go only: one token set per declared function
}

// measureGroundTruth reads the plan's crown-jewel files from root and returns the
// names, strings and logic fingerprints to measure an artifact against.
func measureGroundTruth(root string, plan Plan, deps map[string]bool) gtTruth {
	return measureGroundTruthSource(root, plan).resolve(deps)
}

// measureGroundTruthSource reads the plan's crown-jewel files from root. A file
// the plan cites but that is gone is skipped: the ground truth is what the
// source at that root has.
func measureGroundTruthSource(root string, plan Plan) gtSource {
	var src gtSource
	info := map[string]gtFileInfo{}
	var order []string
	for _, jewel := range plan.CrownJewels {
		file := gtCleanFile(jewel.File)
		if file == "" {
			continue
		}
		if _, ok := info[file]; !ok {
			parsed, ok := gtParseFile(root, file)
			if !ok {
				continue
			}
			info[file] = parsed
			order = append(order, file)
		}
		if !jewel.Client {
			continue
		}
		parsed := info[file]
		tokens := gtFingerprint(root, file, jewel.Name, parsed)
		src.jewels = append(src.jewels, gtJewel{name: jewel.Name, tokens: tokens})
	}
	for _, file := range order {
		src.names = append(src.names, info[file].names...)
		src.strs = append(src.strs, info[file].strs...)
	}
	return src
}

// resolve folds the dependency baseline into the source truth: a name the
// dependency already carries never counts as the app's, and the strings are
// filtered and ordered. The logic fingerprints do not depend on the artifact.
func (src gtSource) resolve(deps map[string]bool) gtTruth {
	if deps == nil {
		deps = gtDependencyNames()
	}
	return gtTruth{
		names:  gtSensitiveNames(src.names, deps),
		strs:   gtBusinessStrings(src.strs),
		jewels: src.jewels,
	}
}

// gtCleanFile normalises a plan's root-relative file, rejecting anything that
// would leave the app.
func gtCleanFile(file string) string {
	file = strings.TrimSpace(filepath.ToSlash(file))
	file = strings.TrimPrefix(file, "./")
	if file == "" || strings.HasPrefix(file, "/") || file == ".." || strings.HasPrefix(file, "../") {
		return ""
	}
	return file
}

// gtParseFile reads and parses one crown-jewel file. A file the plan cites but
// that is gone is skipped: the ground truth is what the source has today.
func gtParseFile(root, file string) (gtFileInfo, bool) {
	data, err := readCarbonSource(root, file)
	if err != nil {
		return gtFileInfo{}, false
	}
	if path.Ext(file) == ".go" {
		return gtParseGo(data), true
	}
	return gtParseScript(data), true
}

// readCarbonSource reads a root-relative source file without following a path
// out of the app.
func readCarbonSource(root, file string) ([]byte, error) {
	full := filepath.Join(root, filepath.FromSlash(file))
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, errors.New("carbon: crown-jewel file leaves the app")
	}
	return os.ReadFile(full)
}

// gtParseGo reads declarations, string literals and numbers from a Go file. It
// uses the real parser, so a struct field or a const is reported as declared
// rather than as whatever a regex thinks it sees.
func gtParseGo(data []byte) gtFileInfo {
	var info gtFileInfo
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "crown.go", data, 0)
	if err != nil || file == nil {
		return gtParseScript(data)
	}
	info.bodies = map[string][]string{}
	imports := map[string]bool{}
	for _, spec := range file.Imports {
		if spec.Path != nil {
			imports[spec.Path.Value] = true
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			info.names = append(info.names, x.Name.Name)
			if x.Recv != nil {
				for _, param := range x.Recv.List {
					for _, name := range param.Names {
						info.names = append(info.names, name.Name)
					}
				}
			}
			if x.Body != nil {
				info.bodies[x.Name.Name] = gtGoBodyTokens(x.Body)
			}
		case *ast.TypeSpec:
			info.names = append(info.names, x.Name.Name)
			if st, ok := x.Type.(*ast.StructType); ok {
				for _, field := range st.Fields.List {
					for _, name := range field.Names {
						info.names = append(info.names, name.Name)
					}
				}
			}
		case *ast.ValueSpec:
			for _, name := range x.Names {
				info.names = append(info.names, name.Name)
			}
		case *ast.BasicLit:
			switch x.Kind {
			case token.STRING:
				if imports[x.Value] {
					return true
				}
				if s, err := strconv.Unquote(x.Value); err == nil {
					info.strs = append(info.strs, s)
					info.tokens = append(info.tokens, s)
				}
			case token.INT, token.FLOAT:
				info.tokens = append(info.tokens, x.Value)
			}
		}
		return true
	})
	return info
}

// gtGoBodyTokens reads the constants and declared names of one Go function body,
// which is what its fingerprint is built from.
func gtGoBodyTokens(body *ast.BlockStmt) []string {
	var tokens []string
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			switch x.Kind {
			case token.STRING:
				if lit, err := strconv.Unquote(x.Value); err == nil {
					tokens = append(tokens, lit)
				}
			case token.INT, token.FLOAT:
				tokens = append(tokens, x.Value)
			}
		case *ast.ValueSpec:
			for _, name := range x.Names {
				tokens = append(tokens, name.Name)
			}
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					tokens = append(tokens, id.Name)
				}
			}
		}
		return true
	})
	return tokens
}

// A script literal is one quoted string of a JS/TS-like file, with the offset
// of its content so the code before it can say whether it is a module path or a
// CSS class list.
type gtScriptLiteral struct {
	text  string
	start int
}

// The declaration searches run over comment- and string-free code, so a line in
// a comment never becomes a name and a literal never becomes a declaration.
var (
	gtDeclRe    = regexp.MustCompile(`(?m)\b(?:function|class|interface|type|enum|const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	gtMethodRe  = regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|private|protected|static|async|readonly|declare|abstract|override|export|default)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>\n]*>)?\s*\(`)
	gtPropRe    = regexp.MustCompile(`(?m)^[ \t]*(?:readonly\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\??\s*:`)
	gtNumberRe  = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
	gtIdentRe   = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]{3,}`)
	gtImportCtx = regexp.MustCompile(`(?:^|\W)(?:from|import|require)\s*(?:\(\s*)?["'\x60]?$`)
	gtClassCtx  = regexp.MustCompile(`(?:className|class|classList)\s*=\s*\{?\s*["'\x60]?$`)
)

// gtParseScript parses a JS/TS-like file. Comments and literals are blanked out
// first, so the names and numbers come from code only and the literals are read
// with their surrounding code available for the import/CSS context.
func gtParseScript(data []byte) gtFileInfo {
	code, literals := gtCleanScript(data)
	var info gtFileInfo
	for _, m := range gtDeclRe.FindAllSubmatch(code, -1) {
		info.names = append(info.names, string(m[1]))
	}
	for _, m := range gtMethodRe.FindAllSubmatch(code, -1) {
		info.names = append(info.names, string(m[1]))
	}
	for _, m := range gtPropRe.FindAllSubmatch(code, -1) {
		info.names = append(info.names, string(m[1]))
	}
	for _, m := range gtNumberRe.FindAll(code, -1) {
		info.tokens = append(info.tokens, string(m))
	}
	for _, lit := range literals {
		if lit.text == "" {
			continue
		}
		prefix := code
		if lit.start > 80 {
			prefix = code[lit.start-80 : lit.start]
		}
		if gtImportCtx.Match(prefix) || gtClassCtx.Match(prefix) {
			continue
		}
		info.strs = append(info.strs, lit.text)
		info.tokens = append(info.tokens, lit.text)
	}
	return info
}

// gtCleanScript returns data with every comment and string literal replaced by
// spaces (newlines kept, so offsets and line-based regexes still line up) and
// the string literals it found. It is a small lexer, not a regex, because an
// apostrophe in a comment would otherwise turn the rest of the file into one
// literal.
func gtCleanScript(data []byte) ([]byte, []gtScriptLiteral) {
	code := make([]byte, len(data))
	copy(code, data)
	var literals []gtScriptLiteral
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '/':
			if i+1 < len(data) && data[i+1] == '/' {
				for ; i < len(data) && data[i] != '\n'; i++ {
					code[i] = ' '
				}
				i--
			} else if i+1 < len(data) && data[i+1] == '*' {
				end := i + 2
				for end+1 < len(data) && !(data[end] == '*' && data[end+1] == '/') {
					end++
				}
				if end+1 >= len(data) {
					end = len(data) - 1
				} else {
					end++
				}
				for k := i; k <= end; k++ {
					if data[k] != '\n' {
						code[k] = ' '
					}
				}
				i = end
			}
		case '"', '\'', '`':
			end := gtSkipQuoted(data, i)
			if end <= i {
				continue
			}
			literals = append(literals, gtScriptLiteral{text: string(data[i+1 : end]), start: i + 1})
			for k := i; k <= end && k < len(data); k++ {
				if data[k] != '\n' {
					code[k] = ' '
				}
			}
			i = end
		}
	}
	return code, literals
}

// gtSensitiveNames keeps the declared names worth measuring: six characters or
// more, not a language keyword, not a name the dependency baseline already has.
func gtSensitiveNames(names []string, deps map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		if len(name) < 6 || gtKeywords[name] || deps[name] || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// gtBusinessStrings keeps the string literals that describe the business: six
// characters or more, not a format string, deduplicated and ordered.
func gtBusinessStrings(strs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range strs {
		if len(s) < 6 || gtFormatOnly(s) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// gtFormatOnly matches a literal that only carries a format: "%s", "0.00",
// "yyyy-MM-dd". Such a literal says nothing about what the program does.
func gtFormatOnly(s string) bool {
	if !strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return true
	}
	if gtFormatPrizeRe.MatchString(s) {
		return true
	}
	if strings.Contains(s, "%") && gtFormatPrizeRe.MatchString(gtFormatVerbRe.ReplaceAllString(s, "")) {
		return true
	}
	if gtDateOnlyRe.MatchString(s) && strings.ContainsAny(s, "yMd") {
		return true
	}
	return false
}

var (
	gtFormatPrizeRe = regexp.MustCompile(`^[\s%.,:;/\-+#0-9()]*$`)
	gtFormatVerbRe  = regexp.MustCompile(`%[sdvfxqgtebcop%]`)
	gtDateOnlyRe    = regexp.MustCompile(`^[yMdHhmsSEaZ:/\-. T]+$`)
)

// gtFingerprint reads the tokens that identify one crown jewel's body: the
// numbers, string literals and declared names inside the function, or the whole
// file's constants when the body cannot be found. The jewel's own name is always
// the first token: a Go binary keeps function names for stack traces even when
// every numeric constant lives in machine code.
func gtFingerprint(root, file, name string, info gtFileInfo) []string {
	var tokens []string
	if len(name) >= 6 {
		tokens = append(tokens, name)
	}
	if path.Ext(file) == ".go" {
		if body, ok := info.bodies[name]; ok {
			for _, tok := range body {
				if len(tok) >= 3 && !gtFormatOnly(tok) {
					tokens = append(tokens, tok)
				}
			}
			return gtCapTokens(tokens)
		}
		return gtCapTokens(append(tokens, info.tokens...))
	}
	data, err := readCarbonSource(root, file)
	if err != nil {
		return gtCapTokens(append(tokens, info.tokens...))
	}
	code, _ := gtCleanScript(data)
	body := gtFunctionBody(code, false, name)
	if len(body) == 0 {
		return gtCapTokens(append(tokens, info.tokens...))
	}
	bodyCode, literals := gtCleanScript(body)
	for _, m := range gtNumberRe.FindAll(bodyCode, -1) {
		if len(m) >= 3 {
			tokens = append(tokens, string(m))
		}
	}
	for _, lit := range literals {
		if len(lit.text) >= 4 && !gtFormatOnly(lit.text) {
			tokens = append(tokens, lit.text)
		}
	}
	for _, re := range []*regexp.Regexp{gtDeclRe, gtMethodRe, gtPropRe} {
		for _, m := range re.FindAllSubmatch(bodyCode, -1) {
			tok := string(m[1])
			if len(tok) >= 6 && !gtKeywords[tok] {
				tokens = append(tokens, tok)
			}
		}
	}
	return gtCapTokens(tokens)
}

// gtCapTokens deduplicates tokens in first-seen order and keeps at most 24: a
// fingerprint longer than that stops being distinctive.
func gtCapTokens(tokens []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 24)
	for _, tok := range tokens {
		if tok == "" || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
		if len(out) == 24 {
			break
		}
	}
	return out
}

// gtFunctionBody finds the declaration of name and returns its body: from the
// opening brace to its match, or the rest of the statement for an arrow function
// without one. It returns nil when the declaration is not in this file.
func gtFunctionBody(data []byte, isGo bool, name string) []byte {
	if name == "" {
		return nil
	}
	name = regexp.QuoteMeta(name)
	pattern := `(?m)\b(?:function|class|interface|type|enum|const|let|var)\s+` + name + `\b`
	if isGo {
		pattern = `(?m)^func\s+(?:\([^)\n]*\)\s*)?` + name + `\s*\(`
	}
	re := regexp.MustCompile(pattern)
	loc := re.FindIndex(data)
	if loc == nil {
		return nil
	}
	open := bytes.IndexByte(data[loc[1]:], '{')
	if open < 0 {
		end := bytes.IndexAny(data[loc[0]:], ";\n")
		if end < 0 {
			end = len(data) - loc[0]
		}
		return data[loc[0] : loc[0]+end]
	}
	start := loc[1] + open
	close := gtMatchBrace(data, start)
	if close < 0 {
		return nil
	}
	return data[start : close+1]
}

// gtMatchBrace returns the index of the brace that closes the one at open,
// skipping strings, template literals and comments so a brace inside one never
// moves the count.
func gtMatchBrace(data []byte, open int) int {
	depth := 0
	for i := open; i < len(data); i++ {
		switch data[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		case '/':
			if i+1 < len(data) && data[i+1] == '/' {
				for i < len(data) && data[i] != '\n' {
					i++
				}
			} else if i+1 < len(data) && data[i+1] == '*' {
				end := bytes.Index(data[i+2:], []byte("*/"))
				if end < 0 {
					return -1
				}
				i += end + 3
			}
		case '"', '\'', '`':
			i = gtSkipQuoted(data, i)
		}
	}
	return -1
}

// gtSkipQuoted returns the index of the quote that closes the one at i.
func gtSkipQuoted(data []byte, i int) int {
	quote := data[i]
	for j := i + 1; j < len(data); j++ {
		if data[j] == '\\' {
			j++
			continue
		}
		if data[j] == quote {
			return j
		}
	}
	return len(data) - 1
}

// gtDependencyNames is the fixed dependency baseline: names a bundle carries
// because React, Vue, a bundler or the language runtime put them there.
func gtDependencyNames() map[string]bool {
	out := make(map[string]bool, len(gtFrameworkNames))
	for name := range gtFrameworkNames {
		out[name] = true
	}
	return out
}

// measureDependencyBaseline extends the fixed framework list with the names
// found in the plain build's vendor chunks. That is the bounded approximation
// of "anything a dependency-only build already contains": node_modules is never
// walked, and when the bundler emits no vendor chunk the fixed list is all the
// subtraction there is.
func measureDependencyBaseline(files []measureArtifactFile) map[string]bool {
	base := gtDependencyNames()
	for _, f := range files {
		if !gtVendorChunk(f.name) {
			continue
		}
		for _, name := range gtIdentRe.FindAll(f.data, -1) {
			base[string(name)] = true
		}
	}
	return base
}

// gtVendorChunk reports whether an artifact file is a dependency chunk. Vite,
// Rollup and webpack name a manual vendor chunk "vendor"; polyfills are the same
// kind of code by another name.
func gtVendorChunk(name string) bool {
	base := strings.ToLower(path.Base(name))
	return strings.Contains(base, "vendor") || strings.Contains(base, "polyfill")
}

// gtKeywords are the language keywords and declaration noise that a regex sees
// as a name. They never count as sensitive.
var gtKeywords = map[string]bool{
	// JS / TS
	"function": true, "return": true, "const": true, "export": true, "import": true,
	"interface": true, "extends": true, "implements": true, "constructor": true,
	"prototype": true, "undefined": true, "continue": true, "default": true,
	"switch": true, "typeof": true, "instanceof": true, "delete": true, "package": true,
	"private": true, "public": true, "protected": true, "static": true, "readonly": true,
	"declare": true, "namespace": true, "module": true, "require": true, "yield": true,
	"await": true, "async": true, "catch": true, "finally": true, "throw": true,
	"while": true, "break": true, "class": true, "super": true, "this": true, "void": true,
	"debugger": true, "arguments": true, "keyof": true, "infer": true, "unknown": true,
	"never": true, "string": true, "number": true, "boolean": true, "object": true,
	"symbol": true, "bigint": true, "satisfies": true, "override": true, "abstract": true,
	"assert": true, "asserts": true, "unique": true, "enum": true, "case": true,
	"from": true, "exported": true, "defaultValue": true,
	// Go
	"func": true, "struct": true, "range": true, "select": true, "defer": true,
	"goroutine": true, "chan": true, "fallthrough": true, "goto": true, "map": true,
	"make": true, "new": true, "len": true, "cap": true, "append": true, "copy": true,
	"error": true, "nil": true, "true": true, "false": true, "iota": true,
}

// gtFrameworkNames is the fixed dependency baseline. It is deliberately about
// what a browser bundle carries whatever the app does: React and friends' API
// names, the language runtime's own methods, and bundler vocabulary.
var gtFrameworkNames = map[string]bool{
	"createElement":            true,
	"useState":                 true,
	"useEffect":                true,
	"useMemo":                  true,
	"useCallback":              true,
	"useRef":                   true,
	"useReducer":               true,
	"useContext":               true,
	"useLayoutEffect":          true,
	"useInsertionEffect":       true,
	"useDeferredValue":         true,
	"useSyncExternalStore":     true,
	"useTransition":            true,
	"useId":                    true,
	"useImperativeHandle":      true,
	"Component":                true,
	"Fragment":                 true,
	"children":                 true,
	"props":                    true,
	"state":                    true,
	"dispatch":                 true,
	"context":                  true,
	"setState":                 true,
	"getDerivedStateFromProps": true,
	"shouldComponentUpdate":    true,
	"dangerouslySetInnerHTML":  true,
	"createRoot":               true,
	"hydrateRoot":              true,
	"createPortal":             true,
	"forwardRef":               true,
	"memo":                     true,
	"lazy":                     true,
	"Suspense":                 true,
	"StrictMode":               true,
	"Provider":                 true,
	"Consumer":                 true,
	"defineComponent":          true,
	"computed":                 true,
	"watchEffect":              true,
	"onMounted":                true,
	"onUnmounted":              true,
	"nextTick":                 true,
	"reactive":                 true,
	"toRefs":                   true,
	"readonly":                 true,
	"onDestroy":                true,
	"writable":                 true,
	"derived":                  true,
	"subscribe":                true,
	"unsubscribe":              true,
	"inject":                   true,
	"provide":                  true,
	"NgZone":                   true,
	"Observable":               true,
	"ComponentRef":             true,
	"webpack":                  true,
	"module":                   true,
	"exports":                  true,
	"esModule":                 true,
	"require":                  true,
	"define":                   true,
	"import":                   true,
	"default":                  true,
	"script":                   true,
	"chunk":                    true,
	"moduleId":                 true,
	"webpackChunk":             true,
	"vite":                     true,
	"rollup":                   true,
	"esbuild":                  true,
	"sourcemap":                true,
	"sourceMappingURL":         true,
	"preload":                  true,
	"prefetch":                 true,
	"prototype":                true,
	"constructor":              true,
	"toString":                 true,
	"valueOf":                  true,
	"hasOwnProperty":           true,
	"isPrototypeOf":            true,
	"propertyIsEnumerable":     true,
	"toLocaleString":           true,
	"defineProperty":           true,
	"getOwnPropertyNames":      true,
	"getOwnPropertyDescriptor": true,
	"getPrototypeOf":           true,
	"setPrototypeOf":           true,
	"create":                   true,
	"assign":                   true,
	"freeze":                   true,
	"keys":                     true,
	"entries":                  true,
	"fromEntries":              true,
	"parse":                    true,
	"stringify":                true,
	"then":                     true,
	"catch":                    true,
	"finally":                  true,
	"resolve":                  true,
	"reject":                   true,
	"Promise":                  true,
	"Symbol":                   true,
	"iterator":                 true,
	"length":                   true,
	"charAt":                   true,
	"charCodeAt":               true,
	"includes":                 true,
	"indexOf":                  true,
	"lastIndexOf":              true,
	"slice":                    true,
	"splice":                   true,
	"replace":                  true,
	"replaceAll":               true,
	"match":                    true,
	"toLowerCase":              true,
	"toUpperCase":              true,
	"trim":                     true,
	"split":                    true,
	"join":                     true,
	"push":                     true,
	"pop":                      true,
	"shift":                    true,
	"unshift":                  true,
	"filter":                   true,
	"reduce":                   true,
	"forEach":                  true,
	"some":                     true,
	"every":                    true,
	"find":                     true,
	"findIndex":                true,
	"sort":                     true,
	"reverse":                  true,
	"concat":                   true,
	"Number":                   true,
	"String":                   true,
	"Boolean":                  true,
	"Array":                    true,
	"Object":                   true,
	"Math":                     true,
	"JSON":                     true,
	"Date":                     true,
	"RegExp":                   true,
	"Error":                    true,
	"Map":                      true,
	"Set":                      true,
	"WeakMap":                  true,
	"WeakSet":                  true,
	"Intl":                     true,
	"navigator":                true,
	"location":                 true,
	"localStorage":             true,
	"sessionStorage":           true,
	"fetch":                    true,
	"XMLHttpRequest":           true,
	"requestAnimationFrame":    true,
	"setTimeout":               true,
	"setInterval":              true,
	"clearTimeout":             true,
	"clearInterval":            true,
	"performance":              true,
	"addEventListener":         true,
	"removeEventListener":      true,
	"querySelector":            true,
	"querySelectorAll":         true,
	"getElementById":           true,
	"classList":                true,
	"dataset":                  true,
	"innerHTML":                true,
	"textContent":              true,
	"appendChild":              true,
	"removeChild":              true,
	"createTextNode":           true,
	"preventDefault":           true,
	"stopPropagation":          true,
	"target":                   true,
	"currentTarget":            true,
	"detail":                   true,
	"version":                  true,
	"options":                  true,
	"callback":                 true,
	"handler":                  true,
	"listener":                 true,
	"value":                    true,
	"values":                   true,
	"index":                    true,
	"count":                    true,
	"message":                  true,
	"status":                   true,
	"headers":                  true,
	"body":                     true,
	"method":                   true,
	"signal":                   true,
	"abort":                    true,
	"console":                  true,
	"window":                   true,
	"document":                 true,
	"Element":                  true,
	"Node":                     true,
	"Event":                    true,
	"Response":                 true,
	"Request":                  true,
	"URL":                      true,
	"URLSearchParams":          true,
	"FormData":                 true,
	"Blob":                     true,
	"TextEncoder":              true,
	"TextDecoder":              true,
	"Uint8Array":               true,
	"ArrayBuffer":              true,
	"DataView":                 true,
	"fmt":                      true,
	"errors":                   true,
	"strings":                  true,
	"strconv":                  true,
	"http":                     true,
	"json":                     true,
	"time":                     true,
	"bytes":                    true,
	"io":                       true,
	"os":                       true,
	"filepath":                 true,
	"regexp":                   true,
	"sync":                     true,
	"atomic":                   true,
	"template":                 true,
	"flag":                     true,
	"log":                      true,
	"rand":                     true,
	"math":                     true,
	"Errorf":                   true,
	"Sprintf":                  true,
	"Println":                  true,
	"Marshal":                  true,
	"Unmarshal":                true,
	"Handler":                  true,
	"ResponseWriter":           true,
	"Context":                  true,
}
