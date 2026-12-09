package tripwire

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// The record kind has to edit a JSON data file without reformatting it: the file
// belongs to the app, a copier reads it, and a diff that re-indents two hundred
// rows is a diff nobody reviews. These are the byte-level pieces that work:
// a span tree of the document, and an insertion that copies the whitespace and
// key order of the row already there.

// jsonNode is one value of a JSON document with the byte span it occupies.
// Objects also keep their keys in document order, because a record inserted into
// a file must spell its fields in the order its neighbours do: sorted keys would
// make it the one row that looks machine-written.
type jsonNode struct {
	Kind     byte // '{', '[', '"', 'n' (number), 'l' (literal)
	Start    int
	End      int
	Keys     []string
	Children []*jsonNode
}

// parseJSONSpans builds the span tree of a JSON document. It is hand-rolled
// because encoding/json discards byte offsets, and the offsets are the whole
// point: the insertion happens inside the original text.
func parseJSONSpans(text string) (*jsonNode, error) {
	p := &jsonSpanParser{text: text}
	n, err := p.value()
	if err != nil {
		return nil, err
	}
	p.space()
	if p.i != len(p.text) {
		return nil, fmt.Errorf("tripwire: trailing text after the JSON value at byte %d", p.i)
	}
	return n, nil
}

type jsonSpanParser struct {
	text string
	i    int
}

// space skips the whitespace JSON allows between tokens.
func (p *jsonSpanParser) space() {
	for p.i < len(p.text) {
		switch p.text[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

// value parses one value and returns its span.
func (p *jsonSpanParser) value() (*jsonNode, error) {
	p.space()
	if p.i >= len(p.text) {
		return nil, fmt.Errorf("tripwire: unexpected end of JSON")
	}
	start := p.i
	switch c := p.text[p.i]; c {
	case '{':
		return p.object(start)
	case '[':
		return p.array(start)
	case '"':
		if err := p.str(); err != nil {
			return nil, err
		}
		return &jsonNode{Kind: '"', Start: start, End: p.i}, nil
	default:
		for p.i < len(p.text) {
			switch p.text[p.i] {
			case ',', '}', ']', ' ', '\t', '\n', '\r':
				if p.i == start {
					return nil, fmt.Errorf("tripwire: empty JSON value at byte %d", start)
				}
				kind := byte('l')
				if p.text[start] == '-' || (p.text[start] >= '0' && p.text[start] <= '9') {
					kind = 'n'
				}
				return &jsonNode{Kind: kind, Start: start, End: p.i}, nil
			}
			p.i++
		}
		if p.i == start {
			return nil, fmt.Errorf("tripwire: empty JSON value at byte %d", start)
		}
		return &jsonNode{Kind: 'l', Start: start, End: p.i}, nil
	}
}

// str consumes a JSON string, honouring escapes so a quote inside a value does
// not end it.
func (p *jsonSpanParser) str() error {
	if p.i >= len(p.text) || p.text[p.i] != '"' {
		return fmt.Errorf("tripwire: expected a JSON string at byte %d", p.i)
	}
	p.i++
	for p.i < len(p.text) {
		switch p.text[p.i] {
		case '\\':
			p.i += 2
			continue
		case '"':
			p.i++
			return nil
		}
		p.i++
	}
	return fmt.Errorf("tripwire: unterminated JSON string")
}

// object parses an object, keeping its keys in document order.
func (p *jsonSpanParser) object(start int) (*jsonNode, error) {
	n := &jsonNode{Kind: '{', Start: start}
	p.i++ // '{'
	p.space()
	if p.i < len(p.text) && p.text[p.i] == '}' {
		p.i++
		n.End = p.i
		return n, nil
	}
	for {
		p.space()
		keyStart := p.i
		if err := p.str(); err != nil {
			return nil, err
		}
		var key string
		if err := json.Unmarshal([]byte(p.text[keyStart:p.i]), &key); err != nil {
			return nil, fmt.Errorf("tripwire: bad JSON key at byte %d: %w", keyStart, err)
		}
		p.space()
		if p.i >= len(p.text) || p.text[p.i] != ':' {
			return nil, fmt.Errorf("tripwire: expected ':' at byte %d", p.i)
		}
		p.i++
		child, err := p.value()
		if err != nil {
			return nil, err
		}
		n.Keys = append(n.Keys, key)
		n.Children = append(n.Children, child)
		p.space()
		if p.i >= len(p.text) {
			return nil, fmt.Errorf("tripwire: unterminated JSON object")
		}
		switch p.text[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			n.End = p.i
			return n, nil
		default:
			return nil, fmt.Errorf("tripwire: expected ',' or '}' at byte %d", p.i)
		}
	}
}

// array parses an array.
func (p *jsonSpanParser) array(start int) (*jsonNode, error) {
	n := &jsonNode{Kind: '[', Start: start}
	p.i++ // '['
	p.space()
	if p.i < len(p.text) && p.text[p.i] == ']' {
		p.i++
		n.End = p.i
		return n, nil
	}
	for {
		child, err := p.value()
		if err != nil {
			return nil, err
		}
		n.Children = append(n.Children, child)
		p.space()
		if p.i >= len(p.text) {
			return nil, fmt.Errorf("tripwire: unterminated JSON array")
		}
		switch p.text[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			n.End = p.i
			return n, nil
		default:
			return nil, fmt.Errorf("tripwire: expected ',' or ']' at byte %d", p.i)
		}
	}
}

// jsonPath is a route into a document: the object keys to descend through, in
// order. An empty path names the document itself.
type jsonPath []string

// String renders the path the way a person reads it: "materials".
func (p jsonPath) String() string { return strings.Join(p, ".") }

// find returns the node at path, or nil.
func (n *jsonNode) find(path jsonPath) *jsonNode {
	cur := n
	for _, key := range path {
		if cur == nil || cur.Kind != '{' {
			return nil
		}
		next := (*jsonNode)(nil)
		for i, k := range cur.Keys {
			if k == key {
				next = cur.Children[i]
				break
			}
		}
		cur = next
	}
	return cur
}

// bestRecordsArray walks an object looking for the array of records the app keeps
// its data in. It is not simply the first array of objects: a data file often
// holds a short list of regions or settings before the catalogue, and inserting a
// product row into the regions list is a broken patch that still parses. The
// catalogue is the array with the most entries, and among equally long ones the
// one whose rows carry the most fields.
func (n *jsonNode) bestRecordsArray(prefix jsonPath) (jsonPath, *jsonNode) {
	var (
		bestPath jsonPath
		best     *jsonNode
		bestRows int
		bestKeys int
	)
	// A data file may be the array itself, with no object above it.
	if n != nil && n.Kind == '[' && len(n.Children) > 0 && allObjects(n) {
		return jsonPath{}, n
	}
	var walk func(node *jsonNode, path jsonPath)
	walk = func(node *jsonNode, path jsonPath) {
		if node == nil || node.Kind != '{' {
			return
		}
		for i, key := range node.Keys {
			child := node.Children[i]
			childPath := append(append(jsonPath{}, path...), key)
			if child.Kind == '[' && len(child.Children) > 0 && allObjects(child) {
				rows, keys := len(child.Children), len(child.Children[0].Keys)
				better := best == nil || rows > bestRows || (rows == bestRows && keys > bestKeys)
				if better {
					bestPath, best, bestRows, bestKeys = childPath, child, rows, keys
				}
				continue
			}
			walk(child, childPath)
		}
	}
	walk(n, prefix)
	if len(bestPath) > 0 {
		return bestPath, best
	}
	return nil, nil
}

// allObjects reports an array whose every element is an object.
func allObjects(n *jsonNode) bool {
	for _, c := range n.Children {
		if c.Kind != '{' {
			return false
		}
	}
	return true
}

// lineIndent returns the whitespace that leads the line containing offset pos:
// the indentation a new sibling element has to copy.
func lineIndent(text string, pos int) string {
	start := strings.LastIndexByte(text[:pos], '\n')
	if start < 0 {
		return ""
	}
	line := text[start+1:]
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// jsonIndentUnit reports the file's indentation step, read off the gap between an
// element's own indentation and the indentation of its first field. A file that
// is one line has no unit, and the caller renders the record inline.
func jsonIndentUnit(text string, elem *jsonNode) string {
	if elem.Kind != '{' || len(elem.Keys) == 0 {
		return ""
	}
	inner := lineIndent(text, elem.Children[0].Start)
	outer := lineIndent(text, elem.Start)
	if strings.HasPrefix(inner, outer) && len(inner) > len(outer) {
		return inner[len(outer):]
	}
	return ""
}

// renderRecordJSON renders rec as it will appear in the file: multi-line with the
// file's own indentation when the file is multi-line, inline when it is not. keys
// is the field order to use, which is the order real rows use.
//
// Two details keep the row indistinguishable from its neighbours: HTML escaping is
// off (encoding/json would write "\u0026" where the real rows carry "&"), and a
// number that the real rows write with a given number of decimals is written with
// the same count, whatever the float carries.
func renderRecordJSON(rec map[string]any, keys []string, elemIndent, unit string, decimals map[string]int) (string, error) {
	if len(keys) == 0 {
		return "", fmt.Errorf("tripwire: the record has no fields")
	}
	field := func(k string) (string, error) {
		kb, err := jsonMarshalNoHTML(k)
		if err != nil {
			return "", err
		}
		vb, err := jsonFieldValue(rec[k], decimals[k])
		if err != nil {
			return "", fmt.Errorf("tripwire: render record field %q: %w", k, err)
		}
		return kb + ": " + vb, nil
	}
	if unit == "" {
		var b strings.Builder
		b.WriteString("{")
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			kv, err := field(k)
			if err != nil {
				return "", err
			}
			b.WriteString(kv)
		}
		b.WriteString("}")
		return b.String(), nil
	}
	var b strings.Builder
	b.WriteString("{\n")
	for i, k := range keys {
		kv, err := field(k)
		if err != nil {
			return "", err
		}
		b.WriteString(elemIndent + unit)
		b.WriteString(kv)
		if i < len(keys)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString(elemIndent + "}")
	return b.String(), nil
}

// jsonMarshalNoHTML marshals one value without HTML escaping.
func jsonMarshalNoHTML(v any) (string, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// jsonFieldValue renders one field's value, with n decimals when it is a number
// the real rows write with a fixed count.
func jsonFieldValue(v any, decimals int) (string, error) {
	if f, ok := v.(float64); ok && decimals > 0 {
		return strconv.FormatFloat(f, 'f', decimals, 64), nil
	}
	return jsonMarshalNoHTML(v)
}

// insertIntoArray inserts rendered into the array at path, at element index at,
// copying the surrounding whitespace so the file keeps its shape: an element
// appended to a multi-line array goes on its own line at the neighbours'
// indentation, one whose neighbours are written one row per line keeps that style,
// and one appended to a single-line array stays on the line.
func insertIntoArray(text string, root *jsonNode, path jsonPath, at int, rendered string) (string, error) {
	arr := root.find(path)
	if arr == nil || arr.Kind != '[' {
		return "", fmt.Errorf("tripwire: no JSON array at %q", path.String())
	}
	if len(arr.Children) == 0 {
		nl := "\n"
		if strings.Contains(text, "\r\n") {
			nl = "\r\n"
		}
		indent := lineIndent(text, arr.Start) + "  "
		block := "[" + nl + indent + rendered + nl + lineIndent(text, arr.Start) + "]"
		return text[:arr.Start] + block + text[arr.End:], nil
	}
	if at < 0 || at > len(arr.Children) {
		at = len(arr.Children)
	}
	multiLine := strings.Contains(text[arr.Start:arr.End], "\n")
	// nl is the file's own line ending, so a CRLF document stays CRLF.
	nl := "\n"
	if strings.Contains(text, "\r\n") {
		nl = "\r\n"
	}
	if at < len(arr.Children) {
		elem := arr.Children[at]
		if !multiLine {
			return text[:elem.Start] + rendered + ", " + text[elem.Start:], nil
		}
		return text[:elem.Start] + rendered + "," + nl + lineIndent(text, elem.Start) + text[elem.Start:], nil
	}
	last := arr.Children[len(arr.Children)-1]
	if !multiLine {
		return text[:last.End] + ", " + rendered + text[last.End:], nil
	}
	// The file's own row style: when the last element sits on one line and the
	// array holds its elements each on a line, the new element goes on a line of
	// its own rather than as a second row beside it.
	sep := "," + nl + lineIndent(text, last.Start)
	return text[:last.End] + sep + rendered + text[last.End:], nil
}
