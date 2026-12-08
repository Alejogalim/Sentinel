package perimeter

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"hash/fnv"
	"io"
	"strings"
)

// recordHash is the 64-bit identity of one counted record. FNV is enough here:
// these hashes only dedupe a session's records, they are not evidence.
func recordHash(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

// csvMedia and xmlMedia report the two spreadsheet/text shapes a real app exports
// its catalogue as. They used to be delivered with no counting at all, so a CSV
// download cost a copier nothing until level 3 — which they never reached,
// because nothing was counted on the way there.
func csvMedia(media string) bool {
	return media == "text/csv" || media == "application/csv" || strings.HasSuffix(media, "+csv")
}

func xmlMedia(media string) bool {
	return media == "application/xml" || media == "text/xml" || strings.HasSuffix(media, "+xml")
}

// csvHashes hashes one record per CSV row, header included: the header is a
// distinct row like any other, and counting it once per response costs nothing.
// A row is hashed over its cells joined by a separator that cannot appear in a
// cell, so reordering columns changes the hash but re-quoting does not.
func csvHashes(body []byte) []uint64 {
	body = bytes.TrimPrefix(body, byteOrderMark)
	rd := csv.NewReader(bytes.NewReader(body))
	rd.FieldsPerRecord = -1
	rd.LazyQuotes = true
	var out []uint64
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// A malformed row is not a record we can name; stop rather than count
			// a truncated remainder as data.
			return out
		}
		if len(rec) == 0 {
			continue
		}
		out = append(out, recordHash([]byte(strings.Join(rec, "\x1f"))))
	}
	return out
}

// xmlHashes hashes each immediate child of the document's root element: one
// <material>, <item> or <row> is one record, whatever the element is called.
// The raw bytes of the element are hashed, so attribute order inside the tag is
// preserved exactly as served.
func xmlHashes(body []byte) []uint64 {
	body = bytes.TrimPrefix(body, byteOrderMark)
	dec := xml.NewDecoder(bytes.NewReader(body))
	depth := 0
	var start int64
	var out []uint64
	for {
		// The offset before the token is where the element begins; InputOffset
		// after a self-closing start tag already sits past its end.
		before := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 2 {
				start = before
			}
		case xml.EndElement:
			if depth == 2 {
				end := dec.InputOffset()
				if start >= 0 && end > start && end <= int64(len(body)) {
					out = append(out, recordHash(bytes.TrimSpace(body[start:end])))
				}
			}
			depth--
		}
	}
	return out
}
