package evidence

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// manifestName is the one file a reader must be able to find without guessing.
const manifestName = "pack.json"

// signedName is the exact byte sequence the signature covers: the manifest with
// its signer and digest cleared. It ships inside the pack so a reader can hash
// one file instead of re-deriving a canonical JSON form in another language.
const signedName = "signed.json"

// zipTime is the entry timestamp for every file in the pack. A fixed time makes
// the archive reproducible: the same manifest and bytes produce the same zip,
// so a reader can hash the file and compare it with a copy.
var zipTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// zipBytes writes the manifest and its items into one archive. Files are sorted
// so the byte order does not depend on map iteration.
func zipBytes(m Manifest, files map[string][]byte) ([]byte, error) {
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("evidence: marshal pack: %w", err)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, body []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: zipTime})
		if err != nil {
			return err
		}
		_, err = w.Write(body)
		return err
	}
	if err := write(manifestName, append(body, '\n')); err != nil {
		return nil, fmt.Errorf("evidence: write manifest: %w", err)
	}
	// The unsigned form is what the digest covers; shipping it verbatim is what
	// lets `sha256sum signed.json` reproduce the digest without Sentinel.
	unsigned, err := manifestBytes(m)
	if err != nil {
		return nil, err
	}
	if err := write(signedName, unsigned); err != nil {
		return nil, fmt.Errorf("evidence: write signed manifest: %w", err)
	}
	for _, name := range names {
		if err := write(name, files[name]); err != nil {
			return nil, fmt.Errorf("evidence: write %s: %w", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("evidence: close pack: %w", err)
	}
	return buf.Bytes(), nil
}

// Open reads a pack's manifest and items without verifying it. Verify is the
// function to call when the answer matters; Open is for listing a pack a user
// already trusts.
func Open(zipBytesIn []byte) (Manifest, map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytesIn), int64(len(zipBytesIn)))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("evidence: open pack: %w", err)
	}
	files := map[string][]byte{}
	var manifestRaw []byte
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("evidence: read %s: %w", f.Name, err)
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(rc); err != nil {
			rc.Close()
			return Manifest{}, nil, fmt.Errorf("evidence: read %s: %w", f.Name, err)
		}
		rc.Close()
		if f.Name == manifestName {
			manifestRaw = buf.Bytes()
			continue
		}
		files[f.Name] = buf.Bytes()
	}
	if manifestRaw == nil {
		return Manifest{}, nil, errors.New("evidence: pack has no " + manifestName)
	}
	var m Manifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return Manifest{}, nil, fmt.Errorf("evidence: parse manifest: %w", err)
	}
	return m, files, nil
}
