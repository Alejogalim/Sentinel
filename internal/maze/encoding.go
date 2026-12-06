package maze

import "encoding/base64"

// base64 is used for the signature so a bundle stays readable JSON.
func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
