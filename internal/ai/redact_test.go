package ai

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		kind string
		ph   string
		orig string
	}{
		{
			name: "private key",
			in:   "conf:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\ndone",
			want: "conf:\n[PRIVATE_KEY_1]\ndone",
			kind: "PRIVATE_KEY",
			ph:   "[PRIVATE_KEY_1]",
			orig: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
		},
		{
			name: "jwt",
			in:   "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl end",
			want: "auth [JWT_1] end",
			kind: "JWT",
			ph:   "[JWT_1]",
			orig: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl",
		},
		{
			name: "openai style key",
			in:   "key sk-abcdefghijklmnopqrstuvwx",
			want: "key [API_KEY_1]",
			kind: "API_KEY",
			ph:   "[API_KEY_1]",
			orig: "sk-abcdefghijklmnopqrstuvwx",
		},
		{
			name: "stripe live key",
			in:   "tok sk_live_abcdefghijklmnop1234",
			want: "tok [API_KEY_1]",
			kind: "API_KEY",
			ph:   "[API_KEY_1]",
			orig: "sk_live_abcdefghijklmnop1234",
		},
		{
			name: "github token",
			in:   "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
			want: "[API_KEY_1]",
			kind: "API_KEY",
			ph:   "[API_KEY_1]",
			orig: "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		},
		{
			name: "email inside text",
			in:   "ping a.b+tag@example.com now",
			want: "ping [EMAIL_1] now",
			kind: "EMAIL",
			ph:   "[EMAIL_1]",
			orig: "a.b+tag@example.com",
		},
		{
			name: "generic password value only",
			in:   `password = "hunter2hunter2"`,
			want: `password = "[SECRET_1]"`,
			kind: "SECRET",
			ph:   "[SECRET_1]",
			orig: "hunter2hunter2",
		},
		{
			name: "json quoted key",
			in:   `{"apiKey": "abcd1234efgh"}`,
			want: `{"apiKey": "[SECRET_1]"}`,
			kind: "SECRET",
			ph:   "[SECRET_1]",
			orig: "abcd1234efgh",
		},
		{
			name: "js single quoted key",
			in:   `{'password':'hunter2hunter2'}`,
			want: `{'password':'[SECRET_1]'}`,
			kind: "SECRET",
			ph:   "[SECRET_1]",
			orig: "hunter2hunter2",
		},
		{
			name: "specific key wins over generic assignment",
			in:   "api_key = sk-abcdefghijklmnopqrstuvwx",
			want: "api_key = [API_KEY_1]",
			kind: "API_KEY",
			ph:   "[API_KEY_1]",
			orig: "sk-abcdefghijklmnopqrstuvwx",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, reds := Redact(tc.in)
			if out != tc.want {
				t.Fatalf("out = %q, want %q", out, tc.want)
			}
			if len(reds) != 1 {
				t.Fatalf("redactions = %+v, want 1", reds)
			}
			if reds[0].Kind != tc.kind {
				t.Errorf("Kind = %q, want %q", reds[0].Kind, tc.kind)
			}
			if reds[0].Placeholder != tc.ph {
				t.Errorf("Placeholder = %q, want %q", reds[0].Placeholder, tc.ph)
			}
			if reds[0].Original != tc.orig {
				t.Errorf("Original = %q, want %q", reds[0].Original, tc.orig)
			}
		})
	}
}

func TestRedactReusesPlaceholder(t *testing.T) {
	out, reds := Redact("a sk-abcdefghijklmnopqrstuvwx b sk-abcdefghijklmnopqrstuvwx c")
	if want := "a [API_KEY_1] b [API_KEY_1] c"; out != want {
		t.Fatalf("out = %q, want %q", out, want)
	}
	if len(reds) != 1 {
		t.Fatalf("redactions = %+v, want 1", reds)
	}
}

func TestRedactNumbersPerKind(t *testing.T) {
	out, reds := Redact("one@example.com and two@example.org")
	if want := "[EMAIL_1] and [EMAIL_2]"; out != want {
		t.Fatalf("out = %q, want %q", out, want)
	}
	if len(reds) != 2 || reds[0].Placeholder != "[EMAIL_1]" || reds[1].Placeholder != "[EMAIL_2]" {
		t.Fatalf("redactions = %+v", reds)
	}
}

func TestRedactClean(t *testing.T) {
	const in = "just a normal sentence with no secrets in it"
	out, reds := Redact(in)
	if out != in {
		t.Errorf("out = %q, want unchanged", out)
	}
	if reds != nil {
		t.Errorf("redactions = %+v, want nil", reds)
	}

	out, reds = Redact("")
	if out != "" || reds != nil {
		t.Errorf(`Redact("") = %q, %+v`, out, reds)
	}
}

// The security audit showed these shapes surviving Redact and therefore reaching
// a cloud model inside a "redacted" consent preview.
func TestRedactCommonSecretShapes(t *testing.T) {
	cases := []string{
		"DB_PASSWORD=hunter2hunter2",
		"OPENAI_API_KEY=abcdef12345678",
		"dbPassword = 'supersecretvalue'",
		"clientSecret: 'another-secret-value'",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
	}
	for _, in := range cases {
		out, reds := Redact(in)
		if out == in || len(reds) == 0 {
			t.Errorf("%q was not redacted (got %q, %d redactions)", in, out, len(reds))
		}
		if strings.Contains(out, "hunter2") || strings.Contains(out, "supersecretvalue") ||
			strings.Contains(out, "another-secret-value") || strings.Contains(out, "abcdef12345678") ||
			strings.Contains(out, "eyJhbGciOiJIUzI1NiJ9") {
			t.Errorf("%q survived in %q", in, out)
		}
	}
}

// Provider shapes added to the API_KEY alternation. Built at runtime so no
// provider-shaped literal lands in source.
func TestRedactWidenedKeyShapes(t *testing.T) {
	body := strings.Repeat("aB3dE5fG7hJ9", 3)
	cases := []struct {
		name, in, want string
	}{
		{name: "anthropic", in: "sk-ant-" + "api03-" + body, want: "[API_KEY_1]"},
		{name: "groq", in: "gsk_" + strings.Repeat(body, 2), want: "[API_KEY_1]"},
		{name: "gitlab pat", in: "glpat-" + body[:20], want: "[API_KEY_1]"},
		{name: "huggingface", in: "hf_" + strings.Repeat("aBcDeFgHiJ", 4), want: "[API_KEY_1]"},
		{name: "slack bot", in: "xoxb-" + body, want: "[API_KEY_1]"},
		{name: "npm", in: "npm_" + body, want: "[API_KEY_1]"},
		{name: "aws temporary", in: "ASIA" + "2345ABCDEFGHIJKL", want: "[API_KEY_1]"},
		{name: "short groq prefix is not a key", in: "gsk_short", want: "gsk_short"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, reds := Redact(tc.in)
			if out != tc.want {
				t.Fatalf("out = %q, want %q", out, tc.want)
			}
			if (tc.want == tc.in) != (len(reds) == 0) {
				t.Fatalf("redactions = %+v for %q", reds, tc.in)
			}
		})
	}
}
