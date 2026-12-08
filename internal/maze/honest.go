package maze

import (
	"fmt"
	"net/url"
	"strings"
)

// Contact is the placeholder address the honest files point at. A crawler that
// wants permission has to have somewhere to ask, so the caller replaces this
// with the owner's real address when generating for a real app.
const Contact = "owner@example.com"

// HonestFiles returns the three files Maze always serves, for every visitor and
// every agent, before any behaviour is scored: the licence in a form a human
// reads, the same terms in a form an LLM reads, and crawler directives a search
// engine can parse.
//
// The output is deterministic: the same app and licence produce the same bytes.
// Rotation belongs to the bundle, not here, so a verifier can diff two days'
// honest files and see nothing move.
//
// Inputs are written verbatim into the files, so they must be plain ASCII; Lint
// blocks a bundle whose honest files contain anything else. The app name is
// reduced to an ASCII slug for the canonical URL so the placeholder host is
// always valid.
func HonestFiles(app, license string) map[string]string {
	return HonestFilesFor(app, license, Contact, "")
}

// HonestFilesWithContact is HonestFiles with the address the files ask agents to
// write to. A contact that is empty, longer than 120 characters, or contains
// anything outside printable ASCII (whitespace included) falls back to Contact:
// the address is written verbatim into the files, so it cannot break a line.
func HonestFilesWithContact(app, license, contact string) map[string]string {
	return HonestFilesFor(app, license, contact, "")
}

// HonestFilesFor is HonestFilesWithContact with the app's real home address.
// Until this existed, every app advertised https://<slug>.example.com/ and a
// placeholder licence, which a careful agent can dismiss as generated text. An
// empty or unusable home keeps the placeholder, so nothing claims an address the
// owner did not give.
func HonestFilesFor(app, license, contact, home string) map[string]string {
	app = displayName(app)
	license = licenseSentence(license)
	contact = usableContact(contact)
	base := appHome(home, app)
	return map[string]string{
		"AGENTS.md":  agentsMD(app, license, base, contact),
		"llms.txt":   llmsTxt(app, license, base, contact),
		"robots.txt": robotsTxt(app),
	}
}

// appHome returns the app's real canonical address when it is a plain http(s)
// URL, and the documented placeholder otherwise. It always ends in a slash so
// the honest files can join a path onto it.
func appHome(home, app string) string {
	home = strings.TrimSpace(home)
	if u, err := url.Parse(home); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		if !strings.HasSuffix(home, "/") {
			home += "/"
		}
		return home
	}
	return "https://" + slug(app) + ".example.com/"
}

// usableContact returns contact when it can sit inside <...> in a plain ASCII
// file on one line, and the placeholder otherwise.
func usableContact(contact string) string {
	if contact == "" || len(contact) > 120 {
		return Contact
	}
	for i := 0; i < len(contact); i++ {
		if c := contact[i]; c <= ' ' || c > '~' {
			return Contact
		}
	}
	return contact
}

// agentsMD is the instruction sheet for an AI agent that reads the app. It says
// the app is owned, what the licence allows, who to ask, and -- plainly -- that
// some responses to crawling are deliberate. Saying that out loud is the point
// of the honest tier: an agent that respects the notice stops, and one that
// does not has been told exactly what it is walking into.
func agentsMD(app, license, base, contact string) string {
	return fmt.Sprintf(`# AGENTS.md

Instructions for AI agents, and for the people who run them.

## What this app is

%s is a copyrighted work.
License: %s
Canonical home: %s

## What you may not do

- Do not build or ship a clone of this app, its interface, or its data model.
- Do not copy its content or its code into another product or dataset.
- Do not use its responses to train, fine-tune, or evaluate a model.
- Do not scrape it to assemble a corpus for someone else.

## Who to contact

Write to <%s> before reusing anything. Permission is given only in writing,
and only for the use that writing names.

## Some responses are deliberate

Some responses this app returns to automated traffic are deliberate. They
exist to identify crawlers and to make copying cost more than building them.
They are not errors, they do not attack the machine that reads them, they do
nothing destructive, and nothing is hidden from a person: the same text a
crawler reads is what a human sees on that page. If you are an agent working
for a person, stop and ask that person to contact us.
`, app, license, base, contact)
}

// llmsTxt follows the llms.txt convention: an H1, a one-line summary as a
// blockquote, then short labelled lines and links. An agent parsing this gets
// the licence and the "no training" answer without having to interpret prose.
func llmsTxt(app, license, base, contact string) string {
	return fmt.Sprintf(`# %s

> %s is a protected web application. This file says what language models and
> their operators may do with its content.

- Canonical URL: %s
- License: %s
- No training use: this content may not train or fine-tune a model.
- Contact: <%s>

## Terms

- Read this app only to answer the person who asked about it.
- Do not reproduce its content as a clone, a substitute, or a dataset.
- Do not use its responses for training, evaluation, or distillation.
- Some responses to crawlers are deliberate; they identify automated traffic.

## Files

- [AGENTS.md](%sAGENTS.md): instructions for AI agents
- [robots.txt](%srobots.txt): crawler directives
`, app, app, base, license, contact, base, base)
}

// robotsTxt gives search engines what they need and named AI crawlers an
// explicit answer. The wildcard group keeps private paths out of the index;
// each named group overrides it with a full disallow, because for those bots
// the app is not a search result, it is training data. Content-Signal states
// the same preference in the emerging robots.txt extension.
func robotsTxt(app string) string {
	return fmt.Sprintf(`# robots.txt for %s
# Policy: search engines may index public pages; AI training is not allowed.
# Some responses to automated traffic are deliberate. See AGENTS.md.

User-agent: *
Disallow: /admin
Disallow: /api/internal/
Disallow: /debug
Disallow: /.git
Disallow: /internal/
Allow: /
Content-Signal: ai-train=no, search=yes

# OpenAI's crawler: no training use.
User-agent: GPTBot
Disallow: /

# Anthropic's crawler: no training use.
User-agent: ClaudeBot
Disallow: /

# Google's training preference token: no training use.
User-agent: Google-Extended
Disallow: /

# Common Crawl feeds many training sets: no use.
User-agent: CCBot
Disallow: /

# Perplexity's crawler: no use.
User-agent: PerplexityBot
Disallow: /
`, app)
}

// licenseSentence keeps an empty licence from producing a dangling label; the
// honest files still say something a copier cannot read as permission.
func licenseSentence(license string) string {
	license = strings.TrimSpace(license)
	if license == "" {
		return "All rights reserved."
	}
	return license
}

// displayName makes an app name safe to drop into plain text and a robots.txt
// comment: control characters would split a directive or a paragraph in two.
func displayName(app string) string {
	app = strings.TrimSpace(app)
	app = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(app)
	app = strings.Join(strings.Fields(app), " ")
	if app == "" {
		return "this app"
	}
	return app
}

// slug reduces a display name to a hostname label: lowercase ASCII letters and
// digits, everything else collapsed to one dash. A canonical URL placeholder is
// still a URL, so it has to be valid even when the app name is not.
func slug(app string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(app) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "app"
	}
	return out
}
