// Package htmlscan pulls links, forms and readable text out of an HTML
// mail body with a small tolerant tokenizer from the standard library. It
// never fetches anything the markup refers to.
package htmlscan

import (
	"html"
	"strings"
)

// Anchor is a link as the reader sees it: the visible text and the
// address the link really opens.
type Anchor struct {
	Href string `json:"href"`
	Text string `json:"text"`
	Tag  string `json:"tag"` // a, area, form, iframe
}

// Doc is the result of scanning one HTML body.
type Doc struct {
	Anchors []Anchor
	Text    string
	Forms   int // <form> elements: a mail should never ask for input
	Hidden  int // elements hidden with display:none or a zero font size
}

// tag is one start or end tag found by the tokenizer.
type tag struct {
	name  string
	end   bool
	attrs map[string]string
}

// Scan tokenizes s once and returns links, forms and text.
func Scan(s string) Doc {
	var d Doc
	var text strings.Builder
	var anchorText *strings.Builder
	var cur *Anchor
	skip := "" // inside <script> or <style>
	i := 0
	for i < len(s) {
		lt := strings.IndexByte(s[i:], '<')
		if lt < 0 {
			if skip == "" {
				emit(&text, anchorText, s[i:])
			}
			break
		}
		if skip == "" {
			emit(&text, anchorText, s[i:i+lt])
		}
		i += lt
		if strings.HasPrefix(s[i:], "<!--") {
			end := strings.Index(s[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		t, n := readTag(s[i:])
		if n == 0 { // a lone '<' is text
			if skip == "" {
				emit(&text, anchorText, "<")
			}
			i++
			continue
		}
		i += n
		if skip != "" {
			if t.end && t.name == skip {
				skip = ""
			}
			continue
		}
		switch t.name {
		case "script", "style", "head", "title":
			if !t.end {
				skip = t.name
			}
		case "br", "p", "div", "tr", "li", "h1", "h2", "h3", "table", "td":
			text.WriteByte('\n')
		}
		if isHidden(t.attrs["style"]) && !t.end {
			d.Hidden++
		}
		switch {
		case t.name == "a" && !t.end:
			if href, ok := t.attrs["href"]; ok {
				d.Anchors = append(d.Anchors, Anchor{Href: strings.TrimSpace(href), Tag: "a"})
				cur = &d.Anchors[len(d.Anchors)-1]
				anchorText = &strings.Builder{}
			}
		case t.name == "a" && t.end:
			closeAnchor(cur, anchorText)
			cur, anchorText = nil, nil
		case t.name == "area" && !t.end:
			if href, ok := t.attrs["href"]; ok {
				d.Anchors = append(d.Anchors, Anchor{Href: strings.TrimSpace(href), Text: t.attrs["alt"], Tag: "area"})
			}
		case t.name == "form" && !t.end:
			d.Forms++
			if act := strings.TrimSpace(t.attrs["action"]); act != "" {
				d.Anchors = append(d.Anchors, Anchor{Href: act, Text: "(form submission)", Tag: "form"})
			}
		case t.name == "iframe" && !t.end:
			if src := strings.TrimSpace(t.attrs["src"]); src != "" {
				d.Anchors = append(d.Anchors, Anchor{Href: src, Text: "(embedded frame)", Tag: "iframe"})
			}
		case t.name == "img" && !t.end && anchorText != nil && t.attrs["alt"] != "":
			anchorText.WriteString(t.attrs["alt"])
		}
	}
	closeAnchor(cur, anchorText) // unclosed <a> at the end of the body
	d.Text = tidy(text.String())
	return d
}

// Text returns the readable text of an HTML body.
func Text(s string) string { return Scan(s).Text }

func emit(text, anchor *strings.Builder, raw string) {
	t := html.UnescapeString(raw)
	text.WriteString(t)
	if anchor != nil {
		anchor.WriteString(t)
	}
}

func closeAnchor(cur *Anchor, b *strings.Builder) {
	if cur != nil && b != nil {
		cur.Text = strings.Join(strings.Fields(b.String()), " ")
	}
}

func isHidden(style string) bool {
	s := strings.ReplaceAll(strings.ToLower(style), " ", "")
	return strings.Contains(s, "display:none") || strings.Contains(s, "font-size:0") ||
		strings.Contains(s, "visibility:hidden")
}

// tidy collapses runs of spaces and blank lines.
func tidy(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.Join(strings.Fields(l), " ")
		if l == "" && (len(out) == 0 || out[len(out)-1] == "") {
			continue
		}
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// readTag parses a tag at the start of s and returns it with its length,
// or n == 0 when s does not start with a tag.
func readTag(s string) (t tag, n int) {
	if len(s) < 2 || s[0] != '<' {
		return t, 0
	}
	i := 1
	if s[i] == '/' {
		t.end = true
		i++
	}
	if s[i] == '!' || s[i] == '?' { // doctype or processing instruction
		end := strings.IndexByte(s, '>')
		if end < 0 {
			return t, 0
		}
		return tag{name: "!"}, end + 1
	}
	start := i
	for i < len(s) && isNameByte(s[i]) {
		i++
	}
	if i == start {
		return t, 0
	}
	t.name = strings.ToLower(s[start:i])
	t.attrs = map[string]string{}
	for i < len(s) {
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			return t, 0
		}
		if s[i] == '>' {
			return t, i + 1
		}
		if s[i] == '/' {
			i++
			continue
		}
		ks := i
		for i < len(s) && !isSpace(s[i]) && s[i] != '=' && s[i] != '>' && s[i] != '/' {
			i++
		}
		key := strings.ToLower(s[ks:i])
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		val := ""
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				end := strings.IndexByte(s[i+1:], q)
				if end < 0 {
					return t, 0
				}
				val = s[i+1 : i+1+end]
				i += end + 2
			} else {
				vs := i
				for i < len(s) && !isSpace(s[i]) && s[i] != '>' {
					i++
				}
				val = s[vs:i]
			}
		}
		if key != "" {
			if _, dup := t.attrs[key]; !dup {
				t.attrs[key] = html.UnescapeString(val)
			}
		}
	}
	return t, 0
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == ':'
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }
