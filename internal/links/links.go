// Package links inspects the links of a message without opening them:
// visible text against the real target, shorteners, raw IP hosts,
// punycode, mixed-alphabet (homoglyph) domains and look-alikes of
// protected domains. No DNS lookup or HTTP request is ever made.
package links

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/melisakumral/phishlens/internal/htmlscan"
	"github.com/melisakumral/phishlens/internal/rules"
)

// Link is one inspected link.
type Link struct {
	URL     string       `json:"url"`
	Text    string       `json:"text,omitempty"`
	Source  string       `json:"source"` // html, text, form, iframe, area
	Scheme  string       `json:"scheme"`
	Host    string       `json:"host,omitempty"`
	Unicode string       `json:"unicode,omitempty"` // host with punycode decoded, when different
	Domain  string       `json:"domain,omitempty"`  // registrable part of the host
	Flags   []rules.Flag `json:"flags"`
}

// Risky reports whether any check fired.
func (l Link) Risky() bool { return len(l.Flags) > 0 }

var (
	reTextURL = regexp.MustCompile(`(?i)\b(?:https?://|www\.)[^\s<>"'\]\[(){}]+`)
	reDomain  = regexp.MustCompile(`(?i)(?:https?://)?((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+[\p{L}]{2,24})\b`)
)

// Analyze inspects the anchors of the HTML body and the bare URLs of the
// plain-text body. Repeated links are reported once.
func Analyze(anchors []htmlscan.Anchor, text string, set *rules.Set) []Link {
	out := []Link{}
	seen := map[string]bool{}
	add := func(href, label, source string) {
		key := href + "\x00" + label
		if seen[key] {
			return
		}
		seen[key] = true
		if l, ok := Inspect(href, label, source, set); ok {
			out = append(out, l)
		}
	}
	for _, a := range anchors {
		src := a.Tag
		if src == "a" {
			src = "html"
		}
		add(a.Href, a.Text, src)
	}
	for _, m := range reTextURL.FindAllString(text, -1) {
		add(strings.TrimRight(m, ".,;:!?"), "", "text")
	}
	return out
}

// Inspect checks one link. It returns false for references that cannot
// leave the message (mailto, tel, cid and in-page anchors).
func Inspect(href, text, source string, set *rules.Set) (Link, bool) {
	href = strings.TrimSpace(href)
	l := Link{URL: href, Text: text, Source: source, Flags: []rules.Flag{}}
	low := strings.ToLower(href)
	switch {
	case href == "" || strings.HasPrefix(href, "#"):
		return l, false
	case strings.HasPrefix(low, "mailto:"), strings.HasPrefix(low, "tel:"), strings.HasPrefix(low, "cid:"), strings.HasPrefix(low, "sms:"):
		return l, false
	case strings.HasPrefix(low, "javascript:"), strings.HasPrefix(low, "vbscript:"), strings.HasPrefix(low, "data:"):
		l.Scheme = low[:strings.IndexByte(low, ':')]
		l.flag(set, "link.script_scheme", "the link is a %s: URL that runs or renders content inside the mail client", l.Scheme)
		return l, true
	}
	if strings.HasPrefix(low, "www.") {
		href = "http://" + href
	}
	u, err := url.Parse(href)
	if err != nil || u.Host == "" {
		return l, false // relative or unreadable: it leads nowhere outside the message
	}
	l.Scheme = strings.ToLower(u.Scheme)
	l.Host = strings.ToLower(u.Hostname())
	uni, puny := ToUnicode(l.Host)
	if uni != l.Host {
		l.Unicode = uni
	}
	l.Domain = Registrable(l.Host)

	if l.Scheme == "http" {
		l.flag(set, "link.insecure", "the link uses plain http")
	}
	if u.User != nil {
		l.flag(set, "link.userinfo", "%q before the @ is decoration; the link really opens %q", u.User.Username(), l.Host)
	}
	if isIPHost(l.Host) {
		l.flag(set, "link.ip_host", "the link opens the raw address %s instead of a name", l.Host)
	}
	if set.InList("shorteners", l.Host) {
		l.flag(set, "link.shortener", "%s is a URL shortener; the real destination is hidden", l.Host)
	}
	if puny {
		l.flag(set, "link.punycode", "%s is punycode for %q", l.Host, uni)
	}
	if label, scripts, ok := MixedScript(uni); ok {
		l.flag(set, "link.mixed_script", "the label %q mixes %s letters", label, strings.Join(scripts, " and "))
	}
	if why, ok := Lookalike(l.Host, set); ok {
		l.flag(set, "link.lookalike", "%s", why)
	}
	if shown := shownDomain(text); shown != "" && Registrable(shown) != l.Domain {
		what := "%q"
		if su, _ := ToUnicode(shown); Skeleton(su) == Skeleton(uni) {
			what = "the look-alike %q"
		}
		l.flag(set, "link.text_mismatch", "the text shows %q but the link opens "+what, shown, displayHost(l))
	}
	if source == "form" {
		l.Text = "(form submission)"
	}
	return l, true
}

func displayHost(l Link) string {
	if l.Unicode != "" {
		return l.Unicode
	}
	return l.Host
}

// shownDomain returns the domain the visible text of a link claims, if
// the text reads like an address.
func shownDomain(text string) string {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasPrefix(text, "(") {
		return ""
	}
	m := reDomain.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	d := strings.ToLower(m[1])
	// "Click.Here" style words are not domains: require a plausible TLD.
	tld := d[strings.LastIndexByte(d, '.')+1:]
	if len(tld) < 2 || strings.ContainsAny(tld, "0123456789") {
		return ""
	}
	if strings.Contains(text, "@") && !strings.Contains(strings.ToLower(text), "://") {
		return "" // an e-mail address in the text, not a link target
	}
	return d
}

// isIPHost recognises dotted, bracketed IPv6 and single-integer hosts
// such as http://3405803786/.
func isIPHost(h string) bool {
	h = strings.Trim(h, "[]")
	if net.ParseIP(h) != nil {
		return true
	}
	if h == "" {
		return false
	}
	if _, err := strconv.ParseUint(h, 0, 32); err == nil {
		return true
	}
	return false
}

func (l *Link) flag(set *rules.Set, id, format string, a ...any) {
	if _, ok := set.Rule(id); !ok {
		return
	}
	l.Flags = append(l.Flags, rules.Flag{Rule: id, Reason: fmt.Sprintf(format, a...)})
}
