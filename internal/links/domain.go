package links

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/melisakumral/phishlens/internal/rules"
)

// secondLevel lists labels that sit under a country code as a public
// suffix (example.com.tr, example.co.uk). It approximates the public
// suffix list without shipping it.
var secondLevel = map[string]bool{
	"com": true, "net": true, "org": true, "gov": true, "edu": true, "co": true, "ac": true,
	"gen": true, "bel": true, "k12": true, "web": true, "info": true, "biz": true, "av": true,
	"tv": true, "pol": true, "tsk": true, "dr": true, "bbs": true, "name": true, "tel": true, "ne": true, "or": true,
}

// Registrable returns the registrable part of a host name, e.g.
// "login.example.com" -> "example.com", "a.example.com.tr" -> "example.com.tr".
func Registrable(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	labels := strings.Split(host, ".")
	n := len(labels)
	if n <= 2 {
		return host
	}
	if len(labels[n-1]) == 2 && secondLevel[labels[n-2]] {
		return strings.Join(labels[n-3:], ".")
	}
	return strings.Join(labels[n-2:], ".")
}

// scriptOf names the alphabet of a letter; digits, hyphens and other
// neutral characters return "".
func scriptOf(r rune) string {
	switch {
	case r < 0x80:
		if unicode.IsLetter(r) {
			return "Latin"
		}
		return ""
	case unicode.Is(unicode.Latin, r):
		return "Latin"
	case unicode.Is(unicode.Cyrillic, r):
		return "Cyrillic"
	case unicode.Is(unicode.Greek, r):
		return "Greek"
	case unicode.Is(unicode.Armenian, r):
		return "Armenian"
	case unicode.IsLetter(r):
		return "Other"
	}
	return ""
}

// MixedScript returns the first label of host whose letters come from
// more than one alphabet, with the alphabets found.
func MixedScript(host string) (label string, scripts []string, ok bool) {
	for _, l := range strings.Split(host, ".") {
		seen := map[string]bool{}
		var order []string
		for _, r := range l {
			if s := scriptOf(r); s != "" && !seen[s] {
				seen[s] = true
				order = append(order, s)
			}
		}
		if len(order) > 1 {
			return l, order, true
		}
	}
	return "", nil, false
}

// confusables maps letters that render like ASCII to that ASCII letter.
var confusables = map[rune]string{
	// Cyrillic
	'а': "a", 'в': "b", 'е': "e", 'ё': "e", 'к': "k", 'м': "m", 'н': "h", 'о': "o", 'р': "p", 'с': "c",
	'т': "t", 'у': "y", 'х': "x", 'і': "i", 'ї': "i", 'ј': "j", 'ѕ': "s", 'ԁ': "d", 'һ': "h", 'ӏ': "l",
	'ԛ': "q", 'ԝ': "w", 'ь': "b", 'п': "n", 'г': "r",
	// Greek
	'α': "a", 'β': "b", 'ε': "e", 'η': "n", 'ι': "i", 'κ': "k", 'ν': "v", 'ο': "o", 'ρ': "p", 'τ': "t",
	'υ': "u", 'χ': "x", 'ω': "w", 'μ': "u",
	// Latin look-alikes and digits
	'ı': "i", 'ɡ': "g", 'ł': "l", 'ŀ': "l", 'ɩ': "i", 'ǀ': "l", '0': "o", '1': "l", 'ß': "b",
}

// Skeleton maps confusable letters and digit tricks to plain ASCII so
// that look-alikes compare equal: "bаnk" with a Cyrillic а, "examp1e"
// and "exarnple" all share a skeleton with their Latin originals.
func Skeleton(host string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(host) {
		if s, ok := confusables[r]; ok {
			b.WriteString(s)
			continue
		}
		b.WriteRune(r)
	}
	s := b.String()
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "vv", "w")
	return s
}

// Lookalike reports whether host imitates one of the protected domains of
// the rule set without being it or a subdomain of it.
func Lookalike(host string, set *rules.Set) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	uni, _ := ToUnicode(host)
	if set.InList("protected", host) {
		return "", false
	}
	sk := Skeleton(uni)
	for _, p := range set.List("protected") {
		psk := Skeleton(p)
		switch {
		case sk == psk || strings.HasSuffix(sk, "."+psk):
			return fmt.Sprintf("%q reads as the protected domain %q once look-alike letters are mapped", uni, p), true
		case strings.HasPrefix(host, p+"."):
			return fmt.Sprintf("%q starts with the protected domain %q but belongs to %q", host, p, Registrable(host)), true
		case Registrable(sk) != Registrable(psk) && editDistance(Registrable(sk), Registrable(psk)) == 1 && len(Registrable(psk)) >= 6:
			return fmt.Sprintf("%q is one letter away from the protected domain %q", Registrable(uni), Registrable(p)), true
		}
	}
	return "", false
}

// editDistance is the Levenshtein distance between two short strings.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}
