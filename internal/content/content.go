// Package content reads the words of a message for social-engineering
// patterns: urgency, threats, requests for credentials, executive fraud
// and the familiar Turkish and English pretexts (parcel, e-Devlet, bank,
// tax refund, prize).
package content

import (
	"strings"
	"unicode"

	"github.com/melisakumral/phishlens/internal/rules"
)

// Match is one phrase group that fired.
type Match struct {
	Group  string   `json:"group"`
	Lang   string   `json:"lang"`
	Kind   string   `json:"kind"`
	Topic  string   `json:"topic,omitempty"`
	Weight int      `json:"weight"`
	Title  string   `json:"title"`
	Hits   []string `json:"hits"`
}

// Result is the content verdict for one message.
type Result struct {
	Lang    string   `json:"lang"` // tr, en, mixed or unknown
	Words   int      `json:"words"`
	Matches []Match  `json:"matches"`
	Topics  []string `json:"topics,omitempty"`
	// Pressure lists the kinds of pressure found: pressure, threat,
	// credential, bec.
	Pressure []string `json:"pressure,omitempty"`
}

// Combo reports a familiar pretext used together with pressure or a
// request for credentials: the core shape of a phishing mail.
func (r Result) Combo() bool { return len(r.Topics) > 0 && len(r.Pressure) > 0 }

// Scan matches every enabled phrase group against the subject and body.
func Scan(subject, body string, set *rules.Set) Result {
	all := subject + "\n" + body
	folded := rules.Fold(all)
	res := Result{Lang: Language(all), Words: len(strings.Fields(all)), Matches: []Match{}}
	topics, pressure := map[string]bool{}, map[string]bool{}
	for _, g := range set.Phrases() {
		hits := g.Match(folded, 4)
		if len(hits) == 0 {
			continue
		}
		res.Matches = append(res.Matches, Match{
			Group: g.ID, Lang: g.Lang, Kind: g.Kind, Topic: g.Topic,
			Weight: g.Weight, Title: g.Title, Hits: hits,
		})
		switch g.Kind {
		case "lure":
			topic := g.Topic
			if topic == "" {
				topic = g.ID
			}
			if !topics[topic] {
				topics[topic] = true
				res.Topics = append(res.Topics, topic)
			}
		default:
			if !pressure[g.Kind] {
				pressure[g.Kind] = true
				res.Pressure = append(res.Pressure, g.Kind)
			}
		}
	}
	return res
}

var (
	trWords = map[string]bool{
		"ve": true, "bir": true, "bu": true, "icin": true, "ile": true, "da": true, "de": true,
		"olan": true, "olarak": true, "lutfen": true, "sayin": true, "hesabiniz": true, "degil": true,
		"gibi": true, "daha": true, "ya": true, "mi": true, "size": true, "tarafindan": true,
	}
	enWords = map[string]bool{
		"the": true, "and": true, "your": true, "you": true, "to": true, "of": true, "for": true,
		"is": true, "this": true, "please": true, "with": true, "are": true, "we": true, "dear": true,
	}
)

// Language guesses tr, en, mixed or unknown from Turkish letters and
// common short words.
func Language(s string) string {
	tr, en := 0, 0
	for _, r := range s {
		switch r {
		case 'ç', 'ğ', 'ı', 'ö', 'ş', 'ü', 'Ç', 'Ğ', 'İ', 'Ö', 'Ş', 'Ü':
			tr++
		}
	}
	for _, w := range strings.FieldsFunc(rules.Fold(s), func(r rune) bool { return !unicode.IsLetter(r) }) {
		if trWords[w] {
			tr += 2
		}
		if enWords[w] {
			en += 2
		}
	}
	switch {
	case tr == 0 && en == 0:
		return "unknown"
	case tr > 0 && en > 0 && min(tr, en)*3 >= max(tr, en):
		return "mixed"
	case tr > en:
		return "tr"
	}
	return "en"
}
