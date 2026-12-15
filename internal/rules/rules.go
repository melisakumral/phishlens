// Package rules holds the weighted rule catalogue: the built-in checks,
// the Turkish and English phrase groups and the domain and extension
// lists they use. Everything ships as embedded JSON and can be tuned or
// extended with a JSON file of the same shape.
package rules

import (
	_ "embed" // default rule set
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Categories of rules, matching the parts of a message.
const (
	Sender      = "sender"
	Links       = "links"
	Attachments = "attachments"
	Content     = "content"
)

// Rule is one weighted check implemented in code.
type Rule struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Weight      int    `json:"weight"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// PhraseGroup is a set of regular expressions over folded text (see
// Fold). A group adds its weight once, however many patterns match.
type PhraseGroup struct {
	ID       string   `json:"id"`
	Lang     string   `json:"lang"` // tr or en
	Kind     string   `json:"kind"` // lure, pressure, threat, credential, bec
	Topic    string   `json:"topic,omitempty"`
	Weight   int      `json:"weight"`
	Title    string   `json:"title"`
	Patterns []string `json:"patterns"`

	re []*regexp.Regexp
}

// Flag is a raised check: the rule and the reason in plain words.
type Flag struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// File is the JSON shape of a rule file. In an override file every field
// is optional: rules with a known id change its weight or text, phrase
// groups with a new id are added, lists are appended and Disable turns
// rules or phrase groups off.
type File struct {
	Version     int           `json:"version,omitempty"`
	Rules       []Rule        `json:"rules,omitempty"`
	Phrases     []PhraseGroup `json:"phrases,omitempty"`
	Disable     []string      `json:"disable,omitempty"`
	Shorteners  []string      `json:"shorteners,omitempty"`
	FreeMail    []string      `json:"freeMail,omitempty"`
	Protected   []string      `json:"protectedDomains,omitempty"`
	Executables []string      `json:"executableExtensions,omitempty"`
	Macro       []string      `json:"macroExtensions,omitempty"`
	Archives    []string      `json:"archiveExtensions,omitempty"`
	Documents   []string      `json:"documentExtensions,omitempty"`
}

// Set is a compiled, ready-to-use rule set.
type Set struct {
	rules    map[string]Rule
	order    []string
	phrases  []*PhraseGroup
	disabled map[string]bool
	lists    map[string]map[string]bool
	Sources  []string `json:"sources"`
}

//go:embed default.json
var defaultJSON []byte

// DefaultJSON returns the embedded default rule file.
func DefaultJSON() []byte { return append([]byte(nil), defaultJSON...) }

// Default returns the built-in rule set.
func Default() *Set {
	s, err := build(defaultJSON)
	if err != nil {
		panic(fmt.Sprintf("rules: embedded default set: %v", err)) // fixed at build time; covered by tests
	}
	s.Sources = []string{"built-in"}
	return s
}

// Load returns the default set extended with the rule files at paths.
func Load(paths ...string) (*Set, error) {
	s := Default()
	for _, p := range paths {
		if p == "" {
			continue
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the user names the rule file
		if err != nil {
			return nil, err
		}
		if err := s.MergeJSON(b); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		s.Sources = append(s.Sources, p)
	}
	return s, nil
}

func build(b []byte) (*Set, error) {
	s := &Set{rules: map[string]Rule{}, disabled: map[string]bool{}, lists: map[string]map[string]bool{}}
	var f File
	if err := strictUnmarshal(b, &f); err != nil {
		return nil, err
	}
	for _, r := range f.Rules {
		if r.ID == "" || r.Category == "" || r.Title == "" {
			return nil, fmt.Errorf("rule %q: id, category and title are required", r.ID)
		}
		if _, dup := s.rules[r.ID]; dup {
			return nil, fmt.Errorf("rule %q defined twice", r.ID)
		}
		if err := checkWeight(r.ID, r.Weight); err != nil {
			return nil, err
		}
		s.rules[r.ID] = r
		s.order = append(s.order, r.ID)
	}
	return s, s.apply(f, true)
}

// MergeJSON applies an override file.
func (s *Set) MergeJSON(b []byte) error {
	var f File
	if err := strictUnmarshal(b, &f); err != nil {
		return err
	}
	for _, r := range f.Rules {
		cur, ok := s.rules[r.ID]
		if !ok {
			return fmt.Errorf("rule %q is not a built-in check; add custom text checks under \"phrases\"", r.ID)
		}
		if r.Weight != 0 {
			if err := checkWeight(r.ID, r.Weight); err != nil {
				return err
			}
			cur.Weight = r.Weight
		}
		if r.Title != "" {
			cur.Title = r.Title
		}
		if r.Description != "" {
			cur.Description = r.Description
		}
		s.rules[r.ID] = cur
	}
	return s.apply(f, false)
}

func (s *Set) apply(f File, base bool) error {
	for _, g := range f.Phrases {
		if err := s.addPhrases(g, base); err != nil {
			return err
		}
	}
	for _, id := range f.Disable {
		if _, ok := s.rules[id]; !ok && s.phrase(id) == nil {
			return fmt.Errorf("disable: unknown rule %q", id)
		}
		s.disabled[id] = true
	}
	for name, vals := range map[string][]string{
		"shorteners": f.Shorteners, "freeMail": f.FreeMail, "protected": f.Protected,
		"executables": f.Executables, "macro": f.Macro, "archives": f.Archives, "documents": f.Documents,
	} {
		if s.lists[name] == nil {
			s.lists[name] = map[string]bool{}
		}
		for _, v := range vals {
			v = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "."))
			if v != "" {
				s.lists[name][v] = true
			}
		}
	}
	return nil
}

func (s *Set) addPhrases(g PhraseGroup, base bool) error {
	if g.ID == "" || g.Title == "" || len(g.Patterns) == 0 {
		return fmt.Errorf("phrase group %q: id, title and patterns are required", g.ID)
	}
	if err := checkWeight(g.ID, g.Weight); err != nil {
		return err
	}
	if _, clash := s.rules[g.ID]; clash {
		return fmt.Errorf("phrase group %q clashes with a built-in rule", g.ID)
	}
	if g.Kind == "" {
		g.Kind = "lure"
	}
	for _, p := range g.Patterns {
		if upperEscape.MatchString(p) {
			return fmt.Errorf("phrase group %q: pattern %q: text is folded to lower case, so uppercase escapes such as \\S cannot be used", g.ID, p)
		}
		re, err := regexp.Compile(Fold(p))
		if err != nil {
			return fmt.Errorf("phrase group %q: pattern %q: %w", g.ID, p, err)
		}
		g.re = append(g.re, re)
	}
	if old := s.phrase(g.ID); old != nil {
		if base {
			return fmt.Errorf("phrase group %q defined twice", g.ID)
		}
		*old = g // an override file replaces a group with the same id
		return nil
	}
	s.phrases = append(s.phrases, &g)
	return nil
}

func (s *Set) phrase(id string) *PhraseGroup {
	for _, g := range s.phrases {
		if g.ID == id {
			return g
		}
	}
	return nil
}

var upperEscape = regexp.MustCompile(`\\[A-Z]`)

func checkWeight(id string, w int) error {
	if w < 1 || w > 95 {
		return fmt.Errorf("%q: weight %d outside 1-95", id, w)
	}
	return nil
}

func strictUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("rule file: %w", err)
	}
	if dec.More() {
		return errors.New("rule file: trailing data after the JSON object")
	}
	return nil
}

// Rule returns an enabled rule by id.
func (s *Set) Rule(id string) (Rule, bool) {
	r, ok := s.rules[id]
	if !ok || s.disabled[id] {
		return Rule{}, false
	}
	return r, true
}

// Enabled reports whether a rule or phrase group is on.
func (s *Set) Enabled(id string) bool { return !s.disabled[id] }

// Rules lists every built-in rule in catalogue order, disabled ones included.
func (s *Set) Rules() []Rule {
	out := make([]Rule, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.rules[id])
	}
	return out
}

// Phrases lists the enabled phrase groups.
func (s *Set) Phrases() []*PhraseGroup {
	out := make([]*PhraseGroup, 0, len(s.phrases))
	for _, g := range s.phrases {
		if !s.disabled[g.ID] {
			out = append(out, g)
		}
	}
	return out
}

// Disabled lists the ids switched off by rule files, sorted.
func (s *Set) Disabled() []string {
	out := make([]string, 0, len(s.disabled))
	for id := range s.disabled {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// InList reports whether v (a domain or extension) is in a named list:
// shorteners, freeMail, protected, executables, macro, archives, documents.
// Domains also match their subdomains.
func (s *Set) InList(list, v string) bool {
	m := s.lists[list]
	v = strings.ToLower(strings.TrimPrefix(v, "."))
	for v != "" {
		if m[v] {
			return true
		}
		i := strings.IndexByte(v, '.')
		if i < 0 {
			return false
		}
		v = v[i+1:]
	}
	return false
}

// List returns a named list, sorted.
func (s *Set) List(list string) []string {
	out := make([]string, 0, len(s.lists[list]))
	for v := range s.lists[list] {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Match returns up to max distinct matches of the group in folded text.
func (g *PhraseGroup) Match(folded string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, re := range g.re {
		for _, m := range re.FindAllString(folded, -1) {
			m = strings.TrimSpace(m)
			if m == "" || seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, m)
			if len(out) == limit {
				return out
			}
		}
	}
	return out
}

var foldMap = strings.NewReplacer(
	"ç", "c", "ğ", "g", "ı", "i", "ö", "o", "ş", "s", "ü", "u",
	"â", "a", "î", "i", "û", "u", "i̇", "i", "’", "'", "‘", "'",
)

// Fold lowercases with Turkish rules and strips Turkish diacritics, so
// "HESABINIZ", "hesabınız" and "hesabiniz" all read "hesabiniz". English
// text folds the same way: dotless ı becomes i again.
func Fold(s string) string {
	s = strings.ToLowerSpecial(unicode.TurkishCase, s)
	s = foldMap.Replace(s)
	return strings.Join(strings.Fields(s), " ")
}
