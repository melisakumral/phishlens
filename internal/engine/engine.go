// Package engine runs every check on a parsed message and turns the raised
// flags into a weighted, explained risk score from 0 to 100.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/melisakumral/phishlens/internal/attach"
	"github.com/melisakumral/phishlens/internal/content"
	"github.com/melisakumral/phishlens/internal/htmlscan"
	"github.com/melisakumral/phishlens/internal/links"
	"github.com/melisakumral/phishlens/internal/message"
	"github.com/melisakumral/phishlens/internal/rules"
)

// Layers of a message, outermost first, as the panel peels them.
const (
	LayerHeader      = "header"
	LayerBody        = "body"
	LayerLinks       = "links"
	LayerAttachments = "attachments"
)

// Finding is one rule that fired, with the reason in plain words.
type Finding struct {
	Rule     string   `json:"rule"`
	Category string   `json:"category"`
	Layer    string   `json:"layer"`
	Weight   int      `json:"weight"`
	Title    string   `json:"title"`
	Reason   string   `json:"reason"`
	Evidence []string `json:"evidence,omitempty"`
	Count    int      `json:"count"` // how many places raised it
}

// Layer is the score of one layer of the message.
type Layer struct {
	Name     string `json:"name"`
	Score    int    `json:"score"`
	Findings int    `json:"findings"`
}

// Report is the full verdict on one message.
type Report struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Subject     string               `json:"subject"`
	From        message.Address      `json:"from"`
	ReplyTo     []message.Address    `json:"replyTo,omitempty"`
	ReturnPath  string               `json:"returnPath,omitempty"`
	To          []message.Address    `json:"to,omitempty"`
	Date        time.Time            `json:"date"`
	MessageID   string               `json:"messageId,omitempty"`
	Size        int                  `json:"size"`
	Score       int                  `json:"score"`
	Level       string               `json:"level"`
	Summary     string               `json:"summary"`
	Findings    []Finding            `json:"findings"`
	Layers      []Layer              `json:"layers"`
	Received    []message.Hop        `json:"received"`
	Auth        []message.AuthResult `json:"auth"`
	Links       []links.Link         `json:"links"`
	Attachments []attach.Report      `json:"attachments"`
	Content     content.Result       `json:"content"`
	Parts       []message.Part       `json:"parts"`
	Headers     []message.Header     `json:"headers"`
	Preview     string               `json:"preview"`
	Forms       int                  `json:"forms"`
	Warnings    []string             `json:"warnings,omitempty"`
	AnalyzedAt  time.Time            `json:"analyzedAt"`
}

// Levels lists the verdict levels from harmless to worst, with the lowest
// score of each.
var Levels = []struct {
	Name string
	Min  int
}{
	{"clean", 0}, {"low", 15}, {"suspicious", 35}, {"dangerous", 60}, {"critical", 80},
}

// LevelOf names the level of a score.
func LevelOf(score int) string {
	name := Levels[0].Name
	for _, l := range Levels {
		if score >= l.Min {
			name = l.Name
		}
	}
	return name
}

// Combine merges weights as independent probabilities, so the score grows
// with every finding but never passes 100: 1 - (1-w1)(1-w2)...
func Combine(weights []int) int {
	keep := 1.0
	for _, w := range weights {
		keep *= 1 - float64(w)/100
	}
	return int(math.Round(100 * (1 - keep)))
}

// AnalyzeBytes parses raw message bytes and analyzes them.
func AnalyzeBytes(raw []byte, name string, set *rules.Set) (*Report, error) {
	m, err := message.Parse(strings.NewReader(string(raw)))
	if err != nil {
		return nil, err
	}
	r := Analyze(m, set)
	sum := sha256.Sum256(raw)
	r.ID = hex.EncodeToString(sum[:8])
	r.Name = name
	return r, nil
}

// Analyze runs every check on a parsed message.
func Analyze(m *message.Message, set *rules.Set) *Report {
	doc := htmlscan.Scan(m.HTML)
	body := m.Text
	if doc.Text != "" {
		body += "\n" + doc.Text
	}
	r := &Report{
		Subject: m.Subject, From: m.From, ReplyTo: m.ReplyTo, ReturnPath: m.ReturnPath, To: m.To,
		Date: m.Date, MessageID: m.MessageID, Size: m.Size, Received: m.Received, Auth: m.Auth,
		Parts: m.Parts, Headers: m.Headers, Forms: doc.Forms, Warnings: m.Warnings,
		Preview: preview(firstText(m.Text, doc.Text), 700), AnalyzedAt: time.Now().UTC(),
	}
	if r.Received == nil {
		r.Received = []message.Hop{}
	}
	c := collector{set: set, byRule: map[string]*Finding{}}
	checkSender(&c, m)
	r.Links = links.Analyze(doc.Anchors, m.Text, set)
	for _, l := range r.Links {
		for _, f := range l.Flags {
			c.add(f.Rule, f.Reason, l.URL)
		}
	}
	if doc.Forms > 0 {
		c.add("html.form", fmt.Sprintf("the HTML body contains %d form(s) that could collect what you type", doc.Forms), "")
	}
	r.Attachments = make([]attach.Report, 0, len(m.Attachments))
	for _, a := range m.Attachments {
		ar := attach.Inspect(a, set)
		r.Attachments = append(r.Attachments, ar)
		for _, f := range ar.Flags {
			c.add(f.Rule, f.Reason, a.Filename)
		}
	}
	r.Content = content.Scan(m.Subject, body, set)
	for _, mt := range r.Content.Matches {
		c.addPhrase(mt)
	}
	if r.Content.Combo() {
		c.add("content.lure_pressure", fmt.Sprintf("the %s pretext is paired with %s",
			strings.Join(r.Content.Topics, " / "), strings.Join(r.Content.Pressure, ", ")), "")
	}
	if doc.Hidden > 0 {
		c.add("html.hidden_text", fmt.Sprintf("%d element(s) are hidden from the reader", doc.Hidden), "")
	}
	r.Findings = c.sorted()
	r.score()
	return r
}

func (r *Report) score() {
	weights := make([]int, 0, len(r.Findings))
	per := map[string][]int{}
	for _, f := range r.Findings {
		weights = append(weights, f.Weight)
		per[f.Layer] = append(per[f.Layer], f.Weight)
	}
	r.Score = Combine(weights)
	r.Level = LevelOf(r.Score)
	r.Layers = r.Layers[:0]
	for _, name := range []string{LayerHeader, LayerBody, LayerLinks, LayerAttachments} {
		r.Layers = append(r.Layers, Layer{Name: name, Score: Combine(per[name]), Findings: len(per[name])})
	}
	r.Summary = Summary(r.Score, r.Level, r.Findings)
}

// Summary writes the one-line verdict: "85/100 critical, because ...".
func Summary(score int, level string, findings []Finding) string {
	if len(findings) == 0 {
		return fmt.Sprintf("%d/100 %s: no rule fired", score, level)
	}
	var reasons []string
	for i, f := range findings {
		if i == 3 {
			break
		}
		reasons = append(reasons, f.Reason)
	}
	s := fmt.Sprintf("%d/100 %s, because %s", score, level, strings.Join(reasons, "; "))
	if more := len(findings) - len(reasons); more > 0 {
		s += fmt.Sprintf("; and %d more finding(s)", more)
	}
	return s
}

// collector merges flags per rule so that a rule raised by ten links
// counts once, with the first reason and a count.
type collector struct {
	set    *rules.Set
	byRule map[string]*Finding
	order  []string
}

func layerOf(category string) string {
	switch category {
	case rules.Sender:
		return LayerHeader
	case rules.Links:
		return LayerLinks
	case rules.Attachments:
		return LayerAttachments
	}
	return LayerBody
}

func (c *collector) add(id, reason, evidence string) {
	rule, ok := c.set.Rule(id)
	if !ok {
		return
	}
	if f, seen := c.byRule[id]; seen {
		f.Count++
		if evidence != "" && len(f.Evidence) < 8 && !containsStr(f.Evidence, evidence) {
			f.Evidence = append(f.Evidence, evidence)
		}
		return
	}
	f := &Finding{Rule: id, Category: rule.Category, Layer: layerOf(rule.Category), Weight: rule.Weight, Title: rule.Title, Reason: reason, Count: 1}
	if evidence != "" {
		f.Evidence = []string{evidence}
	}
	c.byRule[id] = f
	c.order = append(c.order, id)
}

func (c *collector) addPhrase(m content.Match) {
	quoted := make([]string, len(m.Hits))
	for i, h := range m.Hits {
		quoted[i] = fmt.Sprintf("%q", h)
	}
	c.byRule[m.Group] = &Finding{
		Rule: m.Group, Category: rules.Content, Layer: LayerBody, Weight: m.Weight, Title: m.Title,
		Reason: "the text says " + strings.Join(quoted, ", "), Evidence: m.Hits, Count: len(m.Hits),
	}
	c.order = append(c.order, m.Group)
}

func (c *collector) sorted() []Finding {
	out := make([]Finding, 0, len(c.order))
	for _, id := range c.order {
		f := *c.byRule[id]
		if f.Count > 1 && f.Category != rules.Content {
			f.Reason += fmt.Sprintf(" (and %d more)", f.Count-1)
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Weight > out[j].Weight })
	return out
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func preview(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:n])) + "..."
}

func firstText(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
