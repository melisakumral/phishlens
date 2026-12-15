// Package report writes analysis results as aligned text tables, JSON or
// Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/rules"
)

// Format is an output format.
type Format string

// Supported formats.
const (
	Table    Format = "table"
	JSON     Format = "json"
	Markdown Format = "markdown"
)

// ParseFormat accepts table, json, markdown (or md).
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "table", "text":
		return Table, nil
	case "json":
		return JSON, nil
	case "markdown", "md":
		return Markdown, nil
	}
	return "", fmt.Errorf("unknown format %q (want table, json or markdown)", s)
}

// errWriter remembers the first write error so the writers stay linear.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, a ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, a...)
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newTab(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0) }

// md escapes the characters that break a Markdown table cell.
func md(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "<", "&lt;")
	return s
}

// oneLine keeps table cells on one line and bounded in width.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-3]) + "..."
	}
	return s
}

// meter draws the score as a ten-cell bar for terminals.
func meter(score int) string {
	n := (score + 5) / 10
	return "[" + strings.Repeat("#", n) + strings.Repeat(".", 10-n) + "]"
}

// WriteReport writes the verdict on one message.
func WriteReport(w io.Writer, f Format, r *engine.Report) error {
	switch f {
	case JSON:
		return writeJSON(w, r)
	case Markdown:
		return reportMarkdown(w, r)
	}
	return reportTable(w, r)
}

func reportTable(w io.Writer, r *engine.Report) error {
	e := &errWriter{w: w}
	e.printf("%s  %s\n", r.Name, r.Subject)
	e.printf("From:  %s\n", r.From)
	if len(r.ReplyTo) > 0 {
		e.printf("Reply: %s\n", r.ReplyTo[0])
	}
	e.printf("Risk:  %d/100 %s %s\n\n", r.Score, meter(r.Score), strings.ToUpper(r.Level))
	if len(r.Findings) == 0 {
		e.printf("No rule fired.\n")
		return e.err
	}
	tw := newTab(e.w)
	e.w = tw
	e.printf("WEIGHT\tLAYER\tRULE\tREASON\n")
	for _, x := range r.Findings {
		e.printf("%d\t%s\t%s\t%s\n", x.Weight, x.Layer, x.Rule, oneLine(x.Reason, 110))
	}
	if e.err == nil {
		e.err = tw.Flush()
	}
	e.w = w
	if l, a := countRisky(r); l+a > 0 {
		e.printf("\n%d of %d links and %d of %d attachments raised a flag.\n", l, len(r.Links), a, len(r.Attachments))
	}
	return e.err
}

func countRisky(r *engine.Report) (links, attachments int) {
	l, a := 0, 0
	for _, x := range r.Links {
		if x.Risky() {
			l++
		}
	}
	for _, x := range r.Attachments {
		if x.Risky() {
			a++
		}
	}
	return l, a
}

func reportMarkdown(w io.Writer, r *engine.Report) error {
	e := &errWriter{w: w}
	e.printf("## %s\n\n", md(r.Subject))
	e.printf("- File: `%s`\n- From: %s\n- Risk: **%d/100 %s**\n\n", r.Name, md(r.From.String()), r.Score, r.Level)
	e.printf("%s\n\n", md(r.Summary))
	if len(r.Findings) > 0 {
		e.printf("| Weight | Layer | Rule | Reason |\n|---:|---|---|---|\n")
		for _, x := range r.Findings {
			e.printf("| %d | %s | `%s` | %s |\n", x.Weight, x.Layer, x.Rule, md(x.Reason))
		}
		e.printf("\n")
	}
	if len(r.Links) > 0 {
		e.printf("### Links\n\n| Text | Opens | Flags |\n|---|---|---|\n")
		for _, l := range r.Links {
			e.printf("| %s | `%s` | %d |\n", md(oneLine(l.Text, 60)), md(l.URL), len(l.Flags))
		}
		e.printf("\n")
	}
	if len(r.Attachments) > 0 {
		e.printf("### Attachments\n\n| Name | Content | SHA-256 | Flags |\n|---|---|---|---|\n")
		for _, a := range r.Attachments {
			e.printf("| `%s` | %s | `%s` | %d |\n", md(a.Filename), md(a.Kind), a.SHA256[:16], len(a.Flags))
		}
		e.printf("\n")
	}
	return e.err
}

// Batch is the JSON shape of a batch run.
type Batch struct {
	Stats    engine.Stats     `json:"stats"`
	Messages []*engine.Report `json:"messages"`
	Errors   []string         `json:"errors,omitempty"`
}

// WriteBatch writes one line per message plus totals.
func WriteBatch(w io.Writer, f Format, b Batch) error {
	switch f {
	case JSON:
		return writeJSON(w, b)
	case Markdown:
		return batchMarkdown(w, b)
	}
	return batchTable(w, b)
}

func topReason(r *engine.Report) string {
	if len(r.Findings) == 0 {
		return "-"
	}
	return r.Findings[0].Title
}

func batchTable(w io.Writer, b Batch) error {
	e := &errWriter{w: w}
	tw := newTab(w)
	e.w = tw
	e.printf("SCORE\tLEVEL\tFINDINGS\tFILE\tSUBJECT\tTOP FINDING\n")
	for _, r := range b.Messages {
		e.printf("%d\t%s\t%d\t%s\t%s\t%s\n", r.Score, r.Level, len(r.Findings), r.Name, oneLine(r.Subject, 48), topReason(r))
	}
	if e.err == nil {
		e.err = tw.Flush()
	}
	e.w = w
	s := b.Stats
	e.printf("\n%d messages, average score %d, highest %d.", s.Messages, s.AvgScore, s.MaxScore)
	for i := len(engine.Levels) - 1; i >= 0; i-- {
		name := engine.Levels[i].Name
		if s.Levels[name] > 0 {
			e.printf(" %s: %d.", name, s.Levels[name])
		}
	}
	e.printf("\n")
	for _, msg := range b.Errors {
		e.printf("error: %s\n", msg)
	}
	return e.err
}

func batchMarkdown(w io.Writer, b Batch) error {
	e := &errWriter{w: w}
	s := b.Stats
	e.printf("# phishlens batch report\n\n%d messages, average score %d, highest %d.\n\n", s.Messages, s.AvgScore, s.MaxScore)
	e.printf("| Score | Level | File | Subject | Top finding |\n|---:|---|---|---|---|\n")
	for _, r := range b.Messages {
		e.printf("| %d | %s | `%s` | %s | %s |\n", r.Score, r.Level, md(r.Name), md(r.Subject), md(topReason(r)))
	}
	if len(s.TopRules) > 0 {
		e.printf("\n## Most frequent rules\n\n| Rule | Messages |\n|---|---:|\n")
		for i, rc := range s.TopRules {
			if i == 10 {
				break
			}
			e.printf("| `%s` %s | %d |\n", rc.Rule, md(rc.Title), rc.Count)
		}
	}
	for _, msg := range b.Errors {
		e.printf("\n> error: %s\n", md(msg))
	}
	return e.err
}

// RuleRow is one line of the rules listing.
type RuleRow struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // check or phrases
	Category string `json:"category"`
	Lang     string `json:"lang,omitempty"`
	Weight   int    `json:"weight"`
	Enabled  bool   `json:"enabled"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// RuleRows flattens a rule set for listing.
func RuleRows(s *rules.Set) []RuleRow {
	var out []RuleRow
	for _, r := range s.Rules() {
		out = append(out, RuleRow{ID: r.ID, Kind: "check", Category: r.Category, Weight: r.Weight, Enabled: s.Enabled(r.ID), Title: r.Title, Detail: r.Description})
	}
	for _, g := range s.Phrases() {
		out = append(out, RuleRow{ID: g.ID, Kind: "phrases", Category: rules.Content, Lang: g.Lang, Weight: g.Weight, Enabled: true, Title: g.Title,
			Detail: fmt.Sprintf("%d patterns (%s)", len(g.Patterns), g.Kind)})
	}
	return out
}

// WriteRules lists the rule catalogue.
func WriteRules(w io.Writer, f Format, s *rules.Set) error {
	rows := RuleRows(s)
	switch f {
	case JSON:
		return writeJSON(w, struct {
			Sources []string  `json:"sources"`
			Rules   []RuleRow `json:"rules"`
		}{s.Sources, rows})
	case Markdown:
		e := &errWriter{w: w}
		e.printf("| Rule | Category | Weight | Title |\n|---|---|---:|---|\n")
		for _, r := range rows {
			title := md(r.Title)
			if !r.Enabled {
				title += " (disabled)"
			}
			e.printf("| `%s` | %s | %d | %s |\n", r.ID, r.Category, r.Weight, title)
		}
		return e.err
	}
	e := &errWriter{w: w}
	tw := newTab(w)
	e.w = tw
	e.printf("RULE\tCATEGORY\tLANG\tWEIGHT\tTITLE\n")
	for _, r := range rows {
		lang, title := r.Lang, r.Title
		if lang == "" {
			lang = "-"
		}
		if !r.Enabled {
			title += " (disabled)"
		}
		e.printf("%s\t%s\t%s\t%d\t%s\n", r.ID, r.Category, lang, r.Weight, title)
	}
	if e.err == nil {
		e.err = tw.Flush()
	}
	e.w = w
	e.printf("\n%d rules from %s.\n", len(rows), strings.Join(s.Sources, ", "))
	return e.err
}
