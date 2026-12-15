package engine

import "sort"

// RuleCount is how many messages raised a rule.
type RuleCount struct {
	Rule     string `json:"rule"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Count    int    `json:"count"`
}

// Stats summarises a batch of reports.
type Stats struct {
	Messages         int            `json:"messages"`
	AvgScore         int            `json:"avgScore"`
	MaxScore         int            `json:"maxScore"`
	Levels           map[string]int `json:"levels"`
	Langs            map[string]int `json:"langs"`
	Categories       map[string]int `json:"categories"`
	TopRules         []RuleCount    `json:"topRules"`
	Links            int            `json:"links"`
	RiskyLinks       int            `json:"riskyLinks"`
	Attachments      int            `json:"attachments"`
	RiskyAttachments int            `json:"riskyAttachments"`
}

// Aggregate builds batch statistics.
func Aggregate(reports []*Report) Stats {
	s := Stats{Levels: map[string]int{}, Langs: map[string]int{}, Categories: map[string]int{}, TopRules: []RuleCount{}}
	for _, l := range Levels {
		s.Levels[l.Name] = 0
	}
	counts := map[string]*RuleCount{}
	total := 0
	for _, r := range reports {
		s.Messages++
		total += r.Score
		s.MaxScore = max(s.MaxScore, r.Score)
		s.Levels[r.Level]++
		s.Langs[r.Content.Lang]++
		s.Links += len(r.Links)
		for _, l := range r.Links {
			if l.Risky() {
				s.RiskyLinks++
			}
		}
		s.Attachments += len(r.Attachments)
		for _, a := range r.Attachments {
			if a.Risky() {
				s.RiskyAttachments++
			}
		}
		for _, f := range r.Findings {
			s.Categories[f.Category]++
			rc := counts[f.Rule]
			if rc == nil {
				rc = &RuleCount{Rule: f.Rule, Title: f.Title, Category: f.Category}
				counts[f.Rule] = rc
			}
			rc.Count++
		}
	}
	if s.Messages > 0 {
		s.AvgScore = (total + s.Messages/2) / s.Messages
	}
	for _, rc := range counts {
		s.TopRules = append(s.TopRules, *rc)
	}
	sort.Slice(s.TopRules, func(i, j int) bool {
		if s.TopRules[i].Count != s.TopRules[j].Count {
			return s.TopRules[i].Count > s.TopRules[j].Count
		}
		return s.TopRules[i].Rule < s.TopRules[j].Rule
	})
	return s
}
