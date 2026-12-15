package server

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/melisakumral/phishlens/internal/attach"
	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/links"
)

// Summary is the list view of one message.
type Summary struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Source      string         `json:"source"` // inbox or upload
	Subject     string         `json:"subject"`
	From        string         `json:"from"`
	FromName    string         `json:"fromName,omitempty"`
	Date        time.Time      `json:"date"`
	Score       int            `json:"score"`
	Level       string         `json:"level"`
	Findings    int            `json:"findings"`
	Top         string         `json:"top,omitempty"`
	Lang        string         `json:"lang"`
	Links       int            `json:"links"`
	RiskyLinks  int            `json:"riskyLinks"`
	Attachments int            `json:"attachments"`
	Layers      []engine.Layer `json:"layers"`
}

func summarize(r *engine.Report, source string) Summary {
	s := Summary{
		ID: r.ID, Name: r.Name, Source: source, Subject: r.Subject, From: r.From.Email, FromName: r.From.Name,
		Date: r.Date, Score: r.Score, Level: r.Level, Findings: len(r.Findings), Lang: r.Content.Lang,
		Links: len(r.Links), Attachments: len(r.Attachments), Layers: r.Layers,
	}
	if len(r.Findings) > 0 {
		s.Top = r.Findings[0].Title
	}
	for _, l := range r.Links {
		if l.Risky() {
			s.RiskyLinks++
		}
	}
	return s
}

// LinkRow is a link with the message it came from.
type LinkRow struct {
	links.Link
	MessageID string `json:"messageId"`
	Message   string `json:"message"`
	Score     int    `json:"messageScore"`
}

// AttachmentRow is an attachment with the message it came from.
type AttachmentRow struct {
	attach.Report
	MessageID string `json:"messageId"`
	Message   string `json:"message"`
}

// entry is a stored verdict.
type entry struct {
	report *engine.Report
	source string
	stamp  string
}

// scanInbox lists the .eml files under root (a file or a directory, two
// levels deep) with a change stamp for each.
func scanInbox(root string) (map[string]string, error) {
	out := map[string]string{}
	if root == "" {
		return out, nil
	}
	fi, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	stamp := func(fi fs.FileInfo) string { return fmt.Sprint(fi.ModTime().UnixNano(), fi.Size()) }
	if !fi.IsDir() {
		out[root] = stamp(fi)
		return out, nil
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			if p != root && strings.Count(filepath.ToSlash(strings.TrimPrefix(p, root)), "/") > 2 {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(filepath.Ext(p), ".eml") {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			out[p] = stamp(info)
		}
		return nil
	})
	return out, err
}

// sortSummaries orders by score, highest first, then by name.
func sortSummaries(list []Summary) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Score != list[j].Score {
			return list[i].Score > list[j].Score
		}
		return list[i].Name < list[j].Name
	})
}
