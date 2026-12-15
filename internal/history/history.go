// Package history keeps a log of past verdicts, in memory and optionally
// in a JSON Lines file shared by the CLI and the dashboard. Only verdict
// metadata is stored, never message bodies or attachments.
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/melisakumral/phishlens/internal/engine"
)

// Entry is one past verdict.
type Entry struct {
	At       time.Time `json:"at"`
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Subject  string    `json:"subject"`
	From     string    `json:"from"`
	Score    int       `json:"score"`
	Level    string    `json:"level"`
	Findings int       `json:"findings"`
	Top      string    `json:"top,omitempty"`
	Source   string    `json:"source"` // cli, inbox, upload
}

// FromReport makes an entry from a report.
func FromReport(r *engine.Report, source string) Entry {
	e := Entry{
		At: r.AnalyzedAt, ID: r.ID, Name: r.Name, Subject: r.Subject, From: r.From.Email,
		Score: r.Score, Level: r.Level, Findings: len(r.Findings), Source: source,
	}
	if len(r.Findings) > 0 {
		e.Top = r.Findings[0].Title
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	return e
}

// Store holds entries, oldest first, up to a limit.
type Store struct {
	mu      sync.RWMutex
	path    string
	limit   int
	entries []Entry
}

// DefaultLimit is how many entries a store keeps in memory.
const DefaultLimit = 2000

// Open returns a store backed by path ("" keeps it in memory only),
// loading the entries already written there.
func Open(path string, limit int) (*Store, error) {
	if limit <= 0 {
		limit = DefaultLimit
	}
	s := &Store{path: path, limit: limit}
	if path == "" {
		return s, nil
	}
	f, err := os.Open(path) // #nosec G304 -- the user names the history file
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		s.push(e)
	}
	return s, sc.Err()
}

func (s *Store) push(e Entry) {
	s.entries = append(s.entries, e)
	if over := len(s.entries) - s.limit; over > 0 {
		s.entries = append([]Entry(nil), s.entries[over:]...)
	}
}

// Add records an entry and appends it to the backing file.
func (s *Store) Add(e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.push(e)
	if s.path == "" {
		return nil
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- user-chosen path
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// List returns the entries, newest first.
func (s *Store) List() []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		out[len(s.entries)-1-i] = e
	}
	return out
}

// Len returns the number of entries held.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}
