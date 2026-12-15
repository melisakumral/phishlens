package history

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/message"
)

func entry(name string, score int) Entry {
	return Entry{At: time.Date(2026, 12, 15, 9, 0, score, 0, time.UTC), Name: name, Score: score, Level: engine.LevelOf(score), Source: "cli"}
}

func TestMemoryStoreOrderAndLimit(t *testing.T) {
	s, err := Open("", 3)
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range []string{"a", "b", "c", "d"} {
		if err := s.Add(entry(n, i*10)); err != nil {
			t.Fatal(err)
		}
	}
	got := s.List()
	if s.Len() != 3 || got[0].Name != "d" || got[2].Name != "b" {
		t.Errorf("list = %+v", got)
	}
}

func TestFileRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history.jsonl")
	s, err := Open(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add(entry("x.eml", 91)); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(entry("y.eml", 3)); err != nil {
		t.Fatal(err)
	}
	again, err := Open(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if again.Len() != 2 || again.List()[0].Name != "y.eml" || again.List()[1].Level != "critical" {
		t.Errorf("reloaded = %+v", again.List())
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Size() == 0 {
		t.Fatalf("file: %v", err)
	}
}

func TestCorruptFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(p, []byte("{\"name\":\"ok\"}\n\nnot json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p, 0); err == nil || !strings.Contains(err.Error(), ":3:") {
		t.Errorf("err = %v", err)
	}
}

func TestFromReport(t *testing.T) {
	r := &engine.Report{ID: "abc", Name: "m.eml", Subject: "s", From: message.Address{Email: "a@example.com"}, Score: 70, Level: "dangerous",
		Findings: []engine.Finding{{Title: "DMARC failed"}, {Title: "other"}}}
	e := FromReport(r, "upload")
	if e.Top != "DMARC failed" || e.Findings != 2 || e.From != "a@example.com" || e.Source != "upload" || e.At.IsZero() {
		t.Errorf("entry = %+v", e)
	}
}
