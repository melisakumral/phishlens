package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	mailDir   = "../../testdata/mail"
	demoRules = "../../testdata/rules/demo.json"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsageAndVersion(t *testing.T) {
	code, out, _ := runCLI(t)
	for _, c := range []string{"analyze", "batch", "rules", "serve"} {
		if code != 0 || !strings.Contains(out, c) {
			t.Errorf("usage lacks %s: %s", c, out)
		}
	}
	if code, out, _ := runCLI(t, "version"); code != 0 || !strings.HasPrefix(out, "phishlens ") {
		t.Errorf("version: %d %s", code, out)
	}
	if code, _, errs := runCLI(t, "bogus"); code != 2 || !strings.Contains(errs, "unknown command") {
		t.Errorf("unknown command: %d %s", code, errs)
	}
	if code, _, _ := runCLI(t, "analyze", "-h"); code != 0 {
		t.Errorf("-h exit %d", code)
	}
}

func TestAnalyze(t *testing.T) {
	file := filepath.Join(mailDir, "03-edevlet-taklidi.eml")
	code, out, _ := runCLI(t, "analyze", file, "-rules", demoRules)
	if code != 0 || !strings.Contains(out, "CRITICAL") || !strings.Contains(out, "tr.edevlet") {
		t.Errorf("analyze: %d\n%s", code, out)
	}
	code, out, _ = runCLI(t, "analyze", "-format", "json", "-fail-on", "dangerous", file)
	if code != exitFail {
		t.Errorf("fail-on exit = %d", code)
	}
	var r struct {
		Score   int    `json:"score"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Score < 60 || !strings.Contains(r.Summary, "because") {
		t.Errorf("json: %v %+v", err, r)
	}
	if code, _, _ := runCLI(t, "analyze", "-fail-on", "low", filepath.Join(mailDir, "01-bulten-temiz.eml")); code != 0 {
		t.Errorf("clean message failed the gate: %d", code)
	}
	stdin = strings.NewReader("From: a@example.com\nSubject: hi\n\nhello\n")
	defer func() { stdin = os.Stdin }()
	if code, out, _ := runCLI(t, "analyze", "-format", "markdown", "-"); code != 0 || !strings.Contains(out, "`stdin`") {
		t.Errorf("stdin: %d %s", code, out)
	}
	for _, args := range [][]string{
		{"analyze"},
		{"analyze", "a.eml", "b.eml"},
		{"analyze", "-format", "xml", file},
		{"analyze", "-fail-on", "clean", file},
		{"analyze", "-rules", "missing.json", file},
		{"analyze", filepath.Join(mailDir, "nope.eml")},
	} {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("%v: exit %d, want 1", args, code)
		}
	}
}

func TestBatchAndHistory(t *testing.T) {
	hist := filepath.Join(t.TempDir(), "h.jsonl")
	code, out, _ := runCLI(t, "batch", mailDir, "-rules", demoRules, "-history", hist, "-fail-on", "critical")
	if code != exitFail || !strings.Contains(out, "8 messages") || !strings.Contains(out, "06-makrolu-ek.eml") {
		t.Errorf("batch: %d\n%s", code, out)
	}
	if b, err := os.ReadFile(hist); err != nil || strings.Count(string(b), "\n") != 8 {
		t.Errorf("history lines: %v", err)
	}
	_, out, _ = runCLI(t, "batch", "-min-score", "90", "-format", "markdown", "-rules", demoRules, mailDir)
	if strings.Contains(out, "01-bulten-temiz") || !strings.Contains(out, "| 97 | critical |") {
		t.Errorf("min-score markdown:\n%s", out)
	}
	if code, _, _ := runCLI(t, "batch"); code != 1 {
		t.Error("batch without folder accepted")
	}
	if code, _, errs := runCLI(t, "batch", t.TempDir()); code != 1 || !strings.Contains(errs, "no .eml") {
		t.Errorf("empty folder: %d %s", code, errs)
	}
}

func TestRulesCommand(t *testing.T) {
	code, out, _ := runCLI(t, "rules")
	if code != 0 || !strings.Contains(out, "tr.cargo") || !strings.Contains(out, "from built-in") {
		t.Errorf("rules: %d %s", code, out)
	}
	code, out, _ = runCLI(t, "rules", "-export")
	if code != 0 || !json.Valid([]byte(out)) {
		t.Errorf("export: %d", code)
	}
	if _, out, _ := runCLI(t, "rules", "-rules", demoRules, "-format", "json"); !strings.Contains(out, "local.invoice") {
		t.Error("custom phrase group not listed")
	}
	if code, _, _ := runCLI(t, "rules", "extra"); code != 1 {
		t.Error("positional argument accepted")
	}
}

func TestServe(t *testing.T) {
	if code, _, errs := runCLI(t, "serve", "-addr", "0.0.0.0:0", mailDir); code != 1 || !strings.Contains(errs, "allow-remote") {
		t.Errorf("remote bind: %d %s", code, errs)
	}
	if code, _, _ := runCLI(t, "serve", "a", "b"); code != 1 {
		t.Error("two inboxes accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	serveCtx = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	serveListening = func(a string) { addrc <- a }
	defer func() { serveListening = func(string) {} }()
	done := make(chan int, 1)
	var out bytes.Buffer
	go func() {
		done <- run([]string{"serve", mailDir, "-rules", demoRules, "-addr", "127.0.0.1:0", "-token", "t0k", "-log-level", "error"}, &out, io.Discard)
	}()
	addr := <-addrc
	resp, err := http.Get("http://" + addr + "/api/overview?token=t0k")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("overview status %d", resp.StatusCode)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("serve exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop")
	}
	if !strings.Contains(out.String(), "?token=t0k#/overview") {
		t.Errorf("url not printed: %s", out.String())
	}
}

func TestListFlag(t *testing.T) {
	var l listFlag
	_ = l.Set("a.json, b.json")
	_ = l.Set("c.json")
	if l.String() != "a.json,b.json,c.json" {
		t.Errorf("list = %q", l.String())
	}
}
