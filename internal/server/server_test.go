package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/phishlens/internal/history"
	"github.com/melisakumral/phishlens/internal/rules"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func copyCorpus(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "mail", n))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newTest(t *testing.T, inbox string) *Server {
	t.Helper()
	set, err := rules.Load(filepath.Join("..", "..", "testdata", "rules", "demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Addr: "127.0.0.1:0", Token: "secret", Inbox: inbox, Rules: set, Logger: quiet(), Poll: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func get(t *testing.T, h http.Handler, path string, v any) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set(TokenHeader, "secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if v != nil && rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	return rec.Code
}

func TestCheckBind(t *testing.T) {
	ok := []string{"127.0.0.1:7979", "[::1]:7979", "localhost:80"}
	for _, a := range ok {
		if err := CheckBind(a, false); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"0.0.0.0:7979", "192.0.2.4:80", ":7979", "nonsense"} {
		if err := CheckBind(a, false); err == nil {
			t.Errorf("%s accepted without -allow-remote", a)
		}
	}
	if err := CheckBind("0.0.0.0:7979", true); err != nil {
		t.Errorf("allow-remote: %v", err)
	}
	if _, err := New(Config{Addr: "0.0.0.0:1", Logger: quiet()}); err == nil {
		t.Error("New accepted a remote address")
	}
}

func TestTokenGuardAndHeaders(t *testing.T) {
	h := newTest(t, "").Handler()
	cases := []struct {
		method, path, header string
		want                 int
	}{
		{"GET", "/api/overview", "", 401},
		{"GET", "/api/overview", "wrong", 401},
		{"GET", "/api/overview", "secret", 200},
		{"GET", "/api/overview?token=secret", "", 200},
		{"POST", "/api/analyze?token=secret", "", 401}, // query token only for GET
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader("x"))
		if c.header != "" {
			req.Header.Set(TokenHeader, c.header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s %s (%q) = %d, want %d", c.method, c.path, c.header, rec.Code, c.want)
		}
		if rec.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("security headers missing on %s", c.path)
		}
	}
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "phishlens") {
		t.Errorf("index = %d", rec.Code)
	}
	if s := newTest(t, ""); len(s.Token()) != 6 {
		t.Errorf("token = %q", s.Token())
	}
	if tok, _ := NewToken(); len(tok) != 32 {
		t.Errorf("random token = %q", tok)
	}
}

func TestInboxAPI(t *testing.T) {
	dir := copyCorpus(t, "01-bulten-temiz.eml", "04-banka-taklidi.eml", "06-makrolu-ek.eml")
	if err := os.WriteFile(filepath.Join(dir, "broken.eml"), []byte("   "), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newTest(t, dir).Handler()
	var ov struct {
		Stats struct {
			Messages int `json:"messages"`
		} `json:"stats"`
		Messages []Summary `json:"messages"`
		Errors   []string  `json:"errors"`
		History  int       `json:"history"`
	}
	if get(t, h, "/api/overview", &ov) != 200 {
		t.Fatal("overview")
	}
	if ov.Stats.Messages != 3 || len(ov.Messages) != 3 || len(ov.Errors) != 1 || ov.History != 3 {
		t.Fatalf("overview = %+v", ov)
	}
	if ov.Messages[0].Name != "06-makrolu-ek.eml" || ov.Messages[2].Level != "clean" {
		t.Errorf("order = %s, %s", ov.Messages[0].Name, ov.Messages[2].Level)
	}
	var msg struct {
		Report struct {
			Name     string `json:"name"`
			Findings []any  `json:"findings"`
		} `json:"report"`
		Messages []Summary `json:"messages"`
	}
	if get(t, h, "/api/messages/top", &msg) != 200 || msg.Report.Name != "06-makrolu-ek.eml" || len(msg.Messages) != 3 {
		t.Errorf("top = %+v", msg.Report.Name)
	}
	if get(t, h, "/api/messages/"+ov.Messages[1].ID, &msg) != 200 || msg.Report.Name != "04-banka-taklidi.eml" {
		t.Errorf("by id = %s", msg.Report.Name)
	}
	if get(t, h, "/api/messages/nope", nil) != 404 {
		t.Error("unknown id")
	}
	var linksRows []LinkRow
	if get(t, h, "/api/links", &linksRows) != 200 || len(linksRows) == 0 || len(linksRows[0].Flags) == 0 {
		t.Errorf("links = %+v", linksRows)
	}
	var att []AttachmentRow
	if get(t, h, "/api/attachments", &att) != 200 || len(att) != 4 {
		t.Errorf("attachments = %d", len(att))
	}
	var hist []history.Entry
	if get(t, h, "/api/history", &hist) != 200 || len(hist) != 3 {
		t.Errorf("history = %d", len(hist))
	}
	var rl struct {
		Rules   []any               `json:"rules"`
		Phrases []any               `json:"phrases"`
		Lists   map[string][]string `json:"lists"`
	}
	if get(t, h, "/api/rules", &rl) != 200 || len(rl.Rules) < 40 || len(rl.Lists["protectedDomains"]) != 4 {
		t.Errorf("rules = %d %v", len(rl.Rules), rl.Lists["protectedDomains"])
	}
}

func TestUploadAndClear(t *testing.T) {
	s := newTest(t, "")
	h := s.Handler()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "mail", "02-kargo-oltalama.eml"))
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/analyze?name=../../kargo.eml", strings.NewReader(body))
		req.Header.Set(TokenHeader, "secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := post(string(raw))
	if rec.Code != 200 {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Report struct {
			Name  string `json:"name"`
			Score int    `json:"score"`
		} `json:"report"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Report.Name != "kargo.eml" || out.Report.Score < 80 {
		t.Errorf("upload report = %+v", out.Report)
	}
	if rec := post("   "); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("empty upload = %d", rec.Code)
	}
	s.cfg.MaxUpload = 10
	if rec := post(string(raw)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized upload = %d", rec.Code)
	}
	var list []Summary
	get(t, h, "/api/messages", &list)
	if len(list) != 1 || list[0].Source != "upload" {
		t.Fatalf("list = %+v", list)
	}
	req := httptest.NewRequest("DELETE", "/api/uploads", nil)
	req.Header.Set(TokenHeader, "secret")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if !strings.Contains(rr.Body.String(), `"removed":1`) {
		t.Errorf("clear = %s", rr.Body.String())
	}
}

func TestWatchAndEvents(t *testing.T) {
	dir := copyCorpus(t, "01-bulten-temiz.eml")
	s := newTest(t, dir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/api/events?token=secret", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	lines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	waitFor := func(substr string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("stream closed before %q", substr)
				}
				if strings.Contains(l, substr) {
					return
				}
			case <-deadline:
				t.Fatalf("no %q event", substr)
			}
		}
	}
	waitFor(`"reason":"hello"`)
	b, _ := os.ReadFile(filepath.Join("..", "..", "testdata", "mail", "07-homoglif-link.eml"))
	if err := os.WriteFile(filepath.Join(dir, "new.eml"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(`"reason":"inbox"`)
	var list []Summary
	get(t, s.Handler(), "/api/messages", &list)
	if len(list) != 2 {
		t.Errorf("after watch: %d messages", len(list))
	}
	if err := os.Remove(filepath.Join(dir, "new.eml")); err != nil {
		t.Fatal(err)
	}
	waitFor(`"reason":"inbox"`)
}

func TestMissingInbox(t *testing.T) {
	if _, err := New(Config{Addr: "127.0.0.1:0", Inbox: filepath.Join(t.TempDir(), "nope"), Logger: quiet()}); err == nil {
		t.Error("missing inbox accepted")
	}
	files, err := scanInbox(filepath.Join("..", "..", "testdata", "mail", "01-bulten-temiz.eml"))
	if err != nil || len(files) != 1 {
		t.Errorf("single file inbox: %v %v", files, err)
	}
}
