// Package server hosts the phishlens dashboard: the embedded UI, a JSON
// API and a server-sent event stream, behind a token guard. It analyzes
// files from a local inbox folder and uploads from the dashboard; it
// never fetches links or runs attachments.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/history"
	"github.com/melisakumral/phishlens/internal/report"
	"github.com/melisakumral/phishlens/internal/rules"
)

// TokenHeader carries the access token on API requests.
const TokenHeader = "X-Phishlens-Token" // #nosec G101 -- a header name, not a secret

// Config configures a Server.
type Config struct {
	Addr        string
	Token       string // random when empty
	AllowRemote bool
	Inbox       string // .eml file or folder to analyze and watch; may be empty
	Rules       *rules.Set
	History     *history.Store
	Poll        time.Duration // inbox poll interval (default 2s)
	MaxUpload   int64         // largest accepted upload (default 10 MiB)
	Logger      *slog.Logger
}

// Server is the dashboard server.
type Server struct {
	cfg Config

	mu      sync.RWMutex
	byID    map[string]*entry
	byPath  map[string]string // inbox path -> id
	errors  map[string]string // inbox path -> parse error
	version int
	subs    map[chan string]struct{}
}

// New validates the configuration and analyzes the inbox once.
func New(cfg Config) (*Server, error) {
	if err := CheckBind(cfg.Addr, cfg.AllowRemote); err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		t, err := NewToken()
		if err != nil {
			return nil, err
		}
		cfg.Token = t
	}
	if cfg.Rules == nil {
		cfg.Rules = rules.Default()
	}
	if cfg.History == nil {
		cfg.History, _ = history.Open("", 0)
	}
	if cfg.Poll <= 0 {
		cfg.Poll = 2 * time.Second
	}
	if cfg.MaxUpload <= 0 {
		cfg.MaxUpload = 10 << 20
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	s := &Server{
		cfg: cfg, byID: map[string]*entry{}, byPath: map[string]string{},
		errors: map[string]string{}, subs: map[chan string]struct{}{},
	}
	if cfg.Inbox != "" {
		if _, err := os.Stat(cfg.Inbox); err != nil {
			return nil, fmt.Errorf("inbox: %w", err)
		}
	}
	s.sync()
	return s, nil
}

// Token returns the access token.
func (s *Server) Token() string { return s.cfg.Token }

// NewToken returns a random 128-bit hex token.
func NewToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CheckBind refuses non-loopback listen addresses unless allowRemote is set.
func CheckBind(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote || host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: the dashboard binds to loopback only; pass -allow-remote to expose it", addr)
	}
	return nil
}

// sync re-reads the inbox, analyzing new and changed files and dropping
// removed ones. It reports whether anything changed.
func (s *Server) sync() bool {
	files, err := scanInbox(s.cfg.Inbox)
	if err != nil {
		s.cfg.Logger.Warn("inbox scan failed", "err", err)
		return false
	}
	changed := false
	s.mu.Lock()
	for p, id := range s.byPath {
		if _, ok := files[p]; !ok {
			delete(s.byPath, p)
			delete(s.byID, id)
			changed = true
		}
	}
	for p := range s.errors {
		if _, ok := files[p]; !ok {
			delete(s.errors, p)
			changed = true
		}
	}
	type job struct{ path, stamp string }
	var todo []job
	for p, st := range files {
		if id, ok := s.byPath[p]; ok && s.byID[id] != nil && s.byID[id].stamp == st {
			continue
		}
		todo = append(todo, job{p, st})
	}
	s.mu.Unlock()

	sort.Slice(todo, func(i, j int) bool { return todo[i].path < todo[j].path })
	for _, j := range todo {
		raw, err := os.ReadFile(j.path)
		var r *engine.Report
		if err == nil {
			r, err = engine.AnalyzeBytes(raw, filepath.Base(j.path), s.cfg.Rules)
		}
		s.mu.Lock()
		if old, ok := s.byPath[j.path]; ok {
			delete(s.byID, old)
		}
		if err != nil {
			s.errors[j.path] = err.Error()
			delete(s.byPath, j.path)
		} else {
			delete(s.errors, j.path)
			s.byPath[j.path] = r.ID
			s.byID[r.ID] = &entry{report: r, source: "inbox", stamp: j.stamp}
		}
		s.mu.Unlock()
		changed = true
		if err != nil {
			s.cfg.Logger.Warn("message rejected", "file", j.path, "err", err)
			continue
		}
		if herr := s.cfg.History.Add(history.FromReport(r, "inbox")); herr != nil {
			s.cfg.Logger.Warn("history write failed", "err", herr)
		}
		s.cfg.Logger.Info("analyzed", "file", filepath.Base(j.path), "score", r.Score, "level", r.Level)
	}
	if changed {
		s.bump("inbox")
	}
	return changed
}

func (s *Server) bump(reason string) {
	s.mu.Lock()
	s.version++
	v := s.version
	s.mu.Unlock()
	s.broadcast(fmt.Sprintf("event: state\ndata: {\"version\":%d,\"reason\":%q}\n\n", v, reason))
}

func (s *Server) broadcast(msg string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- msg:
		default: // a slow client misses an event and catches up on the next
		}
	}
}

// reports returns the stored reports with their sources.
func (s *Server) reports() []*entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*entry, 0, len(s.byID))
	for _, e := range s.byID {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].report.Score != out[j].report.Score {
			return out[i].report.Score > out[j].report.Score
		}
		return out[i].report.Name < out[j].report.Name
	})
	return out
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		panic(err) // the embedded tree is fixed at build time
	}
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	api := map[string]http.HandlerFunc{
		"GET /api/overview":      s.handleOverview,
		"GET /api/messages":      s.handleMessages,
		"GET /api/messages/{id}": s.handleMessage,
		"GET /api/links":         s.handleLinks,
		"GET /api/attachments":   s.handleAttachments,
		"GET /api/history":       s.handleHistory,
		"GET /api/rules":         s.handleRules,
		"POST /api/analyze":      s.handleAnalyze,
		"GET /api/events":        s.handleEvents,
		"DELETE /api/uploads":    s.handleClearUploads,
	}
	for pattern, h := range api {
		mux.Handle(pattern, s.guard(h))
	}
	return headers(mux)
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'")
		next.ServeHTTP(w, r)
	})
}

// guard accepts the token from the header or, for EventSource which
// cannot set headers, from the token query parameter on GET requests.
func (s *Server) guard(next http.Handler) http.Handler {
	want := []byte(s.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(TokenHeader)
		if got == "" {
			got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		if got == "" && r.Method == http.MethodGet {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) summaries() []Summary {
	list := []Summary{}
	for _, e := range s.reports() {
		list = append(list, summarize(e.report, e.source))
	}
	sortSummaries(list)
	return list
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	entries := s.reports()
	reps := make([]*engine.Report, 0, len(entries))
	for _, e := range entries {
		reps = append(reps, e.report)
	}
	s.mu.RLock()
	v := s.version
	errs := make([]string, 0, len(s.errors))
	for p, e := range s.errors {
		errs = append(errs, filepath.Base(p)+": "+e)
	}
	s.mu.RUnlock()
	sort.Strings(errs)
	levels := make([]map[string]any, 0, len(engine.Levels))
	for _, l := range engine.Levels {
		levels = append(levels, map[string]any{"name": l.Name, "min": l.Min})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  v,
		"inbox":    s.cfg.Inbox,
		"stats":    engine.Aggregate(reps),
		"messages": s.summaries(),
		"errors":   errs,
		"levels":   levels,
		"rules":    s.cfg.Rules.Sources,
		"history":  s.cfg.History.Len(),
	})
}

func (s *Server) handleMessages(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.summaries())
}

// handleMessage returns one report with the message list, so the anatomy
// page needs a single request. The id "top" picks the riskiest message.
func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var e *entry
	if id == "top" {
		if all := s.reports(); len(all) > 0 {
			e = all[0]
		}
	} else {
		s.mu.RLock()
		e = s.byID[id]
		s.mu.RUnlock()
	}
	if e == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such message"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"source": e.source, "report": e.report, "messages": s.summaries()})
}

func (s *Server) handleLinks(w http.ResponseWriter, _ *http.Request) {
	rows := []LinkRow{}
	for _, e := range s.reports() {
		for _, l := range e.report.Links {
			rows = append(rows, LinkRow{Link: l, MessageID: e.report.ID, Message: e.report.Subject, Score: e.report.Score})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return len(rows[i].Flags) > len(rows[j].Flags) })
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleAttachments(w http.ResponseWriter, _ *http.Request) {
	rows := []AttachmentRow{}
	for _, e := range s.reports() {
		for _, a := range e.report.Attachments {
			rows = append(rows, AttachmentRow{Report: a, MessageID: e.report.ID, Message: e.report.Subject})
		}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.cfg.History.List())
}

func (s *Server) handleRules(w http.ResponseWriter, _ *http.Request) {
	set := s.cfg.Rules
	type phrase struct {
		ID       string   `json:"id"`
		Lang     string   `json:"lang"`
		Kind     string   `json:"kind"`
		Topic    string   `json:"topic,omitempty"`
		Weight   int      `json:"weight"`
		Title    string   `json:"title"`
		Patterns []string `json:"patterns"`
	}
	phrases := []phrase{}
	for _, g := range set.Phrases() {
		phrases = append(phrases, phrase{g.ID, g.Lang, g.Kind, g.Topic, g.Weight, g.Title, g.Patterns})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sources":  set.Sources,
		"rules":    report.RuleRows(set),
		"phrases":  phrases,
		"disabled": set.Disabled(),
		"lists": map[string][]string{
			"protectedDomains": set.List("protected"), "shorteners": set.List("shorteners"),
			"freeMail": set.List("freeMail"), "executableExtensions": set.List("executables"),
			"macroExtensions": set.List("macro"),
		},
	})
}

// handleAnalyze accepts a raw .eml body, analyzes it in memory and keeps
// the verdict as an upload. The bytes are not written to disk.
func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload))
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": fmt.Sprintf("message larger than %d bytes", s.cfg.MaxUpload)})
		return
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" || len(name) > 200 {
		name = "upload.eml"
	}
	name = filepath.Base(name)
	rep, err := engine.AnalyzeBytes(body, name, s.cfg.Rules)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	if _, exists := s.byID[rep.ID]; !exists {
		s.byID[rep.ID] = &entry{report: rep, source: "upload"}
	}
	s.mu.Unlock()
	if herr := s.cfg.History.Add(history.FromReport(rep, "upload")); herr != nil {
		s.cfg.Logger.Warn("history write failed", "err", herr)
	}
	s.cfg.Logger.Info("analyzed upload", "name", name, "score", rep.Score)
	s.bump("upload")
	writeJSON(w, http.StatusOK, map[string]any{"source": "upload", "report": rep})
}

func (s *Server) handleClearUploads(w http.ResponseWriter, _ *http.Request) {
	n := 0
	s.mu.Lock()
	for id, e := range s.byID {
		if e.source == "upload" {
			delete(s.byID, id)
			n++
		}
	}
	s.mu.Unlock()
	if n > 0 {
		s.bump("upload")
	}
	writeJSON(w, http.StatusOK, map[string]int{"removed": n})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	ch := make(chan string, 4)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	v := s.version
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()
	_, _ = fmt.Fprintf(w, "retry: 3000\nevent: state\ndata: {\"version\":%d,\"reason\":\"hello\"}\n\n", v)
	fl.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = fmt.Fprint(w, msg)
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
		}
		fl.Flush()
	}
}

// Watch polls the inbox and re-analyzes changed files until ctx is done.
func (s *Server) Watch(ctx context.Context) {
	if s.cfg.Inbox == "" {
		return
	}
	t := time.NewTicker(s.cfg.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sync()
		}
	}
}

// Serve serves on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go s.Watch(ctx)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	}
}
