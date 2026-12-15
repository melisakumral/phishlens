package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melisakumral/phishlens/internal/rules"
)

func demoSet(t *testing.T) *rules.Set {
	t.Helper()
	s, err := rules.Load(filepath.Join("..", "..", "testdata", "rules", "demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func analyzeFile(t *testing.T, set *rules.Set, name string) *Report {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "mail", name))
	if err != nil {
		t.Fatal(err)
	}
	r, err := AnalyzeBytes(raw, name, set)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func hasRule(r *Report, id string) bool {
	for _, f := range r.Findings {
		if f.Rule == id {
			return true
		}
	}
	return false
}

func TestDemoCorpus(t *testing.T) {
	set := demoSet(t)
	cases := []struct {
		file  string
		level string
		rules []string
	}{
		{"01-bulten-temiz.eml", "clean", nil},
		{"02-kargo-oltalama.eml", "critical", []string{"auth.dmarc_fail", "link.text_mismatch", "link.ip_host", "link.shortener", "tr.cargo", "tr.pressure", "content.lure_pressure", "sender.reply_to_mismatch", "html.hidden_text"}},
		{"03-edevlet-taklidi.eml", "critical", []string{"auth.spf_fail", "html.form", "link.punycode", "tr.edevlet", "tr.tax", "tr.credential"}},
		{"04-banka-taklidi.eml", "critical", []string{"sender.lookalike_domain", "link.mixed_script", "link.lookalike", "att.html_page", "tr.threat", "tr.bank"}},
		{"05-ceo-dolandiriciligi.eml", "dangerous", []string{"sender.display_name_spoof", "sender.freemail_brand", "sender.reply_to_mismatch", "tr.bec"}},
		{"06-makrolu-ek.eml", "critical", []string{"att.double_extension", "att.macro_office", "att.ole_container", "att.encrypted_archive", "att.type_mismatch", "received.time_order", "en.threat", "local.invoice"}},
		{"07-homoglif-link.eml", "critical", []string{"link.lookalike", "link.mixed_script", "link.userinfo", "link.text_mismatch", "en.credential"}},
		{"08-banka-ekstre-temiz.eml", "clean", nil},
	}
	for _, c := range cases {
		r := analyzeFile(t, set, c.file)
		if r.Level != c.level {
			t.Errorf("%s: level %s (%d), want %s: %s", c.file, r.Level, r.Score, c.level, r.Summary)
		}
		for _, id := range c.rules {
			if !hasRule(r, id) {
				t.Errorf("%s: missing %s", c.file, id)
			}
		}
		if len(r.Warnings) > 0 {
			t.Errorf("%s: parser warnings %v", c.file, r.Warnings)
		}
		if len(r.ID) != 16 || r.Name != c.file {
			t.Errorf("%s: id=%q name=%q", c.file, r.ID, r.Name)
		}
	}
}

func TestFindingsAreExplainedAndSorted(t *testing.T) {
	r := analyzeFile(t, demoSet(t), "06-makrolu-ek.eml")
	for i, f := range r.Findings {
		if f.Reason == "" || f.Title == "" || f.Layer == "" {
			t.Errorf("finding %d incomplete: %+v", i, f)
		}
		if i > 0 && f.Weight > r.Findings[i-1].Weight {
			t.Errorf("not sorted at %d", i)
		}
	}
	if !strings.HasPrefix(r.Summary, "97/100 critical, because ") {
		t.Errorf("summary = %q", r.Summary)
	}
	layers := map[string]Layer{}
	for _, l := range r.Layers {
		layers[l.Name] = l
	}
	if len(r.Layers) != 4 || layers[LayerAttachments].Score < 80 || layers[LayerLinks].Findings != 0 {
		t.Errorf("layers = %+v", r.Layers)
	}
}

func TestRuleRaisedTwiceCountsOnce(t *testing.T) {
	raw := "From: a@news.example.com\nAuthentication-Results: x; spf=pass; dkim=pass; dmarc=pass\nContent-Type: text/plain\n\n" +
		"http://news.example.com/a http://news.example.com/b http://news.example.com/c\n"
	r, err := AnalyzeBytes([]byte(raw), "x.eml", rules.Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].Count != 3 || r.Score != 5 {
		t.Fatalf("findings = %+v score=%d", r.Findings, r.Score)
	}
	if !strings.HasSuffix(r.Findings[0].Reason, "(and 2 more)") || len(r.Findings[0].Evidence) != 3 {
		t.Errorf("finding = %+v", r.Findings[0])
	}
}

func TestMissingAuthAndDisabledRules(t *testing.T) {
	raw := []byte("From: a@example.com\nSubject: hi\n\nhello\n")
	r, _ := AnalyzeBytes(raw, "x.eml", rules.Default())
	if !hasRule(r, "auth.missing") || r.Level != "clean" {
		t.Errorf("findings = %+v", r.Findings)
	}
	s := rules.Default()
	if err := s.MergeJSON([]byte(`{"disable":["auth.missing"]}`)); err != nil {
		t.Fatal(err)
	}
	r, _ = AnalyzeBytes(raw, "x.eml", s)
	if len(r.Findings) != 0 || r.Score != 0 || r.Summary != "0/100 clean: no rule fired" {
		t.Errorf("disabled: %+v %q", r.Findings, r.Summary)
	}
	if _, err := AnalyzeBytes([]byte(""), "e.eml", s); err == nil {
		t.Error("empty input accepted")
	}
}

func TestCombineAndLevels(t *testing.T) {
	if Combine(nil) != 0 || Combine([]int{50}) != 50 || Combine([]int{50, 50}) != 75 {
		t.Error("combine")
	}
	if Combine([]int{95, 95, 95, 95}) != 100 && Combine([]int{95, 95, 95, 95}) > 100 {
		t.Error("combine bound")
	}
	for score, want := range map[int]string{0: "clean", 14: "clean", 15: "low", 35: "suspicious", 59: "suspicious", 60: "dangerous", 80: "critical", 100: "critical"} {
		if got := LevelOf(score); got != want {
			t.Errorf("LevelOf(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestAggregate(t *testing.T) {
	set := demoSet(t)
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "mail", "*.eml"))
	var reports []*Report
	for _, f := range files {
		reports = append(reports, analyzeFile(t, set, filepath.Base(f)))
	}
	s := Aggregate(reports)
	if s.Messages != 8 || s.Levels["clean"] != 2 || s.Levels["critical"] != 5 || s.MaxScore < 90 {
		t.Errorf("stats = %+v", s)
	}
	if s.Langs["tr"] < 5 || s.Langs["en"] < 2 {
		t.Errorf("langs = %v", s.Langs)
	}
	if len(s.TopRules) == 0 || s.TopRules[0].Count < s.TopRules[len(s.TopRules)-1].Count {
		t.Errorf("top rules = %+v", s.TopRules)
	}
	if s.RiskyLinks == 0 || s.RiskyAttachments != 4 || s.Attachments != 5 {
		t.Errorf("links=%d/%d attachments=%d/%d", s.RiskyLinks, s.Links, s.RiskyAttachments, s.Attachments)
	}
	if empty := Aggregate(nil); empty.AvgScore != 0 || empty.Levels["clean"] != 0 {
		t.Errorf("empty = %+v", empty)
	}
}
