package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultSetIsValid(t *testing.T) {
	s := Default()
	if len(s.Rules()) < 30 {
		t.Errorf("only %d built-in rules", len(s.Rules()))
	}
	langs := map[string]int{}
	for _, g := range s.Phrases() {
		langs[g.Lang]++
		if len(g.re) != len(g.Patterns) {
			t.Errorf("%s: %d of %d patterns compiled", g.ID, len(g.re), len(g.Patterns))
		}
	}
	if langs["tr"] < 8 || langs["en"] < 6 {
		t.Errorf("phrase groups per language = %v", langs)
	}
	seen := map[string]bool{}
	for _, r := range s.Rules() {
		if seen[r.ID] {
			t.Errorf("duplicate %s", r.ID)
		}
		seen[r.ID] = true
		switch r.Category {
		case Sender, Links, Attachments, Content:
		default:
			t.Errorf("%s: category %q", r.ID, r.Category)
		}
	}
}

func TestFold(t *testing.T) {
	cases := map[string]string{
		"HESABINIZ  Askıya ALINDI": "hesabiniz askiya alindi",
		"İade TUTARINIZ":           "iade tutariniz",
		"Şifrenizi Güncelleyin":    "sifrenizi guncelleyin",
		"VERIFY Your ACCOUNT":      "verify your account",
		"Kargonuz\nbekliyor":       "kargonuz bekliyor",
	}
	for in, want := range cases {
		if got := Fold(in); got != want {
			t.Errorf("Fold(%q) = %q, want %q", in, got, want)
		}
	}
}

func matchGroup(t *testing.T, s *Set, id, text string) []string {
	t.Helper()
	g := s.phrase(id)
	if g == nil {
		t.Fatalf("no group %s", id)
	}
	return g.Match(Fold(text), 5)
}

func TestTurkishPhrases(t *testing.T) {
	s := Default()
	cases := []struct{ id, text string }{
		{"tr.pressure", "Hesabınız 24 saat içinde kapatılacak, aksi takdirde"},
		{"tr.threat", "HESABINIZ ASKIYA ALINMIŞTIR"},
		{"tr.credential", "Lütfen kart bilgilerinizi doğrulayın ve SMS ile gelen kodu girin"},
		{"tr.cargo", "Gönderiniz teslim edilemedi, gümrük ücreti ödenmeli"},
		{"tr.edevlet", "e-Devlet Kapısı üzerinden tebligatınız var"},
		{"tr.bank", "İnternet bankacılığınızda olağandışı işlem tespit edildi"},
		{"tr.tax", "Vergi iadeniz hazır: iade tutarı 1.250 TL"},
		{"tr.prize", "Tebrikler! Çekilişi kazandınız"},
		{"tr.bec", "Acil havale yapman gerekiyor, kimseye söyleme"},
	}
	for _, c := range cases {
		if got := matchGroup(t, s, c.id, c.text); len(got) == 0 {
			t.Errorf("%s did not match %q", c.id, c.text)
		}
	}
}

func TestEnglishPhrases(t *testing.T) {
	s := Default()
	cases := []struct{ id, text string }{
		{"en.pressure", "Respond within 24 hours"},
		{"en.threat", "Your account has been suspended"},
		{"en.credential", "Please verify your account"},
		{"en.delivery", "Your parcel is on hold"},
		{"en.tax", "You are eligible for a refund"},
		{"en.prize", "Congratulations, you have won"},
		{"en.bec", "Are you available? I need a wire transfer today"},
	}
	for _, c := range cases {
		if got := matchGroup(t, s, c.id, c.text); len(got) == 0 {
			t.Errorf("%s did not match %q", c.id, c.text)
		}
	}
}

func TestNewsletterStaysQuiet(t *testing.T) {
	s := Default()
	text := Fold("Bu ayın yazılarında Go ile test yazımı ve küçük projeler için ipuçları var. Abonelikten çıkmak için bağlantıyı kullanın.")
	for _, g := range s.Phrases() {
		if m := g.Match(text, 3); len(m) > 0 {
			t.Errorf("%s matched a newsletter: %v", g.ID, m)
		}
	}
}

func TestMatchLimitAndDedup(t *testing.T) {
	s := Default()
	got := matchGroup(t, s, "tr.pressure", "hemen hemen hemen derhal acil acilen")
	if len(got) != 4 {
		t.Errorf("got %v", got)
	}
	g := s.phrase("tr.pressure")
	if n := len(g.Match(Fold("hemen derhal acil acilen"), 2)); n != 2 {
		t.Errorf("limit ignored: %d", n)
	}
}

func TestInList(t *testing.T) {
	s := Default()
	if !s.InList("shorteners", "bit.ly") || !s.InList("freeMail", "mail.yandex.com.tr") {
		t.Error("list lookup with subdomain")
	}
	if s.InList("shorteners", "notbit.ly") || s.InList("executables", "pdf") {
		t.Error("false positive")
	}
	if !s.InList("executables", ".EXE") {
		t.Error("extension with dot and upper case")
	}
}

func TestMergeOverride(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "local.json")
	body := `{
  "rules": [{"id": "link.insecure", "weight": 12, "title": "Plain http"}],
  "disable": ["auth.dkim_none", "tr.prize"],
  "phrases": [{"id": "local.invoice", "lang": "tr", "kind": "lure", "weight": 9, "title": "Fatura", "patterns": ["odenmemis fatura"]}],
  "shorteners": ["kisa.example.net"],
  "protectedDomains": ["Bank.Example.com"]
}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Rule("link.insecure"); r.Weight != 12 || r.Title != "Plain http" {
		t.Errorf("override = %+v", r)
	}
	if _, ok := s.Rule("auth.dkim_none"); ok || s.Enabled("tr.prize") {
		t.Error("disable ignored")
	}
	if s.phrase("local.invoice") == nil || len(matchGroup(t, s, "local.invoice", "Ödenmemiş FATURA")) != 1 {
		t.Error("custom phrase group")
	}
	if !s.InList("shorteners", "kisa.example.net") || !s.InList("protected", "bank.example.com") {
		t.Error("appended lists")
	}
	if len(s.Sources) != 2 || s.Disabled()[0] != "auth.dkim_none" {
		t.Errorf("sources=%v disabled=%v", s.Sources, s.Disabled())
	}
}

func TestMergeErrors(t *testing.T) {
	cases := map[string]string{
		`{"rules":[{"id":"nope.rule","weight":5}]}`:                                    "not a built-in",
		`{"rules":[{"id":"link.insecure","weight":120}]}`:                              "outside 1-95",
		`{"disable":["ghost"]}`:                                                        "unknown rule",
		`{"phrases":[{"id":"x","title":"x","weight":5,"patterns":["(bad"]}]}`:          "pattern",
		`{"phrases":[{"id":"x","title":"x","weight":5,"patterns":["\\S+"]}]}`:          "uppercase escapes",
		`{"phrases":[{"id":"link.insecure","title":"x","weight":5,"patterns":["a"]}]}`: "clashes",
		`{"surprise": true}`: "unknown field",
		`{} {}`:              "trailing",
		`{"phrases":[{"id":"x","title":"x","weight":0,"patterns":["a"]}]}`: "weight",
	}
	for body, want := range cases {
		err := Default().MergeJSON([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", body, err, want)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestDefaultJSONRoundTrip(t *testing.T) {
	if _, err := build(DefaultJSON()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(DefaultJSON()), `"tr.cargo"`) {
		t.Error("export lacks Turkish groups")
	}
}
