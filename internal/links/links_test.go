package links

import (
	"strings"
	"testing"

	"github.com/melisakumral/phishlens/internal/htmlscan"
	"github.com/melisakumral/phishlens/internal/rules"
)

func demoSet(t *testing.T) *rules.Set {
	t.Helper()
	s := rules.Default()
	if err := s.MergeJSON([]byte(`{"protectedDomains":["bank.example.com"],"shorteners":["kisa.example.net"]}`)); err != nil {
		t.Fatal(err)
	}
	return s
}

func ruleIDs(l Link) string {
	ids := make([]string, 0, len(l.Flags))
	for _, f := range l.Flags {
		ids = append(ids, f.Rule)
	}
	return strings.Join(ids, ",")
}

func TestPunycode(t *testing.T) {
	cases := map[string]string{
		"bcher-kva":  "bücher",
		"mnchen-3ya": "münchen",
		"80ak6aa92e": "аррӏе",
		"ls8h":       "💩",
		"abc-":       "abc",
		"9":          "",
		"abc-!":      "",
	}
	for in, want := range cases {
		got, err := decodePunycode(in)
		if want == "" {
			if err == nil {
				t.Errorf("%s: want error, got %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", in, got, err, want)
		}
	}
	if u, ok := ToUnicode("www.xn--bcher-kva.example"); !ok || u != "www.bücher.example" {
		t.Errorf("ToUnicode = %q %v", u, ok)
	}
	if _, ok := ToUnicode("plain.example.com"); ok {
		t.Error("plain host reported as punycode")
	}
}

func TestRegistrable(t *testing.T) {
	cases := map[string]string{
		"login.example.com":    "example.com",
		"a.b.example.com.tr":   "example.com.tr",
		"example.org":          "example.org",
		"x.example.co.uk.":     "example.co.uk",
		"deep.sub.example.net": "example.net",
	}
	for in, want := range cases {
		if got := Registrable(in); got != want {
			t.Errorf("Registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMixedScriptAndSkeleton(t *testing.T) {
	if l, s, ok := MixedScript("bаnk.example.com"); !ok || l != "bаnk" || strings.Join(s, "+") != "Latin+Cyrillic" {
		t.Errorf("mixed = %q %v %v", l, s, ok)
	}
	if _, _, ok := MixedScript("güvenli.example.com"); ok {
		t.Error("Turkish letters are Latin, not mixed")
	}
	if _, _, ok := MixedScript("пример.example"); ok {
		t.Error("an all-Cyrillic label is not mixed")
	}
	if Skeleton("bаnk") != "bank" || Skeleton("exarnple") != "example" || Skeleton("examp1e") != "example" {
		t.Error("skeleton")
	}
}

func TestLookalike(t *testing.T) {
	s := demoSet(t)
	cases := map[string]bool{
		"bank.example.com":                          false,
		"www.bank.example.com":                      false,
		"bаnk.example.com":                          true, // Cyrillic а
		"bank.example.com.secure-login.example.net": true,
		"barnk.example.org":                         false,
		"login.example.com":                         false,
	}
	for host, want := range cases {
		if _, got := Lookalike(host, s); got != want {
			t.Errorf("Lookalike(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestInspect(t *testing.T) {
	s := demoSet(t)
	cases := []struct {
		href, text, want string
	}{
		{"https://bank.example.com/giris", "https://bank.example.com/giris", ""},
		{"https://login.example.net/verify", "https://bank.example.com/giris", "link.text_mismatch"},
		{"http://203.0.113.10/x", "Hesabınızı görün", "link.insecure,link.ip_host"},
		{"http://3405803786/", "", "link.insecure,link.ip_host"},
		{"https://kisa.example.net/Ab3x", "Takip et", "link.shortener"},
		{"https://bаnk.example.com/", "Giriş", "link.mixed_script,link.lookalike"},
		{"https://bank.example.com@203.0.113.7/login", "", "link.userinfo,link.ip_host"},
		{"javascript:alert(1)", "tıkla", "link.script_scheme"},
		{"https://xn--80ak6aa92e.example.org/", "", "link.punycode"},
		{"https://news.example.com/a", "Read more", ""},
		{"https://news.example.com/a", "destek@example.org", ""},
	}
	for _, c := range cases {
		l, ok := Inspect(c.href, c.text, "html", s)
		if !ok {
			t.Errorf("%s: skipped", c.href)
			continue
		}
		if got := ruleIDs(l); got != c.want {
			t.Errorf("%s (%q): flags %q, want %q", c.href, c.text, got, c.want)
		}
		for _, f := range l.Flags {
			if f.Reason == "" {
				t.Errorf("%s: empty reason for %s", c.href, f.Rule)
			}
		}
	}
	for _, skip := range []string{"mailto:a@example.com", "#top", "cid:logo", "/relative/path", ""} {
		if _, ok := Inspect(skip, "", "html", s); ok {
			t.Errorf("%q should be skipped", skip)
		}
	}
}

func TestAnalyzeMergesSources(t *testing.T) {
	s := demoSet(t)
	doc := htmlscan.Scan(`<a href="https://login.example.net/x">bank.example.com</a>
<a href="https://login.example.net/x">bank.example.com</a>
<form action="https://collect.example.net/p"></form>`)
	text := "Detaylar: www.example.org/kampanya. Ya da https://kisa.example.net/q1, teşekkürler."
	got := Analyze(doc.Anchors, text, s)
	if len(got) != 4 {
		t.Fatalf("links = %+v", got)
	}
	if got[0].Source != "html" || got[1].Source != "form" || got[2].Source != "text" {
		t.Errorf("sources = %s %s %s", got[0].Source, got[1].Source, got[2].Source)
	}
	if got[2].URL != "www.example.org/kampanya" || got[3].URL != "https://kisa.example.net/q1" {
		t.Errorf("text urls = %q %q", got[2].URL, got[3].URL)
	}
	if !got[3].Risky() || got[2].Host != "www.example.org" {
		t.Errorf("text link checks: %+v %+v", got[2], got[3])
	}
}

func TestDisabledRuleIsSilent(t *testing.T) {
	s := demoSet(t)
	if err := s.MergeJSON([]byte(`{"disable":["link.insecure"]}`)); err != nil {
		t.Fatal(err)
	}
	l, _ := Inspect("http://news.example.com/", "", "text", s)
	if l.Risky() {
		t.Errorf("flags = %v", l.Flags)
	}
}
