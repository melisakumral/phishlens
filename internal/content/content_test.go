package content

import (
	"strings"
	"testing"

	"github.com/melisakumral/phishlens/internal/rules"
)

func groups(r Result) string {
	out := make([]string, 0, len(r.Matches))
	for _, m := range r.Matches {
		out = append(out, m.Group)
	}
	return strings.Join(out, ",")
}

func TestTurkishCargoPhish(t *testing.T) {
	r := Scan("Gönderiniz teslim edilemedi",
		"Sayın müşterimiz, kargonuz adres bilgilerinizin eksik olması nedeniyle dağıtım merkezinde bekliyor. "+
			"24 saat içinde gümrük ücretini ödemezseniz gönderiniz iade edilecektir. Kart bilgilerinizi doğrulayın.",
		rules.Default())
	if r.Lang != "tr" {
		t.Errorf("lang = %q", r.Lang)
	}
	for _, g := range []string{"tr.pressure", "tr.credential", "tr.cargo"} {
		if !strings.Contains(groups(r), g) {
			t.Errorf("missing %s in %s", g, groups(r))
		}
	}
	if !r.Combo() || r.Topics[0] != "kargo" {
		t.Errorf("combo=%v topics=%v pressure=%v", r.Combo(), r.Topics, r.Pressure)
	}
}

func TestEnglishBEC(t *testing.T) {
	r := Scan("Quick request", "Are you available? I need a wire transfer to a new supplier before noon. Keep this confidential.", rules.Default())
	if r.Lang != "en" || !strings.Contains(groups(r), "en.bec") {
		t.Errorf("lang=%q groups=%s", r.Lang, groups(r))
	}
	if r.Combo() {
		t.Error("executive fraud has no lure topic")
	}
	if len(r.Matches[0].Hits) == 0 || r.Matches[0].Weight == 0 {
		t.Errorf("match = %+v", r.Matches[0])
	}
}

func TestCleanNewsletter(t *testing.T) {
	r := Scan("Aralık bülteni", "Merhaba, bu ay blogda Go ile test yazımı ve küçük araçlar üzerine üç yeni yazı var. İyi okumalar.", rules.Default())
	if len(r.Matches) != 0 || r.Combo() {
		t.Errorf("newsletter matched: %s", groups(r))
	}
	if r.Words < 10 {
		t.Errorf("words = %d", r.Words)
	}
}

func TestLanguage(t *testing.T) {
	cases := map[string]string{
		"Lütfen hesabınızı doğrulayın ve bilgilerinizi güncelleyin.":        "tr",
		"Please verify your account and update the billing details for us.": "en",
		"12345 !!!": "unknown",
		"Sayın müşterimiz, please verify your account ve bilgilerinizi gönderin": "mixed",
	}
	for in, want := range cases {
		if got := Language(in); got != want {
			t.Errorf("Language(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDisabledGroupIgnored(t *testing.T) {
	s := rules.Default()
	if err := s.MergeJSON([]byte(`{"disable":["tr.prize"]}`)); err != nil {
		t.Fatal(err)
	}
	if r := Scan("Tebrikler", "Çekilişi kazandınız", s); len(r.Matches) != 0 {
		t.Errorf("disabled group fired: %s", groups(r))
	}
}
