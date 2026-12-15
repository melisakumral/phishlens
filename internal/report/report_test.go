package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melisakumral/phishlens/internal/engine"
	"github.com/melisakumral/phishlens/internal/rules"
)

func sample(t *testing.T, name string) *engine.Report {
	t.Helper()
	set, err := rules.Load(filepath.Join("..", "..", "testdata", "rules", "demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "mail", name))
	if err != nil {
		t.Fatal(err)
	}
	r, err := engine.AnalyzeBytes(raw, name, set)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]Format{"": Table, "TABLE": Table, "json": JSON, "md": Markdown, "markdown": Markdown} {
		if got, err := ParseFormat(in); err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("xml accepted")
	}
}

func TestReportFormats(t *testing.T) {
	r := sample(t, "02-kargo-oltalama.eml")
	var tb, js, mdb bytes.Buffer
	if err := WriteReport(&tb, Table, r); err != nil {
		t.Fatal(err)
	}
	out := tb.String()
	for _, want := range []string{"Risk:  91/100 [#########.] CRITICAL", "WEIGHT  LAYER", "auth.dmarc_fail", "links and 0 of 0 attachments"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if err := WriteReport(&js, JSON, r); err != nil {
		t.Fatal(err)
	}
	var back engine.Report
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || back.Score != r.Score || len(back.Findings) != len(r.Findings) {
		t.Errorf("json round trip: %v score=%d", err, back.Score)
	}
	if err := WriteReport(&mdb, Markdown, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Gönderiniz", "| Weight | Layer | Rule | Reason |", "### Links", "`link.ip_host`"} {
		if !strings.Contains(mdb.String(), want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
}

func TestCleanReportAndAttachments(t *testing.T) {
	var b bytes.Buffer
	if err := WriteReport(&b, Table, sample(t, "01-bulten-temiz.eml")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "No rule fired.") {
		t.Errorf("clean table:\n%s", b.String())
	}
	b.Reset()
	if err := WriteReport(&b, Markdown, sample(t, "06-makrolu-ek.eml")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "### Attachments") || !strings.Contains(b.String(), "`fatura.pdf.exe`") {
		t.Errorf("attachments section:\n%s", b.String())
	}
}

func TestBatch(t *testing.T) {
	reports := []*engine.Report{sample(t, "01-bulten-temiz.eml"), sample(t, "06-makrolu-ek.eml")}
	b := Batch{Stats: engine.Aggregate(reports), Messages: reports, Errors: []string{"broken.eml: empty message"}}
	var tb, mdb, js bytes.Buffer
	if err := WriteBatch(&tb, Table, b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SCORE  LEVEL", "2 messages, average score 49, highest 97. critical: 1. clean: 1.", "error: broken.eml"} {
		if !strings.Contains(tb.String(), want) {
			t.Errorf("batch table lacks %q:\n%s", want, tb.String())
		}
	}
	if err := WriteBatch(&mdb, Markdown, b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mdb.String(), "## Most frequent rules") || !strings.Contains(mdb.String(), "> error:") {
		t.Errorf("batch markdown:\n%s", mdb.String())
	}
	if err := WriteBatch(&js, JSON, b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js.String(), `"avgScore": 49`) {
		t.Error("batch json")
	}
}

func TestRules(t *testing.T) {
	s := rules.Default()
	if err := s.MergeJSON([]byte(`{"disable":["link.insecure"]}`)); err != nil {
		t.Fatal(err)
	}
	var tb, mdb, js bytes.Buffer
	if err := WriteRules(&tb, Table, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tb.String(), "tr.cargo") || !strings.Contains(tb.String(), "Unencrypted link (disabled)") {
		t.Errorf("rules table:\n%s", tb.String())
	}
	if err := WriteRules(&mdb, Markdown, s); err != nil || !strings.Contains(mdb.String(), "| `auth.spf_fail` | sender | 25 |") {
		t.Errorf("rules markdown: %v", err)
	}
	if err := WriteRules(&js, JSON, s); err != nil || !strings.Contains(js.String(), `"sources": [`) {
		t.Errorf("rules json: %v", err)
	}
}

func TestEscapingAndTruncation(t *testing.T) {
	if md("a|b\nc<d") != `a\|b c&lt;d` {
		t.Errorf("md = %q", md("a|b\nc<d"))
	}
	if oneLine("x  y\tz", 10) != "x y z" || len([]rune(oneLine(strings.Repeat("ş", 50), 10))) != 10 {
		t.Error("oneLine")
	}
	if meter(0) != "[..........]" || meter(100) != "[##########]" {
		t.Error("meter")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrorsSurface(t *testing.T) {
	r := sample(t, "02-kargo-oltalama.eml")
	for _, f := range []Format{Table, Markdown, JSON} {
		if err := WriteReport(failWriter{}, f, r); err == nil {
			t.Errorf("%s: write error swallowed", f)
		}
	}
}
