package message

import (
	"strings"
	"testing"
)

const nested = "Return-Path: <bounce@mailer.example.net>\r\n" +
	"Received: from mx.example.org (mx.example.org [198.51.100.7]) by inbox.example.com with ESMTPS id 1; Tue, 15 Dec 2026 09:00:05 +0300\r\n" +
	"Received: from sender.example.net (unknown [203.0.113.9]) by mx.example.org with SMTP id 2; Tue, 15 Dec 2026 09:00:01 +0300\r\n" +
	"Authentication-Results: inbox.example.com; spf=softfail (domain does not designate 203.0.113.9) smtp.mailfrom=mailer.example.net;\r\n" +
	" dkim=none; dmarc=fail (p=reject) header.from=bank.example.com\r\n" +
	"From: =?iso-8859-9?Q?=D6rnek_Bank_G=FCvenlik?= <guvenlik@bank.example.com>\r\n" +
	"Reply-To: destek@mailer.example.net\r\n" +
	"To: musteri@example.org\r\n" +
	"Subject: =?UTF-8?B?SGVzYWLEsW7EsXogYXNrxLF5YSBhbMSxbmTEsQ==?=\r\n" +
	"Date: Tue, 15 Dec 2026 08:59:58 +0300\r\n" +
	"Message-ID: <abc@mailer.example.net>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"outer\"\r\n" +
	"\r\n" +
	"--outer\r\n" +
	"Content-Type: multipart/alternative; boundary=\"inner\"\r\n" +
	"\r\n" +
	"--inner\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Transfer-Encoding: quoted-printable\r\n" +
	"\r\n" +
	"Hesab=C4=B1n=C4=B1z 24 saat i=C3=A7inde kapat=C4=B1lacak.=\r\n" +
	" Devam\r\n" +
	"--inner\r\n" +
	"Content-Type: text/html; charset=windows-1254\r\n" +
	"Content-Transfer-Encoding: base64\r\n" +
	"\r\n" +
	"PHA+/npmcmU8L3A+\r\n" +
	"--inner--\r\n" +
	"--outer\r\n" +
	"Content-Type: application/octet-stream\r\n" +
	"Content-Disposition: attachment; filename*=utf-8''fatura%20%C3%B6zet.pdf.exe\r\n" +
	"Content-Transfer-Encoding: base64\r\n" +
	"\r\n" +
	"bm90IGEgcmVhbCBwcm9ncmFt\r\n" +
	"--outer--\r\n"

func TestParseNested(t *testing.T) {
	m, err := Parse(strings.NewReader(nested))
	if err != nil {
		t.Fatal(err)
	}
	if m.Subject != "Hesabınız askıya alındı" {
		t.Errorf("subject = %q", m.Subject)
	}
	if m.From.Name != "Örnek Bank Güvenlik" || m.From.Email != "guvenlik@bank.example.com" {
		t.Errorf("from = %+v", m.From)
	}
	if m.From.Domain() != "bank.example.com" {
		t.Errorf("domain = %q", m.From.Domain())
	}
	if len(m.ReplyTo) != 1 || m.ReplyTo[0].Domain() != "mailer.example.net" {
		t.Errorf("reply-to = %+v", m.ReplyTo)
	}
	if m.ReturnPath != "bounce@mailer.example.net" {
		t.Errorf("return-path = %q", m.ReturnPath)
	}
	if !strings.Contains(m.Text, "Hesabınız 24 saat içinde kapatılacak. Devam") {
		t.Errorf("text = %q", m.Text)
	}
	if m.HTML != "<p>şzfre</p>" {
		t.Errorf("html = %q", m.HTML)
	}
	if len(m.Attachments) != 1 {
		t.Fatalf("attachments = %d", len(m.Attachments))
	}
	a := m.Attachments[0]
	if a.Filename != "fatura özet.pdf.exe" || string(a.Data) != "not a real program" || a.Path != "2" {
		t.Errorf("attachment = %q %q %q", a.Filename, a.Data, a.Path)
	}
	paths := []string{}
	for _, p := range m.Parts {
		paths = append(paths, p.Path)
	}
	if got := strings.Join(paths, ","); got != "0,1,1.1,1.2,2" {
		t.Errorf("parts = %s", got)
	}
	if m.Date.IsZero() || m.MessageID != "<abc@mailer.example.net>" {
		t.Errorf("date/id = %v %q", m.Date, m.MessageID)
	}
	if len(m.Warnings) != 0 {
		t.Errorf("warnings = %v", m.Warnings)
	}
}

func TestReceivedOrder(t *testing.T) {
	m, err := Parse(strings.NewReader(nested))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Received) != 2 {
		t.Fatalf("hops = %d", len(m.Received))
	}
	first, last := m.Received[0], m.Received[1]
	if first.From != "sender.example.net" || first.IP != "203.0.113.9" || first.By != "mx.example.org" || first.With != "SMTP" {
		t.Errorf("first hop = %+v", first)
	}
	if last.RDNS != "mx.example.org" || last.IP != "198.51.100.7" {
		t.Errorf("last hop = %+v", last)
	}
	if last.Delay != "4s" {
		t.Errorf("delay = %q", last.Delay)
	}
}

func TestAuthResults(t *testing.T) {
	m, err := Parse(strings.NewReader(nested))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{"spf": "softfail", "dkim": "none", "dmarc": "fail", "arc": ""}
	for method, want := range cases {
		if got := Verdict(m.Auth, method); got != want {
			t.Errorf("%s = %q, want %q", method, got, want)
		}
	}
	if m.Auth[0].Server != "inbox.example.com" || !strings.Contains(m.Auth[0].Detail, "smtp.mailfrom") {
		t.Errorf("first result = %+v", m.Auth[0])
	}
	spf := ParseAuthResults(nil, []string{"fail (example.net: 203.0.113.4 is not permitted) client-ip=203.0.113.4"})
	if len(spf) != 1 || spf[0].Result != "fail" || spf[0].Server != "Received-SPF" {
		t.Errorf("received-spf = %+v", spf)
	}
}

func TestHeaderOrderAndDecoding(t *testing.T) {
	m, err := Parse(strings.NewReader(nested))
	if err != nil {
		t.Fatal(err)
	}
	if m.Headers[0].Name != "Return-Path" || m.Headers[1].Name != "Received" {
		t.Errorf("order = %v", m.Headers[:2])
	}
	if len(m.Values("received")) != 2 {
		t.Errorf("received values = %d", len(m.Values("received")))
	}
	if !strings.Contains(m.Get("authentication-results"), "dmarc=fail") {
		t.Errorf("folded header not joined: %q", m.Get("Authentication-Results"))
	}
}

func TestCharsets(t *testing.T) {
	cases := []struct{ cs, in, want string }{
		{"iso-8859-9", "\xdd\xfe\xf0\xfd", "İşğı"},
		{"windows-1254", "\x80 \x93ok\x94", "€ “ok”"},
		{"latin1", "caf\xe9", "café"},
		{"UTF-8", "çay", "çay"},
		{"x-unknown", "a\xffb", "a�b"},
	}
	for _, c := range cases {
		if got := DecodeCharset(c.cs, []byte(c.in)); got != c.want {
			t.Errorf("%s: %q, want %q", c.cs, got, c.want)
		}
	}
	if DecodeHeader("=?windows-1254?Q?Kargo_=DDade?=") != "Kargo İade" {
		t.Errorf("windows-1254 word = %q", DecodeHeader("=?windows-1254?Q?Kargo_=DDade?="))
	}
}

func TestLenientAddress(t *testing.T) {
	got := parseAddressList(`"Destek" Ekibi <Destek@Example.COM>`)
	if len(got) != 1 || got[0].Email != "destek@example.com" {
		t.Errorf("lenient = %+v", got)
	}
	if DomainOf("x@") != "" || DomainOf("<a@B.example.org.>") != "b.example.org" {
		t.Error("DomainOf edge cases")
	}
}

func TestPlainLFAndErrors(t *testing.T) {
	m, err := Parse(strings.NewReader("From: a@example.com\nSubject: hi\n\nhello\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(m.Text) != "hello" || len(m.Attachments) != 0 {
		t.Errorf("plain = %q", m.Text)
	}
	if _, err := Parse(strings.NewReader("   ")); err == nil {
		t.Error("empty message accepted")
	}
	if _, err := Parse(strings.NewReader("no header here at all")); err == nil {
		t.Error("headerless message accepted")
	}
}

func TestBrokenBase64KeepsPrefix(t *testing.T) {
	b, err := decodeBody(strings.NewReader("aGVsbG8g\n!!!"), "base64")
	if err == nil || !strings.HasPrefix(string(b), "hello") {
		t.Errorf("got %q, %v", b, err)
	}
}

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{"203.0.113.5": true, "10.1.2.3": false, "127.0.0.1": false, "fe80::1": false, "x": false} {
		if IsPublicIP(ip) != want {
			t.Errorf("%s: want %v", ip, want)
		}
	}
}
