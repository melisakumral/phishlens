package htmlscan

import (
	"strings"
	"testing"
)

func TestAnchorsAndText(t *testing.T) {
	doc := Scan(`<!DOCTYPE html><html><head><title>x</title><style>p{color:red}</style></head>
<body><p>Merhaba &amp; ho&#351; geldiniz</p>
<a HREF='https://login.example.net/verify?id=1&amp;t=2'>https://bank.example.com/giris</a>
<a href=http://203.0.113.10/x class=btn>  Hesab&#305;m&#305;
 g&ouml;r  </a>
<!-- <a href="https://hidden.example.org">comment</a> -->
<a name="top">no href</a>
<a href="https://img.example.org"><img src="logo.png" alt="Logo"></a>
<script>var a = "<a href='https://script.example.org'>";</script>
</body></html>`)
	want := []Anchor{
		{Href: "https://login.example.net/verify?id=1&t=2", Text: "https://bank.example.com/giris", Tag: "a"},
		{Href: "http://203.0.113.10/x", Text: "Hesabımı gör", Tag: "a"},
		{Href: "https://img.example.org", Text: "Logo", Tag: "a"},
	}
	if len(doc.Anchors) != len(want) {
		t.Fatalf("anchors = %+v", doc.Anchors)
	}
	for i, w := range want {
		if doc.Anchors[i] != w {
			t.Errorf("anchor %d = %+v, want %+v", i, doc.Anchors[i], w)
		}
	}
	if !strings.HasPrefix(doc.Text, "Merhaba & hoş geldiniz") {
		t.Errorf("text = %q", doc.Text)
	}
	for _, bad := range []string{"color:red", "script.example.org", "hidden.example.org", "x\n"} {
		if strings.Contains(doc.Text, bad) {
			t.Errorf("text leaks %q: %q", bad, doc.Text)
		}
	}
}

func TestFormsFramesAndHidden(t *testing.T) {
	doc := Scan(`<form action="https://collect.example.net/post" method=post><input name=pw></form>
<iframe src="https://frame.example.org/"></iframe>
<area href="https://map.example.org" alt="harita">
<span style="display: none">gizli</span><div style="FONT-SIZE:0px">x</div>`)
	if doc.Forms != 1 || doc.Hidden != 2 {
		t.Errorf("forms=%d hidden=%d", doc.Forms, doc.Hidden)
	}
	tags := []string{}
	for _, a := range doc.Anchors {
		tags = append(tags, a.Tag)
	}
	if strings.Join(tags, ",") != "form,iframe,area" {
		t.Errorf("tags = %v", tags)
	}
}

func TestBrokenMarkup(t *testing.T) {
	doc := Scan(`a < b and <a href="https://x.example.com">unclosed`)
	if len(doc.Anchors) != 1 || doc.Anchors[0].Text != "unclosed" {
		t.Errorf("anchors = %+v", doc.Anchors)
	}
	if !strings.HasPrefix(doc.Text, "a < b and") {
		t.Errorf("text = %q", doc.Text)
	}
	if Text(`<a href="x`) != `<a href="x` {
		t.Errorf("truncated tag = %q", Text(`<a href="x`))
	}
	if Text("<p>one</p><p>two</p>") != "one\n\ntwo" {
		t.Errorf("blocks = %q", Text("<p>one</p><p>two</p>"))
	}
}
