package attach

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/melisakumral/phishlens/internal/message"
	"github.com/melisakumral/phishlens/internal/rules"
)

func ids(r Report) string {
	out := make([]string, 0, len(r.Flags))
	for _, f := range r.Flags {
		out = append(out, f.Rule)
	}
	return strings.Join(out, ",")
}

func zipOf(t *testing.T, files map[string]string, encrypted bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		h := &zip.FileHeader{Name: name, Method: zip.Store}
		if encrypted {
			h.Flags |= 0x1
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func inspect(name, ctype string, data []byte) Report {
	return Inspect(message.Attachment{Filename: name, ContentType: ctype, Data: data, Size: len(data), Path: "2"}, rules.Default())
}

func TestNames(t *testing.T) {
	text := []byte("harmless placeholder text\n")
	cases := []struct{ name, ctype, want string }{
		{"fatura.pdf.exe", "application/pdf", "att.double_extension,att.type_mismatch"},
		{"Fatura.PDF     .EXE", "application/octet-stream", "att.double_extension,att.type_mismatch"},
		{"setup.exe", "application/octet-stream", "att.executable,att.type_mismatch"},
		{"notlar.txt", "text/plain", ""},
		{"rapor.docm", "application/octet-stream", "att.macro_office,att.type_mismatch"},
		{"giris.html", "text/html", "att.html_page,att.type_mismatch"},
		{"kampanya.js", "application/javascript", "att.executable"},
	}
	for _, c := range cases {
		r := inspect(c.name, c.ctype, text)
		if got := ids(r); got != c.want {
			t.Errorf("%q: %q, want %q (%v)", c.name, got, c.want, r.Flags)
		}
	}
}

func TestRTLO(t *testing.T) {
	r := inspect("fatura\u202efdp.exe", "application/octet-stream", []byte("MZ\x90\x00"))
	if !strings.HasPrefix(ids(r), "att.rtlo") {
		t.Fatalf("flags = %v", r.Flags)
	}
	if r.Display != "faturaexe.pdf" || r.Ext != "exe" {
		t.Errorf("display = %q ext = %q", r.Display, r.Ext)
	}
}

func TestOLEMacro(t *testing.T) {
	data := append(append([]byte{}, oleMagic...), make([]byte, 64)...)
	data = append(data, utf16le("_VBA_PROJECT")...)
	r := inspect("siparis.doc", "application/msword", data)
	if r.Kind != KindOLE || ids(r) != "att.ole_container,att.macro_office" {
		t.Errorf("kind=%q flags=%v", r.Kind, r.Flags)
	}
	plain := inspect("eski.doc", "application/msword", append(append([]byte{}, oleMagic...), make([]byte, 64)...))
	if ids(plain) != "att.ole_container" {
		t.Errorf("plain OLE = %v", plain.Flags)
	}
}

func TestOOXMLMacroAndArchives(t *testing.T) {
	docm := zipOf(t, map[string]string{"[Content_Types].xml": "<Types/>", "word/vbaProject.bin": "placeholder"}, false)
	r := inspect("teklif.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", docm)
	if r.Kind != KindOOXML || ids(r) != "att.macro_office" || len(r.Entries) != 2 {
		t.Errorf("docx with vba: kind=%q flags=%v entries=%v", r.Kind, r.Flags, r.Entries)
	}
	enc := zipOf(t, map[string]string{"belge.txt": "x"}, true)
	r = inspect("belgeler.zip", "application/zip", enc)
	if ids(r) != "att.encrypted_archive" {
		t.Errorf("encrypted zip = %v", r.Flags)
	}
	inner := zipOf(t, map[string]string{"odeme.scr": "x"}, false)
	r = inspect("odeme.zip", "application/zip", inner)
	if ids(r) != "att.executable" || !strings.Contains(r.Flags[0].Reason, "odeme.scr") {
		t.Errorf("zip with executable = %v", r.Flags)
	}
}

func TestSniff(t *testing.T) {
	cases := map[string]string{
		"%PDF-1.7\n":                KindPDF,
		"MZ\x90\x00":                KindPE,
		"\x89PNG\r\n":               KindPNG,
		"<!DOCTYPE html><p>":        KindHTML,
		"  <svg xmlns='x'>":         KindSVG,
		"#!/bin/sh\n":               KindScript,
		"Merhaba dünya":             KindText,
		"\x00\x01\x02\x03":          KindUnknown,
		"":                          KindEmpty,
		"Rar!\x1a\x07\x00":          KindRAR,
		"text with <form action=x>": KindHTML,
	}
	for in, want := range cases {
		if got := sniff([]byte(in)); got != want {
			t.Errorf("sniff(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHashAndCleanPDF(t *testing.T) {
	r := inspect("ekstre.pdf", "application/pdf", []byte("%PDF-1.4 placeholder"))
	if r.Risky() {
		t.Errorf("clean pdf flagged: %v", r.Flags)
	}
	if len(r.SHA256) != 64 || r.Kind != KindPDF {
		t.Errorf("sha=%q kind=%q", r.SHA256, r.Kind)
	}
}

func TestPEUnderInnocentName(t *testing.T) {
	r := inspect("resim.jpg", "image/jpeg", []byte("MZ\x90\x00\x03"))
	if ids(r) != "att.executable,att.type_mismatch" {
		t.Errorf("flags = %v", r.Flags)
	}
}
