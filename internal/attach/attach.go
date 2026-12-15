// Package attach inspects attachments as bytes: names, magic numbers,
// OLE and OOXML macro storage and archive encryption flags. Nothing is
// executed, extracted to disk or sent anywhere.
package attach

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/melisakumral/phishlens/internal/message"
	"github.com/melisakumral/phishlens/internal/rules"
)

// Report is the inspection result for one attachment.
type Report struct {
	Filename    string       `json:"filename"`
	Display     string       `json:"display,omitempty"` // name as a mail client renders it, when it differs
	ContentType string       `json:"contentType"`
	Size        int          `json:"size"`
	SHA256      string       `json:"sha256"`
	Ext         string       `json:"ext,omitempty"`
	Kind        string       `json:"kind"` // what the bytes look like
	Inline      bool         `json:"inline,omitempty"`
	Path        string       `json:"path"`
	Entries     []string     `json:"entries,omitempty"` // archive members, first 25
	Flags       []rules.Flag `json:"flags"`
}

// Risky reports whether any check fired.
func (r Report) Risky() bool { return len(r.Flags) > 0 }

// Kinds reported for the content of a file.
const (
	KindPE      = "Windows executable (PE)"
	KindELF     = "ELF executable"
	KindOLE     = "OLE2 compound file (legacy Office)"
	KindZIP     = "ZIP archive"
	KindOOXML   = "Office Open XML document"
	KindPDF     = "PDF document"
	KindRAR     = "RAR archive"
	Kind7z      = "7-Zip archive"
	KindGzip    = "gzip data"
	KindHTML    = "HTML page"
	KindSVG     = "SVG image"
	KindPNG     = "PNG image"
	KindJPEG    = "JPEG image"
	KindGIF     = "GIF image"
	KindScript  = "script with interpreter line"
	KindText    = "plain text"
	KindUnknown = "binary data"
	KindEmpty   = "empty"
)

var (
	oleMagic   = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	vbaMarkers = [][]byte{utf16le("_VBA_PROJECT"), utf16le("Macros"), []byte("Attribute VB_"), utf16le("VBA")}
)

func utf16le(s string) []byte {
	b := make([]byte, 0, 2*len(s))
	for _, c := range []byte(s) {
		b = append(b, c, 0)
	}
	return b
}

// bidiControls can reorder how a file name is displayed.
var bidiControls = strings.NewReplacer("\u202e", "", "\u202d", "", "\u202a", "", "\u202b", "", "\u2066", "", "\u2067", "", "\u2068", "", "\u2069", "", "\u200f", "", "\u200e", "")

// Inspect checks one attachment against the rule set.
func Inspect(a message.Attachment, set *rules.Set) Report {
	sum := sha256.Sum256(a.Data)
	r := Report{
		Filename: a.Filename, ContentType: a.ContentType, Size: a.Size, Inline: a.Inline,
		Path: a.Path, SHA256: hex.EncodeToString(sum[:]), Flags: []rules.Flag{},
	}
	name := a.Filename
	if clean := bidiControls.Replace(name); clean != name {
		r.Display = visualOrder(name)
		r.flag(set, "att.rtlo", "the name hides its real extension with a bidirectional control: it displays as %q but is %q", r.Display, clean)
		name = clean
	}
	exts := extensions(name)
	if len(exts) > 0 {
		r.Ext = exts[len(exts)-1]
	}
	r.Kind = sniff(a.Data)
	r.checkName(set, exts)
	r.checkContent(set, a.Data)
	r.checkMismatch(set)
	return r
}

// extensions returns the dot-separated suffixes of a name, lowercased,
// ignoring the padding spaces used to push ".exe" out of sight.
func extensions(name string) []string {
	base := path.Base(strings.ReplaceAll(name, "\\", "/"))
	parts := strings.Split(base, ".")
	if len(parts) < 2 {
		return nil
	}
	out := make([]string, 0, len(parts)-1)
	for _, p := range parts[1:] {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && len(p) <= 8 {
			out = append(out, p)
		}
	}
	return out
}

func (r *Report) checkName(set *rules.Set, exts []string) {
	n := len(exts)
	if n == 0 {
		return
	}
	last := exts[n-1]
	switch {
	case n >= 2 && set.InList("executables", last) && set.InList("documents", exts[n-2]):
		r.flag(set, "att.double_extension", "%q looks like a .%s file but its real extension is .%s", r.Filename, exts[n-2], last)
	case set.InList("executables", last):
		r.flag(set, "att.executable", ".%s files run code when opened", last)
	}
	if set.InList("macro", last) {
		r.flag(set, "att.macro_office", ".%s is a macro-enabled Office format", last)
	}
	if last == "html" || last == "htm" || last == "shtml" || last == "svg" || last == "xhtml" {
		r.flag(set, "att.html_page", "a .%s attachment opens as a local page that can imitate a login form", last)
	}
}

func (r *Report) checkContent(set *rules.Set, data []byte) {
	switch r.Kind {
	case KindOLE:
		r.flag(set, "att.ole_container", "the file is an OLE2 compound document, the legacy Office container")
		for _, m := range vbaMarkers {
			if bytes.Contains(data, m) {
				r.flag(set, "att.macro_office", "the OLE container holds a VBA macro storage (%s)", strings.ReplaceAll(string(m), "\x00", ""))
				break
			}
		}
	case KindZIP, KindOOXML:
		r.checkZip(set, data)
	case KindHTML, KindSVG:
		if !r.has("att.html_page") {
			r.flag(set, "att.html_page", "the content is %s and opens as a local page", strings.ToLower(r.Kind))
		}
	case KindPE, KindELF:
		if !r.has("att.executable") && !r.has("att.double_extension") {
			r.flag(set, "att.executable", "the content is a %s whatever the name says", r.Kind)
		}
	}
}

func (r *Report) checkZip(set *rules.Set, data []byte) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	encrypted, macro, inner := 0, "", ""
	for _, f := range zr.File {
		if len(r.Entries) < 25 {
			r.Entries = append(r.Entries, f.Name)
		}
		if f.Flags&0x1 != 0 {
			encrypted++
		}
		low := strings.ToLower(f.Name)
		if strings.HasSuffix(low, "vbaproject.bin") && macro == "" {
			macro = f.Name
		}
		if ext := path.Ext(low); ext != "" && set.InList("executables", ext) && inner == "" {
			inner = f.Name
		}
	}
	if encrypted > 0 {
		r.flag(set, "att.encrypted_archive", "%d of %d archive members are password-protected, so filters cannot look inside", encrypted, len(zr.File))
	}
	if macro != "" {
		r.flag(set, "att.macro_office", "the package contains %s, compiled VBA macros", macro)
	}
	if inner != "" && !r.has("att.executable") {
		r.flag(set, "att.executable", "the archive contains the executable %q", inner)
	}
}

// expect maps an extension to the content kinds it may legitimately have.
var expect = map[string][]string{
	"pdf": {KindPDF}, "doc": {KindOLE}, "xls": {KindOLE}, "ppt": {KindOLE}, "msg": {KindOLE},
	"docx": {KindOOXML, KindZIP}, "xlsx": {KindOOXML, KindZIP}, "pptx": {KindOOXML, KindZIP},
	"docm": {KindOOXML, KindZIP}, "xlsm": {KindOOXML, KindZIP}, "pptm": {KindOOXML, KindZIP},
	"zip": {KindZIP, KindOOXML}, "rar": {KindRAR}, "7z": {Kind7z}, "gz": {KindGzip},
	"exe": {KindPE}, "dll": {KindPE}, "scr": {KindPE},
	"png": {KindPNG}, "jpg": {KindJPEG}, "jpeg": {KindJPEG}, "gif": {KindGIF},
	"html": {KindHTML}, "htm": {KindHTML}, "svg": {KindSVG, KindHTML},
	"txt": {KindText}, "csv": {KindText},
}

// mimeKinds maps declared Content-Types to the kinds they promise.
var mimeKinds = map[string][]string{
	"application/pdf":    {KindPDF},
	"application/msword": {KindOLE},
	"application/zip":    {KindZIP, KindOOXML},
	"image/png":          {KindPNG},
	"image/jpeg":         {KindJPEG},
	"image/gif":          {KindGIF},
}

func (r *Report) checkMismatch(set *rules.Set) {
	if r.Kind == KindEmpty {
		return
	}
	if kinds, ok := mimeKinds[strings.ToLower(r.ContentType)]; ok && !contains(kinds, r.Kind) {
		r.flag(set, "att.type_mismatch", "declared as %s but the bytes are %s", r.ContentType, strings.ToLower(r.Kind))
		return
	}
	if kinds, ok := expect[r.Ext]; ok && !contains(kinds, r.Kind) {
		r.flag(set, "att.type_mismatch", "named .%s but the bytes are %s", r.Ext, strings.ToLower(r.Kind))
	}
}

// sniff names the content by its leading bytes.
func sniff(b []byte) string {
	head := b
	if len(head) > 512 {
		head = head[:512]
	}
	low := bytes.ToLower(bytes.TrimLeft(head, " \t\r\n\ufeff"))
	switch {
	case len(b) == 0:
		return KindEmpty
	case bytes.HasPrefix(b, []byte("MZ")):
		return KindPE
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return KindELF
	case bytes.HasPrefix(b, oleMagic):
		return KindOLE
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		if bytes.Contains(b[:min(len(b), 4096)], []byte("[Content_Types].xml")) {
			return KindOOXML
		}
		return KindZIP
	case bytes.HasPrefix(b, []byte("%PDF-")):
		return KindPDF
	case bytes.HasPrefix(b, []byte("Rar!\x1a\x07")):
		return KindRAR
	case bytes.HasPrefix(b, []byte("7z\xbc\xaf\x27\x1c")):
		return Kind7z
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		return KindGzip
	case bytes.HasPrefix(b, []byte("\x89PNG")):
		return KindPNG
	case bytes.HasPrefix(b, []byte{0xFF, 0xD8, 0xFF}):
		return KindJPEG
	case bytes.HasPrefix(b, []byte("GIF8")):
		return KindGIF
	case bytes.HasPrefix(low, []byte("<svg")) || (bytes.HasPrefix(low, []byte("<?xml")) && bytes.Contains(low, []byte("<svg"))):
		return KindSVG
	case bytes.HasPrefix(low, []byte("<!doctype html")) || bytes.HasPrefix(low, []byte("<html")) || bytes.Contains(low, []byte("<form")):
		return KindHTML
	case bytes.HasPrefix(b, []byte("#!")):
		return KindScript
	case isText(head):
		return KindText
	}
	return KindUnknown
}

func isText(b []byte) bool {
	if !utf8.Valid(b) {
		// the head may cut a rune in half
		if len(b) < 4 || !utf8.Valid(b[:len(b)-3]) {
			return false
		}
	}
	for _, c := range b {
		if c < 0x09 || (c > 0x0D && c < 0x20) || c == 0x7F {
			return false
		}
	}
	return true
}

// visualOrder approximates how a right-to-left override renders a name:
// everything after U+202E appears reversed.
func visualOrder(name string) string {
	i := strings.Index(name, "\u202e")
	if i < 0 {
		return bidiControls.Replace(name)
	}
	tail := []rune(bidiControls.Replace(name[i:]))
	for a, b := 0, len(tail)-1; a < b; a, b = a+1, b-1 {
		tail[a], tail[b] = tail[b], tail[a]
	}
	return bidiControls.Replace(name[:i]) + string(tail)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (r *Report) has(id string) bool {
	for _, f := range r.Flags {
		if f.Rule == id {
			return true
		}
	}
	return false
}

func (r *Report) flag(set *rules.Set, id, format string, a ...any) {
	if _, ok := set.Rule(id); !ok || r.has(id) {
		return
	}
	r.Flags = append(r.Flags, rules.Flag{Rule: id, Reason: fmt.Sprintf(format, a...)})
}
