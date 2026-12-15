package message

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// cp1252High maps bytes 0x80-0x9F of windows-1252 and windows-1254 to
// runes; zero entries are undefined and decode as U+FFFD.
var cp1252High = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0, 0x0178,
}

// latin5 holds the six code points where ISO-8859-9 (Turkish) differs
// from ISO-8859-1.
var latin5 = map[byte]rune{
	0xD0: 'Ğ', 0xDD: 'İ', 0xDE: 'Ş',
	0xF0: 'ğ', 0xFD: 'ı', 0xFE: 'ş',
}

// normCharset lowercases a charset label and folds common aliases.
func normCharset(label string) string {
	l := strings.ToLower(strings.Trim(strings.TrimSpace(label), `"'`))
	switch l {
	case "", "utf8", "utf-8", "us-ascii", "ascii", "ansi_x3.4-1968":
		return "utf-8"
	case "latin1", "iso8859-1", "iso_8859-1", "iso-8859-1", "l1":
		return "iso-8859-1"
	case "latin5", "iso8859-9", "iso_8859-9", "iso-8859-9", "l5":
		return "iso-8859-9"
	case "cp1252", "windows-1252", "x-cp1252":
		return "windows-1252"
	case "cp1254", "windows-1254", "x-cp1254":
		return "windows-1254"
	}
	return l
}

// SupportedCharset reports whether DecodeCharset can convert label.
func SupportedCharset(label string) bool {
	switch normCharset(label) {
	case "utf-8", "iso-8859-1", "iso-8859-9", "windows-1252", "windows-1254":
		return true
	}
	return false
}

// DecodeCharset converts b from the named charset to UTF-8. Unknown
// charsets are returned as-is with invalid UTF-8 sequences replaced.
func DecodeCharset(label string, b []byte) string {
	cs := normCharset(label)
	if cs == "utf-8" || !SupportedCharset(cs) {
		return strings.ToValidUTF8(string(b), "�")
	}
	var sb strings.Builder
	sb.Grow(len(b) + len(b)/4)
	for _, c := range b {
		switch {
		case c < 0x80:
			sb.WriteByte(c)
		case c < 0xA0 && (cs == "windows-1252" || cs == "windows-1254"):
			r := cp1252High[c-0x80]
			if r == 0 {
				r = utf8.RuneError
			}
			sb.WriteRune(r)
		case cs == "iso-8859-9" || cs == "windows-1254":
			if r, ok := latin5[c]; ok {
				sb.WriteRune(r)
			} else {
				sb.WriteRune(rune(c))
			}
		default:
			sb.WriteRune(rune(c))
		}
	}
	return sb.String()
}

// charsetReader adapts DecodeCharset to mime.WordDecoder.CharsetReader.
func charsetReader(label string, input io.Reader) (io.Reader, error) {
	if !SupportedCharset(label) {
		return nil, fmt.Errorf("unsupported charset %q", label)
	}
	b, err := io.ReadAll(io.LimitReader(input, maxMessage))
	if err != nil {
		return nil, err
	}
	return bytes.NewReader([]byte(DecodeCharset(label, b))), nil
}
