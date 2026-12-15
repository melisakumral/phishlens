package message

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
)

func textprotoHeader(h mail.Header) textproto.MIMEHeader { return textproto.MIMEHeader(h) }

// walker visits the MIME tree depth-first and fills the message.
type walker struct {
	msg   *Message
	parts int
}

func (w *walker) warn(format string, a ...any) {
	w.msg.Warnings = append(w.msg.Warnings, fmt.Sprintf(format, a...))
}

func (w *walker) walk(h textproto.MIMEHeader, body io.Reader, path string, depth int) {
	w.parts++
	if w.parts > maxParts {
		if w.parts == maxParts+1 {
			w.warn("more than %d MIME parts; the rest were skipped", maxParts)
		}
		return
	}
	ctype, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || ctype == "" {
		if h.Get("Content-Type") != "" {
			w.warn("part %s: unreadable Content-Type %q", path, h.Get("Content-Type"))
		}
		ctype, params = "text/plain", map[string]string{}
	}
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding")))
	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	p := Part{Path: path, Depth: depth, ContentType: ctype, Charset: params["charset"], Encoding: enc, Disposition: disp}
	p.Filename = filename(params, dparams)

	if strings.HasPrefix(ctype, "multipart/") {
		w.msg.Parts = append(w.msg.Parts, p)
		w.multipart(body, params["boundary"], path, depth)
		return
	}
	data, err := decodeBody(body, enc)
	if err != nil {
		w.warn("part %s: %v", path, err)
	}
	p.Size = len(data)
	w.msg.Parts = append(w.msg.Parts, p)

	isFile := disp == "attachment" || p.Filename != "" ||
		!(strings.HasPrefix(ctype, "text/") || strings.HasPrefix(ctype, "multipart/"))
	switch {
	case !isFile && ctype == "text/html":
		w.msg.HTML += DecodeCharset(p.Charset, data)
	case !isFile:
		if w.msg.Text != "" {
			w.msg.Text += "\n"
		}
		w.msg.Text += DecodeCharset(p.Charset, data)
	default:
		name := p.Filename
		if name == "" {
			name = "part-" + path
		}
		w.msg.Attachments = append(w.msg.Attachments, Attachment{
			Filename: name, ContentType: ctype, Inline: disp == "inline",
			Size: len(data), Path: path, Data: data,
		})
	}
}

func (w *walker) multipart(body io.Reader, boundary, path string, depth int) {
	if boundary == "" {
		w.warn("part %s: multipart without a boundary", path)
		return
	}
	if depth >= maxDepth {
		w.warn("part %s: nesting deeper than %d levels skipped", path, maxDepth)
		return
	}
	mr := multipart.NewReader(body, boundary)
	for i := 1; ; i++ {
		// NextRawPart leaves quoted-printable bodies encoded so every
		// transfer encoding is handled in one place.
		part, err := mr.NextRawPart()
		if err == io.EOF {
			return
		}
		if err != nil {
			w.warn("part %s: %v", path, err)
			return
		}
		child := fmt.Sprint(i)
		if path != "0" {
			child = path + "." + child
		}
		w.walk(part.Header, part, child, depth+1)
	}
}

// filename picks the attachment name from Content-Disposition, then from
// the Content-Type name parameter. RFC 2231 is handled by mime; RFC 2047
// words inside quoted names are decoded here.
func filename(ctParams, dispParams map[string]string) string {
	name := dispParams["filename"]
	if name == "" {
		name = ctParams["name"]
	}
	return strings.TrimSpace(DecodeHeader(name))
}

// decodeBody undoes the transfer encoding. Broken base64 or
// quoted-printable yields what could be decoded plus an error.
func decodeBody(r io.Reader, enc string) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxMessage))
	if err != nil {
		return raw, err
	}
	switch enc {
	case "base64":
		clean := bytes.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, raw)
		clean = bytes.TrimRight(clean, "=")
		out := make([]byte, base64.RawStdEncoding.DecodedLen(len(clean)))
		n, err := base64.RawStdEncoding.Decode(out, clean)
		if err != nil {
			return out[:n], fmt.Errorf("base64: %w", err)
		}
		return out[:n], nil
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return out, fmt.Errorf("quoted-printable: %w", err)
		}
		return out, nil
	}
	return raw, nil
}
