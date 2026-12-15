// Package message reads an RFC 5322 e-mail (.eml) into a structured form:
// decoded headers, addresses, the Received chain, authentication results,
// text and HTML bodies and attachments. It only parses bytes; it never
// resolves names, follows links or opens attachments.
package message

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"os"
	"strings"
	"time"
)

const (
	maxMessage = 25 << 20 // largest message read, in bytes
	maxDepth   = 12       // deepest multipart nesting followed
	maxParts   = 400      // most MIME parts walked
)

// Address is a parsed mailbox.
type Address struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

// Domain returns the lowercased part after the last @, or "".
func (a Address) Domain() string { return DomainOf(a.Email) }

// String formats the address as "Name <email>".
func (a Address) String() string {
	if a.Name == "" {
		return a.Email
	}
	return fmt.Sprintf("%s <%s>", a.Name, a.Email)
}

// DomainOf returns the lowercased domain of an address or "".
func DomainOf(email string) string {
	email = strings.Trim(strings.TrimSpace(email), "<>")
	i := strings.LastIndexByte(email, '@')
	if i < 0 || i == len(email)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimRight(email[i+1:], "."))
}

// Header is one decoded header field, in message order.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Part describes one node of the MIME tree.
type Part struct {
	Path        string `json:"path"` // "1", "1.2", ... ; "0" is the root
	Depth       int    `json:"depth"`
	ContentType string `json:"contentType"`
	Charset     string `json:"charset,omitempty"`
	Encoding    string `json:"encoding,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	Filename    string `json:"filename,omitempty"`
	Size        int    `json:"size"` // decoded bytes; 0 for containers
}

// Attachment is a decoded file part. Data is never executed or written
// to disk by phishlens.
type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Inline      bool   `json:"inline,omitempty"`
	Size        int    `json:"size"`
	Path        string `json:"path"`
	Data        []byte `json:"-"`
}

// Message is a parsed e-mail.
type Message struct {
	Subject     string       `json:"subject"`
	From        Address      `json:"from"`
	ReplyTo     []Address    `json:"replyTo,omitempty"`
	ReturnPath  string       `json:"returnPath,omitempty"`
	To          []Address    `json:"to,omitempty"`
	Date        time.Time    `json:"date"`
	MessageID   string       `json:"messageId,omitempty"`
	Headers     []Header     `json:"headers"`
	Received    []Hop        `json:"received"`
	Auth        []AuthResult `json:"auth"`
	Text        string       `json:"-"`
	HTML        string       `json:"-"`
	Parts       []Part       `json:"parts"`
	Attachments []Attachment `json:"attachments"`
	Size        int          `json:"size"`
	Warnings    []string     `json:"warnings,omitempty"`
}

// Get returns the first decoded value of the named header (case-insensitive).
func (m *Message) Get(name string) string {
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Values returns every decoded value of the named header, in order.
func (m *Message) Values(name string) []string {
	var out []string
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

var decoder = &mime.WordDecoder{CharsetReader: charsetReader}

// DecodeHeader decodes RFC 2047 encoded-words, leaving undecodable text as is.
func DecodeHeader(v string) string {
	d, err := decoder.DecodeHeader(v)
	if err != nil {
		return v
	}
	return d
}

// ParseFile reads and parses the message stored at path.
func ParseFile(path string) (*Message, error) {
	f, err := os.Open(path) // #nosec G304 -- the user names the file to inspect
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return Parse(f)
}

// Parse reads one message from r.
func Parse(r io.Reader) (*Message, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxMessage+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxMessage {
		return nil, fmt.Errorf("message larger than %d MiB", maxMessage>>20)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("empty message")
	}
	headers, err := rawHeaders(raw)
	if err != nil {
		return nil, err
	}
	mm, err := mail.ReadMessage(bytes.NewReader(normalizeEOL(raw)))
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}
	m := &Message{Size: len(raw), Headers: headers}
	m.readEnvelope(mm.Header)
	w := walker{msg: m}
	w.walk(textprotoHeader(mm.Header), mm.Body, "0", 0)
	if m.Attachments == nil {
		m.Attachments = []Attachment{}
	}
	return m, nil
}

// normalizeEOL converts CRLF line endings to LF so headers, boundaries and
// bodies are handled with a single line ending.
func normalizeEOL(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }

// rawHeaders lists the header fields in order with folding removed and
// encoded-words decoded. net/mail keeps only a map, which loses order.
func rawHeaders(raw []byte) ([]Header, error) {
	var out []Header
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1].Value += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.ContainsAny(name, " \t") {
			continue // tolerate a stray line, as mail clients do
		}
		out = append(out, Header{Name: name, Value: strings.TrimSpace(value)})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read headers: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("no header fields found")
	}
	for i := range out {
		out[i].Value = DecodeHeader(out[i].Value)
	}
	return out, nil
}

func (m *Message) readEnvelope(h mail.Header) {
	m.Subject = DecodeHeader(h.Get("Subject"))
	if a := parseAddressList(h.Get("From")); len(a) > 0 {
		m.From = a[0]
	}
	m.ReplyTo = parseAddressList(h.Get("Reply-To"))
	m.To = parseAddressList(h.Get("To"))
	m.ReturnPath = strings.Trim(strings.TrimSpace(h.Get("Return-Path")), "<>")
	m.MessageID = strings.TrimSpace(h.Get("Message-ID"))
	if d, err := mail.ParseDate(h.Get("Date")); err == nil {
		m.Date = d
	} else if h.Get("Date") != "" {
		m.Warnings = append(m.Warnings, "unreadable Date header")
	}
	m.Received = ParseReceived(h["Received"])
	m.Auth = ParseAuthResults(h["Authentication-Results"], h["Received-Spf"])
}

var addrParser = mail.AddressParser{WordDecoder: decoder}

// parseAddressList parses an address list, falling back to a lenient scan
// for the malformed headers phishing mail often carries.
func parseAddressList(v string) []Address {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	if list, err := addrParser.ParseList(v); err == nil {
		out := make([]Address, 0, len(list))
		for _, a := range list {
			out = append(out, Address{Name: a.Name, Email: strings.ToLower(a.Address)})
		}
		return out
	}
	dec := DecodeHeader(v)
	if i, j := strings.LastIndexByte(dec, '<'), strings.LastIndexByte(dec, '>'); i >= 0 && j > i {
		name := strings.Trim(strings.TrimSpace(dec[:i]), `"`)
		return []Address{{Name: name, Email: strings.ToLower(strings.TrimSpace(dec[i+1 : j]))}}
	}
	if strings.Contains(dec, "@") {
		return []Address{{Email: strings.ToLower(strings.Fields(dec)[0])}}
	}
	return nil
}
