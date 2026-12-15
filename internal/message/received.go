package message

import (
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// Hop is one Received header: a server that handled the message.
type Hop struct {
	From  string    `json:"from,omitempty"`  // name the sender announced (HELO)
	RDNS  string    `json:"rdns,omitempty"`  // name the receiver looked up, if recorded
	IP    string    `json:"ip,omitempty"`    // connecting address, if recorded
	By    string    `json:"by,omitempty"`    // receiving server
	With  string    `json:"with,omitempty"`  // protocol, e.g. ESMTPS
	Date  time.Time `json:"date"`            // zero when unreadable
	Delay string    `json:"delay,omitempty"` // time since the previous hop
	Raw   string    `json:"raw"`
}

var (
	reFrom = regexp.MustCompile(`(?i)\bfrom\s+([^\s;()]+)`)
	reBy   = regexp.MustCompile(`(?i)\bby\s+([^\s;()]+)`)
	reWith = regexp.MustCompile(`(?i)\bwith\s+([^\s;()]+)`)
	reIP   = regexp.MustCompile(`\[(?:IPv6:)?([0-9a-fA-F:.]+)\]`)
	reRDNS = regexp.MustCompile(`\(([A-Za-z0-9.-]+\.[A-Za-z]{2,})[\s)\[]`)
)

// ParseReceived reads Received header values (newest first, as they
// appear in a message) and returns the hops oldest first, which is the
// order the message travelled.
func ParseReceived(values []string) []Hop {
	hops := make([]Hop, 0, len(values))
	for i := len(values) - 1; i >= 0; i-- {
		raw := strings.Join(strings.Fields(values[i]), " ")
		h := Hop{Raw: raw}
		body, date, _ := cutLast(raw, ";")
		if m := reFrom.FindStringSubmatch(body); m != nil {
			h.From = strings.ToLower(m[1])
		}
		if m := reBy.FindStringSubmatch(body); m != nil {
			h.By = strings.ToLower(m[1])
		}
		if m := reWith.FindStringSubmatch(body); m != nil {
			h.With = m[1]
		}
		if fromPart := fromClause(body); fromPart != "" {
			if m := reIP.FindStringSubmatch(fromPart); m != nil && net.ParseIP(m[1]) != nil {
				h.IP = m[1]
			}
			if m := reRDNS.FindStringSubmatch(fromPart); m != nil {
				h.RDNS = strings.ToLower(m[1])
			}
		}
		if t, err := mail.ParseDate(strings.TrimSpace(date)); err == nil {
			h.Date = t
		}
		hops = append(hops, h)
	}
	for i := 1; i < len(hops); i++ {
		a, b := hops[i-1].Date, hops[i].Date
		if !a.IsZero() && !b.IsZero() {
			hops[i].Delay = b.Sub(a).String()
		}
	}
	return hops
}

// fromClause returns the text between "from" and "by", where the sending
// host's address is recorded.
func fromClause(s string) string {
	low := strings.ToLower(s)
	i := strings.Index(low, "from ")
	if i < 0 {
		return ""
	}
	j := strings.Index(low[i:], " by ")
	if j < 0 {
		return s[i:]
	}
	return s[i : i+j]
}

func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// IsPublicIP reports whether ip is a globally routable unicast address.
// Documentation ranges (RFC 5737, RFC 3849) count as public so that demo
// data behaves like real external senders.
func IsPublicIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}
