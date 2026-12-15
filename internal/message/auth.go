package message

import "strings"

// AuthResult is one verdict from an Authentication-Results (RFC 8601) or
// Received-SPF header, as recorded by the receiving server. phishlens does
// not re-run the checks: that would need DNS.
type AuthResult struct {
	Method string `json:"method"` // spf, dkim, dmarc, arc, ...
	Result string `json:"result"` // pass, fail, softfail, neutral, none, ...
	Detail string `json:"detail,omitempty"`
	Server string `json:"server,omitempty"` // authserv-id
}

// ParseAuthResults reads Authentication-Results and Received-SPF values.
func ParseAuthResults(authResults, receivedSPF []string) []AuthResult {
	out := []AuthResult{}
	for _, v := range authResults {
		fields := splitOutsideParens(v, ';')
		if len(fields) == 0 {
			continue
		}
		server := ""
		if !strings.Contains(fields[0], "=") {
			server = strings.Fields(fields[0] + " ")[0]
			fields = fields[1:]
		}
		for _, f := range fields {
			f = strings.TrimSpace(f)
			mr, detail, _ := strings.Cut(f, " ")
			method, result, ok := strings.Cut(mr, "=")
			if !ok || method == "" {
				continue
			}
			out = append(out, AuthResult{
				Method: strings.ToLower(method),
				Result: strings.ToLower(strings.Trim(result, "()")),
				Detail: strings.TrimSpace(detail),
				Server: server,
			})
		}
	}
	for _, v := range receivedSPF {
		v = strings.TrimSpace(v)
		result, detail, _ := strings.Cut(v, " ")
		if result == "" {
			continue
		}
		out = append(out, AuthResult{Method: "spf", Result: strings.ToLower(result), Detail: strings.TrimSpace(detail), Server: "Received-SPF"})
	}
	return out
}

// Verdict returns the first result recorded for method ("" when absent).
func Verdict(results []AuthResult, method string) string {
	for _, r := range results {
		if r.Method == method {
			return r.Result
		}
	}
	return ""
}

// splitOutsideParens splits s on sep, ignoring separators inside
// RFC 5322 comments.
func splitOutsideParens(s string, sep rune) []string {
	var out []string
	depth, start := 0, 0
	for i, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case r == sep && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		out = append(out, s[start:])
	}
	return out
}
