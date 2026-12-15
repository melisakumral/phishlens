package links

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// RFC 3492 parameters for IDNA.
const (
	pcBase        = 36
	pcTMin        = 1
	pcTMax        = 26
	pcSkew        = 38
	pcDamp        = 700
	pcInitialBias = 72
	pcInitialN    = 128
)

var errPunycode = errors.New("invalid punycode")

// decodePunycode decodes the part of a label after "xn--".
func decodePunycode(s string) (string, error) {
	var out []rune
	basic := ""
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		basic, s = s[:i], s[i+1:]
	}
	for _, r := range basic {
		if r >= utf8.RuneSelf {
			return "", errPunycode
		}
		out = append(out, r)
	}
	n, bias, i := pcInitialN, pcInitialBias, 0
	for pos := 0; pos < len(s); {
		oldi, w := i, 1
		for k := pcBase; ; k += pcBase {
			if pos >= len(s) {
				return "", errPunycode
			}
			d := digit(s[pos])
			pos++
			if d < 0 || d > (1<<30-i)/w {
				return "", errPunycode
			}
			i += d * w
			t := k - bias
			switch {
			case t < pcTMin:
				t = pcTMin
			case t > pcTMax:
				t = pcTMax
			}
			if d < t {
				break
			}
			w *= pcBase - t
			if w > 1<<30 {
				return "", errPunycode
			}
		}
		count := len(out) + 1
		bias = adapt(i-oldi, count, oldi == 0)
		n += i / count
		i %= count
		if n > utf8.MaxRune || len(out) > 255 {
			return "", errPunycode
		}
		out = append(out, 0)
		copy(out[i+1:], out[i:])
		out[i] = rune(n) // #nosec G115 -- n is checked against utf8.MaxRune above
		i++
	}
	return string(out), nil
}

func digit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c-'0') + 26
	case c >= 'a' && c <= 'z':
		return int(c - 'a')
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	}
	return -1
}

func adapt(delta, count int, first bool) int {
	if first {
		delta /= pcDamp
	} else {
		delta /= 2
	}
	delta += delta / count
	k := 0
	for delta > ((pcBase-pcTMin)*pcTMax)/2 {
		delta /= pcBase - pcTMin
		k += pcBase
	}
	return k + (pcBase-pcTMin+1)*delta/(delta+pcSkew)
}

// ToUnicode decodes every xn-- label of host. Labels that fail to decode
// are kept as they are. It reports whether any label was punycode.
func ToUnicode(host string) (string, bool) {
	labels := strings.Split(host, ".")
	found := false
	for i, l := range labels {
		if len(l) > 4 && strings.EqualFold(l[:4], "xn--") {
			found = true
			if u, err := decodePunycode(l[4:]); err == nil {
				labels[i] = u
			}
		}
	}
	return strings.Join(labels, "."), found
}
