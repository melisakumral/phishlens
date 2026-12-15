package engine

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/melisakumral/phishlens/internal/links"
	"github.com/melisakumral/phishlens/internal/message"
	"github.com/melisakumral/phishlens/internal/rules"
)

// orgWords in a display name claim an organisation or a role; on a
// free-mail address they are a classic impersonation sign.
var orgWords = regexp.MustCompile(`\b(bank|banka|bankasi|kargo|cargo|courier|delivery|destek|support|security|guvenlik|e-?devlet|vergi|tax|ceo|cfo|genel mudur|mudur|director|muhasebe|finance|finans|accounting|admin|yonetim|service|hizmet|musteri|customer|it department|bilgi islem)\b`)

var reDisplayDomain = regexp.MustCompile(`(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b`)

func checkSender(c *collector, m *message.Message) {
	from := m.From.Domain()
	checkAuth(c, m)

	if from != "" {
		for _, rt := range m.ReplyTo {
			if d := rt.Domain(); d != "" && links.Registrable(d) != links.Registrable(from) {
				c.add("sender.reply_to_mismatch", fmt.Sprintf("replies go to %s, not to the sender's domain %s", rt.Email, from), rt.Email)
				break
			}
		}
		if rp := message.DomainOf(m.ReturnPath); rp != "" && links.Registrable(rp) != links.Registrable(from) {
			c.add("sender.return_path_mismatch", fmt.Sprintf("bounces go to %s while the mail claims to be from %s", rp, from), m.ReturnPath)
		}
		if id := message.DomainOf(m.MessageID); id != "" {
			idReg := links.Registrable(id)
			if idReg != links.Registrable(from) && idReg != links.Registrable(message.DomainOf(m.ReturnPath)) {
				c.add("sender.message_id_mismatch", fmt.Sprintf("the Message-ID was created by %s", id), m.MessageID)
			}
		}
		checkLookalikeSender(c, from)
	}
	checkDisplayName(c, m.From)
	checkHops(c, m.Received)
}

func checkAuth(c *collector, m *message.Message) {
	if len(m.Auth) == 0 {
		c.add("auth.missing", "no server recorded SPF, DKIM or DMARC results for this message", "")
		return
	}
	switch v := message.Verdict(m.Auth, "spf"); v {
	case "fail", "permerror":
		c.add("auth.spf_fail", fmt.Sprintf("SPF %s: the sending server is not authorised for the envelope domain", v), authDetail(m.Auth, "spf"))
	case "softfail":
		c.add("auth.spf_softfail", "SPF softfail: the domain says this server is probably not one of its senders", authDetail(m.Auth, "spf"))
	}
	switch v := message.Verdict(m.Auth, "dkim"); v {
	case "fail", "permerror":
		c.add("auth.dkim_fail", "DKIM fail: the signature does not match the message", authDetail(m.Auth, "dkim"))
	case "none", "":
		c.add("auth.dkim_none", "the message carries no DKIM signature", "")
	}
	if v := message.Verdict(m.Auth, "dmarc"); v == "fail" || v == "permerror" {
		c.add("auth.dmarc_fail", fmt.Sprintf("DMARC fail for %s: the visible sender is not backed by SPF or DKIM", m.From.Domain()), authDetail(m.Auth, "dmarc"))
	}
}

func authDetail(results []message.AuthResult, method string) string {
	for _, r := range results {
		if r.Method == method {
			return strings.TrimSpace(r.Method + "=" + r.Result + " " + r.Detail)
		}
	}
	return ""
}

func checkLookalikeSender(c *collector, domain string) {
	uni, puny := links.ToUnicode(domain)
	if label, scripts, ok := links.MixedScript(uni); ok {
		c.add("sender.lookalike_domain", fmt.Sprintf("the sender domain label %q mixes %s letters", label, strings.Join(scripts, " and ")), uni)
		return
	}
	if why, ok := links.Lookalike(domain, c.set); ok {
		c.add("sender.lookalike_domain", "sender "+why, uni)
		return
	}
	if puny {
		c.add("sender.lookalike_domain", fmt.Sprintf("the sender domain %s is punycode for %q", domain, uni), uni)
	}
}

func checkDisplayName(c *collector, from message.Address) {
	name := strings.TrimSpace(from.Name)
	if name == "" || from.Email == "" {
		return
	}
	lowName := strings.ToLower(name)
	if strings.Contains(lowName, "@") && !strings.Contains(lowName, from.Email) {
		c.add("sender.display_name_spoof", fmt.Sprintf("the name %q shows an address, but the mail comes from %s", name, from.Email), name)
	} else if m := reDisplayDomain.FindStringSubmatch(lowName); m != nil &&
		links.Registrable(m[1]) != links.Registrable(from.Domain()) {
		c.add("sender.display_name_spoof", fmt.Sprintf("the name %q names %s, but the mail comes from %s", name, m[1], from.Domain()), name)
	}
	if c.set.InList("freeMail", from.Domain()) {
		if w := orgWords.FindString(rules.Fold(name)); w != "" {
			c.add("sender.freemail_brand", fmt.Sprintf("%q presents itself as %q but writes from the free-mail domain %s", name, w, from.Domain()), from.Email)
		}
	}
}

func checkHops(c *collector, hops []message.Hop) {
	if len(hops) > 8 {
		c.add("received.many_hops", fmt.Sprintf("the message passed %d servers", len(hops)), "")
	}
	for i := 1; i < len(hops); i++ {
		a, b := hops[i-1].Date, hops[i].Date
		if a.IsZero() || b.IsZero() {
			continue
		}
		if b.Before(a.Add(-5 * time.Minute)) {
			c.add("received.time_order", fmt.Sprintf("hop %d (%s) is stamped %s before hop %d", i+1, hops[i].By, a.Sub(b).Round(time.Second), i), hops[i].Raw)
			return
		}
	}
}
