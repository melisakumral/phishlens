<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="phishlens" width="320">
  </picture>
</p>

<p align="center">An offline x-ray for suspicious e-mail: sender, links, attachments and wording, scored with reasons. Reads Turkish as well as English.</p>

<p align="center">
  <a href="https://github.com/melisakumral/phishlens/actions/workflows/ci.yml"><img src="https://github.com/melisakumral/phishlens/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/melisakumral/phishlens/actions/workflows/codeql.yml"><img src="https://github.com/melisakumral/phishlens/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

## What it does

A reported message usually arrives as an `.eml` file. Opening it in a mail
client to look at it is exactly what the sender hoped for. phishlens parses
the file instead, without touching the network, and answers four questions:

**Is the sender who it claims to be?**
- reads the Received chain oldest first, with hop delays, and flags clocks
  that run backwards and unusually long relay chains;
- takes SPF, DKIM and DMARC verdicts from `Authentication-Results` and
  `Received-SPF` (it does not re-check them; it has no network);
- compares From with Reply-To and Return-Path, catches display names that
  carry another address (`"ceo@corp.example.com" <x@mail.example.net>`),
  organisation names on free mailboxes, look-alike sender domains and
  Message-ID domains unrelated to the sender.

**Does a link go somewhere other than it says?**
- pairs the visible text of every anchor with its real target;
- flags URL shorteners, raw IP hosts, `user@host` tricks, plain http and
  data/javascript URLs;
- decodes punycode, spots Cyrillic or Greek letters mixed into Latin labels,
  and compares confusable skeletons against your protected domains, so
  a punycode label and `bаnk.example.com` (with a Cyrillic а) both surface;
- flags HTML forms and text hidden from the reader.

**Could an attachment run code?**
- sniffs the real type from magic bytes, not the name;
- flags double extensions (`fatura.pdf.exe`), right-to-left override names,
  executables and scripts, HTML pages, macro Office files (OLE containers with VBA
  streams, OOXML with `vbaProject.bin`) and password-protected archives.

**Is the text trying to scare or rush the reader?**
- folds the text with Turkish casing rules (`İ`/`ı`) and strips diacritics,
  then matches phrase groups: pressure, threats, credential requests and the
  common pretexts in Turkish (kargo, e-Devlet, banka, vergi iadesi, ödül,
  CEO fraud) and English (delivery, tax refund, prize, BEC);
- raises the stakes when a pretext is combined with pressure or a credential
  request.

Every finding has a weight and a sentence explaining it. The weights combine
into a score from 0 to 100 and a level: clean, low, suspicious, dangerous,
critical. All checks, phrases and lists live in a JSON rule file you can
extend.

It runs as a CLI (`analyze`, `batch`, `rules`) or as a local dashboard
(`serve`) that watches a folder and unfolds each message layer by layer.

## Screenshots

The overview ranks the inbox by risk; each row shows the four layer scores.

![Overview](docs/screenshots/overview.png)

The email anatomy view x-rays one message: header, body, links and
attachments, with the risky parts pulsing and the matched phrases marked in
the text. Here a bank look-alike whose domain hides a Cyrillic letter:

![Email anatomy](docs/screenshots/anatomy-bank.png)

<details>
<summary>More pages</summary>

![Macro attachment message](docs/screenshots/anatomy.png)
![Links](docs/screenshots/links.png)
![Attachments](docs/screenshots/attachments.png)
![History](docs/screenshots/history.png)
![Rules](docs/screenshots/rules.png)
![About](docs/screenshots/about.png)

</details>

## Architecture

```mermaid
flowchart LR
    EML[".eml file or upload"] --> MSG["message<br/>headers, MIME, charsets,<br/>Received, auth results"]
    MSG --> HTML["htmlscan<br/>anchors, forms, hidden text"]
    MSG --> SND["sender checks"]
    HTML --> LNK["links<br/>punycode, scripts, skeletons"]
    MSG --> ATT["attach<br/>magic bytes, OLE, zip"]
    MSG --> TXT["content<br/>TR / EN phrase groups"]
    RULES[("rules JSON<br/>built-in + -rules")] -.-> SND & LNK & ATT & TXT
    SND & LNK & ATT & TXT --> ENG["engine<br/>findings, score, level"]
    ENG --> CLI["table / json / markdown"]
    ENG --> SRV["dashboard + SSE"]
    ENG --> HIST[("history JSONL")]
```

More detail in [docs/architecture.md](docs/architecture.md).

## Install

```sh
go install github.com/melisakumral/phishlens/cmd/phishlens@latest
```

Or download a binary for Linux, macOS or Windows (amd64 and arm64) from the
[releases page](https://github.com/melisakumral/phishlens/releases). To build
from a checkout: `make build` (output in `bin/`). There are no third-party
dependencies.

## Usage

```
phishlens analyze [flags] mail.eml           score one message and explain why (- reads stdin)
phishlens batch [flags] ./inbox              score every .eml under a folder, riskiest first
phishlens rules [flags]                      list the weighted rules, or -export the default rule file
phishlens serve [flags] [./inbox]            open the dashboard on 127.0.0.1, watching a folder
phishlens version                            print the version
```

### analyze

```
$ phishlens analyze testdata/mail/02-kargo-oltalama.eml -rules testdata/rules/demo.json
02-kargo-oltalama.eml  Gönderiniz teslim edilemedi - adres bilginizi güncelleyin
From:  Örnek Kargo <bilgi@kargo-takip.example.net>
Reply: destek@mail.example.org
Risk:  91/100 [#########.] CRITICAL

WEIGHT  LAYER   RULE                      REASON
30      header  auth.dmarc_fail           DMARC fail for kargo-takip.example.net: the visible sender is not backed by SPF or DKIM
30      links   link.text_mismatch        the text shows "kargo.example.com" but the link opens "203.0.113.45"
25      links   link.ip_host              the link opens the raw address 203.0.113.45 instead of a name
22      body    tr.credential             the text says "kart bilgilerinizi dogrula", "sms ile gelen kodu"
20      header  sender.reply_to_mismatch  replies go to destek@mail.example.org, not to the sender's domain kargo-takip.example.net
15      links   link.shortener            kisa.example.net is a URL shortener; the real destination is hidden
15      body    tr.pressure               the text says "24 saat icinde"
15      body    content.lure_pressure     the kargo pretext is paired with pressure, credential
12      header  auth.spf_softfail         SPF softfail: the domain says this server is probably not one of its senders
10      body    tr.cargo                  the text says "kargonuz", "kargo", "gonderiniz teslim edilemedi", "gonderiniz iade"
8       links   link.insecure             the link uses plain http
8       body    html.hidden_text          1 element(s) are hidden from the reader
6       header  auth.dkim_none            the message carries no DKIM signature

2 of 2 links and 0 of 0 attachments raised a flag.
```

`-format json` prints the full report (findings, layers, hops, links,
attachments, MIME parts, matched phrases); `-format markdown` suits tickets.
Pass `-` to read the message from stdin.

### batch

```
$ phishlens batch testdata/mail -rules testdata/rules/demo.json
SCORE  LEVEL      FINDINGS  FILE                        SUBJECT                                           TOP FINDING
97     critical   13        06-makrolu-ek.eml           FINAL NOTICE: unpaid invoice 4471                 Double extension
95     critical   9         07-homoglif-link.eml        Unusual sign-in activity on your account          Look-alike of a protected domain
93     critical   9         04-banka-taklidi.eml        Hesabınız askıya alınacak                         Look-alike sender domain
91     critical   13        02-kargo-oltalama.eml       Gönderiniz teslim edilemedi - adres bilginizi...  DMARC failed
89     critical   11        03-edevlet-taklidi.eml      Elektronik tebligat: vergi iadeniz hazır          DMARC failed
67     dangerous  5         05-ceo-dolandiriciligi.eml  Müsait misin?                                     Display name carries another address
0      clean      0         01-bulten-temiz.eml         Aralık sayısı: üç yeni yazı                       -
0      clean      0         08-banka-ekstre-temiz.eml   Aralık aylık hesap özetiniz                       -

8 messages, average score 67, highest 97. critical: 5. dangerous: 1. clean: 2.
```

Common flags for `analyze` and `batch`:

| Flag | Meaning |
| --- | --- |
| `-rules file.json` | merge an extra rule file; repeat or separate with commas |
| `-format table\|json\|markdown` | output format |
| `-fail-on level` | exit with status 3 when a message reaches `low`, `suspicious`, `dangerous` or `critical` (for mail gateways and CI) |
| `-history file.jsonl` | append each verdict to a JSON Lines log |
| `-min-score n` | (`batch`) only list messages scoring at least `n` |

### serve

```sh
phishlens serve ./inbox -rules my-rules.json
# phishlens: dashboard on http://127.0.0.1:7979/?token=...#/overview
```

The dashboard has seven pages: Overview, Email anatomy, Links, Attachments,
History, Rules and About. New or changed `.eml` files in the folder appear
live; the "Analyze .eml" button checks a single file in memory without
saving it.

| Flag | Meaning |
| --- | --- |
| `-addr` | listen address, default `127.0.0.1:7979` |
| `-token` | access token; default `$PHISHLENS_TOKEN`, else a random one printed at start |
| `-allow-remote` | permit a non-loopback address (refused otherwise) |
| `-history` | keep verdict history in a JSON Lines file instead of memory |
| `-poll` | how often to rescan the folder, default `2s` |
| `-log-level`, `-log-json` | structured logging |

With Docker, the image ships the sample inbox; the compose file publishes the
port on the host loopback only:

```sh
PHISHLENS_TOKEN=change-me docker compose -f deploy/docker-compose.yml up --build
```

## Rules

`phishlens rules` lists every check and phrase group; `phishlens rules
-export` prints the built-in rule file as a starting point. A rule file can
change weights, add phrase groups, extend lists and switch checks off:

```json
{
  "protectedDomains": ["bank.example.com", "corp.example.com"],
  "shorteners": ["kisa.example.net"],
  "freeMail": ["mail.example.net"],
  "rules": [{ "id": "link.insecure", "weight": 8 }],
  "disable": ["auth.dkim_none"],
  "phrases": [{
    "id": "local.invoice", "lang": "en", "kind": "lure", "topic": "invoice",
    "weight": 15, "title": "Invoice pressure",
    "patterns": ["unpaid invoice", "enable (editing|content)"]
  }]
}
```

Phrase patterns are regular expressions matched against folded text: lower
case with Turkish rules and no diacritics, so `"kart bilgilerinizi dogrula"`
matches "Kart bilgilerinizi DOĞRULAYIN". Weights range from 1 to 95.

Scores combine like independent evidence, `score = 100 * (1 - prod(1 -
weight/100))`, and each rule counts once per message. Levels: clean below
15, low from 15, suspicious from 35, dangerous from 60, critical from 80.

## Security

- **Offline by design.** No DNS lookups, no HTTP requests, no link is
  followed and no attachment is opened, extracted or executed. Only the
  bytes of the file are parsed.
- **Bounded input.** Messages over 25 MiB and oversized MIME trees are cut
  short with a warning.
- **Local dashboard.** `serve` listens on loopback and refuses other
  addresses without `-allow-remote`. Every API call needs the token,
  compared in constant time; the query-string token is accepted for GET only.
  Responses carry a strict Content-Security-Policy and `no-cache`.
- **Safe samples.** The messages in `testdata/mail` use only example.com,
  example.net and example.org domains and RFC 5737 addresses; their
  "attachments" are short harmless placeholders that merely carry the
  markers phishlens looks for. There is no real malware in this repository.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Development

```sh
make fmt vet lint test
make demo        # dashboard on the sample inbox, token "demo"
```

Go 1.25, standard library only. CI runs golangci-lint, the race detector,
cross-builds and a container build; CodeQL runs on every push and weekly.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
