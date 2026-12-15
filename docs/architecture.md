# Architecture

phishlens is a single static binary built from the Go standard library. It
reads a message file, never the network.

```
.eml bytes
   |
   v
internal/message   net/mail headers, RFC 2047 words, MIME tree walk
   |               (quoted-printable, base64, nested multipart, charsets),
   |               Received hops, Authentication-Results / Received-SPF
   v
internal/htmlscan  small tokenizer: anchors with their visible text, forms,
   |               hidden blocks, readable text of the HTML part
   v
+------------------+------------------+------------------+
| engine/sender    | internal/links   | internal/attach  | internal/content
| auth verdicts,   | display vs href, | magic sniffing,  | Turkish-aware
| reply-to and     | shorteners, IP   | double extension,| folding, phrase
| return-path,     | hosts, punycode, | OLE / vbaProject,| groups, topics
| look-alike from, | mixed scripts,   | zip encryption,  | and pressure
| display names,   | confusable       | RTLO filenames   |
| hop anomalies    | skeletons        |                  |
+------------------+------------------+------------------+
   |
   v
internal/engine    findings with weights and reasons; one hit per rule;
   |               score = 100 * (1 - prod(1 - w/100)); level bands;
   |               per-layer scores for header, body, links, attachments
   v
internal/report    table, JSON, Markdown        internal/server  dashboard
internal/history   JSONL verdict log                             + SSE
```

## Rules

`internal/rules/default.json` is embedded in the binary. It holds every
check (id, category, weight, title, description), the phrase groups and the
lists the checks consult (shorteners, free mail providers, protected
domains, extension classes). Files given with `-rules` are merged on top:
rules with the same id replace the built-in ones, new phrase groups are
added, lists are extended and `disable` turns checks off.

## Scoring

Weights are probabilities of "this alone makes the message phishing". They
combine as independent evidence, so two 40-point findings give 64, not 80,
and the score can never exceed 100. Levels: clean below 15, low from 15,
suspicious from 35, dangerous from 60, critical from 80.

## Dashboard

`phishlens serve` embeds `internal/server/ui` (plain HTML, CSS and
JavaScript, no build step). The server rescans the inbox folder on a poll
interval and pushes a server-sent event when anything changes; uploads are
analyzed in memory. See SECURITY.md for the access model.
