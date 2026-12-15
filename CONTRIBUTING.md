# Contributing

Thanks for taking the time to improve phishlens.

## Development

phishlens uses only the Go standard library. You need Go 1.25 or newer and,
for linting, golangci-lint v2.

```sh
make fmt vet lint test   # or the individual go commands
make demo                # dashboard with the sample inbox, token "demo"
```

The dashboard lives in `internal/server/ui` as plain HTML, CSS and
JavaScript. There is no build step: edit, rebuild the binary, reload.

## Guidelines

- Keep commits small and focused; use Conventional Commit messages
  (`feat(links): ...`, `fix(ui): ...`, `test(engine): ...`).
- Add a test with every behaviour change. New checks get a stable rule id
  in `internal/rules/default.json` and a case in the package test.
- Phrase patterns are regular expressions over folded text (lower case,
  Turkish rules, no diacritics). Add a matching sentence to
  `internal/rules/rules_test.go` and make sure the clean newsletter test
  still passes.
- Sample messages use only example.com, example.net and example.org
  domains, RFC 5737 addresses and harmless placeholder attachments. Never
  add real malware, real brands as domains or real people's addresses.
- phishlens stays offline: no DNS lookups, no HTTP requests, no execution
  of attachment content.
- Do not add third-party dependencies.
