# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please open a private security advisory on GitHub
(Security tab, "Report a vulnerability") instead of a public issue. Include
the version, the steps to reproduce and the impact you observed. You will get
a reply within a week.

## Design notes

- phishlens is a passive parser. It never resolves names, never follows a
  link, never opens, extracts or executes an attachment, and sends nothing
  over the network. Authentication results are read from the headers the
  receiving server wrote; they are not re-checked.
- Input is bounded: messages over 25 MiB, MIME trees deeper than 12 levels or
  wider than 400 parts are cut short with a warning.
- `phishlens serve` listens on 127.0.0.1 by default and refuses any other
  address unless `-allow-remote` is given.
- Every API request needs the access token (header `X-Phishlens-Token`,
  `Authorization: Bearer`, or the `token` query parameter, which is accepted
  for GET requests only so that the event stream can authenticate). Tokens
  are compared in constant time. A random 128-bit token is created when none
  is given.
- Uploaded messages are analyzed in memory and never written to disk; the
  optional history file stores verdict metadata only.
- All message content is escaped before it reaches the page. Responses carry
  `Cache-Control: no-cache`, a restrictive Content-Security-Policy (no inline
  scripts, `form-action 'none'`) and `X-Frame-Options: DENY`.
