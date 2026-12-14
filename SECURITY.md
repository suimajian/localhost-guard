# Reporting a vulnerability

This is a small, single-maintainer project, but security reports are taken
seriously and answered.

- **Do not open a public issue for a vulnerability.**
- Use GitHub's private channel: **Security → Advisories → Report a vulnerability**
  on this repository. That opens a draft advisory only you and the maintainer can
  see.
- If that is unavailable, open an issue with no details and ask for a private
  channel.

What to expect:

| Step | Target |
| --- | --- |
| Acknowledged | within 72 hours |
| Assessment (affected versions, severity) | within 7 days |
| Fix or mitigation | as fast as the severity warrants; you get the patch before the announcement |

Please include: affected version or commit, a minimal reproducer, the platform,
and what an attacker gains. If the issue is in a dependency rather than in this
code, say so — it still helps.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.7 | yes |
| < 0.1.7 | no — upgrade; parsing was more permissive and signal-less writes failed open |

## Scope

In scope: anything that lets a web page drive a loopback service past the
documented checks — a bypass of the `Host`, `Origin`, `Sec-Fetch-Site` or
`Content-Type` rules (including duplicate-header and malformed-authority
parsing differences), a refusal response that can be turned into header or
log injection, or a flaw in the release pipeline that could ship a build
nobody reviewed.

Out of scope: a local process running as any user on the same machine (it can
forge every header; this is a browser threat model, not an OS one), a service
bound to a non-loopback interface, a handler that never calls `guard()`, and
denial of service on a machine you control.

## No bug bounty

There is no money behind this, only gratitude and a credit line in the advisory
unless you prefer to stay anonymous.