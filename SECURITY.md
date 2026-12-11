# Security

## Reporting a vulnerability

Please report a security issue in this library **privately**, not in a
public issue:
[Report a vulnerability](https://github.com/johnnyh1975/aio-syslog-netflow/security/advisories/new)
on the repository's *Security* tab.

You get an answer within 7 days. The fix is prepared in the advisory's
private fork, released to PyPI, and the advisory is published after the
release, with credit to you unless you prefer otherwise.

Only the **latest release** gets security fixes.

Releases are published from GitHub Actions through PyPI's trusted
publishing, with no token stored anywhere; PyPI shows the attestation of
each file, and the GitHub release assets can be checked with
`gh attestation verify <file> -R johnnyh1975/aio-syslog-netflow`.

## What this library is exposed to

It opens network ports inside the process that uses it, typically Home
Assistant, and parses what arrives there. The design assumes hostile
input:

- **Senders are checked before anything is parsed.** Every consumer must
  name the addresses it accepts; an empty or catch-all list is refused.
- **UDP senders can be forged.** The allowlist keeps strangers out, but
  not someone on your network who pretends to be your firewall. Treat
  what this library reports as a hint, never as the only trigger for a
  protective action.
- **Memory and work are bounded in bytes and units**, not in entries, so
  a flood or a crafted datagram cannot exhaust memory or stall the
  event loop. Tables keyed by sender address have ceilings too, so a
  sender forging a listed address cannot grow them either. Every limit
  is listed in [docs/limits.md](docs/limits.md).
- **No port sharing.** No socket gets `SO_REUSEPORT`, and UDP sockets
  get no `SO_REUSEADDR` either, so no other process can silently take a
  share of the traffic. TCP listening sockets get `SO_REUSEADDR`, which
  on Linux only allows a restart while old connections are in
  TIME_WAIT, never a second listener.
- **No runtime dependencies.** NetFlow v9/IPFIX decoding is a vendored,
  reviewed copy of netflume (MIT) with additional limits.
- **Nothing received is logged** above DEBUG level.
