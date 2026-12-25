# Technical audit

Static review of the repository at `fedb997` plus one full local run (242 tests, ruff clean,
Windows, Python 3.14); rows 9 to 17 come from a later outside review, re-checked against the code
(268 tests passed, 5 skipped). Nothing here was exercised against a real iPhone. Severity is about
impact on users, effort is a rough size for one person.

| # | Finding | Severity | Effort | Priority |
| --- | --- | --- | --- | --- |
| 1 | `tests/test_app.py::test_tab_switching` timed out once on windows/3.13 in CI (5 s `until`); passed on rerun and on the previous commit. Flaky UI timing, unrelated to the change under test | Medium | S | 1 |
| 2 | Actions are pinned by tag (`@v7`), not by commit SHA; the release job publishes binaries and uses `contents: write` | Medium | S | done in `release.yml`; `ci.yml` stays on tags with a read-only token |
| 3 | `ci.yml` never runs `--selftest`; it only runs in `release.yml`, so a broken boot of the demo is found at tag time | Low | S | done in #13 |
| 4 | Release assets have `SHA256SUMS` but no build provenance attestation | Low | S | done (v0.6.0 binaries carry one) |
| 5 | `device.py` (622 lines) and `app.py` (521) hold most of the logic that is hard to test without hardware; only `FakeBackend` covers them | Medium | L | 5 |
| 6 | `except Exception` appears 4 times in `src/`; each should be checked for swallowed errors that never reach `lazyios.log` | Low | S | 6 |
| 7 | No non-interactive entry point existed (CI, scripts); `lazyios diff` is the first | Low | M | done in #11 |
| 8 | No Spanish documentation | Low | M | 7 |
| 9 | A 200 KB file of nested `[` made `sessions.parse`/`load` (and the alerts, anomaly and keys parsers) raise `RecursionError`; found by an outside review and reproduced | Medium | S | done: `parsing.loads_json` |
| 10 | `Infinity` and `1e999` were accepted as a session duration | Low | S | done: NaN/Infinity rejected, numbers must be below 2**63 |
| 11 | SNI was remembered per (app, address), so two sites on one CDN address from the same app were attributed to the last name seen | High | M | done: per connection |
| 12 | Size was checked before reading, so a file growing in between got past the cap | Low | S | done: `files.read_capped` |
| 13 | The TLS parser bounded the name by the packet, not by its extension | Low | S | done |
| 14 | Owner-only files rely on the profile ACLs on Windows; the permission test is skipped there | Medium | M | open |
| 15 | A new connection reusing a local port pair inherited the previous connection's SNI name | Medium | M | done: SYN and RST drop the name (`Packet.tcp_flags`); a lost SYN and RST still leaves a stale name until the next hello |
| 16 | HTTP/2 connection coalescing: one TLS connection can carry requests for other origins, so the handshake name is not always the domain of every request | Low | L | open, a capture limit: decrypting is out of scope |
| 17 | ClientHello split across segments, QUIC and ECH give no SNI (DNS or address only) | Low | L | open, a capture limit |

## What is already solid

- Release pipeline installs from `uv.lock` with `--require-hashes`, runs `--version` and
  `--selftest` on each binary, and publishes `SHA256SUMS`.
- Output files are owner-only, never overwritten, JSON/CSV exports come with a SHA-256 file.
- Untrusted input (session files, `alerts.json`, `anomaly.json`, packets) is parsed with caps.
- Every buffer is bounded; performance numbers are in `ARCHITECTURE.md`.
- Attribution is split into SNI (high), DNS (medium) and none; no row claims intent.

## Not assessed

USB/tunnel reconnection behaviour, memory over long captures, and anything that needs a
device. Those need hardware runs before they can be called good or bad.
