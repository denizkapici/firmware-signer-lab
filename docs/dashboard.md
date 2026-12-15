# Dashboard

A read-only web page on the state of the approvals (v0.19):

```
signer-lab dashboard --database approvals.sqlite3 --policy policy.json \
    --log log --log-key log/log.pub --gate-state /srv/gate/production.json
Dashboard on http://localhost:8765/ (read-only; Ctrl-C to stop)
```

It reloads itself every 10 seconds (`--refresh`) and shows:

| Section | From | What |
| --- | --- | --- |
| Waiting for approval | the database | every pending operation: its **code** (the one each device will offer among four), target, digest, what the policy needs, the expiry |
| Approved and consumed | the database | the last 20 consumed operations and which devices approved them, with their counters |
| Devices | the database | the last counter accepted from every device |
| Transparency log | `--log`, `--log-key` | verified against the log's key (or why not); counters that a device signed but that are not in the log (threat T7b) |
| Deployment gates | `--gate-state` (repeatable) | per target: how many operations its gate deployed, the last one, the log size it has seen |

With `--policy`, devices appear by their names in the policy and each
pending operation shows what its target needs ("2 of alice, bob").
`/api/status` returns the same as JSON. `--once status.html` (or
`status.json`) writes the page once and exits; CI and the Renode test use
that.

The code on the page is the one `approve` prints: a person at a device
chooses it among four. The page is a second place to read it, not a
replacement for comparing the target and the digest on the device's own
screen (threat T5).

## Read-only, and why it matters

The dashboard is a convenience, so it must not become a way in:

- **It cannot write.** The database is opened with SQLite's `mode=ro`; the
  page has no forms; the server answers `POST`, `PUT`, `DELETE` and
  `PATCH` with 405. A test checks that the database file is unchanged.
- **Every value is escaped** before it goes into the page. Target names
  and device names are restricted elsewhere, but the page does not rely on
  that; a test feeds it `<script>` in every field.
- **Content Security Policy:** `default-src 'none'`, and the one style
  block allowed by its SHA-256 hash. No script, image, frame or form can
  run or load, even if something slipped through. Also `nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `no-store`.
- **Loopback only by default.** It listens on `127.0.0.1`, and another
  address needs `--allow-remote` (with a warning): there is no login.
- **DNS rebinding.** A web page on `evil.example` can make its own name
  resolve to `127.0.0.1` and then read `http://evil.example:8765/` in your
  browser. The browser sends `Host: evil.example:8765`; the dashboard
  answers only `127.0.0.1`, `localhost` and `[::1]` with its port (421
  otherwise).
- Errors in one source (a log that does not verify, a broken gate state)
  are shown in red on the page; the other sections still work.

## Tests

`tests/test_dashboard.py`: the snapshot from a database, a policy, a log
with a counter gap and a gate state; expired operations; broken sources;
the database unchanged; escaping of every field; the style hash; the
server's headers, the JSON API, 405, 404, 421 for another host name, and
the refusal of a non-loopback address. Each of the escaping and host
checks was confirmed to fail when that protection is removed. In Renode,
*Deployment Should Need Both Devices And Happen Once* writes the dashboard
after the deployment and checks what it reports.

## Limits

- No login and no TLS: it is meant for the computer that has the
  database. To look from elsewhere, use an SSH tunnel
  (`ssh -L 8765:localhost:8765 host`) rather than `--allow-remote`.
- It shows what the files say. It does not ask the devices or the
  deployment targets; a gate state on another machine has to be copied or
  mounted.
- Individual device receipts of an operation that is not consumed yet are
  files, not in the database: the page does not know who already
  approved a pending operation.
