"""A read-only web page on the state of the approvals (v0.19).

    signer-lab dashboard --database DB [--policy P] [--log DIR --log-key K]
                         [--gate-state FILE ...] [--port 8765]

It shows the pending operations with the code each device will offer, the
consumed operations and who approved them, every device's last counter,
the transparency log (verified against its key) with counters that were
signed but never logged, and what each deployment target's gate has
deployed. It never writes: the database is opened read-only, and the page
has no forms and runs no script.

The server listens on 127.0.0.1 by default and answers only requests whose
Host header names that address (a web page elsewhere cannot reach it
through DNS rebinding). It has no login: on another address anyone who can
connect sees everything.
"""

import base64
import hashlib
import html
import http.server
import ipaddress
import json
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from . import gate, tlog
from .keys import key_id
from .policy import load_policy
from .protocol import confirmation_code

RECENT = 20     # consumed operations shown


def ranges(values):
    """[2, 3, 4, 7] -> "2-4,7" (values sorted)."""
    parts = []
    start = previous = values[0]
    for value in values[1:] + [None]:
        if value is not None and value == previous + 1:
            previous = value
            continue
        parts.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = value
    return ",".join(parts)


def _iso(timestamp):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(timestamp))


class Sources:
    """Where the state comes from. Everything but the database is optional."""

    def __init__(self, database, policy=None, log=None, log_key=None, gate_states=()):
        if (log is None) != (log_key is None):
            raise ValueError("Give both the log and its public key, or neither.")
        self.database = Path(database)
        self.policy = policy
        self.log = log
        self.log_key = log_key
        self.gate_states = [Path(path) for path in gate_states]


def _read_database(path):
    if not path.exists():
        raise ValueError(f"No approval database at {path}.")
    # mode=ro: the dashboard can never change the database.
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
        operations = connection.execute("""
            SELECT request_id, digest, target, created_at, expires_at, consumed_at, state
            FROM operations ORDER BY created_at
        """).fetchall()
        approvals = connection.execute("""
            SELECT request_id, trusted_key, counter FROM approvals ORDER BY counter
        """).fetchall()
        counters = connection.execute("""
            SELECT trusted_key, last_counter FROM device_counters
        """).fetchall()
    return operations, approvals, counters


def snapshot(sources, now=None):
    """The state as a JSON-ready dict. Problems with one source are reported
    in it ("error") rather than hiding the others."""
    now = time.time() if now is None else now
    result = {"generated_at": int(now), "errors": []}

    names = {}
    result["policy"] = None
    if sources.policy is not None:
        try:
            policy = load_policy(sources.policy)
        except (OSError, ValueError) as error:
            result["errors"].append(f"Policy: {error}")
        else:
            names = {key_id(key): name for name, key in policy.devices.items()}
            result["policy"] = {
                "sha256": policy.sha256,
                "targets": {target: {"required": rule.required,
                                     "approvers": list(rule.approvers)}
                            for target, rule in policy.targets.items()},
            }

    def device(identifier):
        return names.get(identifier, identifier[:30])

    result["pending"], result["consumed"], result["devices"] = [], [], []
    try:
        operations, approvals, counters = _read_database(sources.database)
    except (sqlite3.Error, ValueError) as error:
        result["errors"].append(f"Database: {error}")
    else:
        by_request = {}
        for request_id, trusted_key, counter in approvals:
            by_request.setdefault(request_id, []).append(
                {"device": device(key_id(trusted_key)), "counter": counter})
        rules = (result["policy"] or {}).get("targets", {})
        for request_id, digest, target, created, expires, consumed, state in operations:
            entry = {"request_id": request_id, "digest": digest, "target": target,
                     "created_at": int(created), "expires_at": expires}
            if state == "pending":
                rule = rules.get(target)
                entry.update(
                    code=confirmation_code(request_id, digest, target, expires),
                    expired=expires <= now,
                    needs=None if rule is None else
                    f"{rule['required']} of {', '.join(rule['approvers'])}",
                )
                result["pending"].append(entry)
            else:
                entry.update(consumed_at=int(consumed),
                             approvals=by_request.get(request_id, []))
                result["consumed"].append(entry)
        result["consumed"] = result["consumed"][-RECENT:][::-1]
        result["devices"] = sorted(
            ({"device": device(key_id(key)), "last_counter": last} for key, last in counters),
            key=lambda item: item["device"])

    result["log"] = None
    if sources.log is not None:
        try:
            size, root, entries = tlog.TransparencyLog(sources.log).verify(
                tlog.load_log_public_key(sources.log_key))
        except (OSError, ValueError) as error:
            result["log"] = {"verified": False, "error": str(error)}
        else:
            seen = {}
            for entry in entries:
                for approval in json.loads(entry)["approvals"]:
                    seen.setdefault(approval["key_id"], set()).add(approval["counter"])
            gaps = []
            for identifier, values in sorted(seen.items()):
                missing = sorted(set(range(1, max(values) + 1)) - values)
                if missing:
                    gaps.append({"device": device(identifier), "counters": ranges(missing)})
            result["log"] = {"verified": True, "size": size, "root": root.hex(),
                             "gaps": gaps}

    result["gates"] = []
    for path in sources.gate_states:
        try:
            target = json.loads(path.read_text(encoding="utf-8"))["target"]
            state = gate.load_state(path, target)
        except (OSError, ValueError, KeyError, TypeError) as error:
            result["gates"].append({"file": str(path), "error": str(error)})
            continue
        last = state["deployed"][-1] if state["deployed"] else None
        result["gates"].append({
            "file": str(path),
            "target": state["target"],
            "deployed": len(state["deployed"]),
            "last": None if last is None else {"request_id": last["request_id"],
                                               "deployed_at": last["deployed_at"]},
            "log_size": None if state["log"] is None else state["log"]["size"],
            "counters": {device(k): v for k, v in sorted(state["counters"].items())},
        })
    return result


STYLE = """
body{font:15px/1.5 system-ui,sans-serif;margin:24px auto;max-width:1100px;padding:0 16px;
color:#16201b;background:#fff}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 8px;
border-top:2px solid #1f7a4d;padding-top:6px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:5px 8px;
border-bottom:1px solid #dde4e0;vertical-align:top}th{font-weight:600;color:#4d5a54}
code{font:13px ui-monospace,monospace}.code{font:600 20px ui-monospace,monospace}
.muted{color:#66736d}.bad{color:#a32020;font-weight:600}.ok{color:#1f7a4d;font-weight:600}
@media (prefers-color-scheme:dark){body{background:#101512;color:#e2ebe6}
th{color:#9fb0a8}td,th{border-color:#26312c}.muted{color:#93a29b}.bad{color:#ff8a80}
.ok{color:#5fd39a}}
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
SECURITY_HEADERS = {
    # Only the style block above; no scripts, images, frames or forms.
    "Content-Security-Policy": f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _e(value):
    return html.escape(str(value), quote=True)


def _table(headers, rows, empty):
    if not rows:
        return f'<p class="muted">{_e(empty)}</p>'
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
                   for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render(state, refresh=10):
    """The state as an HTML page. Every value is escaped."""
    parts = [
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<meta http-equiv=\"refresh\" content=\"{int(refresh)}\">" if refresh else "",
        "<title>signer-lab dashboard</title>",
        f"<style>{STYLE}</style></head><body>",
        "<h1>signer-lab</h1>",
        f"<p class=\"muted\">Read-only. As of {_e(_iso(state['generated_at']))}"
        + (f"; refreshes every {int(refresh)} s" if refresh else "") + ".</p>",
    ]
    for error in state["errors"]:
        parts.append(f'<p class="bad">{_e(error)}</p>')

    parts.append("<h2>Waiting for approval</h2>")
    parts.append("<p class=\"muted\">Each device shows four codes; the right one is the code "
                 "below. Compare the target and the digest on the device's own screen.</p>")
    parts.append(_table(
        ["Code", "Target", "Digest", "Request", "Needs", "Expires"],
        [[f'<span class="code">{_e(p["code"])}</span>', _e(p["target"]),
          f"<code>{_e(p['digest'][:16])}…{_e(p['digest'][-16:])}</code>",
          f"<code>{_e(p['request_id'][:12])}</code>", _e(p["needs"] or "not in the policy"),
          ('<span class="bad">expired</span>' if p["expired"]
           else _e(_iso(p["expires_at"])))]
         for p in state["pending"]],
        "Nothing is waiting."))

    parts.append("<h2>Approved and consumed</h2>")
    parts.append(_table(
        ["Consumed", "Target", "Digest", "Approved by (counter)"],
        [[_e(_iso(c["consumed_at"])), _e(c["target"]),
          f"<code>{_e(c['digest'][:16])}…</code>",
          _e(", ".join(f"{a['device']} #{a['counter']}" for a in c["approvals"]))]
         for c in state["consumed"]],
        "Nothing consumed yet."))

    parts.append("<h2>Devices</h2>")
    parts.append(_table(["Device", "Last counter accepted"],
                        [[_e(d["device"]), _e(d["last_counter"])] for d in state["devices"]],
                        "No device has an accepted approval yet."))

    parts.append("<h2>Transparency log</h2>")
    log = state["log"]
    if log is None:
        parts.append('<p class="muted">No log given (--log, --log-key).</p>')
    elif not log["verified"]:
        parts.append(f'<p class="bad">The log does not verify: {_e(log["error"])}</p>')
    else:
        entries = "entry" if log["size"] == 1 else "entries"
        parts.append(f'<p><span class="ok">Verified</span> against its key: {_e(log["size"])} '
                     f'{entries}, root <code>{_e(log["root"][:32])}…</code></p>')
        if log["gaps"]:
            parts.append('<p class="bad">Counters signed but not in the log (threat T7b):</p>')
            parts.append(_table(["Device", "Counters"],
                                [[_e(g["device"]), _e(g["counters"])] for g in log["gaps"]],
                                ""))
        else:
            parts.append('<p class="muted">Every counter up to the highest logged one is in '
                         "the log.</p>")

    parts.append("<h2>Deployment gates</h2>")
    rows = []
    for g in state["gates"]:
        if "error" in g:
            rows.append([_e(g["file"]), f'<span class="bad">{_e(g["error"])}</span>', "", ""])
            continue
        last = "-" if g["last"] is None else (
            f"<code>{_e(g['last']['request_id'][:12])}</code> at "
            f"{_e(_iso(g['last']['deployed_at']))}")
        rows.append([_e(g["target"]), _e(g["deployed"]), last,
                     _e("-" if g["log_size"] is None else g["log_size"])])
    parts.append(_table(["Target", "Deployed", "Last", "Log size seen"], rows,
                        "No gate state given (--gate-state)."))
    if state["policy"] is not None:
        parts.append(f'<p class="muted">Policy sha256 <code>{_e(state["policy"]["sha256"])}'
                     "</code></p>")
    parts.append("</body></html>\n")
    return "".join(parts)


def _loopback(address):
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return address == "localhost"


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "signer-lab-dashboard"
    sys_version = ""

    def log_message(self, format, *args):    # noqa: A002 (the base class's name)
        pass

    def _send(self, status, body, content_type):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _host_allowed(self):
        if self.server.allowed_hosts is None:
            return True
        return self.headers.get("Host", "") in self.server.allowed_hosts

    def do_GET(self):   # noqa: N802 (http.server's name)
        if not self._host_allowed():
            self._send(421, "Unknown host.\n", "text/plain; charset=utf-8")
            return
        path = self.path.split("?", 1)[0]
        if path not in ("/", "/api/status"):
            self._send(404, "Not found.\n", "text/plain; charset=utf-8")
            return
        state = snapshot(self.server.sources)
        if path == "/":
            self._send(200, render(state, self.server.refresh), "text/html; charset=utf-8")
        else:
            self._send(200, json.dumps(state, indent=2) + "\n",
                       "application/json; charset=utf-8")

    do_HEAD = do_GET

    def _refuse(self):
        self._send(405, "Read-only.\n", "text/plain; charset=utf-8")

    do_POST = do_PUT = do_DELETE = do_PATCH = _refuse


def make_server(sources, bind="127.0.0.1", port=8765, allow_remote=False, refresh=10):
    """An HTTP server (call serve_forever). Refuses a non-loopback address
    unless allow_remote: the page has no login."""
    if not _loopback(bind) and not allow_remote:
        raise ValueError(f"{bind} is not a loopback address: the dashboard has no login. "
                         "Use --allow-remote only on a trusted network.")
    server = http.server.ThreadingHTTPServer((bind, port), _Handler)
    server.daemon_threads = True
    server.sources = sources
    server.refresh = refresh
    actual = server.server_address[1]
    server.allowed_hosts = None if allow_remote else {
        f"127.0.0.1:{actual}", f"localhost:{actual}", f"[::1]:{actual}"}
    return server


def serve_in_thread(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread
