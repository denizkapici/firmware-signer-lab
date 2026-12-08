"""Check that a timeout left one approval pending and unconsumed."""

import sqlite3
import sys
from contextlib import closing
from pathlib import Path

path = Path(sys.argv[1]).resolve()

# Read-only mode also prevents silently creating a missing database.
with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
    rows = connection.execute(
        "SELECT state, consumed_at FROM operations"
    ).fetchall()
    approvals = connection.execute("SELECT COUNT(*) FROM approvals").fetchone()[0]

if rows != [("pending", None)] or approvals != 0:
    raise SystemExit(f"Unexpected approval state: {rows!r}, {approvals} approvals")

print("PASS: approval remains pending and unconsumed.")
