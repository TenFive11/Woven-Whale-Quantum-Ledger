"""A logical view of a witness database, for comparing the reference's file with Rust's.

`logical(db)` opens the file read-only and returns what a reader can see: the `sqlite_master`
SQL, every table's `table_info`, every row with each value's `typeof()`, the `journal_mode` and
the `integrity_check` result. Page layout, free pages and the file's bytes are not part of it.
Stdlib only.
"""
import contextlib
import sqlite3
from pathlib import Path
from typing import Any, Dict


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def logical(db) -> Dict[str, Any]:
    uri = Path(db).resolve().as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True, isolation_level=None)) as conn:
        master = conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()
        tables = [r[1] for r in master if r[0] == "table" and not r[1].startswith("sqlite_")]
        info, rows = {}, {}
        for t in tables:
            info[t] = [list(r) for r in conn.execute(f"PRAGMA table_info({_q(t)})")]
            cols = [r[1] for r in info[t]]
            sel = ", ".join(f"typeof({_q(c)}), {_q(c)}" for c in cols)
            got = [list(r) for r in conn.execute(f"SELECT {sel} FROM {_q(t)}")]
            rows[t] = sorted(([[r[2 * i], r[2 * i + 1]] for i in range(len(cols))] for r in got), key=repr)
        return {
            "sqlite_master": [list(r) for r in master],
            "table_info": info,
            "rows": rows,
            "journal_mode": conn.execute("PRAGMA journal_mode").fetchone()[0],
            "integrity_check": [r[0] for r in conn.execute("PRAGMA integrity_check")],
        }
