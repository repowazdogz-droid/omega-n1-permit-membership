#!/usr/bin/env python3
"""Append-only ledger with a committed sequence that cannot disagree with file position.

The whole gate transaction (observations + permit + completion) is appended under ONE exclusive
flock, so `seq` is always the record's physical line index even when the research job and the
sentinel job write the same ledger concurrently. Before this file they used different locks and
shared one ledger, so an interleave could have made seq and line index disagree; the validator
rejects that disagreement, and this makes it unreachable rather than merely detected.
"""
from __future__ import annotations

import fcntl
import json
import os
import sys


class LedgerTxn(object):
    """Exclusive append transaction. seq is assigned from the live line count."""

    def __init__(self, path):
        self.path = path
        self._handle = None
        self._next = 0
        self.appended = []

    def __enter__(self):
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory and not os.path.isdir(directory):
            os.makedirs(directory)
        if not os.path.exists(self.path):
            open(self.path, "a").close()
        self._handle = open(self.path, "r+", encoding="utf-8")
        fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX)
        self._handle.seek(0)
        data = self._handle.read()
        self._next = data.count("\n") + (1 if data and not data.endswith("\n") else 0)
        self._handle.seek(0, os.SEEK_END)
        if data and not data.endswith("\n"):
            # a truncated final line must not be concatenated with the next record
            self._handle.write("\n")
            self._next += 1
        return self

    def next_seq(self):
        return self._next

    def append(self, record):
        record = dict(record)
        record["seq"] = self._next
        self._handle.write(json.dumps(record, sort_keys=True) + "\n")
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self._next += 1
        self.appended.append(record)
        return record

    def __exit__(self, exc_type, exc, tb):
        try:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
        finally:
            self._handle.close()
        return False


def read_records(path):
    """Every committed line, in order. Unparseable lines become placeholders so they still
    occupy their sequence position rather than silently shifting every later index."""
    records = []
    if not os.path.exists(path):
        return records
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                records.append({"kind": "unparseable", "raw": ""})
                continue
            try:
                records.append(json.loads(line))
            except Exception:
                records.append({"kind": "unparseable", "raw": line[:200]})
    return records


def _cli(argv):
    """`ledger.py append <path> <json>` -- a serialised append for shell callers.

    dispatch.sh and sentinel_dispatch.sh share one ledger but used different locks, so a plain
    `>>` append from one could interleave with the other's gate transaction. Routing every
    append through this exclusive lock removes that race.
    """
    if len(argv) != 3 or argv[0] != "append":
        print("usage: ledger.py append <path> <json>", file=sys.stderr)
        return 2
    try:
        record = json.loads(argv[2])
    except Exception as exc:
        record = {"kind": "unparseable_input", "raw": argv[2][:200], "error": str(exc)[:120]}
    with LedgerTxn(argv[1]) as txn:
        txn.append(record)
    return 0


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(_cli(_sys.argv[1:]))
