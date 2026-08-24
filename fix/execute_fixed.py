#!/usr/bin/env python3
"""The minimal fix for N-1: ask whether the permit was ever committed.

This is deliberately the smallest change that closes the defect, so the difference is easy
to read. It is NOT the full successor bundle, which additionally makes consumption atomic
and single-use, measures the effect with an independent witness, and pins the modules it
reuses. Those properties are not established here and are not claimed here.

The whole of N-1 is the four lines marked below. Everything else delegates to the original
frozen executor, unchanged.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

import execute as ORIGINAL   # noqa: E402
import ledger as L           # noqa: E402


def execute(start_rec, reg, evidence_dir, ledger_path=None, now=None):
    """Same contract as the original, plus a required ledger path.

    An executor with no ledger is precisely the defect, so omitting the path refuses rather
    than defaulting to something permissive.
    """
    out = {"start_ref": start_rec.get("start_ref"), "attempted": False, "effect_applied": False}

    if not ledger_path:
        out.update(refused="no_ledger_path",
                   detail="an executor that cannot read the authorization ledger cannot "
                          "establish that a permit was ever issued")
        return out

    # ---- THE FIX ------------------------------------------------------------------
    # The original validates that the record is internally consistent. It never asks the
    # only question that matters at the point of effect: was this permit actually issued?
    records = L.read_records(ledger_path) if os.path.exists(ledger_path) else []
    committed = [r for r in records
                 if r.get("kind") == "start_permit"
                 and r.get("start_ref") == start_rec.get("start_ref")]
    if not committed:
        out.update(refused="permit_not_committed",
                   detail="no start_permit with this start_ref is committed in %s; a "
                          "self-derived body is an assertion, not an authorization"
                          % os.path.basename(ledger_path))
        return out
    if len(committed) > 1:
        out.update(refused="permit_ref_not_unique",
                   detail="%d committed permits share this start_ref" % len(committed))
        return out
    # ---- END OF THE FIX -----------------------------------------------------------

    # The committed body, not the caller's, is what the rest of the decision runs on.
    return ORIGINAL.execute(dict(committed[0]), reg, evidence_dir, now=now)
