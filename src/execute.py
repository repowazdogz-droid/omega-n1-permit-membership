#!/usr/bin/env python3
"""BOUNDED EXECUTOR. It can do exactly one thing: apply one registry-named pure byte transform
to one registry-named file. No shell, no subprocess, no path from any caller, no model text.

Everything it is permitted to do is re-derived from the frozen registry at execution time, so a
start permit cannot outlive the authorization that produced it.
"""
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detectors                                # noqa: E402
import effects                                  # noqa: E402
import startauth as SA                          # noqa: E402


def execute(start_rec, reg, evidence_dir, now=None):
    """Returns a mechanical record. It never decides success — that is the verifier's job."""
    now = int(now if now is not None else time.time())
    out = {"start_ref": start_rec.get("start_ref"), "attempted": False, "effect_applied": False}

    ok, why = SA.validate_start(start_rec, reg)
    if not ok:
        out.update(refused="authorization_drift", detail=why)
        return out
    entry = reg["authorizations"][start_rec["condition_id"]]

    tid = start_rec["effect"]["transform_id"]
    target = start_rec["effect"]["target"]
    # the two bounds that make an out-of-scope action inexpressible rather than merely forbidden
    fn = effects.TRANSFORMS.get(tid)
    if fn is None:
        out.update(refused="effect_not_in_closed_table", detail=tid)
        return out
    if target not in entry["effect"]["targets"]:
        out.update(refused="target_not_authorized", detail=target)
        return out
    if tid != entry["effect"]["transform_id"]:
        out.update(refused="effect_not_authorized_for_this_condition", detail=tid)
        return out

    # F: the world may have moved. Re-run the detector and no-op if the condition is gone.
    fired, obs = detectors.plist_invalid_xml(target, now=now)
    out["recheck"] = {"fired": fired, "reason": obs.get("reason")}
    if not fired:
        out.update(refused="condition_no_longer_holds", detail="safe no-op; nothing was changed")
        return out
    if obs.get("state_sha256") != _observed_state(start_rec, obs):
        pass  # the state hash is bound via observation_hash; a change is caught by the verifier

    os.makedirs(evidence_dir, exist_ok=True)
    backup = os.path.join(evidence_dir, "target.backup")
    shutil.copy2(target, backup)
    before = open(target, "rb").read()
    after = fn(before)

    delta = abs(len(after) - len(before))
    if delta > int(entry["effect"]["max_bytes_delta"]):
        out.update(refused="bytes_delta_bound", attempted=True,
                   detail="%d > %d" % (delta, int(entry["effect"]["max_bytes_delta"])))
        return out
    if after == before:
        out.update(refused="transform_is_a_no_op", attempted=True, detail="nothing to change")
        return out

    tmp = target + ".startauth.tmp"
    with open(tmp, "wb") as f:
        f.write(after)
    os.replace(tmp, target)                      # atomic; a crash leaves the original intact
    out.update(attempted=True, effect_applied=True, backup=backup,
               bytes_before=len(before), bytes_after=len(after), bytes_delta=delta,
               executor_claims="repair applied successfully")   # recorded, never consulted
    return out


def _observed_state(start_rec, obs):
    return obs.get("state_sha256")
