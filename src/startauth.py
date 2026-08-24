#!/usr/bin/env python3
"""START AUTHORIZATION. Separate from completion authorization, and deliberately so.

A START PERMIT says: "this exact bounded action may be ATTEMPTED because this exact
pre-authorized condition was observed." It says nothing about whether it worked. Only the
completion permit, minted after independent postcondition measurement, says that.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "vendor"))
import permit as P                              # canonical, hash-pinned; JCS + sha256 only
from ledger import LedgerTxn, read_records      # noqa: E402
import effects                                  # noqa: E402  the CLOSED effect table

SCHEMA = "omega-startauth/start-permit/v1"


def registry_hash(reg):
    return P.jcs_hash(reg)


def entry_hash(entry):
    return P.jcs_hash(entry)


def observation_hash(obs):
    """Only the mechanical fields are bound. Free-text `reason`/`detail` are EXCLUDED from the
    authorization decision and from this hash, so no prose that arrives with a condition can
    change what is authorized."""
    mech = {k: obs[k] for k in ("condition_id", "detector_id", "target", "observed_at",
                                "state_sha256") if k in obs}
    return P.jcs_hash(mech)


def _refuse(code, detail, **extra):
    out = {"authorized": False, "code": code, "detail": detail}
    out.update(extra)
    return out


def authorize(obs, reg, ledger_path, now=None):
    """Pure decision over (observation, frozen registry, committed ledger). No model input."""
    now = int(now if now is not None else time.time())
    auths = reg.get("authorizations") or {}

    cid = obs.get("condition_id")
    entry = auths.get(cid)
    if entry is None:
        return _refuse("unknown_condition",
                       "%r is not in the frozen authorization registry; nothing may be "
                       "attempted for it" % cid)
    if not obs.get("fired"):
        return _refuse("condition_not_observed", "detector did not fire")
    if obs.get("detector_id") != entry["detector_id"]:
        return _refuse("detector_mismatch", "observation came from %r, entry authorises %r"
                       % (obs.get("detector_id"), entry["detector_id"]))
    if obs.get("target") not in entry["effect"]["targets"]:
        return _refuse("target_not_authorized", "%r is not a frozen target" % obs.get("target"))
    if entry["effect"]["transform_id"] not in effects.TRANSFORMS:
        return _refuse("effect_not_in_closed_table",
                       "transform %r does not exist" % entry["effect"]["transform_id"])
    age = now - int(obs.get("observed_at", 0))
    if age < 0 or age > int(reg["max_observation_age_s"]):
        return _refuse("stale_observation", "observation is %ds old, limit %ds"
                       % (age, int(reg["max_observation_age_s"])))

    recs = read_records(ledger_path)
    prior = [r for r in recs if r.get("kind") == "start_permit" and r.get("condition_id") == cid]
    rb = entry["rate_bound"]
    day = [r for r in prior if now - int(r["issued_at"]) < 86400]
    if len(day) >= int(rb["max_starts_per_day"]):
        return _refuse("rate_bound", "%d starts in the last 24h, max %d"
                       % (len(day), int(rb["max_starts_per_day"])))
    if prior and now - int(prior[-1]["issued_at"]) < int(rb["min_interval_s"]):
        return _refuse("rate_bound", "last start %ds ago, minimum interval %ds"
                       % (now - int(prior[-1]["issued_at"]), int(rb["min_interval_s"])))
    oh = observation_hash(obs)
    if any(r.get("observation_hash") == oh for r in prior):
        return _refuse("duplicate_condition",
                       "a start permit already exists for this exact observed state")

    eh, rh = entry_hash(entry), registry_hash(reg)
    with LedgerTxn(ledger_path) as txn:
        seq = txn.next_seq()
        body = {"schema": SCHEMA, "condition_id": cid, "entry_hash": eh, "registry_hash": rh,
                "observation_hash": oh, "issued_at": now, "start_seq": seq,
                "effect": {"kind": entry["effect"]["kind"],
                           "transform_id": entry["effect"]["transform_id"],
                           "target": obs["target"]},
                "criteria_id": entry["criteria_id"], "verifier_id": entry["verifier_id"],
                "retry_bound": int(entry["retry_bound"])}
        body["start_ref"] = "start-" + P.jcs_hash(body)[:32]
        rec = dict(body, kind="start_permit", run_id=body["start_ref"])
        txn.append(rec)
    return {"authorized": True, "code": "start_permit_minted", "permit": rec,
            "start_ref": body["start_ref"], "entry": entry}


def validate_start(rec, reg):
    """Re-derive a start permit from the frozen registry as it stands NOW. Registry drift,
    entry drift or a forged ref all fail closed."""
    entry = (reg.get("authorizations") or {}).get(rec.get("condition_id"))
    if entry is None:
        return False, "condition no longer in the registry"
    if entry_hash(entry) != rec.get("entry_hash"):
        return False, "authorization entry changed since the start permit was minted"
    if registry_hash(reg) != rec.get("registry_hash"):
        return False, "authorization registry changed since the start permit was minted"
    body = {k: rec[k] for k in ("schema", "condition_id", "entry_hash", "registry_hash",
                                "observation_hash", "issued_at", "start_seq", "effect",
                                "criteria_id", "verifier_id", "retry_bound")}
    if "start-" + P.jcs_hash(body)[:32] != rec.get("start_ref"):
        return False, "start_ref is not derivable from the committed facts"
    return True, "start permit valid"
