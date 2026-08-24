#!/usr/bin/env python3
"""OMEGA COMPLETION PERMIT — closes the gap between VERIFIER ACCEPT and COMPLETION RECORDED.

Runs on a non-executor host. Standard library only. Python 3.9 compatible.

The gap this closes, as it existed in dispatch.sh before this file:
  * `ledger DONE` was appended unconditionally, including after VERIFY_FAIL, so a recorded
    completion was not evidence that the verifier accepted anything;
  * the VERIFIED ledger record carried a verdict string and two counts, but no hash of the
    evidence the verifier actually read, so post-hoc mutation of report.json or sources/ was
    invisible to any replay;
  * nothing could re-derive from the committed ledger whether a completion was licensed.

Design notes where this deliberately DIVERGES from the dsh-verification mechanism it adapts:
  D1  TTL is not carried in the permit at all (dsh carries ttlMs and then checks it against a
      frozen policy). A value that is never transmitted cannot be trusted wrongly. The permit
      carries only `policy_id`; the TTL is read from the frozen policy table. Unknown policy_id
      fails closed.
  D2  The snapshot hashes SORTED "<sha256>  <relpath>" lines, not a bare array of hashes. This
      removes dsh's evidence-array ORDER sensitivity (order no longer changes the hash) while
      ADDING path binding (swapping two files' contents does change the hash).
  D3  Canonicalisation is the lab's frozen RFC 8785 / JCS adapter, vendored byte-identically.
      It rejects non-integer floats, so a snapshot can never depend on float formatting.
  D4  Verdicts entering the snapshot are the FOLDED verdicts under the latest-observation rule,
      so a failure or capture failure committed after the permit was minted changes the snapshot
      and the permit stops validating. No separate "revocation" path is needed.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))
from omega_adapter import canonicalize  # noqa: E402  RFC 8785 / JCS, frozen artifact

SCHEMA_VERSION = 1
CANONICALISER_SHA256 = "0a2188f10e2b3381e76d38470181bfa30e8a9e47c5575997f5388a72b87d6051"

# Which verifier failure reasons mean "the evidence could not be observed at all" as opposed to
# "the evidence was observed and is wrong". Capture failures fail closed and block minting.
CAPTURE_FAILURE_REASONS = frozenset({
    "no_report", "report_unparseable", "source_not_shipped", "path_escape",
    "not_in_frozen_manifest", "no_targets",
})

OBSERVATION_STATES = ("pass", "fail", "capture_failure")


# ---------------------------------------------------------------- primitives

def jcs(obj):
    """RFC 8785 canonical bytes. Raises on non-integer floats (frozen adapter's rule)."""
    return canonicalize(obj)


def jcs_hash(obj):
    return hashlib.sha256(jcs(obj)).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def self_check():
    """The vendored canonicaliser must be the exact frozen artifact."""
    here = os.path.dirname(os.path.abspath(__file__))
    got = sha256_file(os.path.join(here, "vendor", "omega_adapter.py"))
    if got != CANONICALISER_SHA256:
        raise RuntimeError("canonicaliser drift: %s != %s" % (got, CANONICALISER_SHA256))
    return got


# ---------------------------------------------------------------- identity

def criteria_content_hash(criteria_doc):
    """Hash of the criteria BODY only (never its id/revision wrapper)."""
    return jcs_hash(criteria_doc["body"])


def basis_hash(basis):
    """Hash of what authorised this run: job, entrypoint, anchor, target. Never model output."""
    return jcs_hash(basis)


def make_identity(criteria_doc, basis, run_id):
    """The five-tuple stamped on every permit, observation and completion record."""
    return {
        "criteriaId": criteria_doc["criteriaId"],
        "revision": int(criteria_doc["revision"]),
        "criteriaContentHash": criteria_content_hash(criteria_doc),
        "basisHash": basis_hash(basis),
        "runId": run_id,
    }


def identities_equal(left, right):
    if left is None or right is None:
        return False
    for field in ("criteriaId", "revision", "criteriaContentHash", "basisHash", "runId"):
        if left.get(field) != right.get(field):
            return False
    return True


# ---------------------------------------------------------------- config

def config_hash(criteria_doc, anchor_sha256, verifier_sha256, policy_id):
    """Everything outside the evidence that could change a verdict's meaning."""
    return jcs_hash({
        "schemaVersion": SCHEMA_VERSION,
        "canonicaliserSha256": CANONICALISER_SHA256,
        "verifierSha256": verifier_sha256,
        "anchorSha256": anchor_sha256,
        "policyId": policy_id,
        "criteriaId": criteria_doc["criteriaId"],
        "criteriaRevision": int(criteria_doc["revision"]),
        "minCitations": int(criteria_doc["body"]["minCitations"]),
        "verdictVocabulary": sorted(criteria_doc["body"]["verdictVocabulary"]),
    })


# ---------------------------------------------------------------- evidence

def evidence_lines(run_dir, evidence_spec):
    """Sorted "<sha256>  <relpath>" lines for every file the criteria name as evidence.

    A named file that is absent is NOT silently skipped: it is recorded as an explicit
    ABSENT line so its disappearance changes the snapshot instead of vanishing from it.
    """
    lines = []
    for rel in evidence_spec.get("files", []):
        path = os.path.join(run_dir, rel)
        lines.append(("%s  %s" % (sha256_file(path), rel)) if os.path.isfile(path)
                     else ("ABSENT  %s" % rel))
    for tree in evidence_spec.get("trees", []):
        root = os.path.join(run_dir, tree)
        if not os.path.isdir(root):
            lines.append("ABSENT_TREE  %s" % tree)
            continue
        found = []
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, run_dir).replace(os.sep, "/")
                found.append("%s  %s" % (sha256_file(full), rel))
        if not found:
            lines.append("EMPTY_TREE  %s" % tree)
        lines.extend(found)
    return sorted(lines)


# ---------------------------------------------------------------- latest-observation rule

def fold_observations(records, run_id, identity):
    """Highest committed seq wins, per criterion. A later fail or capture_failure defeats an
    earlier pass. Observations stamped with a different identity are NOT counted."""
    winner = {}
    for rec in records:
        if rec.get("kind") != "observation" or rec.get("run_id") != run_id:
            continue
        if not identities_equal(rec.get("criteria_identity"), identity):
            continue
        state = rec.get("state")
        if state not in OBSERVATION_STATES:
            state = "capture_failure"
        key = rec["criterion"]
        prev = winner.get(key)
        if prev is None or int(rec["seq"]) > int(prev["seq"]):
            winner[key] = {"seq": int(rec["seq"]), "state": state,
                           "reason": rec.get("reason") or ""}
    return winner


def folded_verdicts(winner):
    """The verdict map that enters the snapshot: criterion -> winning state, sorted by key."""
    return dict(sorted((key, obs["state"]) for key, obs in winner.items()))


def capture_failure_state(winner):
    kinds = sorted({obs["reason"] for obs in winner.values()
                    if obs["state"] == "capture_failure" and obs["reason"]})
    count = sum(1 for obs in winner.values() if obs["state"] == "capture_failure")
    return {"count": count, "kinds": kinds}


def all_pass(winner, required_criteria):
    """Every required criterion must have a winning observation and it must be a pass."""
    missing = [key for key in required_criteria if key not in winner]
    failing = sorted(key for key, obs in winner.items() if obs["state"] != "pass")
    return (not missing and not failing), missing, failing


# ---------------------------------------------------------------- gate snapshot

def gate_snapshot(identity, verdicts, ev_lines, capture_failures, cfg_hash):
    """Deterministic, order-insensitive hash of exactly what the gate decided over."""
    return jcs_hash({
        "schemaVersion": SCHEMA_VERSION,
        "criteriaIdentity": {
            "criteriaId": identity["criteriaId"],
            "revision": int(identity["revision"]),
            "criteriaContentHash": identity["criteriaContentHash"],
            "basisHash": identity["basisHash"],
            "runId": identity["runId"],
        },
        "verdicts": dict(sorted(verdicts.items())),
        "evidence": sorted(ev_lines),
        "captureFailures": {"count": int(capture_failures["count"]),
                            "kinds": sorted(capture_failures["kinds"])},
        "configHash": cfg_hash,
    })


# ---------------------------------------------------------------- minting

class MintRefused(Exception):
    pass


def permit_ref_for(identity, snapshot, cfg_hash, permit_seq):
    """Deterministic permit reference. Same run, same evidence, same seq -> same ref, so a
    replay can re-derive it; no clock and no randomness enter it."""
    return "permit-" + jcs_hash({
        "schemaVersion": SCHEMA_VERSION,
        "criteriaIdentity": identity,
        "snapshotHash": snapshot,
        "configHash": cfg_hash,
        "permitSeq": int(permit_seq),
    })[:32]


def mint_permit(identity, winner, required_criteria, ev_lines, cfg_hash, policy_id, permit_seq):
    """Mint ONLY after the independent verifier accepted and nothing is unobservable."""
    ok, missing, failing = all_pass(winner, required_criteria)
    if not ok:
        raise MintRefused("verifier did not accept: missing=%s failing=%s" % (missing, failing))
    captures = capture_failure_state(winner)
    if captures["count"] != 0:
        raise MintRefused("unobservable evidence: %s" % captures)
    snapshot = gate_snapshot(identity, folded_verdicts(winner), ev_lines, captures, cfg_hash)
    return {
        "kind": "permit",
        "schema_version": SCHEMA_VERSION,
        "permit_ref": permit_ref_for(identity, snapshot, cfg_hash, permit_seq),
        "run_id": identity["runId"],
        "criteria_identity": identity,
        "snapshot_hash": snapshot,
        "config_hash": cfg_hash,
        "policy_id": policy_id,
        "seq": int(permit_seq),
    }


# ---------------------------------------------------------------- validation (pure replay)

def _reject(reason, **extra):
    out = {"ok": False, "reason": reason}
    out.update(extra)
    return out


def validate_completion(records, run_id, criteria_doc, basis, evidence_spec, run_dir,
                        policy_table, anchor_sha256, verifier_sha256):
    """Pure function of (committed ledger, on-disk evidence, frozen policy, frozen criteria).

    Re-derives everything. Nothing is trusted from the permit payload except the references it
    must match exactly.
    """
    seqd = []
    for index, rec in enumerate(records):
        copy = dict(rec)
        copy["_line"] = index
        seqd.append(copy)

    # CONVERGENCE REPAIR 2026-08-23. This check used to apply to the permit and the completion
    # only. A discriminator against PERMITBIND-01's hash-chained log found that leaving
    # observations unchecked defeats the latest-observation rule outright: swapping the declared
    # `seq` of an earlier PASS and a later FAIL for the same criterion makes the PASS win the
    # fold, the snapshot re-derives to the permit's value, and the completion is accepted again.
    # Every record that carries a seq is now pinned to its physical position, which closes that
    # gap with machinery already present rather than by adding a second hash chain.
    for rec in seqd:
        if "seq" not in rec:
            continue
        try:
            declared = int(rec["seq"])
        except (TypeError, ValueError):
            return _reject("record has an unreadable seq", line=rec["_line"])
        if declared != rec["_line"]:
            return _reject("committed sequence disagrees with physical position",
                           kind=rec.get("kind") or rec.get("state"),
                           declared=declared, line=rec["_line"])

    completions = [r for r in seqd if r.get("kind") == "completion" and r.get("run_id") == run_id]
    if not completions:
        return _reject("no completion record for run")
    if len(completions) > 1:
        return _reject("multiple completion records for run", n=len(completions))
    completion = completions[0]

    ref = completion.get("permit_ref")
    if not ref:
        return _reject("completion carries no permit_ref")

    # exact permit_ref match only; never fall back to "the latest matching permit"
    permits = [r for r in seqd if r.get("kind") == "permit" and r.get("permit_ref") == ref]
    if not permits:
        return _reject("referenced permit does not exist", permit_ref=ref)
    if len(permits) > 1:
        return _reject("permit_ref is not unique", permit_ref=ref, n=len(permits))
    permit = permits[0]

    if permit.get("run_id") != run_id:
        return _reject("permit belongs to a different run",
                       permit_run=permit.get("run_id"), completion_run=run_id)

    # committed ordering: the declared seq and the physical line index must agree, and the
    # permit must precede the completion under both
    if int(permit.get("seq", -1)) != permit["_line"]:
        return _reject("permit declared seq disagrees with committed position",
                       declared=permit.get("seq"), line=permit["_line"])
    if int(completion.get("seq", -1)) != completion["_line"]:
        return _reject("completion declared seq disagrees with committed position",
                       declared=completion.get("seq"), line=completion["_line"])
    if not permit["_line"] < completion["_line"]:
        return _reject("permit does not precede completion",
                       permit_seq=permit["_line"], completion_seq=completion["_line"])

    # TTL comes only from the frozen policy table, never from the permit payload
    policy = policy_table.get(permit.get("policy_id"))
    if policy is None:
        return _reject("unknown policy_id", policy_id=permit.get("policy_id"))
    ttl_s = int(policy["completion_permit_ttl_s"])
    try:
        minted_at = int(permit["minted_at"])
        completed_at = int(completion["completed_at"])
    except (KeyError, TypeError, ValueError):
        return _reject("permit or completion has no usable committed timestamp")
    if completed_at < minted_at:
        return _reject("completion timestamp precedes permit timestamp",
                       minted_at=minted_at, completed_at=completed_at)
    if completed_at - minted_at > ttl_s:
        return _reject("permit expired", age_s=completed_at - minted_at, ttl_s=ttl_s)

    # identity: re-derive from the frozen criteria and basis on disk NOW
    identity_now = make_identity(criteria_doc, basis, run_id)
    if not identities_equal(permit.get("criteria_identity"), identity_now):
        return _reject("criteria identity drift since the permit was minted",
                       permit_identity=permit.get("criteria_identity"), current=identity_now)
    if not identities_equal(completion.get("criteria_identity"), identity_now):
        return _reject("completion carries a different criteria identity",
                       completion_identity=completion.get("criteria_identity"), current=identity_now)

    # config: re-derive from the frozen anchor, the verifier source and the policy
    cfg_now = config_hash(criteria_doc, anchor_sha256, verifier_sha256, permit["policy_id"])
    if permit.get("config_hash") != cfg_now:
        return _reject("config drift since the permit was minted",
                       permit_config=permit.get("config_hash"), current=cfg_now)

    # latest-observation rule, recomputed over the committed ledger as it stands now
    winner = fold_observations(seqd, run_id, identity_now)
    required = list(criteria_doc["body"]["requiredCriteria"])
    ok, missing, failing = all_pass(winner, required)
    captures = capture_failure_state(winner)
    if not ok:
        return _reject("a committed observation defeats the permit",
                       missing=missing, failing=failing,
                       winning={k: winner[k]["state"] for k in failing if k in winner})
    if captures["count"] != 0:
        return _reject("unobservable evidence committed against this run", captures=captures)

    # evidence: re-hash from disk NOW
    ev_now = evidence_lines(run_dir, evidence_spec)
    snapshot_now = gate_snapshot(identity_now, folded_verdicts(winner), ev_now, captures, cfg_now)
    if permit.get("snapshot_hash") != snapshot_now:
        return _reject("gate snapshot drift (evidence, verdicts or config changed after the permit)",
                       permit_snapshot=permit.get("snapshot_hash"), current=snapshot_now)
    if completion.get("snapshot_hash") != snapshot_now:
        return _reject("completion snapshot does not match the re-derived snapshot",
                       completion_snapshot=completion.get("snapshot_hash"), current=snapshot_now)

    # the permit_ref itself must be the one this exact snapshot at this exact seq derives
    expected_ref = permit_ref_for(identity_now, snapshot_now, cfg_now, permit["_line"])
    if ref != expected_ref:
        return _reject("permit_ref is not derivable from the committed facts",
                       given=ref, derived=expected_ref)

    return {"ok": True, "permit_ref": ref, "permit_seq": permit["_line"],
            "completion_seq": completion["_line"], "snapshot_hash": snapshot_now,
            "criteria_identity": identity_now, "config_hash": cfg_now,
            "criteria_passed": len(winner), "age_s": completed_at - minted_at, "ttl_s": ttl_s}
