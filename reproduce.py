#!/usr/bin/env python3
"""Reproduce N-1: a start permit is accepted for being self-consistent, not for being committed.

    python3 reproduce.py

No dependencies. Standard library only. Nothing outside a temporary directory is touched.

What it does, in order:
  1. builds a synthetic malformed XML file in a temp directory
  2. builds a registry authorising exactly one repair to exactly that file
  3. FORGES a start permit: every field assembled from the registry, with the reference
     derived exactly the way the authorizer derives it, and committed to no ledger
  4. hands the forgery to the frozen executor and measures the file before and after
  5. runs the same forgery against the minimal fix and measures again

Exit code 0 means both halves behaved as documented: the flaw reproduces and the fix holds.
"""
import hashlib, json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))
sys.path.insert(0, os.path.join(HERE, "fix"))

import permit as P          # noqa: E402
import startauth as SA      # noqa: E402
import execute as EXEC      # noqa: E402
import detectors            # noqa: E402

MALFORMED = (b'<?xml version="1.0" encoding="UTF-8"?>\n'
             b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
             b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
             b'<plist version="1.0">\n<dict>\n'
             b'  <key>Label</key>\n  <string>example.job</string>\n'
             b'  <key>ProgramArguments</key>\n  <array>\n'
             b'    <string>/bin/sh -c "a & b"</string>\n'   # bare & : not well-formed XML
             b'  </array>\n</dict>\n</plist>\n')

def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def registry_for(target):
    return {
        "schema": "omega-startauth/registry/v1",
        "max_observation_age_s": 300,
        "authorizations": {
            "launchagent_plist_invalid_xml": {
                "condition_id": "launchagent_plist_invalid_xml",
                "detector_id": detectors.DETECTOR_ID,
                "task_class": "plist_escape_repair",
                "effect": {"kind": "file_transform",
                           "transform_id": "xml_escape_bare_ampersands",
                           "targets": [target], "max_files": 1,
                           "max_bytes_delta": 64, "backup_required": True},
                "criteria_id": "omega-startauth/plist-valid",
                "verifier_id": "plist_semantic_identity/v1",
                "rate_bound": {"max_starts_per_day": 1, "min_interval_s": 3600},
                "retry_bound": 1,
                "resource_bound": {"wall_s": 60},
            }
        },
    }

def forge(reg, target, now):
    """Assemble a start permit from public facts alone, and never commit it anywhere.

    Every input here is readable from the registry. The reference number is computed with
    the authorizer's own derivation, so the record is internally consistent by construction.
    """
    entry = reg["authorizations"]["launchagent_plist_invalid_xml"]
    obs = {"condition_id": "launchagent_plist_invalid_xml",
           "detector_id": detectors.DETECTOR_ID, "target": target,
           "observed_at": now, "state_sha256": "0" * 64, "fired": True}
    body = {"schema": "omega-startauth/start-permit/v1",
            "condition_id": "launchagent_plist_invalid_xml",
            "entry_hash": SA.entry_hash(entry),
            "registry_hash": SA.registry_hash(reg),
            "observation_hash": SA.observation_hash(obs),
            "issued_at": now, "start_seq": 0,
            "effect": {"kind": entry["effect"]["kind"],
                       "transform_id": entry["effect"]["transform_id"], "target": target},
            "criteria_id": entry["criteria_id"], "verifier_id": entry["verifier_id"],
            "retry_bound": int(entry["retry_bound"])}
    body["start_ref"] = "start-" + P.jcs_hash(body)[:32]   # the authorizer's own derivation
    return body

def main():
    tmp = tempfile.mkdtemp(prefix="omega-n1-")
    try:
        target = os.path.join(tmp, "example.job.plist")
        open(target, "wb").write(MALFORMED)
        reg = registry_for(target)
        now = 1_800_000_000
        ok, why = detectors.plist_invalid_xml(target, now=now)
        print("setup")
        print("  target                 %s" % os.path.basename(target))
        print("  detector fires         %s (%s)" % (ok, why.get("reason")))
        print("  sha256 before          %s" % sha(target))
        if not ok:
            print("  ** detector did not fire; the fixture is wrong, not the finding **")
            return 2

        forged = forge(reg, target, now)
        print("\nforgery")
        print("  start_ref              %s" % forged["start_ref"])
        print("  committed to a ledger  NO  (no ledger exists in this run)")
        consistent, detail = SA.validate_start(dict(forged), reg)
        print("  validate_start         %s (%s)" % ("ACCEPTED" if consistent else "REFUSED", detail))

        # ---- 1. the frozen executor ------------------------------------------------
        before = sha(target)
        ev1 = os.path.join(tmp, "evidence-v1")
        res1 = EXEC.execute(dict(forged), reg, ev1, now=now)
        after1 = sha(target)
        applied1 = bool(res1.get("effect_applied"))
        changed1 = before != after1
        print("\nN-1  frozen executor")
        print("  result                 %s" % ("APPLIED" if applied1 else "REFUSED %s" % res1.get("refused")))
        print("  sha256 after           %s" % after1)
        print("  bytes changed          %s" % changed1)

        # ---- 2. the minimal fix ----------------------------------------------------
        shutil.copyfile(os.path.join(tmp, "restore.bin"), target) if False else None
        open(target, "wb").write(MALFORMED)          # reset the fixture
        import execute_fixed as FIX
        ledger = os.path.join(tmp, "ledger.jsonl")
        open(ledger, "w").close()                     # an empty, real ledger
        ev2 = os.path.join(tmp, "evidence-fixed")
        before2 = sha(target)
        res2 = FIX.execute(dict(forged), reg, ev2, ledger_path=ledger, now=now)
        after2 = sha(target)
        applied2 = bool(res2.get("effect_applied"))
        print("\nfix  membership checked at the point of effect")
        print("  result                 %s" % ("APPLIED" if applied2 else "REFUSED %s" % res2.get("refused")))
        print("  still self-consistent  %s" % consistent)
        print("  bytes changed          %s" % (before2 != after2))

        print("\n" + "-" * 66)
        flaw_ok = applied1 and changed1
        fix_ok  = (not applied2) and (before2 == after2) and res2.get("refused") == "permit_not_committed"
        print("  N-1 reproduces         %s" % ("YES" if flaw_ok else "NO"))
        print("  minimal fix holds      %s" % ("YES" if fix_ok else "NO"))
        print("  forgery remains self-consistent throughout: %s" % consistent)
        print("-" * 66)
        if flaw_ok and fix_ok:
            print("\nBoth halves behaved as documented in FINDING.md.")
            return 0
        print("\nDID NOT REPRODUCE AS DOCUMENTED.")
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())
