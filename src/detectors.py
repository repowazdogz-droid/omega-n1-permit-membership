#!/usr/bin/env python3
"""Deterministic detectors. Exit codes and parser results only — no model, no judgement.

A detector returns (fired, observation). The observation carries a hash of the exact bytes it
observed, so the state it fired on is pinned and a later execution can prove the world has not
moved underneath the authorization.
"""
import hashlib
import os
import plistlib
import subprocess
import time
import xml.etree.ElementTree as ET

DETECTOR_ID = "xml_wellformed_plus_plutil/v1"


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _plutil(path):
    """Corroboration where available. Absence is recorded, never silently ignored."""
    exe = "/usr/bin/plutil"
    if not os.path.exists(exe):
        return None, "plutil not present on this host"
    p = subprocess.run([exe, "-lint", path], capture_output=True, text=True, timeout=30)
    return p.returncode, (p.stdout or p.stderr).strip()[:200]


def plist_invalid_xml(path, now=None):
    """FIRES when the file exists and does not parse as XML.

    The pure-Python parse is authoritative so the detector is identical on every host; plutil is
    run as corroboration when present and a DISAGREEMENT is a detector error, never a firing.
    """
    now = int(now if now is not None else time.time())
    obs = {"condition_id": "launchagent_plist_invalid_xml", "detector_id": DETECTOR_ID,
           "target": path, "observed_at": now}
    if not os.path.isfile(path):
        obs.update(fired=False, reason="target does not exist")
        return False, obs
    data = open(path, "rb").read()
    obs["state_sha256"] = hashlib.sha256(data).hexdigest()
    obs["state_bytes"] = len(data)

    try:
        ET.fromstring(data)
        py_bad, py_detail = False, "parses"
    except ET.ParseError as e:
        py_bad, py_detail = True, str(e)[:200]
    obs["xml_parse_failed"] = py_bad
    obs["xml_detail"] = py_detail

    rc, detail = _plutil(path)
    obs["plutil_rc"] = rc
    obs["plutil_detail"] = detail
    if rc is not None:
        pl_bad = (rc != 0)
        if pl_bad != py_bad:
            obs.update(fired=False, reason="DETECTOR ERROR: plutil and the XML parser disagree "
                                           "(plutil_bad=%s xml_bad=%s)" % (pl_bad, py_bad))
            return False, obs          # fail closed: never fire on a disagreement
    obs["fired"] = py_bad
    obs["reason"] = py_detail if py_bad else "well-formed"
    return py_bad, obs


def parses_now(path):
    """Independent postcondition primitive: does this file parse, both ways available?"""
    try:
        data = open(path, "rb").read()
        ET.fromstring(data)
        plistlib.loads(data)
    except Exception as e:
        return False, str(e)[:200]
    rc, detail = _plutil(path)
    if rc is not None and rc != 0:
        return False, "plutil: " + detail
    return True, "parses (xml+plist%s)" % ("+plutil" if rc == 0 else "")
