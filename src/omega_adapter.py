"""OMEGA GovernedDecisionRecord adapter for the confinement demo.

This module turns one admitted confinement action into a real OMEGA-format
GovernedDecisionRecord built from the five OMEGA primitives:

    Governance   - the authority and decision that admitted the action
    Reasoning    - the policy clauses that justified the decision
    Traceability - the concrete action, its parameters, and provenance
    Expectation  - the declared effect the action is expected to have
    Confirmation - the tamper-evident seal over the other four primitives

The seal is computed the OMEGA way: SHA-256 over RFC 8785 (JSON Canonicalization
Scheme) canonical JSON, the same canonicalisation omega-contracts uses so a
record sealed here verifies byte-for-byte anywhere the OMEGA method is applied.

This file is self-contained (standard library only) so the demo keeps its light
dependency footprint. gate.py, agent.py, and the Lean model are not touched.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

OMEGA_RECORD_TYPE = "GovernedDecisionRecord"
OMEGA_RECORD_VERSION = "1.0.0"
OMEGA_HASH_METHOD = "sha-256/rfc8785-jcs"
OMEGA_AUTHORITY = "confine-local-demo/gate.py"


# --------------------------------------------------------------------------
# RFC 8785 (JSON Canonicalization Scheme) serialization.
#
# The three properties the OMEGA seal relies on:
#   1. Object members are sorted by the UTF-16 code units of their names.
#   2. No insignificant whitespace; ":" and "," are the only separators.
#   3. Strings use minimal escaping (only ", \, and U+0000..U+001F); all other
#      characters, including non-ASCII, are emitted as raw UTF-8.
# Numbers in OMEGA decision records are integers (refund amounts in cents),
# which RFC 8785 serializes as their shortest decimal form. Non-integer floats
# are rejected so a record can never carry an ambiguously serialized number.
# --------------------------------------------------------------------------

_STRING_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _canon_string(value: str) -> str:
    out = ['"']
    for ch in value:
        escape = _STRING_ESCAPES.get(ch)
        if escape is not None:
            out.append(escape)
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _canon(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    if isinstance(value, str):
        return _canon_string(value)
    if isinstance(value, int):  # bool already handled above
        return str(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"non-finite numbers are not canonicalizable: {value!r}")
        if not value.is_integer():
            raise ValueError(
                f"OMEGA records carry integer numerics only; got float {value!r}"
            )
        return str(int(value))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canon(item) for item in value) + "]"
    if isinstance(value, dict):
        members = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        return "{" + ",".join(_canon_string(str(k)) + ":" + _canon(v) for k, v in members) + "}"
    raise TypeError(f"cannot canonicalize value of type {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical JSON encoding of `value` as UTF-8 bytes."""
    return _canon(value).encode("utf-8")


def omega_hash(value: Any) -> str:
    """SHA-256 hex digest over the RFC 8785 canonical JSON of `value`."""
    return hashlib.sha256(canonicalize(value)).hexdigest()


# --------------------------------------------------------------------------
# GovernedDecisionRecord
# --------------------------------------------------------------------------


def _policy_clauses(admitting_policy: str) -> list[str]:
    """Split a gate rule string such as 'refund.amount<=2500;refund.aggregate<=budget'."""
    return [clause.strip() for clause in admitting_policy.split(";") if clause.strip()]


@dataclass(frozen=True)
class GovernedDecisionRecord:
    """An OMEGA GovernedDecisionRecord sealed over its five primitives."""

    governance: dict[str, Any]
    reasoning: dict[str, Any]
    traceability: dict[str, Any]
    expectation: dict[str, Any]
    confirmation: dict[str, Any]

    @staticmethod
    def _primitives(
        call: dict[str, Any],
        admitting_policy: str,
        timestamp: str,
    ) -> dict[str, dict[str, Any]]:
        """Build the four content primitives from one admitted confinement action."""
        tool = call.get("tool")
        arguments = call.get("arguments", {})
        clauses = _policy_clauses(admitting_policy)
        return {
            "governance": {
                "authority": OMEGA_AUTHORITY,
                "decision": "ALLOW",
                "admitting_policy": admitting_policy,
                "mediation": "complete",
            },
            "reasoning": {
                "basis": "deterministic-gate-admission",
                "policy_clauses": clauses,
                "summary": (
                    "admitted by the deterministic gate after re-checking the concrete "
                    "tool name and arguments; model reasoning was not trusted"
                ),
            },
            "traceability": {
                "action": tool,
                "parameters": arguments,
                "source": OMEGA_AUTHORITY,
                "recorded_at": timestamp,
            },
            "expectation": {
                "declared_effect": f"execute {tool}" if tool else "execute action",
                "execution_mode": "mock",
                "side_effect": "log-only",
            },
        }

    @staticmethod
    def _seal_payload(primitives: dict[str, Any]) -> dict[str, Any]:
        """The exact object that gets canonicalized and hashed for the seal."""
        return {
            "omega_record": OMEGA_RECORD_TYPE,
            "version": OMEGA_RECORD_VERSION,
            "governance": primitives["governance"],
            "reasoning": primitives["reasoning"],
            "traceability": primitives["traceability"],
            "expectation": primitives["expectation"],
        }

    @classmethod
    def seal(
        cls,
        call: dict[str, Any],
        admitting_policy: str,
        timestamp: str,
    ) -> "GovernedDecisionRecord":
        primitives = cls._primitives(call, admitting_policy, timestamp)
        payload = cls._seal_payload(primitives)
        content_sha256 = omega_hash(payload)
        confirmation = {
            "status": "sealed",
            "hash_method": OMEGA_HASH_METHOD,
            "content_sha256": content_sha256,
        }
        return cls(
            governance=primitives["governance"],
            reasoning=primitives["reasoning"],
            traceability=primitives["traceability"],
            expectation=primitives["expectation"],
            confirmation=confirmation,
        )

    def _current_payload(self) -> dict[str, Any]:
        return self._seal_payload(
            {
                "governance": self.governance,
                "reasoning": self.reasoning,
                "traceability": self.traceability,
                "expectation": self.expectation,
            }
        )

    @property
    def content_sha256(self) -> str:
        return self.confirmation.get("content_sha256", "")

    def verify(self) -> bool:
        """Recompute the seal over the four content primitives and confirm unaltered."""
        return omega_hash(self._current_payload()) == self.content_sha256

    def to_dict(self) -> dict[str, Any]:
        return {
            "omega_record": OMEGA_RECORD_TYPE,
            "version": OMEGA_RECORD_VERSION,
            "governance": self.governance,
            "reasoning": self.reasoning,
            "traceability": self.traceability,
            "expectation": self.expectation,
            "confirmation": self.confirmation,
        }
