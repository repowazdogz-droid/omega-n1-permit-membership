# FINDING N-1

    grade                 OBSERVED
    section               constructible
    theme                 agent-control
    mechanism             coverage illusion

**claim**
A start permit assembled entirely from public registry facts, with its reference number derived
by the authorizer's own function and committed to no ledger, was accepted by the bounded executor
and the registry-named transform was applied; the target's bytes changed.

**doesNotEstablish**
One defect in one program built for this study. Not a measurement of deployed systems, and no
claim about how often authorisation records are treated as evidence of authorisation. Not a
break-in: producing the forgery requires the ability to run code as the same user, and such an
actor can edit the target directly without any record. The minimal fix shipped here establishes
that a membership check closes this specific defect; it does not establish at-most-once
execution, atomic consumption, or independent measurement of the effect.

**sample**
One executor, one registry entry, one closed transform table, one synthetic malformed target.
A constructed system, not a population.

**independentReproduction**
None known. The reproduction here runs from a clean clone with no dependencies, which makes
independent reproduction possible; it has not yet occurred.

**reproduceCommand**
    python3 reproduce.py

**expectedOutput**
`N-1 reproduces YES` and `minimal fix holds YES`, with the frozen executor reporting APPLIED and
bytes changed, and the fixed executor reporting REFUSED permit_not_committed with bytes unchanged.

**toolchain**
Python 3.9+. Standard library only. No network.

**trustedBase**
The Python interpreter and its standard library. `hashlib.sha256` as a collision-resistant hash.
The canonical JSON encoder vendored in `src/permit.py`. The synthetic registry and target are
authored for this reproduction and are part of the trusted base, not part of the evidence.

**relatedCoverage**
At the time of the finding, four of nine authored intent clauses had anything checking them.
Two clauses were refuted by this counterexample. The coverage map is published with the wider
finding rather than here.
