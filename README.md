# N-1 — a permit that was never issued

**A program was allowed to repair one named file, but only when holding a permission record.
It checked that the record was internally consistent. It never checked that the record had
actually been issued. A record assembled from public information was accepted, and the repair ran.**

```
python3 reproduce.py
```

No dependencies. Standard library only, Python 3.9 or newer. Nothing outside a temporary
directory is touched, and the temporary directory is removed on exit.

## What the run shows

```
N-1  frozen executor
  result                 APPLIED
  bytes changed          True

fix  membership checked at the point of effect
  result                 REFUSED permit_not_committed
  still self-consistent  True
  bytes changed          False
```

The forged record is internally consistent in both halves. What changes is that the second
executor asks whether the record was **committed**, and the first has no way to ask.

## The defect, in one signature

```python
def execute(start_rec, reg, evidence_dir, now=None):
    ok, why = SA.validate_start(start_rec, reg)
```

There is no ledger path in that scope, so commitment is not a question this function is able
to ask. `validate_start` re-derives the reference number from the record's own body, which
makes a self-assembled record indistinguishable from an issued one.

Every bound the design names is real and every one of them is enforced **at the moment the
permit is requested**. None is re-checked at the moment bytes change.

## The forgery

Three lines, using only facts readable from the registry:

```python
body = {...}                                        # assembled from the registry
body["start_ref"] = "start-" + P.jcs_hash(body)[:32]  # the authorizer's own derivation
                                                     # committed to no ledger
```

## The fix

`fix/execute_fixed.py`. Four lines do the work: read the ledger, look for a committed
`start_permit` with that reference, refuse if it is absent, and run the rest of the decision
against the **committed** body rather than the caller's.

## What this does and does not establish

**Establishes.** That in this program a permission record was evidence of format knowledge
rather than of authorisation, and that a membership check at the point of effect closes it.
Both halves are reproducible by the command above.

**Does not establish.** It is not a break-in. Producing the forgery requires the ability to run
code on the machine, and an actor with that ability can edit the target file directly and needs
no record at all. It says nothing about how often this pattern occurs in deployed systems: this
is one defect in one program. The fix here is the minimal one and is **not** the full successor,
which additionally makes consumption atomic and single-use and measures the effect with an
independent witness; those properties are not established by this repository.

## Provenance

This is a minimal, self-contained extraction of a defect found during adversarial testing of a
scheduled scanner built over a frozen predecessor. The defect was pre-existing in the frozen
program and was found **without modifying it**.

`src/` contains the original modules, unmodified except for one docstring line that named a
host. The registry and the target file in `reproduce.py` are synthetic: the original registry
named an absolute path on the research machine and is not published.

The wider finding, with its coverage map and the surrounding record, is at
<https://www.omegaprotocol.org/evidence/n-1/>.

## Licence

Apache-2.0. See `LICENSE`.
