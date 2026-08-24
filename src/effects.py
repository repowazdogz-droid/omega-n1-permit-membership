#!/usr/bin/env python3
"""CLOSED effect table. This module is the entire vocabulary of things the lab may DO
autonomously. Each entry is a pure function bytes -> bytes.

There is no `eval`, no shell, no subprocess and no path argument here. An effect that is not
a key of TRANSFORMS cannot be named, so no log line, email, directive or model output can
express one. Adding an effect is a deliberate, reviewable local edit to this file.
"""
import re

_ENTITY = re.compile(rb"&(amp|lt|gt|quot|apos|#[0-9]+|#x[0-9A-Fa-f]+);")


def xml_escape_bare_ampersands(data):
    """Escape every `&` that is not already the start of a valid XML entity.

    This is the whole repair: it makes an otherwise well-formed plist parse. It cannot insert,
    delete or reorder anything else, so the document's semantics after unescaping are unchanged
    by construction. Idempotent.
    """
    out = bytearray()
    i = 0
    while i < len(data):
        b = data[i:i + 1]
        if b == b"&":
            m = _ENTITY.match(data, i)
            if m:
                out += m.group(0)
                i = m.end()
                continue
            out += b"&amp;"
            i += 1
            continue
        out += b
        i += 1
    return bytes(out)


TRANSFORMS = {
    "xml_escape_bare_ampersands": xml_escape_bare_ampersands,
}
