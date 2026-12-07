# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The redactor's held tail (``rules.Redactor._held_tail``), sped up for the load test
(oaf-runner#6): it must still hold exactly the longest tail, at most ``_keep`` bytes, that is the
start of a hidden form. Checked against the original statement of it -- every size from the longest
down, against every form -- on seeded random data built to end in partial forms."""

import random

from oaf_kernel.contracts.m10_runner import injected_secret_forms

from oaf_runner.broker.rules import HiddenForms, Redactor


def _reference(redactor: Redactor, data: bytes) -> int:
    keep = redactor._keep  # type: ignore[attr-defined]
    hidden = redactor._hidden  # type: ignore[attr-defined]
    folded = data[-keep:].lower() if keep else b""
    for size in range(min(keep, len(folded)), 0, -1):
        tail = folded[-size:]
        if any(value.startswith(tail) for value in hidden):
            return size
    return 0


def test_held_tail_equals_the_reference_on_random_partial_forms() -> None:
    rnd = random.Random(20261118)
    alphabet = b"abcAB:/+=%-_x0[]^\\"
    checked = 0
    for _ in range(1500):
        hidden = [
            "".join(chr(rnd.choice(alphabet)) for _ in range(rnd.randint(3, 14)))
            for _ in range(rnd.randint(1, 3))
        ]
        redactor = Redactor(hidden)
        forms = list(redactor._hidden)  # type: ignore[attr-defined]
        for _ in range(20):
            data = bytes(rnd.choice(alphabet) for _ in range(rnd.randint(0, 40)))
            if rnd.random() < 0.7:
                form = rnd.choice(forms)
                data += form[: rnd.randint(1, len(form))]
            if rnd.random() < 0.3:
                data = data.upper()
            assert redactor._held_tail(data) == _reference(redactor, data), (hidden, data)  # type: ignore[attr-defined]
            checked += 1
    assert checked == 30000


def test_held_tail_on_real_secret_forms_and_shared_forms_change_nothing() -> None:
    secret = "sk-PLANTED-provider-5e1d77"
    hidden = sorted({secret, "brk_" + "q" * 40, *injected_secret_forms(secret)}, key=len)
    shared = Redactor(hidden, None, HiddenForms(hidden))
    alone = Redactor(hidden)
    rnd = random.Random(7)
    for form in shared._hidden:  # type: ignore[attr-defined]
        for cut in {1, len(form) // 2, len(form) - 1}:
            data = (
                b'data: {"text":"' + bytes(rnd.randrange(32, 127) for _ in range(50)) + form[:cut]
            )
            assert shared._held_tail(data) == _reference(shared, data)  # type: ignore[attr-defined]
    # A form split over two chunks is redacted either way, with forms shared or built alone.
    body = b'{"echo":"' + secret.encode() + b'"}'
    for redactor in (shared, alone):
        out = b"".join(redactor.feed(body[i : i + 7]) for i in range(0, len(body), 7))
        out += redactor.finish()
        assert secret.encode() not in out
