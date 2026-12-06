"""Public smoke tests for the DOE attestation exercise."""

from __future__ import annotations

import hashlib

import pytest

from doeattest import (
    STAGES,
    parse_chain,
    parse_digests,
    parse_object,
    profile,
    transcript,
)

D1 = hashlib.sha256(b"digest-one").hexdigest()
D2 = hashlib.sha256(b"digest-two").hexdigest()
CH = hashlib.sha256(b"challenge").hexdigest()[:32]


def obj(kind="02", payload="", vendor="8086", instance="00"):
    return {"vendor": vendor, "type": kind, "instance": instance, "payload": payload}


def case(digests=(D1,), algo="sha256", slot=0):
    return {
        "object": obj(),
        "algo": algo,
        "digests": list(digests),
        "challenge": CH,
        "slot": slot,
    }


def expected_transcript(digest, slot, algo="sha256"):
    return "|".join(("8086", "02", "00", algo, digest, CH, "%02x" % slot))


def test_profile_and_object_budget():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["algos"] == ["sha256", "sha384"]
    assert prof["max_object"] == 256
    good = parse_object(obj(payload="aabbccdd"))
    assert good["size"] == 12 and good["payload"] == "aabbccdd"
    with pytest.raises(ValueError):
        parse_object(obj(payload="aabb"))
    with pytest.raises(ValueError):
        parse_object(obj(kind="09"))


def test_object_fields_are_strict():
    assert parse_object(obj(vendor="8086"))["vendor"] == "8086"
    with pytest.raises(ValueError):
        parse_object(obj(vendor="80A6"))
    with pytest.raises(ValueError):
        parse_object(obj(instance="0"))
    with pytest.raises(ValueError):
        parse_object(dict(obj(), extra="1"))


def test_digest_list_is_canonical():
    folded = parse_digests([D2, D1], "sha256")
    assert folded["digests"] == sorted([D1, D2])
    assert folded["algo"] == "sha256"
    with pytest.raises(ValueError):
        parse_digests([D1, D1], "sha256")
    with pytest.raises(ValueError):
        parse_digests([D1], "sha384")


def test_certificate_chain_slots():
    first = {"index": 0, "der": "aa" * 256}
    second = {"index": 1, "der": "bb" * 256}
    folded = parse_chain([first, second])
    assert folded["size"] == 512 and len(folded["chain"]) == 2
    with pytest.raises(ValueError):
        parse_chain([first, {"index": 2, "der": "bb" * 256}])
    with pytest.raises(ValueError):
        parse_chain([{"index": 1, "der": "aa" * 256}])


def test_transcript_layout():
    lined = case(digests=(D2, D1), slot=1)
    assert transcript(lined) == expected_transcript(sorted([D1, D2])[1], 1)
    assert transcript(case(digests=(D1,))) == expected_transcript(D1, 0)
    with pytest.raises(ValueError):
        transcript(case(digests=(D1, D2), slot=2))